<!-- SPDX-License-Identifier: Apache-2.0 -->

# Guard close and reopen from the signed release artifacts

The operator path of karyos#1464: closing a guard and reopening it later
needs no build tree. The signed release set of a Linux host carries
`karyos-agent` as its own artifact beside `libkaryos` and `karyosd`
(RELEASING.md, "libkaryos, karyosd and karyos-agent artifacts"); the
agent is Linux only, which is the platform this path runs on. The
agent's socket protocol carries both operations with their audit
properties: every close is journalled and audited, every reopen is
journalled before it is sent. This file is the runbook of that path:
what to verify, what to start, what to send, and what honest evidence
looks like. It documents the existing protocol; it changes nothing of
it.

## 1. Verify the artifacts

The release directory of a Linux set holds the three archives,
`SHA256SUMS`, and one detached OpenPGP signature `<file>.asc` per
archive and for `SHA256SUMS`.
Verify exactly as RELEASING.md step 4 documents, before anything runs:

```sh
KARYOS_RELEASE_PUBKEY=<the release key's armored public export> \
KARYOS_RELEASE_FINGERPRINT=<its full fingerprint, published apart> \
    scripts/verify-release.sh <release directory>
```

The verification checks the digests against `SHA256SUMS` and every
signature against the pinned key in a throwaway keyring, and refuses an
export that carries a secret key, a signature by a revoked or expired
key, and anything `SHA256SUMS` does not list. Then extract the two
archives this path uses, each into a directory of its own (both carry a
`MANIFEST` and `LICENSE.md` at their root):

```sh
mkdir daemon agent
tar -xzf karyosd-<core>-<triple>.tar.gz -C daemon
tar -xzf karyos-agent-<core>-<triple>.tar.gz -C agent
```

The binaries are `daemon/karyosd-<core>-<triple>/bin/karyosd` and
`agent/karyos-agent-<core>-<triple>/bin/karyos-agent`.

## 2. The privilege model

The agent serves API v1 on a host-local Unix socket,
`<api dir>/agent.sock`, to the uids its `--role UID=ROLE` arguments
grant, one role per uid; without `--relay-group` the directory is 0700
and the socket 0600 of the agent's own uid, so the operations are local
to the host and to the granted uids. The roles of this path:

- `guard-close` needs the operator or risk-officer role;
- `guard-reopen` needs the risk-officer or administrator role, **and the
  agent's `--journal`**: a reopen is journalled durable before it is
  sent, so without a journal it is refused `journal unavailable` and
  never reaches the driver. A close goes ahead with the journal down,
  counted, because closing fails toward safety.

`--two-person` can mark `guard-reopen` for two people (a marked close
does not exist; closing is the safe direction), and the
preview/submit flow of R-CORE-18 serves the prepared-operations shape;
both are outside this runbook, which is the direct single-operator path.

## 3. Start the daemon with guards

`karyosd` guards a stream at start with `--guard`; the guard is created
once however many streams name it, and opened once at start, so its
publications offer at once (the open is audited, operation 0). Closing
it afterwards is the operator's action:

```sh
bin/karyosd --dir /run/karyos/driver \
    --stream 1001:1 --stream 1002:1 \
    --guard orders:1001:1:4 --guard market-data:1002:1:4 \
    --term-length 1m
```

`--guard <name>:<stream_id>:<session_id>:<messages>` gives the stream's
wire ids and the outcome records' message capacity. The capacity is
validated at start: every handle's `messages` reserved records of at
most the stream's `--max-reserved` bytes must fit half a term, so with
the default maximum (an eighth of the term) at most 4 messages validate,
whatever the term length; a larger capacity wants a smaller
`--max-reserved`. A daemon whose guard does not validate exits at start
with `invalid driver configuration`, it does not run degraded. Guard
ids start at 1: the first guard created is 1, and a stream's guard is
created when its stream is, in command-line order, so `orders` above is
guard 1 and `market-data` guard 2. The id is what the close and reopen
lines carry.

## 4. Start the agent

One agent per host, beside the drivers it serves:

```sh
bin/karyos-agent --api-dir /run/karyos/api \
    --driver /run/karyos/driver \
    --journal /var/lib/karyos/journal \
    --role "$(id -u operator)=risk-officer"
```

`--driver` names the same directory as the daemon's `--dir`; `--journal`
is an Archive directory the operations journal lives in, required for
reopens; each `--role` grants one uid one role. SIGTERM stops the agent
cleanly with its durable stop record; a kill leaves an unknown interval
in the journal for an administrator to acknowledge.

## 5. Close and reopen

A request is one line on the socket, the answer one JSON line. Any
client of a Unix socket serves; `socat - UNIX-CONNECT:<api
dir>/agent.sock` is one. Close guard 1 of the driver at
`/run/karyos/driver`:

```
KARYOS-AGENT 1 guard-close /run/karyos/driver 1 halt of trading
```

The answer carries the operation id and the guard's state after the
transition, for example
`{"operation":771440330255,"guard":1,"state":{"epoch":3,"open":false}}`.
The close is audited by the driver with the operator's uid, and
journalled by the agent, request and outcome.

**The reopen's epoch is the epoch the close answer reported, not the
epoch to open at.** It is a compare-and-set expectation: the driver
reopens the guard only if it is still closed at exactly that epoch, so a
reopen racing another transition is refused rather than applied blind.
Read it from the close answer, or from a `view` answer's guard state:

```
KARYOS-AGENT 1 guard-reopen /run/karyos/driver 1 3 restart of trading
```

The answer's state is the fresh epoch, for example
`{"operation":771440330256,"guard":1,"state":{"epoch":4,"open":true}}`,
and the reopen is journalled request and outcome, audited by the
driver.

## 6. What honest evidence looks like

- A close affects its guard's publications alone: offers on them fail
  `Gated` once the close is applied, while publications of every other
  guard keep accepting. The incarnation is sealed for good: the same
  handle never accepts again, before or after a reopen.
- A reopen starts a fresh incarnation: a publication taken after it
  binds the fresh epoch, and its positions continue past where the
  sealed incarnation ended. Nothing rewinds.
- `KARYOS-AGENT 1 journal-history`, which every role may read, pages the
  operations journal up to its durable end: the close and the reopen each
  appear as a request and its outcome record, with the operator's uid and
  the reason. A request is durable before its operation is sent; an
  outcome, appended after its answer, is served once a durable append
  covers it, as the clean stop's `agent stopped` record always does, so
  the audit after a stop or a restart holds every record of the run. An
  operation the host lost inside is an unknown interval, explicit until
  an administrator acknowledges it, never silently absent.
- A reopen through an agent without `--journal` is answered
  `{"error":"journal unavailable"}` and never sent: the guard's state
  does not move.

`scripts/evidence-release-guards.sh` produces exactly this evidence
against the signed artifacts themselves, in the Linux Docker harness;
its test, `tests/release_guard_evidence.rs` of this crate, is the
executable form of this section.

## 7. Caveats

- The agent is per-host, beside the driver: the path is host-local by
  design, and remote operation is the control plane's relayed path
  (karyos-control), not this runbook's.
- The product facade carries no guard mutation; this path is the agent
  protocol, not the client API, and nothing of it is a facade change.
- The ergonomics of R-CORE-51/R-CORE-54 (operator tooling, fleet-wide
  orchestration) are their own roadmap items and explicitly not required
  for this path.
