<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.7

Released 2026-12-08. The fifth crates.io publication. It publishes the eleven
crates of 0.1.0-alpha.6 and changes no wire format, no file format and no
C ABI: its versions tuple (`--versions`) is that of 0.1.0-alpha.6. No
file of `crates/karyos-ffi/abi`, `crates/karyos-ffi/include` or
`crates/karyos-protocol/src/version.rs` differs from `v0.1.0-alpha.6`
(git diff), the local gate finds the ABI manifest "the same as released
ABI 0.1.9", and the two-build gate runs both releases as builds of the
same matrix column (Evidence). What
changes is what an Archive does at a start and while `karyosd` runs: a
start goes on past a recording it cannot recover, and seals what an
earlier run left unsealed; the trace recording is sealed while `karyosd`
runs; `karyos-catalog verify` reports more. The `karyos` facade depends on
`karyos-client` and `thiserror` alone by default and gains the features
`archive` and `cluster` and the module `karyos::schedule`; `serde_json`
moves for two advisories that no published crate and no released
artifact carries; `karyosd --guard` takes a rate limit; the binding
conformance suite gains the four scenarios step B2 requires; and the
release checks that could not fail can now fail.

## Published crates

In dependency order: `karyos-sys`, `karyos-protocol`, `karyos-trace`,
`karyos-codec`, `karyos-codec-derive`, `karyos-client`, `karyos-io`,
`karyos-archive`, `karyos-cluster`, `karyos-cluster-sim`, `karyos`. Depend
on them by the exact pre-release, for example `karyos = "=0.1.0-alpha.7"`;
a Cargo pre-release does not match a plain `0.1` requirement. Every other
crate keeps `publish = false`. No crate is added or removed, and
`karyos-codec` and `karyos-codec-derive` are still required at the exact
release (`=0.1.0-alpha.7`, ADR-0108). The published package description of
`karyos` now reads "Public facade: re-exports the client API, defines
karyos::Error, and behind features the Archive's and the Cluster's
clients." (karyos#1397, karyos#1427); that of 0.1.0-alpha.6, "Public
facade: re-exports the client, Archive and Cluster APIs and defines
karyos::Error.", named two re-exports that 0.1.0-alpha.6 did not make.

## Supported API

The `karyos` facade, `karyos-client`, `karyos-archive` and the analysis
surface of `karyos-trace`, as in 0.1.0-alpha.6, plus the C ABI under its
own `0.y.z` rule; `karyos-cluster-sim` is the public simulation surface of
the Cluster. New since 0.1.0-alpha.6:

- The `karyos` facade's normal dependencies are `karyos-client` and
  `thiserror` alone (karyos#1416). It never used `karyos-archive` or
  `karyos-cluster`, and re-exported nothing of them, so its surface is
  unchanged. Its resolved normal and build graph with default features
  (`cargo tree --locked -e normal,build -p karyos --target <target>`,
  distinct packages, `karyos` included) goes from 44 to 31 packages for
  `aarch64-apple-darwin`, from 47 to 34 for `aarch64-unknown-linux-gnu`
  and from 49 to 33 for `x86_64-unknown-linux-gnu`. A crate that reached `karyos-archive` or `karyos-cluster` only
  because the facade put them in its lock file depends on them itself.
  `make pre-push` checks the facade's dependencies.
- `karyos::archive`, behind the feature `archive`, off by default
  (karyos#1427): the client side of the Archive, flat, 32 types and 3
  constants: what the C ABI's `karyos_archive_connect`, `_list`,
  `_replay`, `_stop_replay` and `_close` wrap, plus `ArchiveClient`, with
  every type their signatures name. It is supported, as `karyos-archive`'s
  client surface is. A binding opens its control streams from its facade
  `Client` (`ArchiveConnection::open`) and names nothing of
  `karyos::embedded`; two types the signatures name, the publication
  inside `Requests` and the subscription `ReplayTargets` returns, stay
  nameable only through `karyos::embedded`, and a binding writes neither.
- `karyos::cluster`, behind the feature `cluster`, off by default
  (karyos#1427): the Cluster's client only, 15 types, flat: what
  `karyos_cluster_client_*` wraps. It is alpha, with no compatibility
  promise. The client is a transport-neutral state machine: it does no
  I/O, the facade adds no I/O handle for it, and no wire codec of its
  sends and answers is published, so a binding brings its own encoding,
  as the C ABI's caller does. The node, the consensus core, the service
  container and the administration are not exported.
- `karyos::schedule` (no feature): `now` and `ClockDomain`, from
  `karyos-client`.
- `karyos::Error` gains `ArchiveOpen`, `Replay` and `ArchiveConfig` behind
  `archive`, and `ClusterSubmit` and `ClusterRegister` behind `cluster`;
  it stays `Copy` with either feature on. `karyos-archive`'s `OpenError`
  is now `Copy`, as `ClientError` is, so that `karyos::Error` stays
  `Copy`: a commitment of a supported crate, since `OpenError` can no
  longer gain a field that is not `Copy` without a breaking change. With
  default features the facade still depends on `karyos-client` and
  `thiserror` alone. `archive` adds `karyos-archive`, and with it the
  Karyos crates `karyos-archive`, `-client`, `-codec`, `-codec-derive`,
  `-io`, `-protocol`, `-sys` and `-trace`: the facade's graph with
  `--features archive` (the command above, distinct packages) has 43
  packages for `aarch64-apple-darwin`, 46 for `aarch64-unknown-linux-gnu`
  and 48 for `x86_64-unknown-linux-gnu`. `cluster` adds `karyos-cluster`,
  which depends on `karyos-archive`: the same and `karyos-cluster`, one
  package more for each target. Neither reaches the driver, tiering, the tools,
  the agent, the control plane, OTLP or the C ABI crate. In the published
  `karyos` manifest both are optional dependencies, behind
  `archive = ["dep:karyos-archive"]` and `cluster = ["dep:karyos-cluster"]`.
  `make pre-push` checks the graph with each feature
  (`scripts/check-facade-graph.sh`) and that every type the two modules'
  signatures name is exported (`scripts/check-facade-surface.py`).
- `karyos-archive`, what a start found and did: on `ArchiveHandle`,
  `recordings_unrecovered_at_start` (`agent::Unrecovered`; karyos#1384,
  karyos#1389), `sealed_at_recovery`
  (`integrity::sealer::SealedAtRecovery`; karyos#1391) and
  `sealing_stopped_at_start`; what a run found: `Event::SealingStopped`,
  `ArchiveHandle::sealing_stopped` and `sealing_stops`
  (`integrity::sealer::SealingStopped`, `SealingStop`; karyos#1380).
  `catalog::Settlement`, `catalog::Unsettled` and `catalog::Listing::stops`;
  `SegmentStore::recover_reporting`, `segment::RecoverFailure`,
  `SegmentStore::open_indexed` and `SegmentStore::matches_index`.
- Recording groups: `GatewayStats::budget_exceeded` and
  `Refusal::PayloadUnavailable` (karyos#1396).
- The C ABI is still 0.1.9, with `KARYOS_PROTOCOL_VERSION` 7; the released
  manifest is still `crates/karyos-ffi/abi/released/0.1.9.txt`.

**One change breaks a caller (`karyos-archive`, karyos#1384).**
`Catalog::settle` and `Catalog::settle_checked` return a `Settlement`
(`settled`, the recordings settled, and `unrecovered`, those left open),
where they returned `Vec<Settled>`. A caller that ignored the value still
compiles; one that used it as a `Vec<Settled>` reads `.settled`. A caller
that compiles can still be wrong: a store's recovery error other than its
absence was an `Err` that ended the settle, and is now an `Ok` with the
recording in `unrecovered`; the `Err` is now the catalog's write errors.
**And one refusal changes its code (karyos#1398):** a purge whose cutoff
is a write start past the store's durable position, which only a store
under no sync can have, is refused `not_sealed` where it was refused
`not_a_write_start`.

Every other published crate is internal and unstable in alpha with no
compatibility promise. Supported or not, alpha APIs, wire formats,
shared-memory layouts and the C ABI will change.

## What changes for an operator

**A start goes on past a recording it cannot recover (karyos#1384,
karyos#1389).**

- A recording a crash left open whose store refuses to recover, and an
  offloaded recording whose offload reconcile fails, no longer end the
  Archive's start, so `karyosd` no longer exits with status 2 at every
  start for them. The start leaves such a recording open, writes no stop
  for it, leaves its files as they are, settles the others and serves, and
  every start tries it again.
- **What tells you is a log line, no longer the exit status.** `karyosd`
  writes one error line at every start while one is left,
  `archive recordings the start could not settle or reconcile`, with the
  count and the first eight named, each with its cause: `settle`,
  `offload reconcile` or `purge reconcile`. A deployment that relied on the
  daemon failing to start must watch for this line.
- `ListRecordings` lists such a recording as recording, at its start: the
  control protocol has no value for it. A repair, or the files moved
  aside, takes effect at the next start; for `offload reconcile` moving the
  files aside is no way out. Until a start reconciles an offloaded
  recording, a purge of it is refused `offloaded` (code 15), and a replay,
  a replication and a verification of it fail.
- Still ends a start: a group's journal or checkpoint store that does not
  recover, and errors that are no one recording's, such as the journal's
  read.

**Every start seals what an earlier run left unsealed (karyos#1391,
ADR-0132).** This lifts the second limit of 0.1.0-alpha.6.

- A run that ends by a kill or a power loss seals nothing past its last
  interval. Every start of an Archive that seals now seals, before it is
  ready, each recording stopped as recovered from its last seal to its
  stop, in seals of at most 16 MiB. Such a seal attests the bytes as that
  start found them, not as the run wrote them: `karyos-catalog verify`
  marks those ranges `sealed_at_recovery` (text: `seal=7
  sealed_at_recovery`; JSON: a new boolean key `"sealed_at_recovery"` at
  the end of every range object). **A consumer of the JSON report that
  rejects unknown keys must accept the new one.**
- **The first start after the upgrade does this for every recording that
  ever crashed**, not only the last run's: it reads each unsealed tail
  once, checks it against the index's checksums, and syncs the integrity
  journal at each seal. That runs inside the startup deadline
  (`--startup-timeout`, 30 s by default). A start that has not finished at
  the deadline exits with status 2 and the line of 0.1.0-alpha.6,
  `karyosd: startup deadline missed: ...`, which does not say that sealing
  was under way; the seals made are kept, and a later start goes on from
  there. For the first start of an archive with many crashed recordings,
  or large unsealed tails, raise `--startup-timeout`, or let the
  supervisor start it again until it comes up. A measurement, not a
  promise: three runs each by the team at main `cc28e11a`, this release's
  base (nothing after it changes the Archive's start), in a release build
  on one shared host with an iSCSI disk (rotational) formatted xfs, timed
  this first start: 1000 recordings left open and unsealed, 8 KiB each,
  took 2.62 to 2.80 s; one recording with an unsealed tail of 1 GiB
  (1,073,741,824 bytes) took 11.08 to 12.52 s. An operator with large
  unsealed recordings sizes `--startup-timeout` from it. This release
  does not bound that step.
- `karyosd` writes one warning,
  `archive start sealed the tails of recordings that an earlier run left open and unsealed`.

**The trace recording is sealed while `karyosd` runs (karyos#1390).** This
lifts the first limit of 0.1.0-alpha.6.

- `karyosd` makes its trace recording (`--archive-trace-record`) durable at
  each `--archive-seal-interval`, where it was durable per segment of
  128 MiB, so its records are sealed, get their time evidence and are
  counted past the declared granularity while it runs.
- **The verdicts can change.** Each sealed range waits at most
  `--archive-calibration-wait` (10 s by default) for a calibration of the
  trace clock and a UTC reference made after its records, and is then
  written `no_evidence`. The wait must be longer than the interval between
  the calibration journal's records, calibrations and UTC references
  alike, or most ranges are `no_evidence`. `karyosd` writes one warning in
  its first cycle,
  `the calibration journal held no calibration of the trace clock newer than --archive-calibration-wait when karyosd started`,
  when that is what its start found; it judges calibrations only.
- After a kill, the entries produced are kept; a range sealed without its
  entries stays `uncovered no_evidence` and is never backfilled, and the
  tail is sealed by the next start and gets no entry either.
- The cost is one sync of the trace recording's open segment each
  interval, on the Archive's thread, growing with the bytes written since
  the last one. No option turns the interval off.

**`karyos-catalog verify` (karyos#1380, karyos#1384, karyos#1404).**

- An unsealed range that holds a loss its recording recorded ends with the
  reason, and the JSON range's `statement` carries it where it was `null`.
- The bytes of a stopped recording between the end of what verify could
  read and the stop the catalog records are one more range,
  `recording R [from, stop) unsealed unverifiable: ...`. **An unsealed
  range does not change the exit status: with this line and nothing else
  wrong the status is 0. A script must read the ranges, not only the
  status.**
- A recording whose store does not open is named on standard error, none
  of its ranges are reported, every other recording is, and the exit
  status is 2. Before, verify reported nothing in that case.

**New warnings: sealing that stopped (karyos#1380).** The sealing of an
async recording stops for good at its last seal before a loss it
recorded, and a recording whose store fails is not sealed past its last
seal by that run; that was so before, and nothing said it. `karyosd` now
writes one warning when it happens, `archive sealing stopped for these
recordings`, and one at every start, `archive recordings are unsealed from
where a loss they recorded stopped their sealing`. Which bytes a run seals
is unchanged.

**Probes (karyos#1388).** A probe's answer whose send fails for a reason
that may pass (`EAGAIN`, `ENOBUFS`, `ENOMEM`) no longer closes the probe's
connection unanswered, which the probe reported as exit 4, incompatible
driver; the driver sends it again until `hello_timeout`. A probe whose
timeout is shorter than `hello_timeout` reports exit 3 in that case. The
failure of karyos#1388 was not reproduced; this is the one path found by
reading.

**Purges (karyos#1398).** A purge to a recording's written end that falls
on a segment boundary, so a purge of a recording whose length is a whole
number of segments, is no longer refused `not_a_write_start`. And the
change of code above.

**Recording groups (karyos#1396).** The Gateway writes gap reason 1,
budget exceeded, for an event whose records do not fit its event budget;
it wrote reason 3, payload unavailable. **Journals written before this
release hold reason 3 for a budget miss.** `GatewayStats::payload_unavailable`
counts less than it did for the same journal.

**`io_uring` (karyos#1395).** The send parking probe asks for a send
buffer of its own, so a host whose `net.core.wmem_default` is very large
is no longer reported `Fallback(ProbeFailed { errno: 0 })` on a kernel
that parks sends. This lifts the fourth limit of 0.1.0-alpha.6.

**`karyosd --guard` takes a rate limit (karyos#1429).**
`--guard <name>:<stream_id>:<session_id>:<messages>[:<per_second>:<burst>]`
takes an optional message rate limit over each publication of the
guarded stream, both numbers nonzero: an offer past it answers rate
limited. Without the two numbers a guard is as in 0.1.0-alpha.6.

**Four binding conformance scenarios, required from step B2
(karyos#1429).** Each is the row the bindings' B2 gates name in the
conformance suite's `index.txt`:
- `op-network-channel.kcs`, network channels: a `karyos:udp` subscription
  and publication of an embedded driver with its network on, in order
  and whole;
- `op-network-lanes.kcs`, lanes: a publication of four lanes answers each
  offer on the lane it names, each lane counts its own positions, a lane
  it lacks is refused, and lane 0 delivers in order and a message above
  the MTU whole;
- `op-network-guarded.kcs`, guarded publications: two accepted offers each
  read their own `submitted` record, in order, and the third offer past a
  rate limit's burst answers `rate_limited` and reads no outcome record;
- `op-network-scheduled.kcs`, scheduled publications: two timed offers
  delivered in time order, not before their times.

The released scenarios keep their marks. A runner answers four new poll
results: `subscription.poll` gives `last_lane` and `last_length`, the last
message's lane and length, and `publication.poll_outcomes` gives
`last_kind` and `last_start`, the last record's kind and the position it
reports. `embedded-network` also binds `$network_lanes_uri`, its endpoint
with four lanes. `op-network-channel.kcs` and `op-network-lanes.kcs` run
on an embedded driver. `op-network-guarded.kcs` and
`op-network-scheduled.kcs` declare `feature remote-driver`: they run
against a `karyosd` the binding's runner provides, on Linux only. That
`karyosd` must provision two more streams
than in 0.1.0-alpha.6 (`FORMAT.md`, its command line):
`--stream 27:1:allow-unconnected --guard limits:27:1:4:1:2`, guarded by
`limits` with 4 messages and a rate of one a second with a burst of two,
and `--timed-network 28:4`, timed with a schedule ring of 4. A runner
that does not provide that `karyosd`, on Linux too, and every runner off
Linux declare `remote-driver` absent, and `FORMAT.md` then has them
report the two scenarios
`unsupported remote-driver`; a feature the runner neither offers nor
declares absent is a failure. Each `unsupported` must be a feature the
binding's specification lets it lack at that step. Whether a binding's
B2 gate requires these two remote rows, or lets a binding lack them, is
not yet decided: it is an open decision of the owner (as the binding
specifications state it, quantstratum-docs#1245). `FORMAT.md` now says that a
process holds at most `KARYOS_MAX_DRIVERS` (8, `karyos.h`) embedded
drivers and a scenario up to two, so a binding's runner runs scenarios
one at a time in a process, or bounds them by that, and closes a
scenario's objects whether it passes or fails. The reference runner runs
them one at a time and now closes a failed semantic scenario's objects;
it does not yet close the handles of a failed scenario of ABI-layer
`call` steps, and `FORMAT.md` says so. Before, it closed them only at the
end of a passing run, so its negative controls leaked their drivers until
the table was full: a fix in test support only, and no file of
`crates/karyos-ffi/src` changed. A test of the runner proves that each
scenario fails when the behaviour it checks is broken. Two limits of
these scenarios are below: they observe lane 0 only (karyos#1433), and a
closed guard's `gated` outcome is not among them.

## Compatibility with 0.1.0-alpha.6

- **Versions.** Admission protocol 7, frame version 1 and C ABI 0.1.9, as
  in 0.1.0-alpha.6, with every other value of the versions tuple: no file
  that defines them changed (above). The two-build gate against
  0.1.0-alpha.6 is an Evidence row.
- **The matrix.** `crates/karyos-tools/compat/matrix.toml` has the
  columns 0.1.0-alpha.2, 0.1.0-alpha.4 and `main` only. 0.1.0-alpha.5,
  0.1.0-alpha.6 and this release have no column of their own: their
  versions tuple is `main`'s, and a second column with the same tuple is
  refused (`Matrix::read`), so `main` stands for all three until the
  tuple first differs. The two-build gate runs with `main` as the old
  column.
- **Files.** No file format changes: no record kind, field or version
  constant. What changes is what is written into the same formats: a start
  appends ordinary seal records for recovered recordings after their stop
  in the chain (karyos#1391); the trace recording's start record carries
  the interval sync policy, a value 0.1.0-alpha.6 has, and the journal
  gains a seal record each interval (karyos#1390); best-effort group
  journals hold gap reason 1 where 0.1.0-alpha.6 wrote 3 for a budget miss
  (karyos#1396); a recording can stay open in the catalog across starts
  (karyos#1384). By reading, not by a run: 0.1.0-alpha.6 opens what this
  release writes, but its `verify` reports a tail sealed at recovery as
  sealed without the mark, and it exits with status 2 at every start on a
  recording this release left open.
- **Scripts.** `karyosd` no longer exits for a recording it cannot
  recover; `karyos-catalog verify` adds a JSON key, a statement and a
  range, and exits 2 with the other recordings reported for a store that
  does not open; one purge refusal changes its code.
- **Source.** `Catalog::settle` and `settle_checked` change their return
  type (above). No check of source compatibility was run between the two
  releases.

## Security

`serde_json` goes from 1.0.154 to 1.0.157 for RUSTSEC-2026-0649 (a
`RawValue` deserialized from a `Map` skipped JSON validation) and
RUSTSEC-2026-0650 (a `"$serde_json::private::RawValue"` payload
overflowed the stack past the nesting limit of 128), both published on
2026-12-06 and patched in 1.0.157 (karyos#1438). `serde_json` is in three
places, and the version moves in each lockfile that names it:
`karyos-control` depends on it directly, pinned by the JWT verification
admission record; `criterion` and `tinytemplate` bring it as dev
dependencies of `karyos-bench`; and the build graph of `bpf/karyos-xdp`
has it under `aya-build`'s `cargo_metadata`, in that crate's own
lockfile. None of the three is a normal or build dependency of a
published crate: a project that depends on the eleven crates does not
lock `serde_json` through them. No released artifact carries it either:
no crate of the workspace depends on `karyos-control`, so neither
`karyosd` nor `libkaryos` links `serde_json`, in this release or in
0.1.0-alpha.6 (`cargo tree --locked --workspace --all-features --target
all -e normal,build,dev -i serde_json`, and `-i karyos-control`, at both
trees). What it is exposed to is `karyos-control`'s JWT verification,
which parses tokens and key sets from untrusted input with it. Neither
advisory was reachable there, and only because of the features this
workspace builds: both need `serde_json`'s `raw_value` feature, which no
crate enables; the root lockfile's `serde_json` has the features
`default` and `std` alone. A probe fed the advisory's payload to
`jwt::KeySet::parse`, `jwt::parse` and `serde_json::from_str` at both
versions: as built, no overflow at either; with `raw_value` turned on as
the control, 1.0.154 overflowed the stack and 1.0.157 refused the
payload. The probe ran in a clone of main `130f72ba` on xaskar (Linux
7.0.0-44, rustc 1.99.0), as karyos#1440 records it.
On 2026-12-08 the owner admitted `serde_json` 1.0.157 in `karyos-control`
(https://github.com/quantstratum/karyos/pull/1440#issuecomment-7513274378),
as an exception to precedent D78 for this one bump: two of D78's three
clauses ("only the advisory's fix", "no new build script behaviour")
fail as worded, and "no new dependency" holds. The grounds: 1.0.157 is
the only patched version, the exposure is not reachable, and no
published crate or artifact carries `serde_json`. D78 itself is not
reworded. karyos#1440 merged into main unchanged, at its head
`86f36a4f`, as `b3366b08`.

`bpf/karyos-xdp/Cargo.lock` is an input of the committed XDP object, but
`serde_json` is in the build graph of the program's tooling, not in the
BPF program: rebuilt from the moved lock, the object is the committed one
byte for byte (sha256
`d77e87919e59752407f189ab1f246a3dface5acbc24d0a5b6b2ad61a60276a80`, on
xaskar and in the hosted "XDP object" workflow, as karyos#1440 records
it). The committed object did not change since 0.1.0-alpha.6; its
manifest records the moved lock's digest, and the local gate's check of
the manifest finds the lock, source and object digests matching at the
release head. Over the eleven published packages at the release head,
`cargo tree --locked -e normal,build` lists no `serde_json`, with the
default features and with the facade's features, for each of the three
targets of the admission review; and `cargo deny check` is clean for each
of the three lockfiles, `bpf/karyos-xdp`'s included (Evidence).

## Dependencies

The published graph is that of 0.1.0-alpha.6. `cargo tree --locked -e
normal,build` over the eleven published packages lists the same packages
outside the workspace at `v0.1.0-alpha.6` and at the release head, the
workspace version apart: 39 on x86_64 Linux, 37 with `--target
aarch64-unknown-linux-gnu` and 34 with `--target aarch64-apple-darwin`,
and the same with the facade's features `karyos/archive,karyos/cluster`
(`RELEASING.md`, the 2026-12-07 row of the admission review). What
changes is inside the workspace: the `karyos` facade depends by default
on `karyos-client` and `thiserror` alone (karyos#1416), and reaches
`karyos-archive` and `karyos-cluster` only as optional dependencies behind
its features `archive` and `cluster` (karyos#1432). Only `serde_json`
moves in the lockfiles (Security), outside the published graph. `cargo
deny check` is an Evidence row.

## libkaryos and karyosd

Attached to the GitHub release of `v0.1.0-alpha.7`, built by
`scripts/release-libkaryos.sh` at the tag for aarch64 and x86_64 Linux and
aarch64 macOS, as in 0.1.0-alpha.6:

- `libkaryos-<abi>-0.1.0-alpha.7-<triple>.tar.gz`: the header, static and
  shared libraries, pkg-config files and the ABI manifest
  (`contents=library`, `excludes=karyosd`).
- `karyosd-0.1.0-alpha.7-<triple>.tar.gz`: the driver daemon alone
  (`contents=karyosd`, `excludes=libkaryos`).
- `SHA256SUMS` per host.

`scripts/package-libkaryos.sh` now sorts and compares its symbol lists in
the C locale and reads rustc's note whatever colour was asked of cargo
(karyos#1382): it sets `LC_ALL=C` on its own `sort` and `comm`, so the
Linux archives no longer depend on the caller's locale (by its code and
its changelog entry; no build without `LC_ALL=C` was run for this
release). The release build still sets `LC_ALL=C` in the command's
environment, as the release artifact check at the release head did
(Evidence).

**The release checks can fail (karyos#1408).** The check that no
`karyos_test_` symbol is in the release libraries and the check that
neither archive holds the other could not fail before this release: they
tested a pipe with `grep -q` under `pipefail`. Each listing is now
captured whole and then searched, `make release-checks-selftest` (part of
`make pre-push`) feeds both checks what they must refuse and accept, and
`make lint-sync` refuses the pipe form in `scripts/`. This lifts the fifth
limit of 0.1.0-alpha.6. For 0.1.0-alpha.6 the checks were made directly
instead; this is the first release whose own checks can fail.

**Signed** as 0.1.0-alpha.6: one detached, armored OpenPGP signature per
archive and per `SHA256SUMS`, made by the release key's signing subkey
(`6D5A2D0BD10CC1937935A016980D76322FF3691A`) of the release key
`706B03A2175635DF09E065C15782A6A9361489B6`, the trust root and the pin.
Verify a release directory offline as for 0.1.0-alpha.6, with the release
key's current public export. The key and its signing subkey are those of
0.1.0-alpha.6, and that export, of 2026-12-06 (sha256
`735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`), is
unchanged: its `gpg --show-keys` reading is the row "The release key's
public export" in the Evidence of RELEASE-NOTES-0.1.0-alpha.6.md.

## Known limits

**A product's Gateway against `karyosd` records a payload inline, up to
65,535 bytes (karyos#1368).** Unchanged from 0.1.0-alpha.6. A product
that runs against `karyosd` records its group through its own Gateway,
which holds each payload in the event itself, up to `MAX_INLINE` (65,535
bytes), and never by reference to a recording the daemon keeps. A larger
payload is recorded as unavailable, its length kept, under best effort
capture, and strict capture ends the journal at it. The condition is the
product's group settings: an event budget (`max_event` of the Gateway and
of `CaptureConfig`) of at least 65,715 bytes (65,651 for a message with
no trace extension) and a capture ring of at least 1 MiB. With a smaller
budget a message that does not fit is given to the service and recorded
as a gap under best effort (gap reason 1, budget exceeded, from this
release; karyos#1396); a smaller ring is refused when the group starts.

**Offload fails where segment files are immutable (karyos#1407).** Not
fixed in this release (its fix, karyos#1424, is not in it). On Linux, an
Archive with a copy location (`--archive-copy-location`) marks the
segment files of every recording that closes sealed as immutable, where
its process holds `CAP_LINUX_IMMUTABLE` and the file system has the
immutable flag (ext4, xfs, btrfs). There the offline offload of such a
recording does not work: it fails with
`Operation not permitted (os error 1)` and uploads nothing. That was run
for 0.1.0-alpha.6, at main `b23f4269`, through `Offline::offload` with a
stub object store (RELEASE-NOTES-0.1.0-alpha.6.md, "Known limits"); it
was not run again on this tree. The root, by reading, is unchanged:
`SegmentStore::recover` opens segment files for writing, and the
attribute refuses that whatever the capability of the process.

What changes is the second case. In 0.1.0-alpha.6 an offload record on a
recording whose segment files are immutable ended every start of the
Archive. In this release a start whose offload reconcile fails goes on
(karyos#1389, above): it leaves that recording open, serves the others,
and names it at every start in the error line
`archive recordings the start could not settle or reconcile` with the
cause `offload reconcile`; a purge of it is refused `offloaded` (code
15), and a replay, a replication and a verification of it fail. Moving
its files aside is no way out for this cause; releasing the attribute on
its segment files by hand is, and the next start reconciles it. What a
start does when an offload reconcile fails is pinned by karyos#1389's
tests `an_offload_a_start_could_not_reconcile_is_refused_until_one_does`
and `an_offloaded_recording_moved_aside_stays_named_until_its_files_are_back`
(`karyos-archive`, `agent::tests`), which the Linux workspace gate ran at
the release head (Evidence, "The Linux tests": both `... ok`); their
reconcile fails on a missing
file, not on the attribute, and no test of this release has a reconcile
fail on the attribute alone at a start, so for immutable segment files
the start case is by reading. The test that
exercises immutable files at a start,
`a_failed_offload_reconcile_puts_the_immutable_attribute_back`, needs
`CAP_LINUX_IMMUTABLE` and is ignored by default. It ran at the release
head as an additional row (Evidence, "The immutable attribute at a
start"): 1 passed, 0 failed. What it does, by its code: its reconcile
fails because the index above the floor is moved aside, a missing file,
with immutable segments present; the start goes on with those segments,
names the recording `offload reconcile`, and puts the attribute back
below the floor exactly where it was; the next start reconciles it once
the index is back and the segment above the floor is released by hand.
It does not show the attribute itself failing the reconcile: that stays
by reading (the test's own comment cites karyos#1407). No gate of
`RELEASING.md` runs with that capability; this release's additional row
does, and no documented deployment grants it. Not affected: a data directory
none of whose segment files is immutable, and macOS.

**Clearing the immutable attribute is misreported on ext4 (karyos#1434).**
This release does not fix it; karyos#1434 tracks it. It predates
this release: `crates/karyos-sys/src/fs.rs` and
`crates/karyos-archive/src/integrity/copies.rs` are unchanged since
0.1.0-alpha.6 (git diff), so 0.1.0-alpha.6 does the same. It touches
Linux only (`karyos_sys::fs` is Linux only), and a data directory whose
segment files are immutable: one with a copy location, a process with
`CAP_LINUX_IMMUTABLE` and a file system with the attribute, as in the
limit above. Below, [run] marks what rev-e4 ran for karyos#1434, [run,
rev-b7] what rev-b7 ran reviewing its fix, and [reading] what was read
in the code. Both ran main `cc28e11a`'s `karyos-sys` on xaskar (kernel
7.0.0-44), in the container of `scripts/linux-test.sh` with
`CAP_LINUX_IMMUTABLE`: rev-e4 on ext4 under Docker's overlay2, rev-b7
there too and also on the target volume and on tmpfs (below); neither
crate differs between `cc28e11a` and the release head. xfs and btrfs
were not run.

- **The call.** `karyos_sys::fs::set_immutable(path, false)` asks for the
  file's flags without the immutable bit, and also without every bit
  that `rustix` does not name, ext4's extents flag among them [reading].
  Setting the attribute keeps those bits [run].
- **A refused clear.** Every refused clear failed with `EOPNOTSUPP`, yet
  the immutable bit was gone when the flags were read back (`0x80010`
  before, `0x80000` after): only the extents change was refused [run].
  `set_immutable` answers `Immutability::Unsupported` to that error
  [reading], so its caller is told the file system has no immutable
  attribute for a clear that took effect.
- **Which clears were refused** [run, 3 runs per size and sync state]:
  - above 48 KiB (52 KiB and 4 MiB), every clear was refused, whether
    the data had been synced or not (12 of 12);
  - at 48 KiB or less (6 B and 48 KiB), a clear was accepted when the
    data had been synced (6 of 6) and refused when it had not (5 of 6).

  An accepted clear read back flags `0x0`: the extents flag was cleared
  too [run]; ext4 then holds the file in block maps instead of extents
  [reading].
- **The same on the overlay, and on two other file systems** [run, rev-b7;
  4 or 8 files per row, one run each; the set answered `Applied` in
  every case, the content was unchanged and the file could be removed]:
  - on overlay2 over ext4 (8 files per row): 6 B unsynced, 7 refused and
    1 accepted; 6 B, 16 KiB and 48 KiB synced, all accepted (flags `0x0`);
    16 KiB unsynced, and 64 KiB unsynced and synced, and 4 MiB synced,
    all refused (flags `0x80000`);
  - on the container's target volume, ext4 without overlay (by Docker's
    layout and the extents flag it reads back; the file system type was
    not read directly), 4 files per row: 6 B unsynced and 16 KiB synced,
    accepted 4 of 4 (flags `0x0`); 64 KiB and 4 MiB synced, refused 4 of
    4, with the immutable bit gone (flags `0x80000`). Only those four
    sizes and sync states were run there: a 6 B unsynced file was
    accepted there and mostly refused on the overlay, an observation
    from 4 files, not a rate;
  - on tmpfs (`/dev/shm`), which has no extents flag: set and clear both
    answered `Applied`, 16 of 16 (flags `0x0`, `0x10`, `0x0`).
- **Content.** A file's hash before the set and after the clear is the
  same in all 24 runs, the accepted clears included [run].
- **Segments.** An Archive with 128 KiB segments left both segments of a
  200 KiB recording (131072 and 73728 bytes) immutable when it closed
  [run]. A recording's full segments are 128 MiB by default
  (`DEFAULT_SEGMENT_LENGTH`), far above every size whose clear was
  accepted; a recording's last segment can be smaller [reading; not run
  at those sizes].
- **Purges and offloads complete.** They release a segment through the
  immutability backend, which takes `Unsupported` as nothing to release
  (`backend_released`); the bit is already clear, so the removal goes
  through [reading]. A purge was run once, through the agent engine
  `karyosd` spawns, with a verified copy elsewhere in the copy catalog
  [run]:
  - it answered `Done` and removed the segment;
  - the next start reported no unrecovered recording and no outstanding
    intent;
  - a second purge answered `Done`.

  Through `karyosd`, `Done` answers `Ok` [reading]. So the operator sees
  success and no error. Offload was not run; it releases through the
  same backend [reading].
- **A direct caller.** A direct caller of `set_immutable(path, false)`,
  or of `ImmutableAttribute::release` in `karyos-archive`, gets
  `Unsupported` (an `Unsupported` error from `release`) although the
  attribute is clear [reading].

The two limits are separate. karyos#1407's `Operation not permitted`
comes from `SegmentStore::recover`, which opens for writing the segment
files at and above the offload floor; no product path releases those
files, and no release of those files comes before those opens [reading,
at `cc28e11a`; releasing the attribute by hand lets both of
karyos#1407's failures pass, as its issue shows]. karyos#1434 is not its
cause: on ext4 the clear removes the attribute, so a removal below the
floor succeeds [run for a purge; the reconcile's release below the floor
by reading, through the same backend]. karyos#1424, not in this release,
is karyos#1407's fix; karyos#1434 needs a fix of its own.

**The first start after the upgrade may need a longer startup deadline
(karyos#1391).** Above, "Every start seals what an earlier run left
unsealed": the sealing runs inside `--startup-timeout` and knows no
deadline of its own, and the line printed at the deadline does not say
that sealing was under way.

**Trace recording sync cost (karyos#1390).** One sync of the trace
recording's open segment each seal interval, with no option to turn it
off; a trace volume near what the device can sync is a deployment to
size. A choice of the trace recording's sync policy is not in this
release.

**No subscription a binding or the facade's `Client` can make receives
lanes 1 and above of a network channel (karyos#1433).** A `karyos:udp`
publication whose URI names more than one lane (`lanes=4`, say) accepts
offers on each lane, and each is answered on its lane. A subscription
made through the C ABI or through `karyos::Client` attaches lane 0 of
each image only: it reports the image, and the messages offered on lanes
1 and above never reach it (measured on flumix at main `1229709d`, with a
wait of 10 s, also after data on every lane). The subscriber that reads
every lane of an image is reached only through
`EmbeddedDriver::subscribe_aggregate`, which is not in the C ABI and,
under `karyos::embedded`, is outside the facade's supported surface
(owner decision D83). So through the supported surfaces a product can
publish on lanes 1 and above of a network channel and cannot receive
them. Whether such a subscription is exposed, and in which release, is
the owner's decision; it is not in this release. Until it is, a
conformance scenario can observe lane 0 only, so a runner that always
reports lane 0 passes every scenario today (`FORMAT.md`, karyos#1429).

**The gated outcome is not exercised through a binding (karyos#1429).**
The guarded-publication scenario checks the `submitted` record and the
`rate_limited` answer; no scenario reaches a closed guard's `gated`
outcome, because no op of the conformance format closes a guard. No
binding runner checks it; the C ABI's own tests cover it.

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged since 0.1.0-alpha.5: on an authenticated multicast channel an
image's sender is the `publisher_id` its `group` key names, and before
sender A's first verified SETUP reaches a receiver, another authorised
sender B of the same channel may occupy A's address and session at that
receiver. B's data is always attributed to B, never to A, and A is held
off that session only until B's image retires.

## Changes

See the `0.1.0-alpha.7` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about
latency on physical hosts.

The release-gate rows were run on tree `a1888146`
(`a1888146ae77d0da645e75c7b6bde079dae4f8dc`, the tree of `0d9b7637`, the
head of karyos#1442 before the commit that adds this section): main
`cc28e11a` with the approved head of karyos#1440 (`86f36a4f`) merged into
it as `312c3311`, whose tree is the tree `git merge-tree` gives for
those two commits, and the version, changelog and records of this
release. karyos#1440 then merged into main unchanged, at `86f36a4f`, as
`b3366b08`, whose tree is `312c3311`'s (`136f444d`). The release head
differs from that tree only in documentation, in three files: this file
(the release date, the text on karyos#1429 in "What changes for an
operator" and "Known limits", the measurement of the first start, the
limit of karyos#1434, the results in the limit of karyos#1407, the check
of the versions tuple, "Security" with the owner's decision on
karyos#1440, "Dependencies", the paragraphs on `LC_ALL=C` and on the
release key in "libkaryos and karyosd", and this section), `RELEASING.md`
(the 2026-12-07 rows of the admission review and of the crate name
check) and `CHANGELOG.md` (the release date in the 0.1.0-alpha.7
heading). No crate compiles or packages any of them, and no gate reads
them but the changelog check: `make fmt-check`, `make lint-sync`, `make
deps-check` and `CHANGELOG_RELEASE=1 make changelog-check` pass on the
release head, `make lint-sync` with ShellCheck 0.11.0. Every row of the table is
for that tree; none is historical. Each job ran under its host's gate
lock with its timeout inside the lock, at the pinned toolchain: Rust
1.99.0 on the hosts, with `RUSTUP_AUTO_INSTALL=0`, and in the
`rust:1.99` image, which installs 1.99.0 from `rust-toolchain.toml`.

On studiom4 the jobs ran in two clones of that tree, each made fresh with
no target directory: Miri in one; in the other the local gate first, and
the later rows of that host reuse its target directory. The gate of
studiom4 has two slots. The local gate waited for one from 15:02Z, behind
two local gates of other pull requests that had started at 14:37Z, and
held it from 15:29Z; to shorten the chain, at the team lead's direction,
Miri ran in the other slot from 15:34Z, beside the local gate. On flumix
the Linux tests and then the additional immutable row ran in one clone;
on swarmer03 the other Linux rows ran one after another in one clone. In
Docker each job started from a fresh or cleaned target volume
(`--clean`, or a volume of its own removed before the run); the two dry
runs had a target directory of their own, removed before each.

The Linux tests row does not exercise `io_uring`: its container runs
under Docker's default seccomp profile, which denies the `io_uring`
system calls, and the kernel tests of `karyos-io`'s `uring` module return
early on the denial, so their `ok` in that log is a skip. The row "The
`io_uring` kernel tests" runs them under `ci/seccomp/io-uring.json` with
`KARYOS_URING_REQUIRED=1`, which fails a test where `io_uring` is denied
instead of skipping it. That row and the four after it are additional to
the gates of `RELEASING.md`, which lists no gate that runs them: the
`io_uring` kernel tests; the release artifact check; the test hook,
archive and run path checks made directly (karyos#1408); the joint
package dry run with the facade's features, which from this release are
published surface (karyos#1427; the default-features dry run does not
compile them); and the ignored test of the immutable attribute at a
start, under `CAP_LINUX_IMMUTABLE` (karyos#1407).

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64 | tree `a1888146` | Exit 0: 333 test suites, 7536 passed, 0 failed, 48 ignored; no warning; `abi manifest: 0.1.9, 22 structs, 172 constants, 84 declarations: matches; the same as released ABI 0.1.9`; `xdp manifest: lock, source and object digests match`; `sign-release-selftest: ok`; `check-facade-surface: 143 names checked (52 in karyos::archive, karyos::cluster and karyos::schedule), all they name is nameable (4 only through karyos::embedded, each listed; 1 exported by its name only, its API not read)`; 2975 s, taken at a load average of 6.87 |
| The Loom models marked `#[ignore]` | `make loom-full`: `RUSTFLAGS="--cfg loom" cargo test -p karyos-sys --release --locked --test 'loom_*' -- --include-ignored` | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0: 212 passed, 0 failed, 0 ignored over the 40 `loom_*` binaries; 1680 s |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`), in 10 shards of `--exact` names: the 1021 names of `-- --list`, sorted bytewise (`LC_ALL=C sort`), name `i` from 0 to shard `i mod 10 + 1`. The shards ran 5 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0 on every shard: 1019 passed, 0 failed, 2 ignored. Shard 1: 102 passed, 1 ignored, 1630 s; shards 2 to 9: 102 passed each, in 564 s, 614 s, 479 s, 535 s, 699 s, 777 s, 678 s and 1352 s; shard 10: 101 passed, 1 ignored, 903 s. The names the shards ran are exactly the 1021 of the list, none missing and none twice. 2341 s under the lock: 12 s for the list step, 2329 s for the shards, beside the local gate (load average 12.69 when it started) |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, same Miri and rustc, in shards per `crates/karyos-ffi/MIRI.md`: 6 library shards of `--exact` names (the 199 names of `-- --list`, sorted bytewise, name `i` from 0 to shard `i mod 6 + 1`), one shard for the integration tests (`--test abi --test cluster_alloc --test conformance --test connect --test driver --test outcomes`) and one for the doc tests (`--doc`). The 8 shards ran 4 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0 on every shard: 155 passed, 0 failed, 72 ignored. Library, 139 passed and 60 ignored: shard 1, 25 passed, 9 ignored, 311 s; shard 2, 25 and 8, 635 s; shard 3, 21 and 12, 150 s; shard 4, 23 and 10, 806 s; shard 5, 22 and 11, 364 s; shard 6, 23 and 10, 253 s. The names the library shards ran are exactly the 199 of the list, none missing and none twice. Integration, 16 passed and 12 ignored in 272 s: `abi` 5 passed; `cluster_alloc` 1; `conformance` 4 passed, 9 ignored; `driver` 6 passed, 3 ignored; `connect` and `outcomes` run nothing on macOS. Doc tests: none. The ignored tests are the ones the crate marks `ignore` under Miri (`MIRI.md`). 898 s under the lock: 10 s for the list step, 888 s for the shards |
| The simulator sweep | `make sim`: `KARYOS_SIM_SEED= KARYOS_SIM_SEEDS=2000 cargo test -p karyos-sim --release --locked --test scenarios --test uring_model --test xdp_model` (seeds 1 to 2000) | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 binaries; 29 s |
| The Linux tests | `scripts/linux-test.sh --clean --workspace --all-features --locked --no-fail-fast` | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0: 279 test suites, 7829 passed, 0 failed, 63 ignored; among them `agent::tests::an_offload_a_start_could_not_reconcile_is_refused_until_one_does ... ok` and `agent::tests::an_offloaded_recording_moved_aside_stays_named_until_its_files_are_back ... ok` (karyos#1389); 2487 s |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, clippy 0.1.99 (`b940084d7e`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0, no warnings; 70 s |
| The netem tests | `scripts/netem-test.sh` (Docker with `NET_ADMIN`; profile `limit 100000 loss 2% reorder 10% 50% delay 1ms duplicate 1%`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0: 13 passed, 0 failed, 0 ignored; 83 s |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0 each: libkaryos 0.1.9, soname `@rpath/libkaryos.0.1.dylib`, protocol 7, 79 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles with `KARYOS_E_CLOSED`; 35 s, 2 s and 2 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'` |
| The binding conformance suite | `scripts/linux-test.sh --clean -p karyos-ffi --all-features --locked --test conformance` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0: 17 passed, 0 failed, 0 ignored, `each_b2_scenario_fails_when_its_behaviour_is_broken` among them; 108 s, taken at a load average of 1.80 |
| The wire compatibility matrix | `KARYOS_COMPAT_TARGET=karyos-compat-target-rel-f5-a7 scripts/compat-test.sh <worktree of v0.1.0-alpha.6> main` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` against `v0.1.0-alpha.6` (`dd912212`) | Exit 0, 0 failures, every pair expected to `interoperate` as two builds of the `main` column. Admission: each release's client attaches to the other's driver, in both directions; the negative check with no driver is not an attach (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions, and in both same-build controls. C ABI: a 0.1.9 header's client runs on the 0.1.9 library in both directions. 242 s |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0: 2 passed, 0 failed (`cnc::journal_tests`); 8 s |
| Advisories, bans, licences and sources | `cargo deny check`, `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` and `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check`, from the repository root, cargo-deny 0.20.2, advisory database `3fb8d8a3` of 2026-12-07 | studiom4, macOS 27.2.1 arm64 | tree `a1888146` | Exit 0 each: `advisories ok, bans ok, licenses ok, sources ok` for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock`; no error, and only `warning[duplicate]` diagnostics (3, 18 and 0); 1 s each. At main `1769354e`, before karyos#1440, the runs for `Cargo.lock` and `bpf/karyos-xdp/Cargo.lock` failed on RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (`serde_json` 1.0.154) |
| Admission review of the published graph | `cargo tree --locked -e normal,build` over the eleven published packages, with the default features and with `--features karyos/archive,karyos/cluster`, on the host's target, `--target aarch64-unknown-linux-gnu` and `--target aarch64-apple-darwin`, at this tree and at `v0.1.0-alpha.6` | swarmer03, Linux 7.0.0-44-generic x86_64 | tree `a1888146` against `v0.1.0-alpha.6` (`dd912212`) | The same packages outside the workspace at both trees, the workspace version apart: 39, 37 and 34 for the three targets, with either feature set; no `serde_json` line in any. `karyos-control` alone, as the control, lists `serde_json`. `RELEASING.md`, the 2026-12-07 row |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`, cargo 1.99.0 | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | tree `a1888146` | Exit 0: 11 crates packaged and verified against one another's packaged sources, each upload aborted by the dry run; 51 s |
| Packaged requirements of the codec pair | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.7.crate <crate>-0.1.0-alpha.7/Cargo.toml` for each of the 11 | swarmer03 | tree `a1888146` | `karyos-archive` requires `karyos-codec` and `karyos-codec-derive` as `=0.1.0-alpha.7`; `karyos-cluster` requires `karyos-codec` as `=0.1.0-alpha.7`; no other packaged manifest names either (ADR-0108) |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners`, anonymous, read only | crates.io, 2026-12-07 15:01Z | n/a | The eleven crates are each owned only by `joaquinbejar` and each answer 0.1.0-alpha.6 as their newest version |
| The `io_uring` kernel tests (additional) | `env KARYOS_URING_REQUIRED=1 KARYOS_LINUX_SECCOMP=ci/seccomp/io-uring.json scripts/linux-test.sh --clean -p karyos-io --features uring --locked uring`, the command of the hosted job "io_uring (narrow seccomp profile)" with `--clean` | swarmer03, Docker `rust:1.99` under `ci/seccomp/io-uring.json`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0: 48 passed, 0 failed, 0 ignored, `uring::tx::tests::kernel::a_send_on_a_full_buffer_parks_and_is_cancelled` among them; 23 s |
| The release artifact check (additional) | `make libkaryos-release-check`: `scripts/release-libkaryos.sh` into `target/release-artifacts`, then `scripts/conformance-package.sh` on the library archive; it signs and publishes nothing. On Linux with `LC_ALL=C` in the command's environment | studiom4, macOS 27.2.1 arm64; swarmer03, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0 on each: the library archive, the daemon archive and `SHA256SUMS` for `aarch64-apple-darwin` and for `x86_64-unknown-linux-gnu`; the conformance suite against the packaged library, ABI 0.1.9, core `0d9b7637`: 13 passed, 0 failed on macOS and 17 passed, 0 failed on Linux; 27 s and 269 s. These archives are not the release's, which are built at the tag |
| The test hook, archive and run path checks, made directly (additional; karyos#1408) | The commands of the row of that name in RELEASE-NOTES-0.1.0-alpha.6.md: for each library `nm -g` captured whole, then `grep -c karyos_test_`, with what `nm` writes on standard error kept and counted; for each archive `tar -tzf` captured whole, then `grep -c` of the other artifact's name; for each shared library `otool -l` or `readelf -d` captured whole, then `grep -c` of `cmd LC_RPATH`, or of `(RPATH)` and `(RUNPATH)`; beside each, a count of something present, as a control that the input was read; and the count of the hook's panic text over each library's bytes. Run on the archives of the row above and on the libraries unpacked from the library archive and of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35), kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Every count that must be 0 is 0. macOS: the library archive (sha256 `909beec93ef55190f94fe0d7fc0e9c8cae270b7e6868a5880714a0581ea4bed7`) has 98 entries, none with `karyosd`; the daemon archive (sha256 `32db624afe13075d860ddd1df93c29c37af8c057c0bef68ce4722db9b9bc2402`) has 5, none with `libkaryos`; `libkaryos.a` has 25,748 symbol lines, 17,564 with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 167, 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. Linux: the library archive (sha256 `b3cf848a62083c8473477722ffdf20c6cdf722915c8040395e02e8ccfaf86e7e`) has 99 entries, none with `karyosd`; the daemon archive (sha256 `aadaf8ee096bda1f8b6ffbabcfd4152b6024d8c4a292800ba57f7585f0417c77`) has 5, none with `libkaryos`; `libkaryos.a` has 30,920 symbol lines, 20,037 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`; `nm -g` writes nothing on standard error. The libraries unpacked from each archive are byte for byte those of the build (sha256). The hook's panic text is in none of the four libraries |
| Joint package dry run with the facade's features (additional; karyos#1427) | The command of "Joint package dry run" with `--features karyos/archive,karyos/cluster`, then the packaged `karyos` manifest read from its `.crate` | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | tree `a1888146` | Exit 0: 11 crates packaged and verified, each upload aborted by the dry run; 39 s. The packaged `karyos` manifest (sha256 of its `.crate` `e26093dd3a3490617f438b50e60c8e5a1e9bd8dcb8b32fce1fbf554de7ad3e0a`) has `archive = ["dep:karyos-archive"]` and `cluster = ["dep:karyos-cluster"]` in `[features]`, and `karyos-archive` and `karyos-cluster` as optional dependencies, `version = "0.1.0-alpha.7"` |
| The immutable attribute at a start (additional; karyos#1407) | `env KARYOS_LINUX_TARGET=karyos-linux-target-rel-f5-a7-immutable KARYOS_LINUX_NAME=rel-f5-a7-immutable KARYOS_LINUX_CAPS=LINUX_IMMUTABLE scripts/linux-test.sh -p karyos-archive --lib --locked -- --ignored --exact agent::tests::a_failed_offload_reconcile_puts_the_immutable_attribute_back`: a target volume of its own, removed before and after the run by its exact name | flumix, Docker `rust:1.99` with `CAP_LINUX_IMMUTABLE`, kernel 7.0.0-44-generic x86_64 | tree `a1888146` | Exit 0: 1 passed, 0 failed (992 filtered out); 45 s. No container used the volume after the run, it was removed, and no container of the run was left. What the test shows is in "Known limits", karyos#1407 |

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). The tag `v0.1.0-alpha.7`
(tag object `b07ecffb4e1c8012c9a84bd84fd4893c24c82be2`, made
2026-12-08T10:15:28Z) is on `3da6ef30916631bc0559692d4b24673586eface4`,
the merge of karyos#1445. Its tree, `98b7a5f6`, is the tree of karyos#1442's
reviewed head, `95aa7dbc`, which differs from the gated tree `a1888146` in
the three documentation files named above. The merge of karyos#1442,
`890fc0d7`, is not tagged: it brought back
`changelog.d/1438-serde-json-advisories.md`, which the release commit had
folded into `CHANGELOG.md`, and karyos#1445 removed it again.

| Date | Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-12-08 | The release artifacts and their conformance, aarch64 macOS | `make libkaryos-release-check RELEASE_ARTIFACTS_DIR=<directory outside the clone>`: `scripts/release-libkaryos.sh`, then `scripts/conformance-package.sh <libkaryos tarball>`; under the host gate with its timeout inside | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64, rustc 1.99.0 | `v0.1.0-alpha.7` (`3da6ef30`), clean clone, clean after | Exit 0, 69 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.7-aarch64-apple-darwin.tar.gz (sha256 9dedf87e783ca3920c00b50299b763c9976b06324069be71a3761567e7e9bcd7), ABI 0.1.9, core 3da6ef30916631bc0559692d4b24673586eface4: test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.25s (exit 0)`. The daemon archive, `karyosd-0.1.0-alpha.7-aarch64-apple-darwin.tar.gz`: sha256 `4fe61dfab32470f9bb283a4be38890f6be0191ec0145035aecb8c0dbec014a98` |
| 2026-12-08 | The release artifacts and their conformance, aarch64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` in the command's environment and a fresh target volume, under the host gate with its timeout inside | studiom4, Docker `rust:1.99` (GNU coreutils 9.7), kernel 6.8.0-117-generic aarch64, rustc 1.99.0 | `v0.1.0-alpha.7` (`3da6ef30`), clean clone, clean after | Exit 0, 146 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.7-aarch64-unknown-linux-gnu.tar.gz (sha256 eb8a14a996f6ca730107845616dfca9cfd51d895da4f24fa0b43c398a72f0aa3), ABI 0.1.9, core 3da6ef30916631bc0559692d4b24673586eface4: test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 39.54s (exit 0)`. The daemon archive: sha256 `34e39d1fe902d01c533ff5369d346db9b6e878313ab08d6606385f8c7f50e955` |
| 2026-12-08 | The release artifacts and their conformance, x86_64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` and a fresh target volume, under the host lock with its timeout inside | swarmer03, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64, rustc 1.99.0 | `v0.1.0-alpha.7` (`3da6ef30`), clean clone, clean after | Exit 0, 247 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.7-x86_64-unknown-linux-gnu.tar.gz (sha256 f8c00b55d8bf07609e21f5a20b9263dad35c3bf6f62d6731a38e80a4a369ee21), ABI 0.1.9, core 3da6ef30916631bc0559692d4b24673586eface4: test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 63.43s (exit 0)`. The daemon archive: sha256 `ea3502a6e29e8e192557514cfdaa54e23ef056ea73bdcf1bd156ca8f4bf9fcb6`. The directory was copied to studiom4, its three files byte for byte the same on both hosts |
| 2026-12-08 | The test hook, archive and run path checks, made directly, on the release artifacts (karyos#1408) | The commands of the row "The test hook, archive and run path checks, made directly" above, on the two archives of each triple, on the libraries unpacked from each library archive, and on the libraries of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); studiom4 and swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35) | `v0.1.0-alpha.7` (`3da6ef30`) | Every count that must be 0 is 0, and each library unpacked from an archive is byte for byte the build's. aarch64 macOS: the library archive has 98 entries, none with `karyosd`; the daemon archive has 5, none with `libkaryos`; `libkaryos.a` has 25,748 symbol lines, 17,564 with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 167, 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. aarch64 Linux: 99 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 31,539 lines, 19,942 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, two `NEEDED` and no `RPATH` or `RUNPATH`. x86_64 Linux: 99 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 30,920 lines, 20,037 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`. On Linux `nm -g` writes nothing on standard error. The hook's panic text is in none of the six libraries. Each `MANIFEST` says `core_version=0.1.0-alpha.7`, `core_commit=3da6ef30916631bc0559692d4b24673586eface4` and `signed=no`; the library's says `abi_version=0.1.9`, `core_dirty=0`, `contents=library` and `excludes=karyosd`, the daemon's `contents=karyosd` and `excludes=libkaryos`. The packaged `include/karyos.h` is byte for byte the asset `karyos-0.1.9.h`, and the packaged `share/karyos/abi-manifest.txt` is the asset `abi-manifest-0.1.9.txt` with one `target=<triple>` line added, as in 0.1.0-alpha.6 |
| 2026-12-08 | Signing of the artifacts | `scripts/sign-release.sh <directory>` of the tag, for the directory of each of the three triples, with `KARYOS_RELEASE_KEY=6D5A2D0BD10CC1937935A016980D76322FF3691A` (the signing subkey), `KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6` (the release key) and `KARYOS_RELEASE_PUBKEY` the release key's public export of 2026-12-06 (sha256 `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`); the script signs, then runs `scripts/verify-release.sh` on the directory | the owner's Studio M5 host | the two scripts of `v0.1.0-alpha.7` (`3da6ef30`) | Exit 0 for each directory: nine detached signatures in all, each made and verified. The files signed have the SHA-256 of the conformance rows above. Run on the owner's word and reported by the team lead |
| 2026-12-08 | The crates.io publication | `cargo +1.99.0 publish --locked -p <crate>` for each of the eleven crates, in the order of "Published crates", each waited for in the index before the next | studiom4, macOS 27.2.1 arm64, cargo of the pinned toolchain 1.99.0, under the host gate | `v0.1.0-alpha.7` (`3da6ef30`), clean clone | Exit 0. crates.io gives these upload times: `karyos-sys` 10:16:42Z, `karyos-protocol` 10:16:51Z, `karyos-trace` 10:16:59Z, `karyos-codec` 10:17:04Z, `karyos-codec-derive` 10:17:10Z, `karyos-client` 10:17:16Z, `karyos-io` 10:17:23Z, `karyos-archive` 10:17:33Z, `karyos-cluster` 10:17:41Z, `karyos-cluster-sim` 10:17:47Z, `karyos` 10:17:51Z, and 0.1.0-alpha.7 as the newest version of each, none yanked (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 10:26:14Z). Run and reported by the team lead |
| 2026-12-08 | The scratch project build | `cargo +1.99.0 new --vcs none --bin karyos-scratch` outside the workspace, `karyos = "=0.1.0-alpha.7"` in its `Cargo.toml`, `cargo +1.99.0 build` | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | crates.io, 0.1.0-alpha.7 | Exit 0, 4 s: 66 packages, none by path or git. Run and reported by the team lead |
| 2026-12-08 | The GitHub pre-release of `v0.1.0-alpha.7` | n/a | GitHub | tag `v0.1.0-alpha.7` (`3da6ef30`) | 21 assets; the pre-release was published at 10:24:50Z. The assets have the names of the 0.1.0-alpha.6 release with the version changed: the six archives and their six `.asc`; `SHA256SUMS-<triple>` and `SHA256SUMS-<triple>.asc` for the three triples; `karyos-0.1.9.h` (sha256 `db9cdf1804f6b57039d101514fb7981847f5f9387f54bd930a4af1b9c38bd539`) and `abi-manifest-0.1.9.txt` (sha256 `a5404d6ee99410d05590f22f36f6138f501958a682b4fb08b4156150a2b0c763`), each byte for byte the asset of 0.1.0-alpha.6; `karyos-release-key.asc`, the export of 2026-12-06 named in the signing row. The team lead downloaded the 21, found each byte for byte the uploaded file, and ran `scripts/verify-release.sh` with the downloaded export: exit 0 for the three triples |
| 2026-12-08 | Verification of the published assets | The 21 assets, downloaded from the published release (`gh release download v0.1.0-alpha.7`); each triple's files in an empty directory, with `SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and `SHA256SUMS.asc`; then `KARYOS_RELEASE_PUBKEY=karyos-release-key.asc KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 scripts/verify-release.sh <directory>` | studiom4, macOS 27.2.1 arm64, GnuPG 2.5.24 | the script of `v0.1.0-alpha.7` (`3da6ef30`), clean clone | Exit 0 for each of the three directories, at 10:26Z: 9 of 9 `verified:` lines; every downloaded archive and `SHA256SUMS` is byte for byte the one of the build, and so are the header and the ABI manifest. With a fingerprint that differs in its last digit the script exits 1: `verify-release: KARYOS_RELEASE_PUBKEY does not hold the pinned key` |
