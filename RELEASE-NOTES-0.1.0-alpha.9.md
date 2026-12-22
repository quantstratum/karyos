<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.9

Prepared 2026-12-22. This is the seventh crates.io publication. It
publishes fourteen crates: the twelve of 0.1.0-alpha.8 and, for the first
time, `karyos-feed` and `karyos-sbe` (ADR-0137, owner decisions D136 and
D140 of 2026-12-22).

**It is incompatible with every earlier release over IPC.** The admission
protocol is version 8, where 0.1.0-alpha.5 to 0.1.0-alpha.8 have 7. A
driver and its clients are upgraded together, by drain and restart
("Upgrade order").

Its versions tuple (`--versions`) against that of 0.1.0-alpha.8:

| Value | 0.1.0-alpha.8 | 0.1.0-alpha.9 |
| --- | --- | --- |
| Admission protocol | 7 | 8 |
| C ABI | 0.1.9 | 0.1.10 |
| Network frame | 1 | 1 |
| Archive control | 1 | 1 |
| Cluster log | 1 | 1 |
| Group record | 2 | 2 |
| Capture contract | 1 | 1 |
| Archive durable formats | 1 | 1 |
| Configuration | 1 | 1 |

What changes:
- **Guarded concurrent outcomes.** A handle that fell far behind could
  read another record's outcome as its own. It no longer can, and that is
  why the admission version changes (karyos#1497, ADR-0141).
- **Every lane.** A subscription can read every lane of a network image or
  of an IPC stream, from Rust and over the C ABI (karyos#1433).
- **Reports to C.** `karyos_subscription_poll_with` tells a C caller of an
  overrun, a skipped range and an aborted block (karyos#1455).
- **A supported concurrent IPC publisher**, `karyos::ConcurrentPublisher`
  (karyos#1480, ADR-0140).
- **Trace propagation.** `MessageTrace` carries a trace context in offers
  and claims (karyos#1463).
- **Recordings.** `karyosd --record` is durable at each seal interval by
  default (karyos#1409), and an Archive with immutable segment files can
  offload, restore and start again (karyos#1407, karyos#1434).
- **Verification.** Bytes whose seal records were lost are reported
  `inconsistent`, never `unsealed` (karyos#1505, ADR-0142).
- **A signed `karyos-agent` archive** for Linux (karyos#1464).

## Published crates

In dependency order:
1. `karyos-sys`
2. `karyos-protocol`
3. `karyos-trace`
4. `karyos-codec`
5. `karyos-codec-derive`
6. `karyos-client`
7. `karyos-io`
8. `karyos-driver`
9. `karyos-feed` (new)
10. `karyos-sbe` (new)
11. `karyos-archive`
12. `karyos-cluster`
13. `karyos-cluster-sim`
14. `karyos`

Depend on them by the exact pre-release, for example
`karyos = "=0.1.0-alpha.9"`. A Cargo pre-release does not match a plain
`0.1` requirement. Every other crate keeps `publish = false`.
`karyos-codec` and `karyos-codec-derive` are still required at the exact
release (`=0.1.0-alpha.9`, ADR-0108), and `karyos-sbe` requires
`karyos-feed` the same way.

**`karyos-feed` and `karyos-sbe`, first published in this release
(karyos#1461, ADR-0137).** They are published for their first consumers
outside the workspace, Market Data and the Trading Kit. `karyos-feed`
arbitrates the A and B lines of an external feed and has no dependency.
`karyos-sbe` has the SBE 1.0 framing and the feed adapters, through
IronSBE. Both are internal and unstable in alpha, with no compatibility
or API promise, and neither is supported surface: any release may change
or remove their API. Their READMEs and crate documentation say so. None
of the other twelve crates depends on either.

## Supported API

The supported API is that of 0.1.0-alpha.8, with additions. The main ones
are below, and `CHANGELOG.md` has them all. It is:
- the `karyos` facade;
- `karyos-client`;
- `karyos-archive`;
- the analysis surface of `karyos-trace`;
- the C ABI, under its own `0.y.z` rule.

`karyos-cluster-sim` is the public simulation surface of the Cluster.
`karyos::embedded`, `karyos-driver`, `karyos-feed` and `karyos-sbe` are
not supported surface.

New since 0.1.0-alpha.8:

- **A concurrent IPC publisher (karyos#1480, ADR-0140, owner decision
  D133).** `Client::add_concurrent_publisher` gives a
  `ConcurrentPublisher`. Its offers, claims (`ConcurrentPublisherClaim`)
  and outcome polls return `Accepted` or a typed `OfferError`.
  `Client::remove_concurrent_publisher` removes it. The C ABI does not
  have it.
- **A subscription of every lane (karyos#1433).**
  `SubscriptionOptions::with_lanes(SubscriptionLanes::Every)` attaches
  every lane, all of them or none. Each message names its lane, each lane
  keeps its own order, and no order holds between lanes. Without it a
  subscription reads lane 0 alone, as before.
- **Trace propagation (karyos#1463).** `MessageTrace` holds one validated
  trace context. `OfferOptions::with_trace` puts it in every fragment of an
  offer, and `Publication::try_claim_on_with` in a claim. The wire format
  is unchanged. The caller generates the ids and reuses one `MessageTrace`
  for every retry of a message. Timed offers cannot carry it. An invalid
  context is `ClientError::InvalidTrace`. On a conflated stream a claim
  with options refuses a key outside the table, as an offer does.
- **What a poll says of an image or a lane.** `ImageStop::image_id` and
  `ImageStop::fallen_back`, `Subscription::stream_session_id`,
  `PollError::lane` and `ReplayRejoin::take_fallen_back` (karyos#1433,
  karyos#1455).
- **`karyos::archive::AttributeRead` (karyos#1407).** What was read of the
  immutable attribute of a store that cannot be written.
- **Trace records (karyos#1460, ADR-0138).** `decode_record` reads record
  layout version 5, and `decode_record_with_sampling` returns the
  publisher's sampling decision it holds. Writing version 5 is an opt-in,
  unstable and used by nothing in this release: see "Known limits".
- **The C ABI, 0.1.10, additive over 0.1.9.** The released manifest is
  `crates/karyos-ffi/abi/released/0.1.10.txt`.
  - `karyos_subscription_options` grows from 40 to 48 bytes with `lanes`
    (`KARYOS_LANES_FIRST`, `KARYOS_LANES_EVERY`). A struct of 16 or 40
    bytes reads lane 0 alone, as before. A library older than 0.1.10 reads
    a 48 byte struct as lane 0 alone, without an error: check
    `karyos_abi_version` before asking for every lane.
  - `karyos_subscription_poll_with` and `karyos_poll_report`: a poll that
    also reports an overrun, a skipped range or an aborted block, with the
    image and the lane. `karyos_subscription_poll` behaves as before and
    reports none of them.
  - `KARYOS_PROTOCOL_VERSION` is 8.

Every other published crate is internal and unstable in alpha, with no
compatibility promise. Supported or not, alpha APIs, wire formats,
shared-memory layouts and the C ABI will change.

## Breaking changes

**For everyone who runs a driver and its clients in separate processes:**
admission version 8 ("Upgrade order").

**In the source of a Rust caller:**

| Crate | Change |
| --- | --- |
| `karyos-archive` (supported) | `integrity::verify::Verification` has a new field, `loss`, and is now `#[non_exhaustive]`: it cannot be built by hand, and a pattern over its fields needs `..` (karyos#1505) |
| `karyos-sys` (internal) | `trace_mirror::JournalEntry` has a new public field, `wire`, which a struct literal must name (karyos#1460) |

**In behaviour:**

- **`karyosd --record` (karyos#1409).** With no sync field a recording is
  now durable at each `--archive-seal-interval` (1 s by default), where it
  was durable per segment. The cost is one sync of the open segment per
  interval on the Archive's thread. `:segment` gives the old behaviour.
- **`karyos-catalog verify` (karyos#1505, karyos#1511).** Some bytes that
  were reported `unsealed` are now `inconsistent`: those whose seal
  records a trusted signed head, an anchor or a broken chain proves lost.
  No byte past a chain break is reported twice. `karyos-catalog export`
  refuses a journal with a record that does not decode, where it dropped
  that record and the ones after it.
- **A network subscription's poll (karyos#1433)** ends at the first image
  that reports an overrun, a skip or an abort, and the next poll starts at
  the image after it. Before, the report of a second image in one poll was
  lost.
- **`karyos_sys::fs::set_immutable` (karyos#1434).** A refused clear that
  leaves the attribute set is `SysError::Os`, no longer
  `Immutability::Unsupported`.
- **`karyos-driver` (internal, karyos#1456).** `remove_aggregate`,
  `remove_stream` and `seal_deadline_missed` refuse a network image's
  handle with `DriverError::ImageRemoval`.
- **Concurrent `karyos:ipc` publications (karyos#1491).** A URI that names
  a lane count other than the stream's is refused with `LaneMismatch`, for
  every client. Before, it was admitted.

No check of source compatibility was run between the two releases.

## Upgrade order

A driver and a client of which one is 0.1.0-alpha.8 or earlier refuse each
other when the client attaches, whether or not a stream is guarded, before
any region is mapped: `AttachError::IncompatibleVersion` in Rust,
`KARYOS_E_INCOMPATIBLE_DRIVER` in C. There is no rolling upgrade of one
side.

On each host:
1. Stop offering, and read the outcomes still pending.
2. Close the clients, then stop the driver.
3. Install the new `karyosd`, the new clients and, where it is used, the
   new `karyos-agent`: every process that attaches to the driver.
4. Start the driver, then the clients.

- **Hosts can be upgraded one at a time.** The network frame version is
  unchanged, so drivers of 0.1.0-alpha.8 and 0.1.0-alpha.9 exchange
  `karyos:udp` streams.
- **A rollback** is the same procedure in the other direction. It returns
  to a release with the defect of karyos#1497: keep guarded streams with
  concurrent publishers disabled there. An outcome already misread or
  overwritten is recovered by neither.
- **A binding built on the C ABI** needs a library of this release to
  attach to a driver of this release. A program built against the 0.1.9
  header runs on the 0.1.10 library.

## What changes for an operator

- **Streams of several lanes (karyos#1433).**
  `karyosd --stream <stream_id>:<session_id>:lanes=<n>` configures 1 to 4
  lanes. Each counts as a stream for `--max-streams` and in
  `--sizing-report`. More than one lane refuses `--conflation`,
  `--guard` and `--record` on that stream.
- **Immutable segment files (karyos#1407, karyos#1434).** `karyos-tiering
  offload` and `restore`, and the start's reconcile, now open a stopped
  recording read-only when it needs no recovery write. Where a write is
  needed and the attribute refuses it, the error is
  `SegmentError::NotWritable` and says what was read of the attribute. The
  way out is `chattr -i` on the recording's segment files. This lifts two
  known limits of 0.1.0-alpha.8.
- **The agent as an artifact (karyos#1464).** An operator who closes or
  reopens a guard needs no build tree.
  `crates/karyos-agent/GUARD-OPERATIONS.md` is the runbook.
- **The trace export (karyos#1452, karyos#1460).** A live journal entry
  carries `boundary`, the final delivery boundary, and a publisher entry
  carries `wire`, the stream id and session id the driver states
  (ADR-0144). Both are added fields.
- **A closed guard on a trusted socket (karyos#1483)** stops the
  publication's announcements, heartbeats, replies and repairs, also when
  a lane had already faulted.

Other defects fixed:
- the retirement of a network image is delivered after every lane's end is
  readable (karyos#1479);
- a poll of one lane neither allocates nor frees (karyos#1456);
- an aborted claim of a guarded concurrent publication gives its rate token
  back (karyos#1492);
- an outcome handler that unwinds does not lose its record (karyos#1493);
- the outcome record at the last sequence is delivered once
  (karyos#1498).

## Compatibility with 0.1.0-alpha.8

What `crates/karyos-tools/compat/matrix.toml` states for the column
`0.1.0-alpha.5`, which stands for 0.1.0-alpha.5 to 0.1.0-alpha.8, and
which the two-build gate checks (Evidence):

| Surface | 0.1.0-alpha.9 to 0.1.0-alpha.8 | 0.1.0-alpha.8 to 0.1.0-alpha.9 |
| --- | --- | --- |
| Admission over IPC | refused, `IncompatibleVersion` | refused, `IncompatibleVersion` |
| Network frame | interoperates | interoperates |
| C ABI (client header to library) | a client of the 0.1.10 header refuses the 0.1.9 library | a client of the 0.1.9 header runs on the 0.1.10 library |

- **Files.** No version constant of a durable format changes. Nothing
  changes in the seal journal or in the export format.
- **Trace records.** The default writer still writes the versions of
  0.1.0-alpha.8. A decoder of 0.1.0-alpha.8 refuses a version 5 record with
  `TraceError::Version`.

## Security

- The expired ignore of `RUSTSEC-2026-0543` (`chrono` 0.4.45) is removed
  from `eval/raft-candidates/deny.toml` (karyos#1471), and OpenRaft 0.10.2
  takes `chrono` out of that lockfile (karyos#1472). The evaluation is in
  no published crate.
- `serde`, `serde_core` and `serde_derive` move off the yanked 1.0.229 to
  1.0.230 in the three lockfiles (karyos#1458, karyos#1459).

`cargo deny check` for each of the three lockfiles is a row of Evidence.

## Dependencies

The published graph gains seven packages outside the workspace, all
through `karyos-sbe`: `ironsbe-core` 0.9.1, `crossbeam-queue` 0.3.14 and
`crossbeam-utils` 0.8.23, and, at build time only, `ironsbe-codegen`
0.9.1, `ironsbe-schema` 0.9.1, `quick-xml` 0.42.0 and `memchr` 2.8.3.
The other twelve crates resolve to the packages of 0.1.0-alpha.8, version
by version. `cargo tree --locked -e normal,build` over the fourteen lists:
- 46 on x86_64 Linux (39 in 0.1.0-alpha.8);
- 44 on aarch64 Linux (37);
- 41 on aarch64 macOS (34).

The licences and the admission are in `RELEASING.md`, the 2026-12-22 row
of "Admission review of the published graph". The packaged `karyos-sbe`
carries `THIRD-PARTY-NOTICES.md`.

## libkaryos, karyosd and karyos-agent

The archives are attached to the GitHub release of `v0.1.0-alpha.9`.
`scripts/release-libkaryos.sh` builds them at the tag for aarch64 and
x86_64 Linux and aarch64 macOS:

- `libkaryos-0.1.10-0.1.0-alpha.9-<triple>.tar.gz`: the header, the static
  and shared libraries, the pkg-config files, the conformance suite and the
  ABI manifest.
- `karyosd-0.1.0-alpha.9-<triple>.tar.gz`: the driver daemon alone.
- `karyos-agent-0.1.0-alpha.9-<triple>.tar.gz`: the management agent
  alone, for the two Linux triples only. New in this release.
- `SHA256SUMS` per host.

**Signatures.** One detached, armored OpenPGP signature per archive and per
`SHA256SUMS`, as in 0.1.0-alpha.8:
- They are made by the release key's signing subkey,
  `6D5A2D0BD10CC1937935A016980D76322FF3691A`.
- The release key, `706B03A2175635DF09E065C15782A6A9361489B6`, is the
  trust root and the pin.

To verify, put the files of one triple in an empty directory, with
`SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and
`SHA256SUMS.asc`, and take the release key's public export of 2026-12-06
(sha256
`735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`):

```sh
KARYOS_RELEASE_PUBKEY=karyos-release-key.asc \
KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 \
scripts/verify-release.sh <directory>
```

## Known limits

**The soak tests of 24, 48 and 72 hours were not run.** The owner postponed
them on 2026-12-22, without a date, and did not waive them (decision D139).
They stay outstanding for 1.0.0, and karyos#1469 stays open. This release
has a bounded soak command (`make soak`, karyos#1470), and no result of a
long run is claimed for it.

**What the semantic conformance ledger does not cover (karyos#1475,
ADR-0139).** The suite of this release is the first that can be judged by
it; the suites of 0.1.0-alpha.8 and before are `diagnostic-only`.
- No binding's coverage manifest has been reviewed. The manifest in this
  repository is a test fixture and is no binding's.
- The index row `poll handler on the calling thread` is pending: no
  scenario checks which thread runs a handler.
- No semantic scenario covers a poll called from inside a handler, or a
  poll that stops when its handler fails, for subscriptions or for the
  Cluster client. Only the scenarios of the C ABI layer check them.
- No op reaches a skipped range, an aborted block or the outcome `gated` of
  a closed guard (karyos#1429). Tests of `karyos-ffi` check them outside
  the suite.

**Sampling evidence is not for use in a deployment yet (karyos#1460,
ADR-0138).** Every process that decodes trace records must first run a
decoder of layout version 5, and ADR-0138 lists the other preconditions.
Nothing in this release opts in.

**A product's Gateway against `karyosd` records a payload inline, up to
65,535 bytes (karyos#1368).** Unchanged from 0.1.0-alpha.8; see
RELEASE-NOTES-0.1.0-alpha.7.md, "Known limits".

**A recording whose index files take longer to read than the sealing
budget is left at every start (karyos#1420).** Unchanged from
0.1.0-alpha.8. A start with a larger `--startup-timeout` gets past it.

**Trace recording sync cost (karyos#1390).** Unchanged from 0.1.0-alpha.8:
one sync of the trace recording's open segment each seal interval, with no
option to turn it off.

**A subscription of every lane** cannot use the Archive rejoin or a
snapshot rejoin, which serve one lane. The driver that the C ABI embeds
configures `karyos:ipc` streams of one lane; `karyosd` configures up to
four.

**`karyos-driver` ships public items that are not for use (ADR-0135).**
Unchanged from 0.1.0-alpha.8.

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged since 0.1.0-alpha.5.

## Changes

See the `0.1.0-alpha.9` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about
latency on physical hosts.

The release branch starts from main `1702333d`, with nothing merged into
it. Every row is a required gate of `RELEASING.md`, a step of its
publication procedure, or marked additional. No gate is excepted. A row
that says "not run yet" has no result, and the release is not tagged while one
does.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | macOS arm64 | release head | not run yet |
| The Loom models marked `#[ignore]` | `make loom-full` | macOS arm64 | release head | not run yet |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, which may run in parallel shards of `--exact` names | macOS arm64 | release head | not run yet |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, in shards per `crates/karyos-ffi/MIRI.md` | macOS arm64 | release head | not run yet |
| The simulator sweep | `make sim` (seeds 1 to 2000) | macOS arm64 | release head | not run yet |
| The Linux tests | `scripts/linux-gate.sh --clean` (`make linux-gate`) | Docker `rust:1.99`, Linux x86_64 | release head | not run yet |
| The immutable attribute's tests | `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE KARYOS_IMMUTABLE_REQUIRED=1 scripts/linux-test.sh -p karyos-sys -p karyos-archive -p karyos-tiering --all-features --locked --lib -- --include-ignored --skip measure_the_sync_cost` | Docker `rust:1.99` with `CAP_LINUX_IMMUTABLE` on ext4 storage, Linux x86_64 | release head | not run yet |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Docker `rust:1.99`, Linux x86_64 | release head | not run yet |
| The network impairment suite | `scripts/netem-test.sh` | Docker `rust:1.99` with `--cap-add NET_ADMIN`, Linux x86_64 | release head | not run yet |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | macOS arm64 | release head | not run yet |
| The binding conformance suite | `scripts/linux-test.sh -p karyos-ffi --all-features --locked --test conformance` | Docker `rust:1.99`, Linux x86_64 | release head | not run yet |
| The wire compatibility matrix | `scripts/compat-test.sh <worktree of v0.1.0-alpha.8> 0.1.0-alpha.5` | Docker `rust:1.99`, Linux x86_64 | release head | not run yet |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | macOS arm64 | release head | not run yet |
| Advisories, bans, licences and sources, `Cargo.lock` | `cargo deny check` | macOS arm64 | release head | not run yet |
| Advisories, bans, licences and sources, `eval/raft-candidates/Cargo.lock` | `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` | macOS arm64 | release head | not run yet |
| Advisories, bans, licences and sources, `bpf/karyos-xdp/Cargo.lock` | `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check` | macOS arm64 | release head | not run yet |
| Admission review of the published graph | `cargo tree --locked -e normal,build` over the fourteen published packages, with the default features and with `--features karyos/archive,karyos/cluster`, each with `--target x86_64-unknown-linux-gnu`, `--target aarch64-unknown-linux-gnu` and `--target aarch64-apple-darwin` | macOS arm64 | release head | not run yet |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-feed -p karyos-sbe -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos` | Linux x86_64, clean clone | release head | not run yet |
| Joint package dry run with the facade's features | the command above with `--features karyos/archive,karyos/cluster` | Linux x86_64, clean clone | release head | not run yet |
| Packaged requirements and notice | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.9.crate <crate>-0.1.0-alpha.9/Cargo.toml` for each of the 14: `karyos-codec` and `karyos-codec-derive` required as `=0.1.0-alpha.9`, `karyos-feed` required by `karyos-sbe` as `=0.1.0-alpha.9`; `[features]` and the optional dependencies of `karyos`; `THIRD-PARTY-NOTICES.md` with the IronSBE MIT notice in the `karyos-sbe` archive | Linux x86_64 | release head | not run yet |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners` for the fourteen, anonymous, read only | crates.io | release head | not run yet |
| The release artifact check (additional) | `make libkaryos-release-check`, on Linux with `LC_ALL=C` in the command's environment | macOS arm64; Docker `rust:1.99`, Linux x86_64 | release head | not run yet |
| The test hook, archive and run path checks, made directly (additional; karyos#1408) | the commands of the row of that name in RELEASE-NOTES-0.1.0-alpha.6.md, on the archives of the row above, the `karyos-agent` archive included | macOS arm64; Docker `rust:1.99`, Linux x86_64 | release head | not run yet |

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). None yet.
