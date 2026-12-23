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

**The gated tree.** Every row ran at `100b8c82`
(`100b8c82ad283536ed55629a3c0e7e9e377ef3d2`, tree
`58c9c73f8b10baf5bbd798f187f3466e6132ffe7`), and the tree was clean after
each run. It is main `1702333d` with the commits that prepare this release;
nothing was merged into the release branch.

**What differs at the release head.** The release head differs from
`100b8c82` only in documentation, in five files:
- this file;
- `RELEASING.md`: the 0.1.0-alpha.9 paragraph and the 2026-12-22 rows of
  the admission review and of the crate name check;
- `CHANGELOG.md`: the entry on the licence text of the SBE schemas;
- `crates/karyos-sbe/LICENSE.md`: new, the Apache License 2.0;
- `crates/karyos-sbe/THIRD-PARTY-NOTICES.md`: one sentence, which names
  that file.

No crate compiles any of them. The last two are in the `karyos-sbe`
package, so the `karyos-sbe` archive of the rows below is not that of the
release head. Both joint dry runs and the packaged checks are run again at
the release head before the tag. A head cannot hold its own result, so
that result is recorded in a dated row under "After the tag".

Every row is a required gate of `RELEASING.md`, a step of its publication
procedure, or marked additional. No gate is excepted. Ignored and skipped
tests are counted in each row.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64, rustc 1.99.0 (`b940084d7`), cargo 1.99.0 (`5f94df478`), clippy 0.1.99, cbindgen 0.29.4, Python 3.15.2 | `100b8c82` | Exit 0: 349 test suites, 8116 passed, 0 failed, 51 ignored; no warning; `abi manifest: 0.1.10, 23 structs, 191 constants, 85 declarations: matches; the same as released ABI 0.1.10`; `xdp manifest: lock, source and object digests match`; `sign-release-selftest: ok`; `linux-gate-selftest: ok (110 controls)`; `check-published-graph-selftest: ok`; `check-facade-surface: 148 names checked (53 in karyos::archive, karyos::cluster and karyos::schedule), all they name is nameable (4 only through karyos::embedded, each listed; 1 exported by its name only, its API not read)`. One `KARYOS-SKIP host` line: the second path of `a_subscription_holds_an_endpoint_per_path`, whose join failed on this host. The Raft evaluation: 0 inconclusive verdicts and 0 acceptances not shown. Timing: started 19:44:22Z at a load average of 7.16, 12.13, 10.71, ended 20:35:23Z; 3060 s. Log sha256 `ccf99c36e5499f9137f76e72eea2b6bd48a46ade197b8ccf8b8ebe2ebed0857a` |
| The Loom models marked `#[ignore]` | `make loom-full` | studiom4, macOS 27.2.1 arm64, rustc 1.99.0 | `100b8c82` | Exit 0: 220 passed, 0 failed, 0 ignored over 41 test suites; 1801 s, beside the Miri run of `karyos-sys`. Log sha256 `2e5b71fe111d15e69060934535141f3ef6b095c966ed1662fa6ed7ac579503da` |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`), in 10 shards of `--exact` names over the 1072 names of `-- --list`, 5 at a time, each with its own timeout of 10800 s | studiom4, macOS 27.2.1 arm64 | `100b8c82` | Exit 0 on every shard: 1070 passed, 0 failed, 2 ignored (two `spawn_window` tests that sleep for the window). Shards 1 and 2: 108 passed each, 569 s and 517 s; shards 3 to 7: 107 passed each, in 825 s, 872 s, 949 s, 1202 s and 684 s; shard 8: 106 passed, 1 ignored, 1180 s; shard 9: 106 passed, 1 ignored, 606 s; shard 10: 107 passed, 719 s. The names the shards ran are exactly the 1072 of the list, none missing and none twice. 2018 s in all. Log sha256 `4bc0753e3880a7b50d84a33d6b7ba853d26b65ce718aa1557a0b0c51466d33ca` |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, same Miri and rustc, in shards per `crates/karyos-ffi/MIRI.md`: 6 library shards of `--exact` names over the 224 names of `-- --list`, one shard for the integration tests (`--test abi --test cluster_alloc --test conformance --test connect --test driver --test outcomes --test poll_alloc`) and one for the doc tests (`--doc`), 4 at a time | studiom4, macOS 27.2.1 arm64 | `100b8c82` | Exit 0 on every shard: 167 passed, 0 failed, 136 ignored. Library, 149 passed and 75 ignored: shard 1, 26 passed, 12 ignored, 475 s; shard 2, 24 and 14, 189 s; shard 3, 24 and 13, 637 s; shard 4, 25 and 12, 1117 s; shard 5, 26 and 11, 88 s; shard 6, 24 and 13, 453 s. The names the library shards ran are exactly the 224 of the list, none missing and none twice. Integration, 18 passed and 61 ignored in 269 s: `abi` 5 passed; `cluster_alloc` 1; `conformance` 6 passed, 56 ignored; `driver` 6 passed, 3 ignored; `poll_alloc` 2 ignored; `connect` and `outcomes` run nothing on macOS. Doc tests: none. The binding conformance suite runs in full, without Miri, in its own row. 1129 s in all. Log sha256 `98011cd55804278d419cdea326160f457916a685d2184de6dd6877ee96083362` |
| The simulator sweep | `make sim` (seeds 1 to 2000) | studiom4, macOS 27.2.1 arm64, rustc 1.99.0 | `100b8c82` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 test suites; 27 s. Log sha256 `7a6db9ab569103ff8cc39bfa321b27fd1f62026670ae46338b4410564dc25f42` |
| The Linux tests | `scripts/linux-gate.sh --clean` (`make linux-gate`) | flumix, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `100b8c82` | Exit 0, every step `ok`. `workspace`: 8426 passed, 0 failed, 72 ignored, 26 skipped (etf 9, host 1, io_uring 12, xdp 4), 2385 s; the host skip is `clearing_the_immutable_attribute_keeps_every_other_flag`, which has no `CAP_LINUX_IMMUTABLE` in the default container and is required in the next row. `uring-narrow`: 59 passed (floor 59). `uring-denied`: 1 (floor 1). `xdp-narrow`: 29 (floor 29). `xdp-denied`: 1 (floor 1). `etf`: 17 (floor 17). `immutable`: 4 (floor 2). 0 failed, 0 ignored and 0 skipped in each step after `workspace`. The tree is the same clean head before and after. 2480 s in all. Log sha256 `5c715e9b3007a5d705bef286968953bac6feaa52f94f0edc6f21f67d5f75e88f` |
| The immutable attribute's tests | `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE KARYOS_IMMUTABLE_REQUIRED=1 scripts/linux-test.sh -p karyos-sys -p karyos-archive -p karyos-tiering --all-features --locked --lib -- --include-ignored --skip measure_the_sync_cost` | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `CAP_LINUX_IMMUTABLE`; overlay2 on storage that `stat -f` names `ext2/ext3` | `100b8c82` | Exit 0: 2206 passed, 0 failed, 0 ignored: `karyos-archive` 1028, `karyos-sys` 1156, `karyos-tiering` 22. One test filtered out, by the `--skip` of the command. No test of the attribute was skipped; 177 s. Log sha256 `21c073086d83159ed7fac6117a08b2088b609dccbb1dcb51a38264683c6e3f99` |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, clippy 0.1.99 (`b940084d7e`) | `100b8c82` | Exit 0, no warnings; 50 s. Log sha256 `cb86fa98cbd4fd4dc3e5a02b7b2cd701559fedd86998bc42663c396b41db965d` |
| The network impairment suite | `scripts/netem-test.sh` | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `--cap-add NET_ADMIN` | `100b8c82` | Exit 0: 14 passed, 0 failed, 0 ignored: 13 of `karyos-driver` and 1 of `karyos-ffi`; 83 s. Log sha256 `81cf018dd28bc67965d61f8a2fff0a01dc96275adabb59e5b8d44be84b1b2c4f` |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | studiom4, macOS 27.2.1 arm64, cbindgen 0.29.4 | `100b8c82` | Exit 0 each: libkaryos 0.1.10, soname `@rpath/libkaryos.0.1.dylib`, protocol 8, 80 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles with `KARYOS_E_CLOSED`; 33 s, 2 s and 2 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'`. Log sha256 `974d44f7cb1c6808599b3f92400fcff560729a26cc8230856dfe2fe908b10079` |
| The binding conformance suite | `scripts/linux-test.sh -p karyos-ffi --all-features --locked --test conformance` | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `100b8c82` | Exit 0: 66 passed, 0 failed, 0 ignored; 121 s. Log sha256 `9ab85a2896b3f9e8208075e3593d9a6ce8fe4354ef9f8ea36d46aab7ea9ff03b` |
| The wire compatibility matrix | `scripts/compat-test.sh <worktree of v0.1.0-alpha.8> 0.1.0-alpha.5` | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `100b8c82` | This tree against `v0.1.0-alpha.8` (`d07041ca`). Exit 0, 0 failures; every outcome is the expected one. Admission, refused in both directions: this client on the 0.1.0-alpha.8 driver gets `IncompatibleVersion { driver: Some(7) }`, and the 0.1.0-alpha.8 client on this driver `IncompatibleVersion { driver: Some(8) }`; the C clients report drivers 7 and 8 with 0 regions mapped. The C clients attach in both same build controls, and the negative check with no driver is not an attach (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions and in both same build controls. C ABI: a program built with the 0.1.9 header runs on the 0.1.10 library (options of 40 bytes, 200 read; an overrun is answered `KARYOS_OK` with nothing read, then 1 read); one built with the 0.1.10 header is refused by the 0.1.9 library; the control, 0.1.10 on 0.1.10, reads 201 with options of 48 bytes, and `karyos_subscription_poll_with` reports the overrun. 241 s. Log sha256 `5569c51f108dac2c24f04eccbdf02dd6085cf4c5f7ef9cca9e76c5739e50dbd9` |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | studiom4, macOS 27.2.1 arm64, rustc 1.99.0 | `100b8c82` | Exit 0: 2 passed, 0 failed; 7 s. Log sha256 `163e0fb86cf2201dd28c068982238b574b327ced2bfbbe6d95a7d0ffa86499af` |
| Advisories, bans, licences and sources, `Cargo.lock` | `cargo deny check` | studiom4, macOS 27.2.1 arm64, cargo-deny 0.20.2, advisory database `29d9e4e8` of 2026-12-22 | `100b8c82` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 3 `warning[duplicate]` diagnostics; 4 s. Log sha256 `aec0036406137dd5450d417dd3ea56e9a502d44612859425787000032feb2deb`, one log for the three runs |
| Advisories, bans, licences and sources, `eval/raft-candidates/Cargo.lock` | `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` | the same | `100b8c82` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 13 `warning[duplicate]` diagnostics; 3 s. The log of the row above |
| Advisories, bans, licences and sources, `bpf/karyos-xdp/Cargo.lock` | `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check` | the same | `100b8c82` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 `warning[license-exception-not-encountered]` diagnostic; 2 s. The log of the two rows above |
| Admission review of the published graph | `cargo tree --locked -e normal,build` over the fourteen published packages, with the default features and with `--features karyos/archive,karyos/cluster`, each with `--target x86_64-unknown-linux-gnu`, `--target aarch64-unknown-linux-gnu` and `--target aarch64-apple-darwin` | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | `100b8c82` | Exit 0: 46, 44 and 41 packages outside the workspace for the three targets, with either feature set, against 39, 37 and 34 at `v0.1.0-alpha.8`: seven added, none gone. `RELEASING.md`, the 2026-12-22 row, names the seven; 2 s. Log sha256 `a2967ec0249371d2a4ffab7901dea7b8ca33a0cc1f5e1f63a6aaac9bb73898e4` |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-feed -p karyos-sbe -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos` | swarmer03, Linux 7.0.0-44-generic x86_64, cargo 1.99.0, clean clone | `100b8c82` | Exit 0: 14 crates packaged and verified, each of the 14 uploads aborted by the dry run; 64 s with the packaged checks. Log sha256 `5419988bc33b137c21d79f7bfe6c89fac504279e406f33eaeb06df1b260eea4f` |
| Joint package dry run with the facade's features | the command above with `--features karyos/archive,karyos/cluster` | the same | `100b8c82` | Exit 0: 14 crates packaged and verified, each of the 14 uploads aborted by the dry run; 64 s with the packaged checks. Log sha256 `562722970db9f406b9897485b7bb4210c0dace54471a13bafb4260a8d2b73cef` |
| Packaged requirements and notice | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.9.crate <crate>-0.1.0-alpha.9/Cargo.toml` for each of the 14: `karyos-codec` and `karyos-codec-derive` required as `=0.1.0-alpha.9`, `karyos-feed` required by `karyos-sbe` as `=0.1.0-alpha.9`; `[features]` and the optional dependencies of `karyos`; `THIRD-PARTY-NOTICES.md` with the IronSBE MIT notice in the `karyos-sbe` archive | swarmer03, on the archives of each of the two dry runs | `100b8c82` | 0 checks failed, with the same 14 archives (sha256) from both runs. `karyos-archive` requires `karyos-codec` and `karyos-codec-derive` as `=0.1.0-alpha.9`; `karyos-cluster` requires `karyos-codec` as `=0.1.0-alpha.9`; `karyos-sbe` requires `karyos-feed` as `=0.1.0-alpha.9`. `karyos` (`.crate` sha256 `180bfab0d0feddfedc981c3b21054cb96b4173a80a966864b4bb4b0aefba2ab0`) has `archive = ["dep:karyos-archive"]` and `cluster = ["dep:karyos-cluster"]`, both dependencies optional. The `THIRD-PARTY-NOTICES.md` in `karyos-sbe` (`.crate` sha256 `15eb0bca21926e2c43bad9a502c025fd70330579bee91c4332a452db9389a221`) is the tree's and has the IronSBE MIT text. The logs of the two rows above |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners` for the fourteen, anonymous, read only | crates.io, 2026-12-22 19:59Z | `100b8c82` | Exit 0. `karyos-feed` and `karyos-sbe` are absent (404). The other twelve are each owned only by `joaquinbejar`, and each answers 0.1.0-alpha.8 as its newest version. The one yanked version is 0.1.0-alpha.4 of `karyos-driver`. Log sha256 `0e09f7dbfbceb045def3737c53b1720d5a8fb858f9362cde5aabe3e9e5fbc341` |
| The release artifact check (additional) | `make libkaryos-release-check`, on Linux with `LC_ALL=C` in the command's environment | studiom4, macOS 27.2.1 arm64; swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `100b8c82` | Exit 0 on each: the conformance suite against the packaged library, ABI 0.1.10, core `100b8c82`: 61 passed, 0 failed, 0 ignored on macOS and 65 passed, 0 failed, 0 ignored on Linux; 38 s and 258 s. The packaged run leaves out one test of the Linux conformance row, `the_cluster_scenarios_hold_over_the_rust_client_and_catch_a_broken_one`. These archives are not the release's, which are built at the tag. Log sha256, macOS: `ba7fb1190311b2fe2643e1835ecd19205f6fc9d463f7387a8a4b1995ac0d45db`; Linux: `928ebf9cd6c83b2e36b3d33e0e1c78a0088239c21bbdc13fbf7eb1d7983971b5` |
| The test hook, archive and run path checks, made directly (additional; karyos#1408) | the commands of the row of that name in RELEASE-NOTES-0.1.0-alpha.6.md, on the archives of the row above, the `karyos-agent` archive included | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 (GNU nm 2.44, GNU tar 1.35) | `100b8c82` | Exit 0 on each; every count that must be 0 is 0. macOS: the library archive (sha256 `f1e621f990ba96fbedcb673a9d205bcd555dadbf5a0ca7a34475ac8738e86938`) has 111 entries, none with `karyosd` or `karyos-agent`; the daemon archive (sha256 `90ce796f7b2d35ba0ee77c20f0bbff2f10a9c42bbdf1e3167cd069e802d23dd8`) has 5, none with `libkaryos` or `karyos-agent`; `libkaryos.a` has 17,753 symbol lines with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 80 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. Linux: the library archive (sha256 `0383746f79149620efe9792abe2d349c0c49da3f4084ab52dd87cecfee6cc6c5`) has 112 entries, none with `karyosd` or `karyos-agent`; the daemon archive (sha256 `5b00624b962e1e7782e033888a1df7eac19b3a0a7ee280c7a5fcf9204bb0f33c`) has 5, none with `libkaryos` or `karyos-agent`; the `karyos-agent` archive (sha256 `95f15285a3d6a38237117a83c5fc3730f7bdcc05a5f2e7827452eb4e9bd4ff57`) has 5, none with `libkaryos` or `karyosd`; `libkaryos.a` has 32,013 symbol lines, 20,613 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.10` has 163, 80 with `karyos_`, none with `karyos_test_`, one `SONAME` and no `RPATH` or `RUNPATH`. The packaged libraries are byte for byte those of the build. The hook's panic text is in none of them. The logs of the row above |

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). The tag `v0.1.0-alpha.9`
(tag object `a955b565b4e8de08301b3e9510c47b71b73b5be3`, made
2026-12-22) is on `bc83db0a4d94f517218381d9ec6122429e487534`, the merge of
karyos#1532. Its tree, `b8be5749`, is the tree of the reviewed head of
karyos#1529, `38e01fb1`.

**Two merges were needed for that tree.** karyos#1531 was merged into main
(`db639791`) six seconds before karyos#1529 (`c7e832d0`), so six files of
that merge's tree differed from the reviewed head: the CI workflow, the
`Makefile`, three test files of `karyos-sys`, and a changelog fragment that
the reviewed head did not have. karyos#1532 restored the reviewed tree, and karyos#1534 put
karyos#1531 back on main after the tag. karyos#1531 is not in this release.

**One step of ADR-0137 was not followed to the letter.** Its decision 8 asks
to read both new names on crates.io right before the upload of
`karyos-feed`. The upload script read only `karyos-feed` then. The last
earlier read of `karyos-sbe` was at 22:39:17Z, the upload of `karyos-feed`
began at 22:41:04Z, and `karyos-sbe` was read again, still absent, at
22:41:15Z, before its own upload. Both names were free, so nothing followed
from it.

| Date | Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-12-22 | The full gate at the release head | `make pre-push` | swarmer02, Linux 7.0.0-44-generic x86_64, rustc 1.99.0, clippy 0.1.99, cbindgen 0.29.4 | `38e01fb1`, the tree of the tag | A first run, at 21:31:56Z, exited 2: 8024 passed and 1 failed, `ipc_guarded_rate_token_returns_only_for_a_claim_never_sent`. The cause is a race in the test, which did not wait for a dropped claim to clear (karyos#1530); karyos#1533 corrects it on main after the tag. The whole gate was run again on the same head, at 21:58:57Z: exit 0, 8773 passed, 0 failed, 78 ignored; 2164 s. Log sha256: first run `5c9007266a368ef14069c1793238185b0bc4e40d42f29b0633438d8cb556b7c4`, second run `033058b1485577d77b39da72e5b27ce1f5744fe2e8bf9f295e643f340d401c2d` |
| 2026-12-22 | Both joint package dry runs at the release head | the two commands of the rows "Joint package dry run" and "Joint package dry run with the facade's features" above | swarmer03, Linux 7.0.0-44-generic x86_64, cargo 1.99.0 | `38e01fb1`, the tree of the tag | Exit 0 for each: 14 crates packaged and verified, each of the 14 uploads aborted by the dry run; 64 s and 54 s with the packaged checks. The two runs made the same 14 archives. On 2026-12-23 they were compared, unpacked, with the 14 crates downloaded from crates.io, whose sha256 are those of the publication row below: the only differences are the commit in `.cargo_vcs_info.json` (`38e01fb1` against `bc83db0a`) and, in the packaged `Cargo.lock` files, the checksums of the workspace's own crates, which follow from it. Log sha256: default features `c37e88d1f029eee0d2829267880af7a95c894cac71a2036cf49ad463bccf1c7b`, facade's features `4bb867ccc7b556d78edd0a0fd5c2e92260860b2ef3c773da5913142573a66f57` |
| 2026-12-22 | The binding conformance suite and the three `cargo deny` checks at the release head (additional) | the commands of their rows above | swarmer03, Docker 29.10.1, `rust:1.99`; studiom4, macOS 27.2.1 arm64, cargo-deny 0.20.2 | `38e01fb1`, the tree of the tag | Exit 0: 66 passed, 0 failed, 0 ignored, 128 s; and the three lockfiles pass, 3 s. Log sha256: conformance `20cd5ea7efa02c9454aa2100388c6aa332157b3cd3e01a20a369728ec1d5b71c`, deny `97350c7ec522c8905be71c2c120bd2bcad7f573a02404fa9bd96cc9e17948884` |
| 2026-12-22 | The crates.io publication | `cargo +1.99.0 publish --locked -p <crate>` for each of the fourteen crates, in the order of "Published crates", each waited for in the API and the index before the next | the owner's Studio M5 host, macOS arm64, cargo 1.99.0 | `v0.1.0-alpha.9` (`bc83db0a`), clean clone | Exit 0. A first run of the script stopped before any upload, because its shell could not parse it. Before the uploads the twelve earlier crates were owned by `joaquinbejar` alone and `karyos-feed` and `karyos-sbe` were absent (404). crates.io gives these upload times, here with the archive sha256: `karyos-sys` 22:39:36Z `ecc474f08ceac8dfe8b3aa31f47dca602249d349f05a8a4b3a3ef73a849dc53e`; `karyos-protocol` 22:39:49Z `b33f46b06b46da2a9571718f5f1a81c3b35b104bf48102a2a37eb1a24e929b90`; `karyos-trace` 22:40:00Z `db56d47e894a4721fe300f3db84a1cbc4ce84676c86d17668387b30f737a9c85`; `karyos-codec` 22:40:08Z `eab91f0877aab6c8b322a28208004956ed06e9de8dfab4ea6dd954230ed6a3e3`; `karyos-codec-derive` 22:40:18Z `f9443da823a261a128112d2334a32dfd392d71715f3478fa217dd1bb7736afb0`; `karyos-client` 22:40:27Z `9042254791e0c5c1e3d01d466ec5d9f3b72dbb2a1dfe8bdbe85e04319bdcfdc8`; `karyos-io` 22:40:38Z `a5050869869833bf547db3a50ef02527688763cab651f560e3d65aba546fe65d`; `karyos-driver` 22:40:55Z `0ef0433b0d4e5ed3d53c01729462c2f32ece83ab9a7bfbc15180c1fc743498b0`; `karyos-feed` 22:41:06Z `953f8e428ba926e598b225e81a656ab9f7819f7ae48086d7060d8bb0c014b747`; `karyos-sbe` 22:41:19Z `0e7fbe3644c5b935648ac32037124a6e9fb2fbc62e0fbc123466b6d142ac68c6`; `karyos-archive` 22:41:34Z `afa1de02fb6134db338670475611229a4a30310a851748e70150e71be77bd92d`; `karyos-cluster` 22:41:47Z `8b58e153b8197f916df106f98d23cad13feb2b6fbe76a43996e545d897b81f78`; `karyos-cluster-sim` 22:42:00Z `05c9dd606ea007a8d24f5e78454fbc43b7f66164dd01db1ae9fe4e160878eb9b`; `karyos` 22:42:08Z `46501b4a593325170e808f8e984230887ae5b569fc91dfb7cacd136da4da4f96`. For each crate the checksum in the index is that of the uploaded archive, 0.1.0-alpha.9 is not yanked, and `joaquinbejar` is the only owner. Log sha256 `6e3f93cc065ec00c79175e722dbc519b6843e1d05417da966bc420a32411d057` |
| 2026-12-22 | The scratch project builds | `cargo build` in four new projects outside the workspace, each with one dependency at `=0.1.0-alpha.9`: `karyos`; `karyos` with `archive` and `cluster`; `karyos-driver`; `karyos-sbe` | the owner's Studio M5 host, macOS arm64, cargo 1.99.0 | crates.io, 0.1.0-alpha.9 | Exit 0 for each. The lockfiles hold 60, 76, 71 and 15 packages besides the project, every one from crates.io |
| 2026-12-22 | The release artifacts and their conformance, aarch64 macOS | `make libkaryos-release-check` | studiom4, macOS 27.2.1 arm64, rustc 1.99.0 | `v0.1.0-alpha.9` (`bc83db0a`), clean after | Exit 0, 87 s with the direct checks: `conformance against libkaryos-0.1.10-0.1.0-alpha.9-aarch64-apple-darwin.tar.gz (sha256 f8bdf0b88ef7762457e09ad067a082c12909d151396ea6996716f45217df713e), ABI 0.1.10, core bc83db0a4d94f517218381d9ec6122429e487534: test result: ok. 61 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 11.15s (exit 0)`. The daemon archive: sha256 `3f9f3679a13ccc8219a9a9d66cb506d346e2429c443d880607e8b62c626e1943`. Log sha256 `b81993a3014725885e9b06c978e6f510ca1994392278a0bf3e49eb1625cd6755` |
| 2026-12-22 | The release artifacts and their conformance, aarch64 Linux | the same, in Docker with a fresh target volume | studiom4, Docker (client 29.10.1, server 29.5.2), `rust:1.99`, kernel 6.8.0-117-generic aarch64 | `v0.1.0-alpha.9` (`bc83db0a`), clean after | Exit 0, 156 s with the direct checks: `conformance against libkaryos-0.1.10-0.1.0-alpha.9-aarch64-unknown-linux-gnu.tar.gz (sha256 d3ad2c6f96628cb5b416358646c485f52771b2177644ac4cf2a4bbe9bb983b4b), ABI 0.1.10, core bc83db0a4d94f517218381d9ec6122429e487534: test result: ok. 65 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 48.11s (exit 0)`. The daemon archive: sha256 `dbca496e4e5a9348feea5b1220189041756e6ef9ef4f7a1697480ed454c4383b`; the agent archive: `ebfac731d26445dc279e9b2d930fc4bf241e1ff7bc30ffc296cef0e0f0b9cb46`. Log sha256 `63d766211f75f4666272ba67c95d8e582f6c9e364fbe481097b602379d9993e0` |
| 2026-12-22 | The release artifacts and their conformance, x86_64 Linux | the same | swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `v0.1.0-alpha.9` (`bc83db0a`), clean after | Exit 0, 251 s with the direct checks: `conformance against libkaryos-0.1.10-0.1.0-alpha.9-x86_64-unknown-linux-gnu.tar.gz (sha256 0b70ba4f212b9e4e8087d1de83eba0a013e0ee85761f0c4183f5133e7cb8a5a2), ABI 0.1.10, core bc83db0a4d94f517218381d9ec6122429e487534: test result: ok. 65 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 75.79s (exit 0)`. The daemon archive: sha256 `eb3675df38cea415be5730c9439faca22ffc396115128f1aec8e03e286b7942a`; the agent archive: `ffe7116d8474f9d1ca5ab49656074e2451a8e361f119200ac842fe7d13186044`. Log sha256 `33d81c8de2878b7f767172a71544c26bfd14739087de41e887fc541f322c163d` |
| 2026-12-22 | The test hook, archive and run path checks, made directly, on the release artifacts (karyos#1408) | the commands of the row of that name above, on the archives of the three rows above and on the libraries of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); studiom4 and swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35) | `v0.1.0-alpha.9` (`bc83db0a`) | Every count that must be 0 is 0, and each packaged library is byte for byte the build's. aarch64 macOS: the library archive has 111 entries, none with `karyosd` or `karyos-agent`; the daemon archive has 5, none with `libkaryos` or `karyos-agent`; `libkaryos.a` has 26,486 symbol lines, 17,753 with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 168, 80 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. aarch64 Linux: 112 entries, none with `karyosd` or `karyos-agent`; the daemon archive has 5, none with `libkaryos` or `karyos-agent`; the agent archive has 5, none with `libkaryos` or `karyosd`; `libkaryos.a` has 32,769 symbol lines, 20,549 with `karyos_`; `libkaryos.so.0.1.10` has 163, 80 with `karyos_`, one `SONAME` and no `RPATH` or `RUNPATH`. x86_64 Linux: the same counts of entries; `libkaryos.a` has 32,013 symbol lines, 20,613 with `karyos_`; `libkaryos.so.0.1.10` has 163, 80 with `karyos_`, one `SONAME` and no `RPATH` or `RUNPATH`. No Linux library has a `karyos_test_` symbol, and `nm` writes nothing on standard error there. The logs of the three rows above |
| 2026-12-23 | Signing of the artifacts | `scripts/sign-release.sh <directory>` of the tag for each of the three triples, with the signing subkey `6D5A2D0BD10CC1937935A016980D76322FF3691A`, the pin `706B03A2175635DF09E065C15782A6A9361489B6` and the release key's public export of 2026-12-06 (sha256 `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`); the script signs, then runs `scripts/verify-release.sh` | the owner's Studio M5 host, 07:43:26Z, by the owner | `v0.1.0-alpha.9` (`bc83db0a`) | 11 detached signatures, each made and verified. The files signed have the SHA-256 of the rows above. The signatures' sha256: aarch64 macOS library `8963f4af57763683852c6d646b1e1deaa18598a84d5e7b61c2fb28d0f6333f68`, daemon `1fb57022967ccedbf5ba432d06c3f2820e3ecc2c40350180afbecda64ea617d3`, `SHA256SUMS` `b9f707503c909553513238a118f0181e8e202e39a6ffb973f7cfc90a3f80a488`; aarch64 Linux library `2d807ab8aa00dfa9c13ae144112b30bfdeeb390fdcb9c66c7b5b1a8c9ca37ada`, daemon `08fdde539d10c96331229407951f712cce256c08cf7aeacafe399b9cf3e166f6`, agent `40876501b55ced14f131e7388a47852f5b01d76e0d2396c53fe02a40ed44793a`, `SHA256SUMS` `590e61a1ca5c28eef2993b5b3c2c6e483f472f093d4637b8157dffa55773a84c`; x86_64 Linux library `183ee072436f56a71d3e1f8c58f04e7680cd185e266d6ef18ee7ab6349b87a7f`, daemon `00fb98629e0c45e91308fc71421f4cac0bc797899ead727410cd920c9520594f`, agent `37286588856d6818a099000c66008f2c289213fe0c02abc987a93b53f2f75667`, `SHA256SUMS` `f89596c0e2d51c180fcec200ed81883f01141339ffad33904ce280ee2ea10584` |
| 2026-12-23 | The operator's guard path on the signed binaries (karyos#1464) | `scripts/evidence-release-guards.sh <signed directory> <triple>` of the tag, with the pin and the public export of the row above | studiom4, Docker (client 29.10.2, server 29.5.2), `rust:1.99`, kernel 6.8.0-117-generic aarch64; swarmer03, Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `v0.1.0-alpha.9` (`bc83db0a`), clean after | Exit 0 on each, before the GitHub release was published: the signatures verify, then 2 passed, 0 failed, 0 ignored. The shipped `karyosd` and `karyos-agent` closed and reopened one guard of two, and refused a reopen without the journal. Log sha256: aarch64 `f87252cd847d65c3727cba9c58901f92adfc529d204f0357e8f7faee86e970a9`, x86_64 `fb870fe0621f2378de6f7c558cf3c2e99d9dc3576630b2ad7ac5fdf42424de35` |
| 2026-12-23 | The GitHub pre-release of `v0.1.0-alpha.9` | `gh release edit v0.1.0-alpha.9 --draft=false --prerelease --latest=false` | GitHub | tag `v0.1.0-alpha.9` (`bc83db0a`) | Published at 07:48:07Z as a pre-release, not marked latest. 25 assets: the eight archives and their eight `.asc`; `SHA256SUMS-<triple>` and `SHA256SUMS-<triple>.asc` for the three triples; `karyos-0.1.10.h` (sha256 `339d6997b0e2576fe9783e139bd4b66e31919b7557af699bdd534c22362c16cc`); `abi-manifest-0.1.10.txt` (sha256 `888fc36daafb1dcb863b0c1b7ea43c41f4b621efc3ae79a6eff682b47bcc8cc7`); `karyos-release-key.asc` |
| 2026-12-23 | Verification of the published assets | `gh release download v0.1.0-alpha.9` into an empty directory, `diff -r` with the files of the build, then `scripts/verify-release.sh` on each triple's files as "Signatures" above says | the owner's Studio M5 host, macOS 27.3 arm64, GnuPG 2.5.24 | the script of `v0.1.0-alpha.9` (`bc83db0a`) | At 07:48:12Z. The 25 files are byte for byte those of the build. Exit 0 for each of the three directories: 11 of 11 `verified:` lines. With a fingerprint that differs in its last digit the script exits 1: `verify-release: KARYOS_RELEASE_PUBKEY does not hold the pinned key`. Log sha256 `1f35e41c9870fb3844b0adaa3e35ddf8bcff1712fb5698dbc183c558189e2d18` |
