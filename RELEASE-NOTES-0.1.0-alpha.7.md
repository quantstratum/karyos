<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.7

Released <DATE>. The fifth crates.io publication. It publishes the eleven
crates of 0.1.0-alpha.6 and changes no wire format, no file format and no
C ABI: its versions tuple (`--versions`) is that of 0.1.0-alpha.6.
<CHECK AT THE CUT: tuple and ABI unchanged; true at main 1229709d.> What
changes is what an Archive does at a start and while `karyosd` runs: a
start goes on past a recording it cannot recover, and seals what an
earlier run left unsealed; the trace recording is sealed while `karyosd`
runs; `karyos-catalog verify` reports more. The `karyos` facade depends on
`karyos-client` and `thiserror` alone by default and gains the features
`archive` and `cluster` and the module `karyos::schedule`; `serde_json`
moves for two advisories that no published crate and no released
artifact carries; and the release checks that could not fail can now
fail.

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
  supervisor start it again until it comes up. <MEASUREMENT: fin-a6's run
  on flumix at ac781ef5 (draft item 2): about 2 ms a recording and 10 s a
  GiB on that device; decide with the lead whether it goes in, and in
  which words.>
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

<PENDING #1429 (first PR): the B2 conformance scenarios on the embedded
network, network channel and lanes: what a binding runner must run.>

## Compatibility with 0.1.0-alpha.6

- **Versions.** Admission protocol 7, frame version 1 and C ABI 0.1.9, as
  in 0.1.0-alpha.6, with every other value of the versions tuple <CHECK AT
  THE CUT>. The two-build gate against 0.1.0-alpha.6 is an Evidence row.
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
payload. <CHECK AT MERGE OF #1440: the owner's decision on the admitted
version and its reference (precedent D78); the merged lockfiles; the
probe's host, head and log as the PR gives them; whether the XDP object
rebuilt byte for byte from the changed lock and its manifest was
regenerated: if shown, say the committed object did not change, with its
digest; that nothing in bpf/karyos-xdp's graph enables raw_value
(cargo tree -e features -i serde_json in that crate, from the repository
root on the pinned toolchain if it resolves, else what #1440 shows); and
the three cargo deny runs at the release head clean, bpf/karyos-xdp's
included. Evidence of the claim: cargo tree --locked -e normal,build over
the eleven published packages at the release head (default features and
the facade's features), no serde_json.>

## Dependencies

<AT THE CUT: the facade's graph shrinks (karyos#1416), and #1432 adds
`karyos-archive` and `karyos-cluster` back as optional dependencies behind
its features. The admission review row of `RELEASING.md` for this release
records `cargo tree --locked -e normal,build` over the eleven published
packages, default features and with the facade's features, against the
2026-12-06 row. `cargo deny check` is an Evidence row.>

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
(karyos#1382): the Linux archives no longer need `LC_ALL=C` in the
command's environment. <CHECK with the lead whether the release still
builds them with it, as a belt; say which.>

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
key's current public export.

## Known limits

**A product's Gateway against `karyosd` records a payload inline, up to
65,535 bytes (karyos#1368).** Unchanged from 0.1.0-alpha.6 <COPY its
paragraph whole>.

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
the release head <AT THE CUT: their result lines from the full run's
log, and the Evidence row's name>; their reconcile fails on a missing
file, not on the attribute, and no test of this release has a reconcile
fail on the attribute alone at a start, so for immutable segment files
the start case is by reading. The test that
exercises immutable files at a start,
`a_failed_offload_reconcile_puts_the_immutable_attribute_back`, needs
`CAP_LINUX_IMMUTABLE` and is ignored by default; <AT THE CUT: run it at
the release head as an additional row,
`KARYOS_LINUX_CAPS=LINUX_IMMUTABLE scripts/linux-test.sh --clean -p karyos-archive --lib --locked -- --ignored failed_offload_reconcile_puts`,
and say what it shows, no more: its reconcile fails because the index
above the floor is moved aside, a missing file, with immutable segments
present; the start goes on with those segments, names the recording
`offload reconcile`, and puts the attribute back below the floor exactly
where it was; the next start reconciles it once the index is back and the
segment above the floor is released by hand. It does not show the
attribute itself failing the reconcile: that stays by reading (the
test's own comment cites karyos#1407). If it is not run, say so here.> No
gate of `RELEASING.md` runs with that capability <AT THE CUT: "; this
release's additional row above does" if the immutable step ran, else
"; the additional step for it was not run">, and no documented
deployment grants it. Not affected: a data directory
none of whose segment files is immutable, and macOS.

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
the owner's decision. <Drop or rewrite if a fix is in main at the cut.>

**The gated outcome is not exercised through a binding (karyos#1429).**
<Write from the issue at the cut: which scenarios the first PR of #1429
adds (network channel, lanes, on the embedded network) and that the gated
outcome is not among them, so no binding runner checks it.>

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged from 0.1.0-alpha.6 <COPY>.

## Changes

See the `0.1.0-alpha.7` section of `CHANGELOG.md`.

## Evidence

<After the gates, as in 0.1.0-alpha.6: the preface (tree, hosts, toolchains,
locks), the table (every gate of "Release gates", the joint dry run, the
admission review and deny), then the additional rows, each marked
"(additional)" in its Check column and named in the paragraph before the
table as additional to the gates of `RELEASING.md`: the `io_uring` kernel
tests; `make libkaryos-release-check`; the test hook, archive and run path
checks made directly (karyos#1408); and the joint publish dry run with the
facade's features, `cargo publish --dry-run --locked <the eleven>
--features karyos/archive,karyos/cluster`, with the packaged `karyos`
manifest's `[features]` and its two optional dependencies (karyos#1427).
From 0.1.0-alpha.7 the facade's features are published surface, and the
default-features dry run does not package-check them; the after-the-tag
PR adds this dry run to `RELEASING.md`'s gates. Then the earlier gated
trees, if any.>
