<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.6

Released 2026-12-06. The fourth crates.io publication. It publishes the
eleven crates of 0.1.0-alpha.5 and changes no wire format, no file format
and no C ABI: its versions tuple (`--versions`) is that of 0.1.0-alpha.5.
What changes is what `karyosd`, its Archive and `karyos-agent` do and
report at a start and after a crash, which types the supported crates
export, and the key that signs the artifacts: from this release a signing
subkey of the release key ("libkaryos and karyosd" below).

## Published crates

In dependency order: `karyos-sys`, `karyos-protocol`, `karyos-trace`,
`karyos-codec`, `karyos-codec-derive`, `karyos-client`, `karyos-io`,
`karyos-archive`, `karyos-cluster`, `karyos-cluster-sim`, `karyos`. Depend
on them by the exact pre-release, for example `karyos = "=0.1.0-alpha.6"`;
a Cargo pre-release does not match a plain `0.1` requirement. Every other
crate keeps `publish = false`. No crate is added or removed, and
`karyos-codec` and `karyos-codec-derive` are still required at the exact
release (`=0.1.0-alpha.6`, ADR-0108).

## Supported API

The `karyos` facade, `karyos-client`, `karyos-archive` and the analysis
surface of `karyos-trace`, as in 0.1.0-alpha.5, plus the C ABI under its
own `0.y.z` rule; `karyos-cluster-sim` is the public simulation surface of
the Cluster. New since 0.1.0-alpha.5:

- The `karyos` facade exports at its top level every type that a
  signature of its top-level items names and whose own API it can support,
  so a crate that depends on `karyos` alone can write them
  (karyos#1357; the list is in `CHANGELOG.md`). `make pre-push` runs
  `scripts/check-facade-surface.py`, which fails on a top-level signature
  that names a type the facade does not export.
- `karyos::embedded` is not part of the facade's supported surface (owner
  decision D83 of 2026-12-05). Four types that top-level signatures name
  stay exported only there, because their own API is at the level of
  `karyos-sys`: `ClientPublication`, `ClientSubscription`,
  `ClientConductor` and `ClientConcurrentPublication`.
- `karyos::RemoteClient` (Linux), the connection of the `Client` that
  `Client::connect` returns, is exported at the facade's top level by its
  name only, so that a product writes `Client<RemoteClient>` (owner
  decision of 2026-12-06, karyos#1385). The supported use is through
  `Client`: `RemoteClient`'s own methods are not part of the supported
  surface, and none of the types they name is exported. The facade surface
  check lists it as the one type exported by its name only, whose own API
  it does not read.
- The supported way for a product that runs against `karyosd` to record a
  group is stated: its Gateway records every payload inline, up to
  `karyos_archive::group::record::MAX_INLINE` (65,535 bytes), and never by
  reference to a recording the daemon keeps (karyos#1368). What that asks
  of the product's group settings, and what happens to a larger payload,
  is the third limit of "Known limits".
- The facade and `karyos-client` re-export the types a conflated view's
  signatures name, and `karyos_archive::group::gateway::live` re-exports
  `ConflationConfig` and `ValueHandler`, so a crate on the facade and
  `karyos-archive` alone uses a `ConflatedSubscription` and implements the
  live Gateway's `ConflatedSource` (karyos#1350).
- The supported pattern for a product's acceptance test of the real
  conflated path is a harness that runs `karyosd` (owner decision D81 of
  2026-12-05; karyos#1350); the facade's documentation states it, and
  `crates/karyos-tools/tests/karyosd_product_harness.rs` follows it.
- `karyos-trace` re-exports `NetSide`, `Lane` and `LayoutError` from
  `karyos-protocol`, so a crate that depends only on `karyos-trace` can
  register every journal (karyos#1349).
- `karyos-archive` adds `integrity::catalog_chain` (`chain_unchained`,
  `CatalogRepair`, `CatalogChainError`; karyos#1367) and, on
  `ArchiveHandle`, what a start found: `catalog_records_chained_at_start`,
  `recordings_in_conflict_at_start`,
  `catalog_records_in_conflict_at_start` (karyos#1365),
  `sealed_ranges_missing_at_start` (karyos#1376) and, per recording,
  `trace_records_past_granularity` (karyos#1377).
- The C ABI is still 0.1.9, with `KARYOS_PROTOCOL_VERSION` 7; the released
  manifest is still `crates/karyos-ffi/abi/released/0.1.9.txt`.

Every other published crate is internal and unstable in alpha with no
compatibility promise. Supported or not, alpha APIs, wire formats,
shared-memory layouts and the C ABI will change.

## What changes for an operator

**The start of `karyosd`.**

- `karyosd` serves its admission socket while its Archive starts. A
  readiness probe (`karyos-tools probe`) is answered `starting` for the
  whole start and `ready` after it, where it got no answer before. A
  client that connects during the start is held, not admitted: its `Hello`
  is answered once `karyosd` has started, on the same connection, or the
  client's own attach timeout ends first (karyos#1356).
- `karyosd` exits at its startup deadline when its start is not complete
  by then (owner decision D82; karyos#1355). It prints
  `karyosd: startup deadline missed: the start was not complete after <time>, past --startup-timeout <deadline>`
  on standard error and exits with status 2, the status of a startup
  error; it does not log `karyosd started` and admits no client. Before,
  it logged an error and served on while every readiness probe read
  `failed startup_deadline`. The new option `--startup-timeout <duration>`
  sets the deadline, 30 s by default as before.

**What the Archive's start repairs and reports.** No start is refused for
any of the three, and no file format changes.

- A start chains every catalog record its integrity journal does not hold
  yet, which a death between the catalog and the chain left out for good
  (karyos#1365). `karyosd` logs one warning,
  `archive start chained catalog records that had no chain record in the integrity journal`
  with `catalog_records=N`, when a start chained any. A directory an older
  version left this way is repaired by its first start under this version.
  Each record chained costs one write and one sync, 1.1 to 1.8 ms measured
  on an XFS disk: a directory whose whole catalog log was never chained
  needs a larger `--startup-timeout` for that first start, or several
  starts, since a start that ends at its deadline keeps what it chained.
- A recording whose catalog records the integrity journal contradicts is
  not chained, and every start reports it with one error line,
  `archive catalog and integrity journal disagree`, naming the recordings
  (karyos#1365).
- Every start reports the sealed bytes of a recording that its directory
  no longer holds, whichever segment went, with one error line,
  `archive recordings have sealed bytes their directory no longer holds`,
  with the count of the ranges, the count of their recordings and the
  first eight ranges (karyos#1376). Before, a recording whose every
  segment file was gone was stopped as empty and nothing was said. What
  ended a start before still does: a recording a crash left open whose
  store refuses to open ends the start with its error.

**`karyos-catalog verify`.**

- It reports the sealed ranges of a leading segment that is gone as
  `inconsistent` with `shortened_index` and exits 1. It exited 2 with a
  read error and reported no range. A script that takes exit 2 as "could
  not verify" now gets 1 for this case (karyos#1376).
- Beside the time verdict it names the trace records that state an
  uncertainty past the declared granularity: how many, against which
  granularity, and the largest uncertainty, as a line of its own, in the
  verdict line and as `past_granularity` in the JSON (karyos#1377).

**The trace clock.** A trace record that states an uncertainty past the
granularity `--archive-trace-clock` declares is out of session and gets no
time evidence (ADR-0117 point 2). `karyosd` no longer stays silent about
it: it logs one warning when the first such record of a recording gets its
entry and one with the recording's totals when the recording stops
(karyos#1377). The help of `--archive-trace-clock` now says that the
granularity must be at least the resolution the host clock measures in
every process that stamps the records; on a host whose clock source is
`hpet` that resolution was measured at 0.9 to 1.9 us (karyos#1374). When
these lines are written is the first limit of "Known limits".

**`karyos-agent`.**

- Its operations journal chains its directory's catalog records into the
  directory's integrity journal, at each open, and logs on standard error
  one warning with the records an open chained late and one error with the
  recordings in conflict (karyos#1367).
- It opens its operations journal again after a start that died between
  the journal recording's `Started` and its first segment. Before, every
  later start ran with the journal unavailable and said nothing, until
  someone removed the directory. A start that cannot open the journal now
  writes one error line on standard error with the reason (karyos#1373).

**Binding runners.** The conformance runner waits for the line
`karyosd started` before it connects its client, and `conformance/FORMAT.md`
states that readiness rule; the reference runner starts its `karyosd` with
`--startup-timeout 120s` (karyos#1351, karyos#1355).

## Compatibility with 0.1.0-alpha.5

- **Versions.** Admission protocol 7, frame version 1 and C ABI 0.1.9, as
  in 0.1.0-alpha.5, with every other value of the versions tuple. A client
  of one release and a driver of the other admit each other, a `karyos:udp`
  publication on one release's `karyosd` and a subscription on the other's
  interoperate, and a C client compiled against one release's header runs
  on the other's library, each in both directions (Evidence, the wire
  compatibility matrix).
- **The matrix.** `crates/karyos-tools/compat/matrix.toml` carries both
  releases as its `main` column: it refuses two columns with one tuple, so
  0.1.0-alpha.5 has no column of its own to be compared under, and the
  two-build gate ran with `main` as the old column. A pair of one column
  interoperates on every surface.
- **Files.** No file format changes. A directory of an Archive or of the
  agent's operations journal that 0.1.0-alpha.5 wrote is opened by this
  release, whose first start chains the catalog records that directory
  left unchained ("What changes for an operator"). Recordings, group
  journals, Cluster logs and configuration files are not tested across
  the two releases.
- **Scripts.** Three results an operator's script may read differently:
  `karyosd` exits with status 2 at a missed startup deadline instead of
  serving on; a probe during the start is answered `starting` instead of
  getting no answer; `karyos-catalog verify` exits 1 instead of 2 for a
  leading segment that is gone.
- **Source.** The published crates gain the items named above. No check of
  source compatibility was run between the two releases.

## Dependencies

Nothing moves: since `v0.1.0-alpha.5` no manifest and no lockfile changed
but for the workspace version, and the published graph is the one the
2026-12-04 row of `RELEASING.md` reviews ("Admission review of the
published graph", the 2026-12-06 row). `cargo deny check` is an Evidence
row.

## libkaryos and karyosd

Attached to the GitHub release of `v0.1.0-alpha.6`, built by
`scripts/release-libkaryos.sh` at the tag for aarch64 and x86_64 Linux and
aarch64 macOS, as in 0.1.0-alpha.5:

- `libkaryos-<abi>-0.1.0-alpha.6-<triple>.tar.gz`: the header, static and
  shared libraries, pkg-config files and the ABI manifest
  (`contents=library`, `excludes=karyosd`).
- `karyosd-0.1.0-alpha.6-<triple>.tar.gz`: the driver daemon alone
  (`contents=karyosd`, `excludes=libkaryos`).
- `SHA256SUMS` per host.

**Signed, from this release with a signing subkey.** Each archive and each
`SHA256SUMS` has a detached, armored OpenPGP signature beside it,
`<file>.asc`, made by `scripts/sign-release.sh` (karyos-deploy ADR-0022).
The signatures of 0.1.0-alpha.5 were made by the release key itself. Those
of this release are made by a dedicated signing subkey of that key:

| Key | Full fingerprint | |
| --- | --- | --- |
| The release key, the trust root | `706B03A2175635DF09E065C15782A6A9361489B6` | The primary key, unchanged since 0.1.0-alpha.5 |
| Its signing subkey | `6D5A2D0BD10CC1937935A016980D76322FF3691A` | ed25519, created 2026-12-06, expires 2028-12-05 |

A verifier needs the release key's current public export. An export taken
before 2026-12-06, such as the `karyos-release-key.asc` attached to the
0.1.0-alpha.5 release, does not hold the subkey, and
`scripts/verify-release.sh` refuses this release's signatures with it
(`the signature does not verify`). In the current export one user id of
the release key is revoked; the key itself is not.

Verify a release directory offline as for 0.1.0-alpha.5, with
`KARYOS_RELEASE_PUBKEY` the current export and
`KARYOS_RELEASE_FINGERPRINT` the release key's fingerprint, the same pin
as before: the script accepts a signature made by the pinned key or by a
signing subkey of it. The subkey's fingerprint is accepted as the pin too.
Both MANIFESTs still say `signed=no`: a signature is a file beside the
archive, never inside it.

## Known limits

**The trace recording's time evidence is written at its first seal
(karyos#1390).** `karyosd` keeps its trace recording
(`--archive-trace-clock`) with one sync per segment and segments of
128 MiB, and the Archive reads a recording for time evidence only in the
ranges it has sealed. A trace record takes 288 bytes, so the first seal of
a running `karyosd` comes after about 466,000 trace records, whatever
`--archive-seal-interval` says. Until then the recording has no time
evidence entry, no count of its records past the declared granularity, and
the warning of karyos#1377 is not logged. In practice all three are
written when the recording stops: at an orderly stop of `karyosd`, or at a
`StopRecording` sent over the Archive's control streams. After a kill they
are lost: the next start does not seal that recording (the next limit), so
its records never get time evidence and the warning is never logged.

**A recording whose run ended without an orderly stop is never sealed
(karyos#1391).** When `karyosd` is killed or its host fails, the next
start stops each recording that run left open as recovered and seals
nothing of it, and no later start does. The bytes after the recording's
last seal stay outside the integrity journal, and `karyos-catalog verify`
reports them as `unsealed` and `unverifiable`. A recording with one sync
per segment has no seal before its first segment closes, so there the
whole recording is unsealed. The owner decided on 2026-12-06 that a start
will seal the bytes it recovers, under a new ADR that says what such a
seal attests; that is not in this release.

**A product's Gateway against `karyosd` records a payload inline, up to
65,535 bytes (karyos#1368).** A product that runs against `karyosd`
records its group through its own Gateway, which holds each payload in the
event itself, up to `MAX_INLINE` (65,535 bytes), and never by reference to
a recording the daemon keeps. A larger payload is recorded as unavailable,
its length kept, under best effort capture, and strict capture ends the
journal at it. The condition is the product's group settings: an event
budget (`max_event` of the Gateway and of `CaptureConfig`) of at least
65,715 bytes (65,651 for a message with no trace extension) and a capture
ring of at least 1 MiB. With a smaller budget a message that does not fit
is given to the service and recorded as a gap under best effort; a smaller
ring is refused when the group starts. The documentation of `Gateway::new`
gave a sizing 8 bytes short for a message with a trace extension (147
where it now says 155): a budget computed from it needs those 8 bytes.

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged from 0.1.0-alpha.5: on an authenticated multicast channel an
image's sender is the `publisher_id` its `group` key names, and before
sender A's first verified SETUP reaches a receiver, another authorised
sender B of the same channel may occupy A's address and session at that
receiver. B's data is always attributed to B, never to A, and A is held
off that session only until B's image retires.

## Changes

See the `0.1.0-alpha.6` section of `CHANGELOG.md`.
