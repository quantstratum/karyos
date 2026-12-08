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

The Linux archives are built with `LC_ALL=C` in the command's environment:
on a host with uutils coreutils and a UTF-8 locale
`scripts/package-libkaryos.sh` otherwise stops at its symbol comparison
(`comm: file 2 is not in sorted order`, exit 2; karyos#1382).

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

**The `io_uring` send parking capability is misreported on a host with a
very large default send buffer (karyos#1395).** When `karyos-io` opens a
ring it probes whether the kernel parks a send on a full socket
(`uring_send_parks`): it fills an `AF_UNIX` datagram pair with at most
65,536 datagrams of 64 bytes and then submits one send. A datagram pair's
sender is bounded by its send buffer, which starts at the host's
`net.core.wmem_default`. With the usual 212,992 bytes 278 datagrams fill
it; on a host set to 134,217,728 bytes the probe's datagrams do not, the
probe never reaches its `io_uring` part, and the ring reports the
capability as a fallback, `Fallback(ProbeFailed { errno: 0 })`, on a
kernel that parks sends. `io_uring` itself works on such a host. The fix,
a probe that sets its own send buffer, is karyos#1393 and is not in this
release.

**Offload fails where segment files are immutable (karyos#1407).** On
Linux, an Archive with a copy location (`--archive-copy-location`) marks
the segment files of every recording that closes sealed as immutable,
where its process holds `CAP_LINUX_IMMUTABLE` and the file system has the
immutable flag (ext4, xfs, btrfs). There the offline offload of such a
recording does not work: it fails with
`Operation not permitted (os error 1)` and uploads nothing; by reading, it
chains nothing. That was run at main `b23f4269`, in the test container
with the capability granted, through `Offline::offload`, the call
`karyos-tiering offload` makes, with a stub object store; the tool's
binary was not run, and nothing was run on this release's tree, which
differs from that main in no `.rs` file. A second case was made by hand:
an offload record on a recording whose segment files are immutable ends
every start of the Archive. The start fails with the same error, run
through `ArchiveHandle::spawn` with the record chained directly by the
test; by reading the code, not by a run of the binary, `karyosd` then
exits with status 2. By reading, no path of the product produces that
state: the flag is set when the recording closes sealed, the only offload
is the offline tool, which fails as above, and a restore writes files
without the flag, so it takes an intervention by hand on the flag. Both
cases have one root, by reading: `SegmentStore::recover` opens segment
files for writing, in the tool and in the reconcile of offloads at a
start. What decides is the flag on the files, not the capability of the
process that runs. A process without the capability, as in a default
Docker container, is refused an open for writing of an immutable file and
cannot clear the flag (run on a file in such a container, not through the
Archive). So a data directory whose segments were marked by an earlier
process is affected there too, and its files cannot be released there.
That holds for immutable files below a recording's offload floor as well:
by reading, the reconcile releases those first, before it opens the
others, and fails where the process cannot clear the flag. Not affected: a
data directory none of whose segment files is immutable, below or above a
floor, which is the case where no process of that data directory ever held
the capability or the file system has no such flag; and macOS. No release
gate runs with that capability, which is why none saw it, and no
documented deployment grants it. By reading, with nothing run on those
tags, the same reconcile is in 0.1.0-alpha.4 and 0.1.0-alpha.5, so that
part of the limit is not new in this release; the tool was not compared at
those tags. It is not fixed in this release.

**Three checks of the release scripts cannot be relied on
(karyos#1408).** `scripts/check-test-hooks-absent.sh`, which
`make pre-push` runs, looks for an exported `karyos_test_` symbol in the
release libraries, and `scripts/release-libkaryos.sh`, which builds the
release archives, checks that neither archive holds the other. Each does
it with a pipe into `grep -q` under `pipefail`: when `grep` leaves at its
first match while the producer still writes, the producer dies of the
closed pipe, the pipeline's status is 141, and a match reads as no match.
On Linux, on the real library and archive with a stand-in pattern that is
present, that happened in 300 of 300 runs; macOS was not measured, and no
artifact with the defect itself was built. A third check has the same
shape and fails open in the same way: the one of
`scripts/package-libkaryos.sh`, which `make libkaryos` runs, that the
shared library carries no run path (`readelf` on Linux, `otool` on macOS).
On Linux it missed in 0 of 300 runs, its producer writing all at once; on
macOS it was not measured. So the pass of those checks in the rows of
"Evidence" shows nothing by itself. The other check of
`check-test-hooks-absent.sh`, which reads the hook's panic text from the
library file, is not a pipe and is not affected. The scripts are unchanged
in this release. In their place the absence was checked directly, with
commands that read their input to the end: the row "The test hook, archive
and run path checks, made directly" of "Evidence". The archives of the
release get the same direct checks before they are signed.

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged from 0.1.0-alpha.5: on an authenticated multicast channel an
image's sender is the `publisher_id` its `group` key names, and before
sender A's first verified SETUP reaches a receiver, another authorised
sender B of the same channel may occupy A's address and session at that
receiver. B's data is always attributed to B, never to A, and A is held
off that session only until B's image retires.

## Changes

See the `0.1.0-alpha.6` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about
latency on physical hosts.

The release-gate rows were run on tree `ab535d7d`
(`ab535d7dec598f0dbe0b730c19dee6a0f5e5ee52`, the tree of `0d28ae9f`, the
head of karyos#1400 before the commit that adds this section): main
`b23f4269` merged into the release branch, with the version, changelog and
records of this release and the signing subkey cases of the signing
selftest. The release head differs from that tree only in documentation,
in two files: this file (the paragraph on `LC_ALL=C` in "libkaryos and
karyosd", the limits of karyos#1395, karyos#1407 and karyos#1408 in
"Known limits", and this section)
and `RELEASING.md` (the result of `cargo deny check` in the 2026-12-06
row of the admission review, and in its part on 0.1.0-alpha.6 the record
of the earlier gated tree and of the additional rows, and the paragraph on
`LC_ALL=C` for the Linux artifacts). No crate compiles or packages either,
and no gate reads them: `make fmt-check`, `make lint-sync`,
`make deps-check` and `CHANGELOG_RELEASE=1 make changelog-check` pass on
the release head, `make lint-sync` with ShellCheck 0.11.0. Every row of
the table is for that tree; none is historical. Each job ran under its
host's gate lock with its timeout inside the lock, at the pinned
toolchain: Rust 1.99.0 on the hosts, with
`RUSTUP_AUTO_INSTALL=0`, and in the `rust:1.99` image, which installs
1.99.0 from `rust-toolchain.toml`. The jobs of a host ran one after
another in one clone of that tree, made fresh for them with no target
directory. On studiom4 the local gate built in it first, and the later
rows of that host reuse its target directory. In Docker each job started
from a fresh target volume, except the binding conformance suite, which
ran in the volume the netem tests had started fresh and left; the dry run
had a target directory of its own, empty at its start. The gate of
studiom4 has two slots, and the second was in use by other jobs for nearly
the whole time of that host's rows, the steps of the earlier gated tree
and the local gates of karyos#1402, karyos#1403 and karyos#1405 among
them.

The Linux tests row does not exercise `io_uring`: its container runs
under Docker's default seccomp profile, which denies the `io_uring`
system calls, and the kernel tests of `karyos-io`'s `uring` module return
early on the denial, so their `ok` in that log is a skip. The row "The
`io_uring` kernel tests" runs them under `ci/seccomp/io-uring.json` with
`KARYOS_URING_REQUIRED=1`, which fails a test where `io_uring` is denied
instead of skipping it. That row and the two after it are additional to
the gates of `RELEASING.md`, which lists no gate that runs those tests.
The last row was run after the others, on artifacts built again from the
gated tree, when karyos#1408 showed that checks of the release scripts can
read a match as no match.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64 | tree `ab535d7d` | Exit 0: 331 test suites, 7457 passed, 0 failed, 48 ignored; no warning; `abi manifest: 0.1.9, 22 structs, 172 constants, 84 declarations: matches; the same as released ABI 0.1.9`; `sign-release-selftest: ok`, with the signing subkey cases, on GnuPG 2.5.24; `check-facade-surface: 92 top-level names checked, all they name is nameable (4 only through karyos::embedded, each listed; 1 exported by its name only, its API not read)`; 2564 s, taken at a load average of 5.85 |
| The Loom models marked `#[ignore]` | `make loom-full`: `RUSTFLAGS="--cfg loom" cargo test -p karyos-sys --release --locked --test 'loom_*' -- --include-ignored` | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0: 212 passed, 0 failed, 0 ignored over the 40 `loom_*` binaries; 1759 s |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`), in 10 shards of `--exact` names: the 1021 names of `-- --list`, sorted bytewise (`LC_ALL=C sort`), name `i` from 0 to shard `i mod 10 + 1`. The shards ran 5 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0 on every shard: 1019 passed, 0 failed, 2 ignored. Shard 1: 102 passed, 1 ignored, 1606 s; shards 2 to 9: 102 passed each, in 501 s, 552 s, 424 s, 474 s, 697 s, 792 s, 677 s and 1384 s; shard 10: 101 passed, 1 ignored, 941 s. The names the shards ran are exactly the 1021 of the list, none missing and none twice. 2314 s under the lock: 11 s for the list step, 2303 s for the shards |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, same Miri and rustc, in shards per `crates/karyos-ffi/MIRI.md`: 6 library shards of `--exact` names (the 199 names of `-- --list`, sorted bytewise, name `i` from 0 to shard `i mod 6 + 1`), one shard for the integration tests (`--test abi --test cluster_alloc --test conformance --test connect --test driver --test outcomes`) and one for the doc tests (`--doc`). The 8 shards ran 4 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0 on every shard: 155 passed, 0 failed, 71 ignored. Library, 139 passed and 60 ignored: shard 1, 25 passed, 9 ignored, 309 s; shard 2, 25 and 8, 633 s; shard 3, 21 and 12, 151 s; shard 4, 23 and 10, 795 s; shard 5, 22 and 11, 361 s; shard 6, 23 and 10, 258 s. The names the library shards ran are exactly the 199 of the list, none missing and none twice. Integration, 16 passed and 11 ignored in 271 s: `abi` 5 passed; `cluster_alloc` 1; `conformance` 4 passed, 8 ignored; `driver` 6 passed, 3 ignored; `connect` and `outcomes` run nothing on macOS. Doc tests: none. The ignored tests are the ones the crate marks `ignore` under Miri (`MIRI.md`). 902 s under the lock: 10 s for the list step, 892 s for the shards |
| The simulator sweep | `make sim`: `KARYOS_SIM_SEED= KARYOS_SIM_SEEDS=2000 cargo test -p karyos-sim --release --locked --test scenarios --test uring_model --test xdp_model` (seeds 1 to 2000) | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 binaries; 29 s |
| The Linux tests | `scripts/linux-test.sh --clean --workspace --all-features --locked --no-fail-fast` | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0: 277 test suites, 7751 passed, 0 failed, 62 ignored; 2541 s |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, clippy 0.1.99 (`b940084d7e`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0, no warnings; 48 s |
| The netem tests | `scripts/netem-test.sh` (Docker with `NET_ADMIN`; profile `limit 100000 loss 2% reorder 10% 50% delay 1ms duplicate 1%`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0: 13 passed, 0 failed, 0 ignored; 93 s |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0 each: libkaryos 0.1.9, soname `@rpath/libkaryos.0.1.dylib`, protocol 7, 79 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles with `KARYOS_E_CLOSED`; 33 s, 2 s and 2 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'` |
| The binding conformance suite | `scripts/linux-test.sh --clean -p karyos-ffi --all-features --locked --test conformance` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0: 16 passed, 0 failed, 0 ignored; 107 s, taken at a load average of 3.47 |
| The wire compatibility matrix | `KARYOS_COMPAT_TARGET=karyos-compat-target-fin-a6-rel scripts/compat-test.sh <worktree of v0.1.0-alpha.5> main` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` against `v0.1.0-alpha.5` (`b2389c22`) | Exit 0, 0 failures, every pair expected to `interoperate` as two builds of the `main` column. Admission: each release's client attaches to the other's driver, in both directions; the negative check with no driver is not an attach (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions, and in both same-build controls. C ABI: a 0.1.9 header's client runs on the 0.1.9 library in both directions. 286 s |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0: 2 passed, 0 failed (`cnc::journal_tests`); 7 s |
| Advisories, bans, licences and sources | `cargo deny check` and `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check`, cargo-deny 0.20.2, advisory database `7720381` of 2026-12-05 | studiom4, macOS 27.2.1 arm64 | tree `ab535d7d` | Exit 0 each: `advisories ok, bans ok, licenses ok, sources ok` for `Cargo.lock` and for `eval/raft-candidates/Cargo.lock`; no error, and only `warning[duplicate]` diagnostics (3 and 18); 1 s each |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`, cargo 1.99.0 | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | tree `ab535d7d` | Exit 0: 11 crates packaged and verified against one another's packaged sources, each upload aborted by the dry run; 50 s |
| Packaged requirements of the codec pair | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.6.crate <crate>-0.1.0-alpha.6/Cargo.toml` for each of the 11 | swarmer03 | tree `ab535d7d` | `karyos-archive` requires `karyos-codec` and `karyos-codec-derive` as `=0.1.0-alpha.6`; `karyos-cluster` requires `karyos-codec` as `=0.1.0-alpha.6`; no other packaged manifest names either (ADR-0108) |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners`, anonymous, read only | crates.io, 2026-12-06 13:51Z | n/a | The eleven crates are each owned only by `joaquinbejar` and each at 0.1.0-alpha.5, with no version yanked and no 0.1.0-alpha.6 |
| The release key's public export | `gpg --show-keys` on the export of 2026-12-06 in a throwaway keyring, GnuPG 2.5.24; nothing imported, no secret key touched | studiom4 | n/a | sha256 `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`: the release key `706B03A2175635DF09E065C15782A6A9361489B6` (RSA 4096) with the signing subkey `6D5A2D0BD10CC1937935A016980D76322FF3691A` (ed25519, created 2026-12-06, expires 2028-12-05); two user ids, one revoked; no secret key packet. The reviewer of karyos#1400 read the same file in a keyring of its own with the same result, and found no signing subkey in the `karyos-release-key.asc` attached to the 0.1.0-alpha.5 release |
| The `io_uring` kernel tests (additional) | `env KARYOS_URING_REQUIRED=1 KARYOS_LINUX_SECCOMP=ci/seccomp/io-uring.json scripts/linux-test.sh --clean -p karyos-io --features uring --locked uring`, the command of the hosted job "io_uring (narrow seccomp profile)" with `--clean` | swarmer03, Docker `rust:1.99` under `ci/seccomp/io-uring.json`, kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0: 47 passed, 0 failed, 0 ignored, the 10 `kernel` tests of `uring::rx` and `uring::tx` among them, `a_send_on_a_full_buffer_parks_and_is_cancelled` included (that host's `net.core.wmem_default` is 212,992; karyos#1395); 24 s |
| The release artifact check (additional) | `make libkaryos-release-check`: `scripts/release-libkaryos.sh` into `target/release-artifacts`, then `scripts/conformance-package.sh` on the library archive; it signs and publishes nothing. On Linux with `LC_ALL=C` in the command's environment (karyos#1382) | studiom4, macOS 27.2.1 arm64; swarmer03, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Exit 0 on each: the library archive, the daemon archive and `SHA256SUMS` for `aarch64-apple-darwin` and for `x86_64-unknown-linux-gnu`; the conformance suite against the packaged library, ABI 0.1.9: 12 passed, 0 failed on macOS and 16 passed, 0 failed on Linux; 26 s and 225 s. That image's `comm` is GNU's, where the failure of karyos#1382 (uutils coreutils with a UTF-8 locale) does not arise, so this row does not show that `LC_ALL=C` avoids it. These archives are not the release's, which are built at the tag |
| The test hook, archive and run path checks, made directly (additional; karyos#1408) | For each library, `nm -g <library>` captured whole, then `grep -c karyos_test_`, with what `nm` writes on standard error kept and counted; for each archive, `tar -tzf <archive>` captured whole, then `grep -c` of the other artifact's name (`karyosd` for the library archive, `libkaryos` for the daemon archive); for each shared library, `otool -l <library>` on macOS or `readelf -d <library>` on Linux captured whole, then `grep -c` of `cmd LC_RPATH`, or of `(RPATH)` and `(RUNPATH)`; beside each, the count of something that is present (`karyos_` symbols, the archive's own name, the load commands, the `SONAME` and `NEEDED` entries), as a control that the input was read. Run on the archives of a second `make libkaryos-release-check` on the gated tree (exit 0; 22 s and 218 s; on Linux with `LC_ALL=C`), which are the archives of the row above by their sha256, and on the libraries unpacked from the library archive | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35), kernel 7.0.0-44-generic x86_64 | tree `ab535d7d` | Every count that must be 0 is 0. macOS: the library archive (sha256 `18b9b81ed361f5023178d6ef91163e35972397242e736629ebc71fd39c6b23c2`) has 94 entries, none with `karyosd`; the daemon archive (sha256 `19afdfedb65eb9bdd243684377932a3aa75a225ff3ac30d3f233452b38bedaa5`) has 5, none with `libkaryos`; `libkaryos.a` has 25,710 symbol lines over its 550 members, 17,533 with `karyos_`, none with `karyos_test_`; `libkaryos.0.1.dylib` has 167, 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. Linux: the library archive (sha256 `3460268404cdeadf7b9c56412734a73d9060810edc101914462015b6df70c483`) has 95 entries, none with `karyosd`; the daemon archive (sha256 `9f740243728c9d8d49644021b11e713c5edff3ff0c99cddbad1e12410bd5b88c`) has 5, none with `libkaryos`; `libkaryos.a` has 30,804 symbol lines, 19,961 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`. The hook's panic text is in none of the four libraries, by a count over each file's bytes. The macOS static library is read with the `llvm-nm` of LLVM 23, because the system `nm` (Apple's, LLVM 21) does not read the whole of it: it exits 1 with 38 lines on standard error, 7 for members with no symbols and 31 for members it cannot read at all (`Unknown attribute kind` 24 times, `Not an int attribute` 7 times, on objects the Rust toolchain's LLVM 23 produced), and lists 23,252 lines. Those 31 are the Rust distribution's own crates (`compiler_builtins` 22, and one each of `std`, `core`, `alloc`, `addr2line`, `gimli`, `memchr`, `miniz_oxide`, `object` and `rustc_demangle`), none of the 128 members built from this repository; with the system `nm` too the count of `karyos_test_` is 0, over the members it reads. The `llvm-nm` of LLVM 23 exits 0 on that library with only the 7 `no symbols` lines on standard error. On the three other libraries `nm -g` exits 0 with nothing on standard error. The direct checks keep and count what `nm` writes on standard error. These are the archives of the release artifact check on the gated tree, not the release's, which get the same direct checks before they are signed |

### The earlier gated tree

The gates first started at 14:16Z on tree `ccec5a59`
(`ccec5a591fe24a24953b08045bf8b238d68ff19b`, the tree of `6048d229`): main
`df12dc42` with this release's changes. At 14:30Z karyos#1387 merged into
main, as `b23f4269`. The tag goes on main, so that tree was no longer the
release's: the branch merged main, and every gate was run from the start
on the tree above. No running gate was stopped. What had started on
`ccec5a59` ran to its end and passed: on studiom4 `cargo deny check` for
both lockfiles, the local gate (exit 0, 2883 s), the Loom models, the
simulator sweep, the C library package, the error code check and
`make libkaryos-release-check`, the last of them ending at 15:47Z, beside
the local gate of the table; on flumix the Linux tests (exit 0: 277 test
suites, 7748 passed, 0 failed, 62 ignored; 2662 s), which ended as those
of the table started. Miri and the gates of swarmer03 had not started
there and were withdrawn. Those runs are history, not evidence: the table
above replaces them.

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). The tag `v0.1.0-alpha.6`
(tag object `7fd726f1e93486a80ec02b2a1a737687573b1088`, made
2026-12-07T10:51:12Z) is on `dd9122125c99b0858102cf50b12477d945976f77`,
the merge of karyos#1400. Its tree, `9378965c`, is the tree of the
reviewed head, `6b687391`, which differs from the gated tree `ab535d7d`
in the two documentation files named above.

| Date | Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-12-07 | The release artifacts and their conformance, aarch64 macOS | `make libkaryos-release-check RELEASE_ARTIFACTS_DIR=<directory outside the clone>`: `scripts/release-libkaryos.sh`, then `scripts/conformance-package.sh <libkaryos tarball>`; under the host gate with its timeout inside | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64, rustc 1.99.0 | `v0.1.0-alpha.6` (`dd912212`), clean clone, clean after | Exit 0, 75 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.6-aarch64-apple-darwin.tar.gz (sha256 97e812966d19fdd9cb28a54f14ea31f100224c02e2adf84ac94e9a32a476557b), ABI 0.1.9, core dd9122125c99b0858102cf50b12477d945976f77: test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s (exit 0)`. The daemon archive, `karyosd-0.1.0-alpha.6-aarch64-apple-darwin.tar.gz`: sha256 `6f764789ef7b1d7bad2ec685b83ce16799229a4c1c5d19795d1ea33dc6162a55` |
| 2026-12-07 | The release artifacts and their conformance, aarch64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` in the command's environment (karyos#1382) and a fresh target volume, under the host gate with its timeout inside | studiom4, Docker `rust:1.99` (GNU coreutils 9.7), kernel 6.8.0-117-generic aarch64, rustc 1.99.0 | `v0.1.0-alpha.6` (`dd912212`), clean clone, clean after | Exit 0, 152 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.6-aarch64-unknown-linux-gnu.tar.gz (sha256 e34cb357d9e48a5ef171dd3201158cb6adf4f053403feaa9a06427f3cef75199), ABI 0.1.9, core dd9122125c99b0858102cf50b12477d945976f77: test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 39.00s (exit 0)`. The daemon archive: sha256 `b90993b3fba5f8e5751f6c0b035de185f8360067c547e3385aede3e241c79335` |
| 2026-12-07 | The release artifacts and their conformance, x86_64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` and a fresh target volume, under the host lock with its timeout inside | flumix, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64, rustc 1.99.0 | `v0.1.0-alpha.6` (`dd912212`), clean clone, clean after | Exit 0, 253 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.6-x86_64-unknown-linux-gnu.tar.gz (sha256 779de21a71611296a6065e324e261d9c3c44969ba18cbf43e0be8a71b015e683), ABI 0.1.9, core dd9122125c99b0858102cf50b12477d945976f77: test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 65.07s (exit 0)`. The daemon archive: sha256 `6c2aa0463fdbdb0d805873b10f761c2fdc2c6e81948fab3e6707cab0ce3d15bb` |
| 2026-12-07 | The test hook, archive and run path checks, made directly, on the release artifacts (karyos#1408) | The commands of the row "The test hook, archive and run path checks, made directly" above, on the two archives of each triple, on the libraries unpacked from each library archive, and on the libraries of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); studiom4 and flumix, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35) | `v0.1.0-alpha.6` (`dd912212`) | Every count that must be 0 is 0. aarch64 macOS: the library archive has 94 entries, none with `karyosd`; the daemon archive has 5, none with `libkaryos`; `libkaryos.a` has 25,710 symbol lines, 17,533 with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 167, 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. aarch64 Linux: 95 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 31,411 lines, 19,860 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, two `NEEDED` and no `RPATH` or `RUNPATH`. x86_64 Linux: 95 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 30,804 lines, 19,961 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`. On Linux `nm -g` writes nothing on standard error. The hook's panic text is in none of the six libraries. Each `MANIFEST` says `core_version=0.1.0-alpha.6`, `core_commit=dd9122125c99b0858102cf50b12477d945976f77` and `signed=no`; the library's says `abi_version=0.1.9`, `core_dirty=0`, `contents=library` and `excludes=karyosd`, the daemon's `contents=karyosd` and `excludes=libkaryos` |
| 2026-12-07 | Signing of the artifacts | `scripts/sign-release.sh <directory>` for the directory of each of the three triples, with `KARYOS_RELEASE_KEY=6D5A2D0BD10CC1937935A016980D76322FF3691A` (the signing subkey), `KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6` (the release key) and `KARYOS_RELEASE_PUBKEY` the release key's public export of 2026-12-06 (sha256 `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`); the script signs, then runs `scripts/verify-release.sh` on the directory | the owner's Studio M5 host | the two scripts of `v0.1.0-alpha.6` (`dd912212`) | Exit 0 for each directory, at 11:20Z: three `signed:` and three `verified:` lines each, nine detached signatures in all; GnuPG reports each signature valid by the subkey under the primary key above. Each directory was copied from studiom4 with its `SHA256SUMS` checked again: the archives are those of the conformance rows above, no SHA-256 changed. With the public export attached to the 0.1.0-alpha.5 release in its place, `scripts/verify-release.sh` exits 1, `the signature does not verify`, as "libkaryos and karyosd" says. Run on the owner's word and reported by the team lead |
| 2026-12-07 | The crates.io publication | `cargo +1.99.0 publish --locked -p <crate>` for each of the eleven crates, in the order of "Published crates"; after each, `cargo +1.99.0 info <crate>@0.1.0-alpha.6` from a directory outside the workspace, before the next | studiom4, macOS 27.2.1 arm64, cargo of the pinned toolchain 1.99.0 | `v0.1.0-alpha.6` (`dd912212`), clean clone | Exit 0, 11:38:46Z to 11:39:57Z: each crate was packaged, verified by cargo, uploaded and then shown by the index at 0.1.0-alpha.6. crates.io gives these upload times: `karyos-sys` 11:38:51Z, `karyos-protocol` 11:39:00Z, `karyos-trace` 11:39:06Z, `karyos-codec` 11:39:10Z, `karyos-codec-derive` 11:39:15Z, `karyos-client` 11:39:19Z, `karyos-io` 11:39:25Z, `karyos-archive` 11:39:34Z, `karyos-cluster` 11:39:43Z, `karyos-cluster-sim` 11:39:50Z, `karyos` 11:39:54Z, and 0.1.0-alpha.6 as the newest version of each, none yanked (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 11:40:51Z). The job waited from 11:16Z for a slot of the host gate, behind two local gates; at 11:38Z the team lead withdrew it and ran it as a third build beside them, outside the gate's two slots, at load 4.7. Run and reported by the team lead |
| 2026-12-07 | The scratch project build | `cargo +1.99.0 new --vcs none --bin karyos-scratch` outside the workspace, `karyos = "=0.1.0-alpha.6"` in its `Cargo.toml`, `cargo +1.99.0 build` | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | crates.io, 0.1.0-alpha.6 | Exit 0, 8 s, at 11:40:06Z: `karyos` resolved to 0.1.0-alpha.6; 81 packages locked, none by path or git |
| 2026-12-07 | The GitHub pre-release of `v0.1.0-alpha.6` | n/a | GitHub | tag `v0.1.0-alpha.6` (`dd912212`) | 21 assets, uploaded at 11:21Z; the pre-release was published at 11:40:29Z, once the crates were in the index. The assets have the names of the 0.1.0-alpha.5 release with the version changed: the six archives and their six `.asc`; `SHA256SUMS-<triple>` and `SHA256SUMS-<triple>.asc` for the three triples; `karyos-0.1.9.h` (sha256 `db9cdf1804f6b57039d101514fb7981847f5f9387f54bd930a4af1b9c38bd539`) and `abi-manifest-0.1.9.txt` (sha256 `a5404d6ee99410d05590f22f36f6138f501958a682b4fb08b4156150a2b0c763`), each byte for byte the asset of 0.1.0-alpha.5; `karyos-release-key.asc`, the export of 2026-12-06 named in the signing row. Before publishing, the team lead downloaded the 21, gave each `SHA256SUMS-<triple>` its name back and ran `scripts/verify-release.sh` with the downloaded export: exit 0 for the three triples |
| 2026-12-07 | Verification of the published assets | The 21 assets, downloaded from the published release (`gh release download v0.1.0-alpha.6`); each triple's files in an empty directory, with `SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and `SHA256SUMS.asc`; then `KARYOS_RELEASE_PUBKEY=karyos-release-key.asc KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 scripts/verify-release.sh <directory>` | studiom4, macOS 27.2.1 arm64, GnuPG 2.5.24 | the script of `v0.1.0-alpha.6` (`dd912212`), clean clone | Exit 0 for each of the three directories, at 11:41Z: 9 of 9 `verified:` lines; every downloaded archive and `SHA256SUMS` is byte for byte the one of the build. With a fingerprint that differs in its last digit the script exits 1: `verify-release: KARYOS_RELEASE_PUBKEY does not hold the pinned key` |

2026-12-07: an erratum to the first line of this file, which says
"Released 2026-12-06". The release branch merged on 2026-12-06 at 19:05Z,
but the tag `v0.1.0-alpha.6` was made on 2026-12-07 at 10:51:12Z, and the
artifacts were built and signed, the crates published and the GitHub
pre-release published on 2026-12-07 (the rows above). Read the release
date as 2026-12-07. The published sentence is left as it is
(`RELEASING.md`, "After the tag").

2026-12-07: an erratum to the row "The test hook, archive and run path
checks, made directly". It says the macOS `libkaryos.a` has "25,710
symbol lines over its 550 members". 550 is the number of lines `ar -t`
prints for that library, and one of them is `__.SYMDEF`, the archive's
own symbol table: the library has 549 object files. Measured again on the
same library (sha256
`4324d60a374bb9de19b63265acde767f597551a2c20b060552217490d23ebf7a`): 550
lines of `ar -t`, 549 that end in `.o`; the `llvm-nm` of LLVM 23 names 549
members, the system `nm` 518, which is 549 less the 31 it cannot read. The
128 members built from this repository are object files, all of them. The
`libkaryos.a` of the released aarch64 macOS archive (sha256
`4e352207087e2d700d2b39539004330605b069a9b485901e8fba8175cb55e57e`, built
at the tag) gives the same: 550 lines of `ar -t`, 549 that end in `.o`,
and `__.SYMDEF`. The row gives no member count for the Linux
`libkaryos.a`; measured the same way (sha256
`a3faee8d15ca131b9747009ac1a600195376845c896ad6e219c0f692145c555f`, the
same bytes as the `libkaryos.a` of the released x86_64 archive), `ar -t`
prints 508 lines, every one an object file, and GNU `nm` names 508
members. The published row is left as it is; read "550 members" as 549
object files. This erratum changes no other figure of the row.
