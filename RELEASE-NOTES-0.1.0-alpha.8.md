<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.8

Released 2026-12-08. This is the sixth crates.io publication. It
publishes twelve crates: the eleven of 0.1.0-alpha.7 and, for the first
time, `karyos-driver` (owner decisions of 2026-12-08, ADR-0135).

It changes no wire format, no file format and no C ABI. Its versions
tuple (`--versions`) is that of 0.1.0-alpha.7:
- no file of `crates/karyos-ffi/abi`, `crates/karyos-ffi/include` or
  `crates/karyos-protocol/src/version.rs` differs from `v0.1.0-alpha.7`
  (git diff);
- the local gate finds the ABI manifest "the same as released ABI 0.1.9";
- the two-build gate runs both releases as builds of the same matrix
  column (Evidence).

What changes:
- **The Archive's start is bounded.** The sealing at recovery has a time
  budget inside the start and never makes `karyosd` exit (ADR-0133). The
  settle of a recording a crash left open reads only what its sync policy
  can have left unsynced (ADR-0134). The startup deadline line names the
  step under way.
- **Socket paths.** A driver directory whose socket path is too long for a
  Unix socket address is refused by name.
- **Image changes.** The image changes of a network subscription keep
  their order, and wait for the queue's room before one is lost.
- **One Linux gate.** `scripts/linux-gate.sh` is the Linux gate. It gives
  the `io_uring`, AF_XDP, etf and immutable tests what they need and
  requires them, and a test that cannot run says so in the log.

## Published crates

In dependency order:
1. `karyos-sys`
2. `karyos-protocol`
3. `karyos-trace`
4. `karyos-codec`
5. `karyos-codec-derive`
6. `karyos-client`
7. `karyos-io`
8. `karyos-driver` (new)
9. `karyos-archive`
10. `karyos-cluster`
11. `karyos-cluster-sim`
12. `karyos`

Depend on them by the exact pre-release, for example
`karyos = "=0.1.0-alpha.8"`. A Cargo pre-release does not match a plain
`0.1` requirement. Every other crate keeps `publish = false`.
`karyos-codec` and `karyos-codec-derive` are still required at the exact
release (`=0.1.0-alpha.8`, ADR-0108).

**`karyos-driver`, first published in this release (karyos#1447,
ADR-0135).** It is published for its first consumer outside the
workspace: the Python binding, which runs a driver in its own process
from Rust. It is internal and unstable in alpha, with no compatibility
promise, and it is not supported surface. Its README and crate
documentation say so. Two things in it are not for use:
- the public items hidden from the documentation, which exist for this
  workspace's tests;
- everything behind its `test-hooks` feature.

Among the hidden items that ship without that feature,
`EmbeddedDriver::add_stream_with_external_schedule` adds a driver stream
with a schedule ring that nothing in the driver releases. That is what
`add_stream`, the facade, `karyosd` and the C ABI refuse by owner item
65. A registry consumer can call it, and only the crate's README says
not to. Misused, it back-pressures the caller's own stream for good. The
owner accepted the publication with it named. Nothing published depends
on `karyos-driver`, and the published graph gains no package from it
(Dependencies).

The owner decided on 2026-12-08
(https://github.com/quantstratum/karyos/issues/1447#issuecomment-7517850393):
1. `karyos-driver` is the twelfth published crate from this release.
2. On crates.io the crate is owned by the owner account alone, as the
   other eleven are. The account that uploaded its one earlier version
   (`Gusmtnz78`) adds `joaquinbejar`, the owner accepts, and then
   `Gusmtnz78` is removed. The upload of this release waits until the
   owners list is `joaquinbejar` alone (`RELEASING.md`, "Publishing to
   crates.io", step 3).
3. **The `karyos-driver` 0.1.0-alpha.4 on crates.io is not a release of
   this project.** Another account uploaded it on 2026-11-28, and it is
   yanked, by its uploader or by the owner account once it owns the
   crate. **This project's first version of `karyos-driver` is
   0.1.0-alpha.8.**

The other crates' crate documentation now says, for each published crate
outside the supported API:
- why it is published, naming the published crates that depend on it;
- that it is internal, unstable and not supported surface;
- the supported API, as the README lists it (karyos#1449).

## Supported API

The supported API is the same as in 0.1.0-alpha.7:
- the `karyos` facade;
- `karyos-client`;
- `karyos-archive`;
- the analysis surface of `karyos-trace`;
- the C ABI, under its own `0.y.z` rule.

`karyos-cluster-sim` is the public simulation surface of the Cluster.
`karyos::embedded` is not supported surface (owner decision D83), and
neither is `karyos-driver`.

New or changed since 0.1.0-alpha.7:

- **`karyos-archive`, the sealing budget (karyos#1420, ADR-0133).**
  - `AgentConfig::recovery_seal_budget` (`Option<Duration>`, default
    `None`) and `AgentConfig::with_recovery_seal_budget`.
  - `integrity::sealer::SealedAtRecovery` gains `left_recordings`,
    `left_bytes`, `over_at` and `over_at_seals`.
  - Both types are `#[non_exhaustive]`, so the additions break no
    caller.
- **`karyos-client`, image changes (karyos#1419, karyos#1431).**
  - **Order.** A network subscription's image changes keep their order
    whatever number of them waits.
  - **When one is lost.** A change is lost only when both the queue and
    the hold behind it are full. An application that takes none keeps
    the latest `6 * max_images` changes, where it kept `3 * max_images`.
    The first loss, counted by `image_changes_lost`, comes at change
    `6 * max_images + 1`.
  - **The C ABI too.** `karyos_subscription_next_image_change` and
    `karyos_subscription_image_changes_lost` follow the same rule.
  - **A new refusal.** `ContextBuilder::build` refuses a `max_images`
    whose five times overflows `usize`.
  - **A leak fixed.** An image whose attach completes while its
    subscription is being dropped is released, where it could be left
    unreleased.
- **The C ABI (karyos#1421).** The ABI and its manifest are unchanged:
  0.1.9, with `KARYOS_PROTOCOL_VERSION` 7, and the released manifest is
  still `crates/karyos-ffi/abi/released/0.1.9.txt`. One detail value
  changes. `karyos_client_connect` on a driver directory whose socket path
  is too long for a Unix socket address still returns `KARYOS_E_SYSTEM`,
  but its detail is now 36 (`ENAMETOOLONG`; 63 on macOS), where it was 2
  (`ENOENT`).

**One change breaks a caller of an internal crate (`karyos-io`,
karyos#1401).** `karyos_io::backend::Reason` gains the variant
`Inconclusive`. `Reason` is not `#[non_exhaustive]`, so an exhaustive
`match` on it no longer compiles until it names the variant.
`karyos_sys::SysError` gains `SocketPath { length, limit }`;
`SysError` is `#[non_exhaustive]`.

Every other published crate is internal and unstable in alpha, with no
compatibility promise. Supported or not, alpha APIs, wire formats,
shared-memory layouts and the C ABI will change.

## What changes for an operator

**The sealing at recovery is bounded and never ends a start
(karyos#1420, ADR-0133).** This lifts the limit of 0.1.0-alpha.7, "The
first start after the upgrade may need a longer startup deadline".

- `karyosd` gives the Archive half of `--startup-timeout` (15 s by
  default) to seal the tails of recordings stopped as recovered.
- When that budget is spent, the start seals nothing more, completes
  and serves. What it left stays unsealed and is reported `unsealed` by
  `karyos-catalog verify`. Each later start goes on from there, within
  its own budget.
- A start makes progress only if its budget leaves time to open a
  recording and seal one range of it, at most 16 MiB. A recording whose
  index files alone take longer to read than the budget is left again by
  every start at that `--startup-timeout`. `karyosd`'s warning says so
  and names it. A start with a larger `--startup-timeout` gets past it.
- **The warning.** `karyosd` writes
  `archive start sealed the tails of recordings` with two counts: the
  recordings left and their bytes, upper bounds. It now also writes the
  warning when the start only left something, and says what the next
  start does.
- **What the budget does not cover.** The settle of an open recording
  and the open of the integrity journal still count against the
  deadline.

**The start settles an open recording within what its sync policy can
have left unsynced (karyos#1422, ADR-0134).**

- **What the start reads whole.** For a recording a crash left open, the
  start reads whole, and checks against each write's checksum:
  - the last segment, under the per-segment policy;
  - the last five segments, under the interval policy;
  - every segment, under no sync.

  It checks the older segments from their index and their data file's
  length.
- **What it leaves.** A start no longer reads every byte of a large
  crashed recording, which could pass `--startup-timeout` on a slow
  device. A byte changed after its sync in an older segment is left to
  `karyos-catalog verify` and the seal checks.
- **A restore** still reads its segment whole.
- **The deadline line.** `karyosd`'s `startup deadline missed` line now
  ends with the step of the Archive's start that was under way, after
  `during`: for example, the settle of a named recording.

**A socket path too long is named (karyos#1421).**

- A driver directory whose admission socket path is longer than a Unix
  socket address holds is refused with
  `SysError::SocketPath { length, limit }`. A socket address holds 107
  bytes on Linux and 103 on macOS and the BSDs
  (`karyos_sys::ipc::SOCKET_PATH_MAX`).
- `karyosd` exits with status 2, as before, and now says why:
  `driver start failed: the socket path <path> is <length> bytes long and a Unix socket address holds 107; give --dir a shorter directory`.
- Before, the listener failed with `ENAMETOOLONG` from `sockaddr_un`,
  and a client reported "no such socket".

**Image changes of a network subscription (karyos#1419, karyos#1431).**
See "Supported API". An application that counted on the first loss at
change `3 * max_images + 1` now sees it at `6 * max_images + 1`.

**`io_uring` (karyos#1401).** The send parking probe reports a probe that
could not conclude as `Fallback(Inconclusive)`, where it reported
`Fallback(ProbeFailed { errno })`, three times with an errno of 0.
- The capability gauges give it reason code 9, and `karyosd`'s startup
  capability line prints it as `inconclusive`. A `karyosd` built before
  this change prints `reason_9`.
- When a send went out or the wait was missed, the probe runs once more
  on a pair and a ring of its own. It waits 240 ms at most in all, on the
  control path of an open.

**The Linux gate (karyos#1401).** `scripts/linux-gate.sh` (`make
linux-gate`) is the Linux tests row of `RELEASING.md` from this release
on. It runs the workspace's tests in Docker, then six steps:
- the `io_uring` tests under `ci/seccomp/io-uring.json`;
- the check that Docker's default profile denies `io_uring`;
- the AF_XDP tests with the capabilities they need;
- the check that without them the program's load is denied;
- the etf qdisc tests with `CAP_NET_ADMIN`;
- the Archive's immutable copy tests with `CAP_LINUX_IMMUTABLE`.

Each step is required, with a floor of tests that must pass. A test that
returns early where its environment lacks what it needs now writes
`KARYOS-SKIP <family>: <test>: <reason>` on standard error, which the
gate counts. The etf tests had no run that required them, on a host or
hosted, before this gate.

## Compatibility with 0.1.0-alpha.7

- **Versions.** Admission protocol 7, frame version 1 and C ABI 0.1.9,
  as in 0.1.0-alpha.7, with every other value of the versions tuple: no
  file that defines them changed (above). The two-build gate against
  0.1.0-alpha.7 is an Evidence row.
- **The matrix.** `crates/karyos-tools/compat/matrix.toml` has the
  columns 0.1.0-alpha.2, 0.1.0-alpha.4 and `main` only. Their versions
  tuple is `main`'s for 0.1.0-alpha.5, 0.1.0-alpha.6, 0.1.0-alpha.7 and
  this release, and a second column with the same tuple is refused
  (`Matrix::read`). So `main` stands for all four until the tuple first
  differs, and the two-build gate runs with `main` as the old column.
- **Files.** No file format changes: no record kind, field or version
  constant. A start may now leave a recovered recording's tail unsealed
  when its budget is spent (karyos#1420). It writes the same seal records
  as 0.1.0-alpha.7 for what it does seal.
- **Scripts.** `karyosd`'s `archive start sealed the tails of recordings`
  warning carries two more counts and is also written when something was
  left. Its `startup deadline missed` line ends with the step under way.
  A socket path too long gets a line of its own, still with status 2.
- **Source.** `karyos_io::backend::Reason::Inconclusive` (above). No check
  of source compatibility was run between the two releases.

## Security

No advisory moves a dependency in this release. `cargo deny check` is
clean at the release head for each of the three lockfiles: `Cargo.lock`,
`eval/raft-candidates/Cargo.lock` and `bpf/karyos-xdp/Cargo.lock`
(Evidence).

## Dependencies

No lockfile changes a package outside the workspace since 0.1.0-alpha.7;
only the workspace version moves.

The published graph has the same packages outside the workspace as at
0.1.0-alpha.7, with `karyos-driver` added. `cargo tree --locked -e
normal,build` over the twelve published packages at the release head
lists the same packages outside the workspace as over the eleven at
`v0.1.0-alpha.7`, the workspace version apart:
- 39 on x86_64 Linux;
- 37 with `--target aarch64-unknown-linux-gnu`;
- 34 with `--target aarch64-apple-darwin`.

The same holds with the facade's features `karyos/archive,karyos/cluster`
(Evidence, "Admission review of the published graph"). `karyos-driver`'s
normal dependencies outside the workspace are `ed25519-dalek`, `sha2`,
`zeroize` and `thiserror`, already in the published graph (ADR-0135).

## libkaryos and karyosd

The `libkaryos` and `karyosd` archives are attached to the GitHub release
of `v0.1.0-alpha.8`. `scripts/release-libkaryos.sh` builds them at the
tag for aarch64 and x86_64 Linux and aarch64 macOS, as in
0.1.0-alpha.7:

- `libkaryos-<abi>-0.1.0-alpha.8-<triple>.tar.gz`: the header, the static
  and shared libraries, the pkg-config files and the ABI manifest
  (`contents=library`, `excludes=karyosd`).
- `karyosd-0.1.0-alpha.8-<triple>.tar.gz`: the driver daemon alone
  (`contents=karyosd`, `excludes=libkaryos`).
- `SHA256SUMS` per host.

The Linux archives are built with `LC_ALL=C` in the command's
environment, as in 0.1.0-alpha.7.

**Signed** as 0.1.0-alpha.7: one detached, armored OpenPGP signature per
archive and per `SHA256SUMS`.
- The signatures are made by the release key's signing subkey,
  `6D5A2D0BD10CC1937935A016980D76322FF3691A`.
- The release key, `706B03A2175635DF09E065C15782A6A9361489B6`, is the
  trust root and the pin.
- Verify a release directory offline as for 0.1.0-alpha.7, with the
  release key's public export of 2026-12-06 (sha256
  `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`).

## Known limits

**A product's Gateway against `karyosd` records a payload inline, up to
65,535 bytes (karyos#1368).** Unchanged from 0.1.0-alpha.7; see
RELEASE-NOTES-0.1.0-alpha.7.md, "Known limits".

**Offload fails where segment files are immutable (karyos#1407).** Not
fixed in this release; its fix, karyos#1424, is not in it.
- **Where.** On Linux, an Archive with a copy location
  (`--archive-copy-location`) marks the segment files of every recording
  that closes sealed as immutable. It does so where its process holds
  `CAP_LINUX_IMMUTABLE` and the file system has the immutable flag (ext4,
  xfs, btrfs).
- **What fails.** There the offline offload of such a recording fails
  with `Operation not permitted (os error 1)` and uploads nothing.
- **At a start.** A start whose offload reconcile fails for that reason
  leaves the recording open, serves the others, and names it at every
  start with the cause `offload reconcile`.
- **The way out.** Releasing the attribute on the segment files by hand
  lets the next start reconcile the recording.
- **Not run again.** This release changes how a store's recovery scans
  a recording (`crates/karyos-archive/src/segment.rs`, karyos#1422), and
  no run of the offload on immutable files was made at this release. The
  failure stands by its fix not being in the release, not by a run.
  RELEASE-NOTES-0.1.0-alpha.7.md, "Known limits", has what was run for
  0.1.0-alpha.6 and 0.1.0-alpha.7.
- **Not affected:** a data directory none of whose segment files is
  immutable, and macOS.

**Clearing the immutable attribute is misreported on ext4
(karyos#1434).** Not fixed in this release; its fix, karyos#1444, is not
in it. `karyos_sys::fs::set_immutable(path, false)` can answer
`Immutability::Unsupported` for a clear that took effect, because ext4
refuses the change of its extents flag that the call also asks for.
Purges and offloads still complete, because they take `Unsupported` as
nothing to release. `crates/karyos-sys/src/fs.rs` and
`crates/karyos-archive/src/integrity/copies.rs` are unchanged since
0.1.0-alpha.7 (git diff). RELEASE-NOTES-0.1.0-alpha.7.md, "Known limits",
has what was run.

**The capability gate of the immutable attribute is not yet a release
gate.** `RELEASING.md`'s row "The immutable attribute's tests" applies
from the first release after karyos#1424 and karyos#1444 have both
merged, and neither is in this release. The Linux gate's own `immutable`
step, which runs the Archive's immutable copy tests with
`CAP_LINUX_IMMUTABLE`, did run at the release head (Evidence, "The Linux
tests").

**A recording whose index files take longer to read than the sealing
budget is left at every start (karyos#1420).** Above, "The sealing at
recovery is bounded". A start with a larger `--startup-timeout` gets
past it. Keeping the scan's progress across starts would need a new
record on disk, which this release does not add.

**Trace recording sync cost (karyos#1390).** Unchanged from
0.1.0-alpha.7: one sync of the trace recording's open segment each seal
interval, with no option to turn it off.

**No subscription a binding or the facade's `Client` can make receives
lanes 1 and above of a network channel (karyos#1433).** Unchanged from
0.1.0-alpha.7. Until it changes, a conformance scenario can observe lane
0 only.

**The gated outcome is not exercised through a binding (karyos#1429).**
Unchanged from 0.1.0-alpha.7.

**`karyos-driver` ships public items that are not for use (ADR-0135).**
Above, "Published crates". A consumer that builds `DriverConfig` or
`NetworkStreamDefaults` with a struct literal names their hidden
`initial_term_id` fields unless it uses `..Default::default()`.

**Accepted residual: authenticated multicast (owner decision D65).**
Unchanged since 0.1.0-alpha.5.

## Changes

See the `0.1.0-alpha.8` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about
latency on physical hosts.

**The gated head.** The release-gate rows were run at the release head R,
`2c9a033e` (`2c9a033eff878531adbb4f7103a2c43ce57b9e09`, tree
`1cb62dcc4545bca0b81645166ade8ca786c6887e`). R is main `976f2e93` with one
signed commit, `chore(release): prepare 0.1.0-alpha.8`, which changes:
- the workspace version;
- the two lockfiles' workspace packages, and the dependency inventory's;
- the changelog fold;
- one comment in the compatibility matrix.

Nothing was merged into the release branch.

**What differs at the release head.** The release head differs from R
only in documentation, in three files:
- this file, which R does not have;
- `README.md`: the status, the crate list, the version in its example,
  and the links to this release;
- `RELEASING.md`: the 0.1.0-alpha.8 paragraph, the 2026-12-08 rows of the
  admission review and of the crate name check, and the paragraph on main
  after `v0.1.0-alpha.7`.

No crate compiles or packages any of them. No gate reads them but the
changelog check. `make fmt-check`, `make lint-sync`, `make deps-check`
and `CHANGELOG_RELEASE=1 make changelog-check` pass on the release head.

**Every row is for R; none is historical.** Each job ran under its host's
gate lock, with its timeout inside the lock, at the pinned toolchain:
Rust 1.99.0 on the hosts, with `RUSTUP_AUTO_INSTALL=0`, and in the
`rust:1.99` image, which installs 1.99.0 from `rust-toolchain.toml`.

**Clones and hosts.**
- **studiom4:** the jobs ran in two clones of R, each made fresh with no
  target directory. Miri ran in one. In the other, the local gate ran
  first, and the later rows of that host reuse its target directory. The
  gate of studiom4 has two slots: Miri held one from 13:38Z, beside the
  chain of the other. The local gate waited 27 minutes outside the lock
  for a 1-minute load under 8 (load 7.08, 16.62, 18.19 when it started at
  14:05Z).
- **flumix:** the Linux gate ran in a clone of R made from a git bundle
  of R, checked by its sha256. Its head and tree were R's.
- **swarmer03:** the other Linux rows ran one after another in one clone
  of R.

In Docker each job started from a fresh or cleaned target volume:
`--clean`, or a volume of its own removed before the run. The two dry
runs each had a target directory of their own, removed before each.

**The Linux tests row is the Linux gate.** From this release that row is
`scripts/linux-gate.sh --clean` (karyos#1401). Its steps run the
`io_uring`, AF_XDP, etf and immutable tests with what they need, and
require them, so the `io_uring` row that 0.1.0-alpha.7 added beside the
gates is now a step of that row. Three rows below are additional to the
gates of `RELEASING.md`:
- the release artifact check;
- the test hook, archive and run path checks made directly
  (karyos#1408);
- the admission review, which is the procedure's step 2 and not a gate
  of the table.

The joint package dry run with the facade's features is not additional.
`RELEASING.md` step 4 requires it beside the dry run with the default
features, and each of the two is an Evidence row.

The row "The immutable attribute's tests" of `RELEASING.md` is not
required for this release ("Known limits").

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64 | R `2c9a033e` | Exit 0: 334 test suites, 7581 passed, 0 failed, 48 ignored; no warning; `abi manifest: 0.1.9, 22 structs, 172 constants, 84 declarations: matches; the same as released ABI 0.1.9`; `xdp manifest: lock, source and object digests match`; `sign-release-selftest: ok`; `linux-gate-selftest: ok (110 controls)`; `check-published-graph-selftest: ok` and `check-published-graph.py karyos-driver`; `check-facade-surface: 143 names checked (52 in karyos::archive, karyos::cluster and karyos::schedule), all they name is nameable (4 only through karyos::embedded, each listed; 1 exported by its name only, its API not read)`; 3014 s, started at a load average of 7.08. Log sha256 `0e05f4645fb7246b1c4a2611f668028637609fccb32c2d25cc9d327a84d6251a` |
| The Loom models marked `#[ignore]` | `make loom-full` | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0: 212 passed, 0 failed, 0 ignored over the 40 `loom_*` binaries; 1752 s |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`), in 10 shards of `--exact` names: the 1021 names of `-- --list`, sorted bytewise (`LC_ALL=C sort`), name `i` from 0 to shard `i mod 10 + 1`. The shards ran 5 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0 on every shard: 1019 passed, 0 failed, 2 ignored. Shard 1: 102 passed, 1 ignored, 1582 s; shards 2 to 9: 102 passed each, in 514 s, 569 s, 433 s, 483 s, 748 s, 786 s, 736 s and 1371 s; shard 10: 101 passed, 1 ignored, 910 s. The names the shards ran are exactly the 1021 of the list, none missing and none twice. 2342 s under the lock, beside the local gate's low-load wait and run. Log sha256 `58f4143006b10190d4a5e8ab43e15fea5037a3b046f3a028ddc18d1577f172f9` |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, same Miri and rustc, in shards per `crates/karyos-ffi/MIRI.md`: 6 library shards of `--exact` names (the 199 names of `-- --list`, sorted bytewise, name `i` from 0 to shard `i mod 6 + 1`), one shard for the integration tests (`--test abi --test cluster_alloc --test conformance --test connect --test driver --test outcomes`) and one for the doc tests (`--doc`). The 8 shards ran 4 at a time inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0 on every shard: 155 passed, 0 failed, 72 ignored. Library, 139 passed and 60 ignored: shard 1, 25 passed, 9 ignored, 298 s; shard 2, 25 and 8, 634 s; shard 3, 21 and 12, 154 s; shard 4, 23 and 10, 822 s; shard 5, 22 and 11, 384 s; shard 6, 23 and 10, 263 s. The names the library shards ran are exactly the 199 of the list, none missing and none twice. Integration, 16 passed and 12 ignored in 269 s: `abi` 5 passed; `cluster_alloc` 1; `conformance` 4 passed, 9 ignored; `driver` 6 passed, 3 ignored; `connect` and `outcomes` run nothing on macOS. Doc tests: none. The ignored tests are the ones the crate marks `ignore` under Miri (`MIRI.md`). 907 s under the lock. Log sha256 `f66d2059bca876e9458f6198372bcc14264995cd4e243c47602c3b722c68758b` |
| The simulator sweep | `make sim` (seeds 1 to 2000) | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 binaries; 28 s |
| The Linux tests | `scripts/linux-gate.sh --clean` (`make linux-gate`) | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Exit 0, every step `ok`. `workspace`: 7883 passed, 0 failed, 63 ignored, 25 skipped (etf 9, io_uring 12, xdp 4), 2924 s. `uring-narrow`: 59 passed (floor 59). `uring-denied`: 1 (floor 1). `xdp-narrow`: 29 (floor 29). `xdp-denied`: 1 (floor 1). `etf`: 17 (floor 17). `immutable`: 2 (floor 2). 0 failed and 0 skipped in each step after `workspace`. The tree is the same clean head before and after. 3036 s in all. Log sha256 `e34c1c7f9173e576e0c09c8e6de77a344b0465784d114f1f891dad59ba4077ce` |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, clippy 0.1.99 (`b940084d7e`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Exit 0, no warnings; 62 s |
| The netem tests | `scripts/netem-test.sh` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Exit 0: 13 passed, 0 failed, 0 ignored; 87 s |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0 each: libkaryos 0.1.9, soname `@rpath/libkaryos.0.1.dylib`, protocol 7, 79 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles with `KARYOS_E_CLOSED`; 34 s, 2 s and 2 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'` |
| The binding conformance suite | `scripts/linux-test.sh --clean -p karyos-ffi --all-features --locked --test conformance` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Exit 0: 17 passed, 0 failed, 0 ignored; 109 s |
| The wire compatibility matrix | `env KARYOS_COMPAT_TARGET=karyos-compat-target-raft-f3-a7 scripts/compat-test.sh <clone of v0.1.0-alpha.7> main` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | R `2c9a033e` against `v0.1.0-alpha.7` (`3da6ef30`, clean) | Exit 0, 0 failures. Every pair is expected to `interoperate` as two builds of the `main` column. Admission: each release's client attaches to the other's driver, in both directions, and the negative check with no driver is not an attach (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions, and in both same-build controls. C ABI: a 0.1.9 header's client runs on the 0.1.9 library in both directions. 243 s |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0: 2 passed, 0 failed (`cnc::journal_tests`); 7 s |
| Advisories, bans, licences and sources | `cargo deny check`, `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` and `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check`, from the repository root, cargo-deny 0.20.2, advisory database `35cac1c5` of 2026-12-08 | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` | Exit 0 each: `advisories ok, bans ok, licenses ok, sources ok`; no error, only `warning[duplicate]` diagnostics (3, 18 and 0); 1 to 2 s each |
| Admission review of the published graph | `cargo tree --locked --offline -e normal,build` over the twelve published packages at R and over the eleven at `v0.1.0-alpha.7`, with the default features and with `--features karyos/archive,karyos/cluster`, each with `--target x86_64-unknown-linux-gnu`, `--target aarch64-unknown-linux-gnu` and `--target aarch64-apple-darwin`; distinct packages outside the workspace | studiom4, macOS 27.2.1 arm64 | R `2c9a033e` against `v0.1.0-alpha.7` (`3da6ef30`) | The same packages at both trees, with either feature set: 39, 37 and 34 for the three targets; `karyos-driver` adds none. No lockfile line since `v0.1.0-alpha.7` is other than a workspace version. `RELEASING.md`, the 2026-12-08 row |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`, cargo 1.99.0 | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | R `2c9a033e` | Exit 0: 12 crates packaged and verified against one another's packaged sources, each upload aborted by the dry run; 63 s. The packaged `karyos-driver` (sha256 `440349cf2b176451180505e552c154efaf4fe242248f6aab666bf2ede2c119b4`) is among them |
| Packaged requirements of the codec pair | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.8.crate <crate>-0.1.0-alpha.8/Cargo.toml` for each of the 12 | swarmer03 | R `2c9a033e` | `karyos-archive` requires `karyos-codec` and `karyos-codec-derive` as `=0.1.0-alpha.8`; `karyos-cluster` requires `karyos-codec` as `=0.1.0-alpha.8`; no other packaged manifest names either (ADR-0108) |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners`, anonymous, read only | crates.io, 2026-12-08 14:39Z | n/a | The eleven crates of 0.1.0-alpha.7 are each owned only by `joaquinbejar` and each answer 0.1.0-alpha.7 as their newest version. `karyos-driver` is owned only by `Gusmtnz78`, with one version, 0.1.0-alpha.4, not yanked: its upload waits for the owners list of `RELEASING.md` step 3 |
| The release artifact check (additional) | `make libkaryos-release-check`: `scripts/release-libkaryos.sh` into `target/release-artifacts`, then `scripts/conformance-package.sh` on the library archive; it signs and publishes nothing. On Linux with `LC_ALL=C` in the command's environment | studiom4, macOS 27.2.1 arm64; swarmer03, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Exit 0 on each: the library archive, the daemon archive and `SHA256SUMS` for `aarch64-apple-darwin` and for `x86_64-unknown-linux-gnu`; the conformance suite against the packaged library, ABI 0.1.9, core `2c9a033e`: 13 passed, 0 failed on macOS and 17 passed, 0 failed on Linux; 25 s and 267 s. These archives are not the release's, which are built at the tag |
| The test hook, archive and run path checks, made directly (additional; karyos#1408) | The commands of the row of that name in RELEASE-NOTES-0.1.0-alpha.6.md, on the archives of the row above and on the libraries unpacked from the library archive and of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35), kernel 7.0.0-44-generic x86_64 | R `2c9a033e` | Every count that must be 0 is 0. macOS: the library archive (sha256 `b1b4d5bb094759a5a14dda378bc370f6c84a1b121fe2a517a9ad10afce53f0e1`) has 98 entries, none with `karyosd`; the daemon archive (sha256 `ded14e368ce8da0a8361ff684473d5c656eeaa9d4b7aa926901ebc52feec1568`) has 5, none with `libkaryos`; `libkaryos.a` has 17,545 symbol lines with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. Linux: the library archive (sha256 `0b7b26fffeed33de99258ceacd4077ec0832f2a6c505837d072ca4027af6c1a2`) has 99 entries, none with `karyosd`; the daemon archive (sha256 `8be4dd562e981f3e32a2556105a42872387e21fc87a8016e95ebbb6b22fcd17e`) has 5, none with `libkaryos`; `libkaryos.a` has 30,988 symbol lines, 20,039 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`; `nm -g` writes nothing on standard error. The libraries unpacked from each archive are byte for byte those of the build (sha256). The hook's panic text is in none of the four libraries |
| Joint package dry run with the facade's features (karyos#1427; `RELEASING.md` step 4) | The command of "Joint package dry run" with `--features karyos/archive,karyos/cluster`, then the packaged `karyos` manifest read from its `.crate` | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | R `2c9a033e` | Exit 0: 12 crates packaged and verified, each upload aborted by the dry run; 52 s. The packaged `karyos` manifest (sha256 of its `.crate` `2fb567da59bd56498effd3cb9992ff0dafbb5214440ec0e513313f1b06de034b`) has `archive = ["dep:karyos-archive"]` and `cluster = ["dep:karyos-cluster"]` in `[features]`, and `karyos-archive` and `karyos-cluster` as optional dependencies, `version = "0.1.0-alpha.8"` |

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). The tag `v0.1.0-alpha.8`
(tag object `e1e355dbdf42292504ee166592914727021edeeb`, made
2026-12-08T15:50:01Z) is on `d07041caea794a905d6fe630434e02f1a7b63633`,
the merge of karyos#1450 into main `976f2e93`. Its tree, `da3002f4`, is
the tree of karyos#1450's reviewed head, `3ce5f60c`, which differs from
the gated tree `1cb62dcc` in the three documentation files named above.
The release branch has one merge base with main, `976f2e93`, and no
merge of its own.

| Date | Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-12-08 | The release artifacts and their conformance, aarch64 macOS | `make libkaryos-release-check RELEASE_ARTIFACTS_DIR=<directory outside the clone>`: `scripts/release-libkaryos.sh`, then `scripts/conformance-package.sh <libkaryos tarball>`; under the host gate with its timeout inside | studiom4, macOS 27.2.1 (Darwin 27.2.0) arm64, rustc 1.99.0 | `v0.1.0-alpha.8` (`d07041ca`), clean clone, clean after | Exit 0, 92 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.8-aarch64-apple-darwin.tar.gz (sha256 9854dc3bc9b05749d71419ffc096ffc337056dd167c202f5bb0b752fe96ade13), ABI 0.1.9, core d07041caea794a905d6fe630434e02f1a7b63633: test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.24s (exit 0)`. The daemon archive, `karyosd-0.1.0-alpha.8-aarch64-apple-darwin.tar.gz`: sha256 `ca6ae744d180cc14db765f5c762c75f082e449fc85fa57fd25a706ea69c6183d` |
| 2026-12-08 | The release artifacts and their conformance, aarch64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` in the command's environment and a fresh target volume, under the host gate with its timeout inside | studiom4, Docker `rust:1.99` (GNU coreutils 9.7), kernel 6.8.0-117-generic aarch64, rustc 1.99.0 | `v0.1.0-alpha.8` (`d07041ca`), clean clone, clean after | Exit 0, 151 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.8-aarch64-unknown-linux-gnu.tar.gz (sha256 9a6eb67f6ed87701083cec1d74ca85b812895dbbe7cccd13983e150dc6449de4), ABI 0.1.9, core d07041caea794a905d6fe630434e02f1a7b63633: test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 39.69s (exit 0)`. The daemon archive: sha256 `7bc04149c37bf22bbb6f4917d417d0319cc0e9f4f0ee0934760737ac30c1506a` |
| 2026-12-08 | The release artifacts and their conformance, x86_64 Linux | the same, in Docker `rust:1.99` with `LC_ALL=C` and a fresh target volume, under the host lock with its timeout inside | swarmer03, Docker `rust:1.99` (GNU coreutils 9.7), kernel 7.0.0-44-generic x86_64, rustc 1.99.0 | `v0.1.0-alpha.8` (`d07041ca`), clean clone, clean after | Exit 0, 257 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.8-x86_64-unknown-linux-gnu.tar.gz (sha256 775c9a759838e896ede5295cd55448c125712f18ecc0d2ceb03435d444d79c34), ABI 0.1.9, core d07041caea794a905d6fe630434e02f1a7b63633: test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 71.80s (exit 0)`. The daemon archive: sha256 `95d30307dc1d8ceb21de2fef612e1ccc2560a3bcb8da17130e38d243f2c08e5a`. The directory was copied to studiom4, its three files byte for byte the same on both hosts |
| 2026-12-08 | The test hook, archive and run path checks, made directly, on the release artifacts (karyos#1408) | The commands of the row "The test hook, archive and run path checks, made directly" above, on the two archives of each triple, on the libraries unpacked from each library archive, and on the libraries of the build that packaged them | studiom4, macOS 27.2.1 arm64 (the `llvm-nm` of Homebrew LLVM 23.1.6, bsdtar 3.5.3); studiom4 and swarmer03, Docker `rust:1.99` (GNU nm 2.44, GNU tar 1.35) | `v0.1.0-alpha.8` (`d07041ca`) | Every count that must be 0 is 0, and each library unpacked from an archive is byte for byte the build's. aarch64 macOS: the library archive has 98 entries, none with `karyosd`; the daemon archive has 5, none with `libkaryos`; `libkaryos.a` has 25,724 symbol lines, 17,545 with `karyos_`, none with `karyos_test_`, and `llvm-nm` writes only 7 `no symbols` lines on standard error; `libkaryos.0.1.dylib` has 167, 79 with `karyos_`, none with `karyos_test_`, and 16 load commands, none an `LC_RPATH`. aarch64 Linux: 99 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 31,677 lines, 20,006 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, two `NEEDED` and no `RPATH` or `RUNPATH`. x86_64 Linux: 99 entries, none with `karyosd`; 5, none with `libkaryos`; `libkaryos.a` has 30,988 lines, 20,039 with `karyos_`, none with `karyos_test_`; `libkaryos.so.0.1.9` has 162, 79 with `karyos_`, none with `karyos_test_`, and one `SONAME`, three `NEEDED` and no `RPATH` or `RUNPATH`. On Linux `nm -g` writes nothing on standard error. The hook's panic text is in none of the six libraries. Each `MANIFEST` says `core_version=0.1.0-alpha.8`, `core_commit=d07041caea794a905d6fe630434e02f1a7b63633` and `signed=no`; the library's says `abi_version=0.1.9`, `core_dirty=0`, `contents=library` and `excludes=karyosd`, the daemon's `contents=karyosd` and `excludes=libkaryos`. The packaged `include/karyos.h` is byte for byte the asset `karyos-0.1.9.h`, and the packaged `share/karyos/abi-manifest.txt` is the asset `abi-manifest-0.1.9.txt` with one `target=<triple>` line added, as in 0.1.0-alpha.7 |
| 2026-12-08 | Signing of the artifacts | `scripts/sign-release.sh <directory>` of the tag, for the directory of each of the three triples, with `KARYOS_RELEASE_KEY=6D5A2D0BD10CC1937935A016980D76322FF3691A` (the signing subkey), `KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6` (the release key) and `KARYOS_RELEASE_PUBKEY` the release key's public export of 2026-12-06 (sha256 `735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`); the script signs, then runs `scripts/verify-release.sh` on the directory | the owner's Studio M5 host, 2026-12-08T15:59Z | the two scripts of `v0.1.0-alpha.8` (`d07041ca`), byte for byte those of `v0.1.0-alpha.7` | Exit 0 for each directory: nine detached signatures in all, each made and verified. The files signed have the SHA-256 of the conformance rows above. The signatures: aarch64 macOS library `d3ca6cd8aed7e01807fb69aef1cff79f2a130302600c62d6420c52d896221697`, daemon `2de1d04d18ba5d0b3eb28ec1240f404714f3b23ec1b8a090b7e7983f9c6e7949`, `SHA256SUMS` `c466ad3c317230766686cded4b0495c8e880ad9d0e794011c7e9f293086f6a92`; aarch64 Linux library `e36480efb59b85d5e247fc7699173625de7c57966db401f186b20f445e632d91`, daemon `c5c3c04633eb5d33dce09ab3c9002391dcd2701ab3b5d9c71d20147373e8f972`, `SHA256SUMS` `d101a5293b8857e44073ec10d1412eb035b2775c2dae293ab18bccb8548e3582`; x86_64 Linux library `5854ca665ac2a094847eaa08f954204bd1cb3f114b270a8ac67c7f924e2b6f19`, daemon `1ddeb7e75afa0a2cfd2167d15c1e42872f7fc7dfcbf7abb3975a39dbbf053a68`, `SHA256SUMS` `53fa37cb26482f804dd7e662739bde11719251537c35c9858589396d464c0833`. The 21 assets were then uploaded to a draft pre-release `v0.1.0-alpha.8`, downloaded again and compared with `diff -r` (exit 0), and `scripts/verify-release.sh` ran on each triple's downloaded directory (exit 0). Run on the owner's word and reported by the team lead |
| 2026-12-08 | The ownership of `karyos-driver` on crates.io | `cargo owner --remove Gusmtnz78 karyos-driver`, after the owner accepted the invitation of Gusmtnz78, the crate's previous owner | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | n/a | Exit 0, at 20:47Z. The owners of `karyos-driver` are then `joaquinbejar` alone, as for the eleven crates of 0.1.0-alpha.7. Run and reported by the team lead |
| 2026-12-08 | The crates.io publication | `cargo +1.99.0 publish --locked -p <crate>` for each of the twelve crates, in the order of "Published crates", each waited for in the index before the next; first a check that `karyos-driver` is owned by `joaquinbejar` alone | studiom4, macOS 27.2.1 arm64, cargo of the pinned toolchain 1.99.0, under the host gate | `v0.1.0-alpha.8` (`d07041ca`), clean clone | Exit 0. A first run at 20:47:26Z stopped before any upload: its owner check read cargo's `Updating crates.io index` line on standard error as a second owner. The check was corrected to read standard output only and the run started again at 20:47:52Z. crates.io gives these upload times: `karyos-sys` 20:47:58Z, `karyos-protocol` 20:48:06Z, `karyos-trace` 20:48:14Z, `karyos-codec` 20:48:18Z, `karyos-codec-derive` 20:48:24Z, `karyos-client` 20:48:32Z, `karyos-io` 20:48:40Z, `karyos-driver` 20:48:52Z, `karyos-archive` 20:49:03Z, `karyos-cluster` 20:49:12Z, `karyos-cluster-sim` 20:49:19Z, `karyos` 20:49:23Z. Each crate's newest version is 0.1.0-alpha.8 and each is owned by `joaquinbejar` alone (`https://crates.io/api/v1/crates/<crate>` and `.../owners`, anonymous, read only, at 20:51:23Z). The log of the two runs has sha256 `79b017cd3e81f4d74bc9ff9523fa5b16590bd2fc2f193075e4e4df6a80fbf91a`. Run and reported by the team lead |
| 2026-12-08 | The scratch project build | `cargo +1.99.0 new --vcs none --bin karyos-scratch` outside the workspace, `karyos = "=0.1.0-alpha.8"` in its `Cargo.toml`, `cargo +1.99.0 build` | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | crates.io, 0.1.0-alpha.8 | Exit 0, 4 s: `karyos` resolved to 0.1.0-alpha.8; 66 packages, none by path or git. Run and reported by the team lead |
| 2026-12-08 | The yank of `karyos-driver` 0.1.0-alpha.4 (the owner's third decision, karyos#1447) | `cargo yank --version 0.1.0-alpha.4 karyos-driver` | studiom4, macOS 27.2.1 arm64, cargo 1.99.0 | n/a | Exit 0, at 20:50Z. At 20:51:23Z 0.1.0-alpha.4 is the only yanked version of `karyos-driver`, and none of the other eleven crates has a yanked version. Run and reported by the team lead |
| 2026-12-08 | The GitHub pre-release of `v0.1.0-alpha.8` | n/a | GitHub | tag `v0.1.0-alpha.8` (`d07041ca`) | 21 assets; the pre-release was published at 20:50:04Z and is not marked latest. The assets have the names of the 0.1.0-alpha.7 release with the version changed: the six archives and their six `.asc`; `SHA256SUMS-<triple>` and `SHA256SUMS-<triple>.asc` for the three triples; `karyos-0.1.9.h` (sha256 `db9cdf1804f6b57039d101514fb7981847f5f9387f54bd930a4af1b9c38bd539`) and `abi-manifest-0.1.9.txt` (sha256 `a5404d6ee99410d05590f22f36f6138f501958a682b4fb08b4156150a2b0c763`), each byte for byte the asset of 0.1.0-alpha.7; `karyos-release-key.asc`, the export of 2026-12-06 named in the signing row. Reported by the team lead |
| 2026-12-08 | Verification of the published assets | The 21 assets, downloaded from the published release (`gh release download v0.1.0-alpha.8`) into an empty directory; each triple's files in an empty directory, with `SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and `SHA256SUMS.asc`; then `KARYOS_RELEASE_PUBKEY=karyos-release-key.asc KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 scripts/verify-release.sh <directory>` | studiom4, macOS 27.2.1 arm64, GnuPG 2.5.24 | the script of `v0.1.0-alpha.8` (`d07041ca`) | Exit 0 for each of the three directories, at 20:51Z: 9 of 9 `verified:` lines. Every downloaded archive and `SHA256SUMS` is byte for byte the one of the build, and so are the header and the ABI manifest. With a fingerprint that differs in its last digit the script exits 1: `verify-release: KARYOS_RELEASE_PUBKEY does not hold the pinned key`. Log sha256 `e5137bd59bd59e422aaadf16cbe54b757d54eea221d38c2e8b549d79b028d9a8` |
