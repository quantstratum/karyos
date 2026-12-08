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

The gates run at the release head `2c9a033e`. This section gains its
table when they end.
