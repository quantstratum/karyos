<!-- SPDX-License-Identifier: Apache-2.0 -->

# Releasing Karyos

A Karyos release is a tag `v<version>` on `main`, with its
`RELEASE-NOTES-<version>.md` and its `CHANGELOG.md` section. This file
lists the gates a release runs and how their results are recorded, and
the crates.io publication procedure (section "Publishing to crates.io").

## Evidence

CI is informational (ADR-0046) and does not run every gate below
(karyos#623), so every gate below is run locally and recorded as a
row of the "Evidence" table of the release notes: the check with its
exact command, the platform (with the kernel for a Linux run), the
head, and the result with its counts, its wall time and its exit code.

A gate is run at the release head. The 0.1.0-alpha.2 notes also accept
a release tree that differs from the tagged head only in documentation,
provided the notes name that tree and list every file that differs. A
row run at any other head is marked "not run at the release head" and
names its head and what changed since; it is historical evidence, not a
release gate.

A release is not tagged until every gate below has an Evidence row for
its release head or its documented release tree; a missing row blocks
the tag. A historical row, or an argument that nothing changed since the
last run, does not stand in for one. Decided 2026-10-27 by
QS-COORDINATOR under owner delegation (Joaquín, 2026-10-26),
[karyos#767](https://github.com/quantstratum/karyos/pull/767).

### 0.1.0-alpha.3 (prerelease)

0.1.0-alpha.3, the first crates.io publication (karyos#622), was gated by
`CHANGELOG_RELEASE=1 make pre-push` and a `cargo publish --dry-run` of the
eight published crates only, by owner decision of 2026-11-17 while hosted
CI is off (karyos#623). These gates of the table below were **not run** for
it: `make loom-full`, both Miri halves, `make sim`, the Linux tests,
Clippy with every feature on Linux, the network impairment suite, the C
library package, the binding conformance suite and the wire compatibility
matrix. This exception covers 0.1.0-alpha.3 only.

### 0.1.0-alpha.4 (prerelease)

0.1.0-alpha.4, which adds `karyos-trace` to crates.io (karyos#997,
karyos#1033), was gated by `CHANGELOG_RELEASE=1 make pre-push`, the full
Linux run and the joint `cargo publish --dry-run` of the ten published
crates, by owner authorisation of 2026-11-23 while hosted CI is off
(karyos#623). Its release notes record the gates not run as a written
exception. This exception covers 0.1.0-alpha.4 only.

0.1.0-alpha.4 is also the first release of the `libkaryos` and `karyosd`
artifacts (karyos#700): unsigned, because the owner deferred signing on
2026-11-23; both MANIFESTs say `signed=no`, and the release notes record
the deferral. The deferral covers this release only.

### 0.1.0-alpha.5 (prerelease)

0.1.0-alpha.5, which adds `karyos-cluster-sim` to crates.io (karyos#748,
karyos#1342; owner decisions D66 and D67), is gated by every gate of
"Release gates" below and by the joint `cargo publish --dry-run` of the
eleven published crates. Its release notes record each one as an Evidence
row; no gate is excepted. Two gates failed on the first gated tree,
`9bfae167`: Miri on `karyos-ffi` (karyos#1346) and the netem tests
(karyos#1347). karyos#1348 fixed both on main, the release branch merged
main `844fb48d`, and every gate was run again on that tree, `df61a956`,
where all passed. The review of that tree then found an open advisory in
the lockfile, which no gate checked (RUSTSEC-2026-0620, `curve25519-dalek`
5.0.0), and a yanked crate (`pin-project-lite` 0.2.17). The branch moved
both, and on that tree, `65d50d0d`, the local gate and the Linux tests
failed on the crate graph test of `karyos-tools`, which still admitted
`curve25519-dalek` at 5.0.0. Owner decision D78 admitted 5.1.0, the test
names it, and every gate was run a fourth time on that tree, `6aa707f3`:
that run is the release evidence, and the notes keep the failed rows of
the earlier trees as history. On that tree the binding conformance suite
failed once, on one test under host load (karyos#1351), and passed on two
full reruns, one on each Linux host; the notes record the failed run as a
dated line.

Its `libkaryos` and `karyosd` artifacts are the first signed ones: one
detached OpenPGP signature per archive and for `SHA256SUMS`, made by
`scripts/sign-release.sh` and checked by `scripts/verify-release.sh`
(karyos-deploy ADR-0022, owner decisions D63 and D64). The signing
deferral of 0.1.0-alpha.4 ended with that release.

### 0.1.0-alpha.6 (prerelease)

0.1.0-alpha.6 publishes the eleven crates of 0.1.0-alpha.5. The owner
decided on 2026-12-06 that it goes out after karyos#1376 and karyos#1377,
with the limits of karyos#1390 and karyos#1391 stated in its release
notes. It is gated by every gate of "Release gates" below and by the
joint `cargo publish --dry-run` of the eleven published crates. Its
release notes record each one as an Evidence row; no gate is excepted.
The gates first started on tree `ccec5a59`, main `df12dc42` with this
release's changes. karyos#1387 then merged into main (`b23f4269`), the
release branch merged that main, and every gate was run from the start
on that tree, `ab535d7d`: that run is the release evidence, and the
notes keep what ran on the earlier tree as history. Three Evidence rows
are additional to the gates below: the kernel tests of `karyos-io`'s
`uring` module under `ci/seccomp/io-uring.json` with
`KARYOS_URING_REQUIRED=1`, which the Linux tests skip in their default
container, whose seccomp profile denies `io_uring`;
`make libkaryos-release-check`; and the test hook, archive and run path
checks made directly, because the checks of the release scripts that look
for them can read a match as no match (karyos#1408). The artifacts of
this release get the same direct checks before they are signed.

Its versions tuple is that of 0.1.0-alpha.5, so the wire compatibility
matrix cannot give 0.1.0-alpha.5 a column: `main` is both releases, and
the two-build gate runs as
`scripts/compat-test.sh <worktree of v0.1.0-alpha.5> main`. No released
ABI manifest is added: 0.1.9 is already the released one.

Its artifacts are the first signed by a signing subkey of the release
key, `6D5A2D0BD10CC1937935A016980D76322FF3691A` (ed25519, expires
2028-12-05), where 0.1.0-alpha.5 was signed by the primary key itself,
`706B03A2175635DF09E065C15782A6A9361489B6`, which stays the trust root
and the pin. A verifier needs a public export of the release key taken
on 2026-12-06 or later: an earlier one does not hold the subkey.

Its Linux artifacts are built with `LC_ALL=C` in the environment of the
command: on a host with uutils coreutils and a UTF-8 locale
`scripts/package-libkaryos.sh` otherwise stops at its symbol comparison
with `comm: file 2 is not in sorted order`, exit 2 (karyos#1382).

### 0.1.0-alpha.7 (prerelease)

0.1.0-alpha.7 publishes the eleven crates of 0.1.0-alpha.6. The owner
asked on 2026-12-07 that it go out as soon as possible, after karyos#1432,
karyos#1436 and karyos#1439. It is gated by every gate of "Release gates"
below and by the joint `cargo publish --dry-run` of the eleven published
crates, run twice: with the default features, and with the facade's
features `karyos/archive,karyos/cluster`, which are published surface from
this release on (karyos#1427). Its release notes record each one as an
Evidence row; no gate is excepted.

Its release branch starts from main `cc28e11a` with the approved head of
karyos#1440 (`86f36a4f`: `serde_json` 1.0.157 for RUSTSEC-2026-0649 and
RUSTSEC-2026-0650, karyos#1438) merged into it before karyos#1440 merged
into main, and its gates run at the branch's head while the owner's
answer on the admitted version is pending. The release pull request is
not merged before that answer; if the answer is no, the branch is
discarded and the gates run again on what the owner decides. The
owner answered yes on 2026-12-08
(https://github.com/quantstratum/karyos/pull/1440#issuecomment-7513274378),
and karyos#1440 merged into main unchanged before the release pull
request.

Its versions tuple is that of 0.1.0-alpha.5 and 0.1.0-alpha.6, so `main`
is the three releases in the wire compatibility matrix, and the
two-build gate runs as
`scripts/compat-test.sh <worktree of v0.1.0-alpha.6> main`. No released
ABI manifest is added. `cargo deny check` runs at the release head for
`Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for
`bpf/karyos-xdp/Cargo.lock`, which is outside the workspace and which
neither of the other two runs reads.

### 0.1.0-alpha.8 (prerelease)

0.1.0-alpha.8 publishes twelve crates: the eleven of 0.1.0-alpha.7 and,
for the first time, `karyos-driver` (owner decisions of 2026-12-08,
ADR-0135, karyos#1447). It is gated by every gate of "Release gates"
below and by the joint `cargo publish --dry-run` of the twelve published
crates, run twice: with the default features and with the facade's
features `karyos/archive,karyos/cluster`. Its release notes record each
one as an Evidence row; no gate is excepted. The Linux tests row is
`scripts/linux-gate.sh --clean` from this release on (karyos#1401). The
row "The immutable attribute's tests" is not yet required: neither
karyos#1424 nor karyos#1444 is in this release.

Its release branch starts from main `976f2e93` with nothing merged into
it; main is frozen at that commit until the release pull request merges.
Its versions tuple is that of 0.1.0-alpha.5 to 0.1.0-alpha.7, so `main`
is the four releases in the wire compatibility matrix, and the two-build
gate runs as `scripts/compat-test.sh <worktree of v0.1.0-alpha.7> main`.
No released ABI manifest is added.

The upload of `karyos-driver` waits until its crates.io owners list is
`joaquinbejar` alone ("Publishing to crates.io", step 3). On 2026-12-08
at 14:39Z it named only `Gusmtnz78`, with 0.1.0-alpha.4 not yanked.

### 0.1.0-alpha.9 (prerelease)

0.1.0-alpha.9 publishes fourteen crates: the twelve of 0.1.0-alpha.8 and,
for the first time, `karyos-feed` and `karyos-sbe` (ADR-0137, owner
decisions of 2026-12-19 and D136 of 2026-12-22; karyos#1461). Owner
decision D140 of 2026-12-22 authorises the upload, the tag and the GitHub
release for this version only and waives no condition. It is gated by
every gate of "Release gates" below and by the joint
`cargo publish --dry-run` of the fourteen published crates, run twice:
with the default features and with the facade's features
`karyos/archive,karyos/cluster`. Its release notes record each one as an
Evidence row; no gate is excepted. The row "The immutable attribute's
tests" is required from this release on: karyos#1424 and karyos#1444 have
both merged. The functional soak stages of 24, 48 and 72 hours are not
gates of this file and are not run for this release: the owner postponed
them without a date and did not waive them (decision D139; karyos#1469
stays open).

Its release branch starts from main `1702333d` with nothing merged into
it; main is frozen at that commit until the release pull request merges.
Its versions tuple is not that of 0.1.0-alpha.8: the admission version is
8, where 0.1.0-alpha.5 to 0.1.0-alpha.8 have 7, and the C ABI is 0.1.10,
where they have 0.1.9. The wire compatibility matrix already has their
column, `0.1.0-alpha.5`, which stands for the four releases, so the
two-build gate runs as
`scripts/compat-test.sh <worktree of v0.1.0-alpha.8> 0.1.0-alpha.5`, and
the matrix needs no change. The outcomes it expects: admission over IPC
refuses in both directions with `IncompatibleVersion` (ADR-0141), so a
driver and its clients are upgraded together; the network frame
interoperates in both directions; a C program built with the 0.1.9 header
runs on the 0.1.10 library, and one built with the 0.1.10 header is
refused by a 0.1.9 library.

The released ABI manifest `crates/karyos-ffi/abi/released/0.1.10.txt` is
added, a copy of `crates/karyos-ffi/abi/manifest.txt`. `cargo deny check`
ran at the release tree `100b8c82` for `Cargo.lock`, for
`eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock`.
Its Linux artifact set is the first with `karyos-agent` (karyos#1464), and
`scripts/evidence-release-guards.sh` runs on the signed set.

### 0.1.0-alpha.10 (prerelease)

0.1.0-alpha.10 publishes the fourteen crates of 0.1.0-alpha.9; no name is
new. The owner authorised the upload, the tag and the GitHub release
on 2026-12-27, for this version only; that waives no condition. The release is gated by every gate of
"Release gates" below and by the joint `cargo publish --dry-run` of the
fourteen published crates, run twice: with the default features and with
the facade's features `karyos/archive,karyos/cluster`. Its release notes
record each one as an Evidence row; no gate is excepted. The soak stages of
24, 48 and 72 hours are not gates of this file (decision D139; karyos#1469
stays open).

Its release branch starts from main `be6418b1`, and main `4ef2c7e8`
(karyos#1671) is merged into it; another merge into main before the release
pull request changes the tree that was gated. Its versions tuple is that of
0.1.0-alpha.9: admission 8, C ABI 0.1.10. So the two-build gate runs as
`scripts/compat-test.sh <worktree of v0.1.0-alpha.9> main`, the wire
compatibility matrix gains no column, and no released ABI manifest is
added. The outcomes it expects: admission over IPC, the network frame and
the C ABI interoperate in both directions.

The served backend contract is 1.0 with `"released":false` (ADR-0147,
karyos#1673). The release after this one is planned to release it.

The upload has to go in the order of "Publishing to crates.io" and to its
end. The published crates require each other at this version, so none
builds from the registry before those it depends on are in the index:
`karyos-io` needs the `karyos-protocol` and the `karyos-sys` of this
release, not those of 0.1.0-alpha.9.

From this release on every requirement between the published crates is exact,
`=<version>`, as it was for the codec pair and `karyos-feed` (coordinator's
decision of 2026-12-27): they are released as one set. `make
cluster-sim-graph-check`, in `make pre-push`, refuses a loose one. The crates of
the releases before have loose requirements and cannot be changed: from the
upload of `karyos-io` on, a build of `karyos-driver` 0.1.0-alpha.8 or
0.1.0-alpha.9 without a lockfile takes the new `karyos-io` and does not compile.
The release notes say what its users do.

`cargo deny check` runs at the release head for `Cargo.lock`, for
`eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock`.
The archives of this release are the first with `THIRD-PARTY-NOTICES.txt`
(karyos#1558).

### 0.1.0-alpha.11 (prerelease)

0.1.0-alpha.11 publishes the fourteen crates of 0.1.0-alpha.10; no name is
new. The upload, the tag and the GitHub release need the owner's authorisation
for this version, which is not given yet. The release is gated by every gate of
"Release gates" below and by the joint `cargo publish --dry-run` of the
fourteen published crates, run twice: with the default features and with
the facade's features `karyos/archive,karyos/cluster`. Its release notes
record each one as an Evidence row; no gate is excepted. The soak stages of
24, 48 and 72 hours are not gates of this file (decision D139; karyos#1469
stays open).

Its versions tuple is not that of 0.1.0-alpha.10: admission is 9, where
0.1.0-alpha.10 has 8 (ADR-0153, karyos#1726); the C ABI is 0.1.11, where it has
0.1.10; the capture contract is 2, where it has 1 (karyos#1742); and
`cluster_peer` is new. The wire compatibility matrix already has the column
`0.1.0-alpha.9`, which stands for 0.1.0-alpha.10 too, so the two-build gate runs
as `scripts/compat-test.sh <worktree of v0.1.0-alpha.10> 0.1.0-alpha.9`. The
outcomes it expects: admission over IPC refuses in both directions with
`IncompatibleVersion`, so a driver and its clients are upgraded together; the
network frame interoperates in both directions; a C program built with the 0.1.10
header runs on the 0.1.11 library, and one built with the 0.1.11 header, which
checks `karyos_abi_version` first, refuses a 0.1.10 library. The entries of the
matrix for these are added from what the run observes.

The released ABI manifest `crates/karyos-ffi/abi/released/0.1.11.txt` is
added, a copy of `crates/karyos-ffi/abi/manifest.txt`.

This release fixes two things that later ones have to keep:
- **The backend contract 1.0** (`"released":true`, ADR-0147, karyos#1673). The
  tag is the baseline of `scripts/frozen-backend`, whose `src` then changes only
  as its documentation says.
- **Version 1 of the messages between Cluster servers** (schema 7, ADR-0152,
  karyos#1717). Another form of them needs another version.

`cargo deny check` runs at the release head for `Cargo.lock`, for
`eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock`.

Before the tag, compare the date in the heading of `CHANGELOG.md` with the day of
the tag. If they differ, one commit corrects it first.

This is the first release that records the directories of its Cluster servers
(karyos#1717), step 7 of "Procedure". After the tag, in a clean worktree of it,
`cargo test -p karyos-cluster --locked --test release_directories -- --ignored --exact write_the_directories_of_this_release`
writes `crates/karyos-cluster/tests/directories/0.1.0-alpha.11.txt`. A pull request
of its own adds that file and nothing else.

## Changelog

The author of the release pull request assembles the changelog, in that
pull request, before the release section of `CHANGELOG.md` is cut: run
`scripts/changelog-assemble.sh` on the release branch. It folds every
fragment of `changelog.d/` into `[Unreleased]` and deletes them; commit
both. The fold is deterministic: fragments in file name order, after the
entries already in each section, and sections in Keep a Changelog order.
That pull request is the only one that edits `CHANGELOG.md`, so its gate
runs with `CHANGELOG_RELEASE=1 make pre-push`; for any other branch
`make changelog-check` fails when it adds more lines to `CHANGELOG.md` than it removes. Then
rename `[Unreleased]` to the release's heading and open a new,
empty `[Unreleased]` above it. Pull requests never edit `CHANGELOG.md`
directly (`CONTRIBUTING.md`). Decided 2026-10-27 by QS-COORDINATOR under
owner delegation (Joaquín, 2026-10-26).

## Release gates

The gates the 0.1.0-alpha.2 Evidence table records, and `make loom-full`:

| Gate | Command | Platform |
| --- | --- | --- |
| The local gate | `make pre-push` (fmt-check, changelog-check, lint-sync, deps-check, lint, lint-linux, doc, test, loom, build-release, timing-build-check); `lint-linux` is clippy with every feature for `aarch64-unknown-linux-gnu`, which needs that rustup target | macOS arm64 |
| The Loom models marked `#[ignore]` | `make loom-full`. Required at every release head, because `make loom` leaves out the ignored models (`a_transferred_gauge_is_never_mixed`) and the per pull request rule of the `Makefile` covers only changes to the counters seqlock. Decided 2026-10-27 by QS-COORDINATOR under owner delegation (Joaquín, 2026-10-26), [karyos#758](https://github.com/quantstratum/karyos/pull/758) | macOS arm64 |
| Miri, `karyos-sys` | `cargo +<MIRI_TOOLCHAIN> miri test -p karyos-sys --lib --locked`, the `miri-sys-log-buffer` and `miri-sys-rest` targets of `make miri` in one run; it may run in parallel shards of `--exact` test names, which the row then lists | macOS arm64 |
| Miri, `karyos-ffi` | `cargo +<MIRI_TOOLCHAIN> miri test -p karyos-ffi --locked`, the `miri-ffi` target of `make miri`, per `crates/karyos-ffi/MIRI.md` | macOS arm64 |
| The simulator sweep | `make sim` (seeds 1 to 2000) | macOS arm64 |
| The Linux tests | `scripts/linux-gate.sh --clean` (`make linux-gate`, karyos#1401): `scripts/linux-test.sh --workspace --all-features --locked --no-fail-fast`, then the six steps that need a kernel profile or a capability, each required | Docker, Linux |
| The immutable attribute's tests | `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE KARYOS_IMMUTABLE_REQUIRED=1 scripts/linux-test.sh -p karyos-sys -p karyos-archive -p karyos-tiering --all-features --locked --lib -- --include-ignored --skip measure_the_sync_cost`, 0 failures: the library tests of the three crates in one run, in a container with `CAP_LINUX_IMMUTABLE`, which the Linux gate's workspace run goes without and its `immutable` step gives only to `karyos-archive`'s ignored tests named `immutable`, so every test that needs the capability runs here. `KARYOS_IMMUTABLE_REQUIRED=1` makes a test that cannot set the attribute fail instead of skipping, and `karyos-sys`'s flag test fail unless its files carry ext4's `EXTENTS_FL`, the flag the clear used to drop (karyos#1434), and `--skip measure_the_sync_cost` leaves out the one other ignored test of these crates, a measurement run by hand. Required from the first release after karyos#1424 and karyos#1444 have both merged | Docker with `CAP_LINUX_IMMUTABLE` on ext4 storage, Linux |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Docker, Linux |
| The network impairment suite | `scripts/netem-test.sh` | Docker with `--cap-add NET_ADMIN`, Linux |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | macOS arm64 |
| The binding conformance suite | `scripts/linux-test.sh -p karyos-ffi --all-features --locked --test conformance` | Docker, Linux |
| The wire compatibility matrix | `scripts/compat-test.sh <worktree of the previous release tag>` (R-CORE-36, karyos#732): the previous release's builds and this head's run against each other, every outcome compared with `crates/karyos-tools/compat/matrix.toml`. At a release head `main` is the release's column: `Matrix::read` refuses two columns with one tuple and the test `the_matrix_is_valid_and_main_is_this_build` pins `main` to this build, so a release cannot add a column of its own name beside `main`. The release adds the previous release's column first if the matrix lacks it (0.1.0-alpha.5 added `0.1.0-alpha.4`). A previous release whose tuple is `main`'s cannot have a column, and the gate then names `main` as the old column (0.1.0-alpha.6 against 0.1.0-alpha.5). The pull request that first changes main's tuple after a release first copies `main` into a column of that release's name and renames `main` to it in that release's entries, so the entries observed at the release stay with the tuple they were observed on. Run 2026-10-29 at karyos#878 head 405c84f5: `KARYOS_COMPAT_TARGET=karyos-compat-target-pr732 scripts/compat-test.sh <worktree of v0.1.0-alpha.2>`, Docker rust:1.99, aarch64, kernel 6.8, admission (only the typed IncompatibleVersion counts as a refusal, with a no-driver negative check), frame and c_abi in both directions: 0 failures | Docker, Linux |

`MIRI_TOOLCHAIN` is the nightly pinned in the `Makefile`; the row names
it, with the Miri version.

Before the release is cut, also check:

- **Forward-compatible error codes present; see karyos#819.** The release
  contains `ErrorCode::Unknown`, so a client of this release reads a CnC
  refusal code it does not define as a refusal. The admission `VERSION`
  stays 3 only because no VERSION 3 peer is released without it
  (QS-COORDINATOR, 2026-10-28). Check it on the release commit with
  `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant`
  (both names after `--`: cargo refuses a second test name before it):
  an `Error` of code 1000 decodes as `Unknown` and re-encodes to its
  bytes, and every defined code decodes to itself.
- **The release notes say whether the served backend contract is released
  (ADR-0147, karyos#1673).** Run on the release commit
  `cargo run --locked -p karyos-tools --bin karyosd -- --versions` and read
  `backend_contract`. The notes name its `version` and what a network
  backend must change since the previous release. With `"released":false`
  they also say that this version is not released: it can change under the
  same number, so a backend pins the exact version of `karyos-io`. If this
  release is the one that releases the version, `SERVED_CONTRACT_RELEASED`
  is `true` on the release commit. If a released contract changed since,
  `SERVED_CONTRACT` has a new number.
- **The frozen backend is the one of the first release of its major (ADR-0147
  rule 8, karyos#1673).** From the release after the one that releases contract
  1.0 on, `git diff <tag of the first release that serves the major as released>
  -- scripts/frozen-backend/src` shows nothing, or the notes name for each
  difference the fault and the rule that the text already had. The gate cannot see
  such a change: it builds the backend that the branch has.

A gate that fails gets an issue of its own, linked from its row; the
fix is not folded into the pull request that records the evidence.

## libkaryos, karyosd and karyos-agent artifacts

`libkaryos`, `karyosd` and `karyos-agent` are released as three separate
artifacts (owner item 44; karyos#700; the agent since karyos#1464, so an
operator closing or reopening a guard needs no build tree). The artifact
set is the host's: a Linux host's set is all three, and any other host's
is the library and the daemon alone, because the agent's attach is Linux
only and its binary anywhere else is a stub that prints "Linux only" and
exits, which a signed set must not carry. At the release head, on each
host:

1. `scripts/release-libkaryos.sh` builds, from a clean tree, the library
   package (`libkaryos-<abi>-<core>-<triple>.tar.gz`: header, static and
   shared libraries, pkg-config files, the conformance suite's files,
   `MANIFEST` with `contents=library` and `excludes=karyosd,karyos-agent`,
   and the ABI manifest), the daemon alone
   (`karyosd-<core>-<triple>.tar.gz`, `excludes=libkaryos,karyos-agent`),
   and, on a Linux host only, the agent alone
   (`karyos-agent-<core>-<triple>.tar.gz`,
   `excludes=libkaryos,karyosd`), and `SHA256SUMS` of the host's set. It
   refuses any artifact holding another artifact's payload (a library
   artifact holding `karyosd` or `karyos-agent`, a daemon artifact holding
   the library or the agent, an agent artifact holding either), and a DEST
   that is `/`, `$HOME`, or anything but an unsigned release directory
   of its own. Every archive holds `THIRD-PARTY-NOTICES.txt`, written by
   `scripts/release-notices.py` (karyos#1558): a crate without its licence
   text, a shared library that nobody reviewed or a Rust version without
   its reviewed notices stops the script (`deps/notices/README.md`). It
   reads the registry cache offline, so run `cargo fetch --locked` first
   on a host that has not built the whole workspace. The archives are
   deterministic on a host; `scripts/check-release-reproducible.sh` builds
   twice under different `TZ` and umask, checks the notices of every
   archive and compares.
2. `scripts/conformance-package.sh <libkaryos tarball>` runs the
   conformance suite against the artifact itself, which it checks against
   `SHA256SUMS` first, from a clean tree at the package's `core_commit`
   (the suite is the tree's); its last line, with the artifact's SHA-256,
   is the Evidence row, pass or fail. The cross-process scenarios run on
   Linux only.
3. `scripts/sign-release.sh` signs exactly the archives `SHA256SUMS`
   lists, and `SHA256SUMS` itself, with OpenPGP: one detached, armored
   signature per file, `<file>.asc` (owner decision D63, karyos-deploy
   ADR-0022, accepted by owner decision D64; it replaces ADR-0003's `cosign` and PKCS #11 token).
   It refuses a directory holding an archive `SHA256SUMS` does not list.
   The owner runs it on the host that holds the release key, named by its
   full fingerprint in `KARYOS_RELEASE_KEY`. A user id, a short id or a
   file is refused, and there is no fallback key. From 0.1.0-alpha.6 the
   signatures are made by the release key's signing subkey:
   `KARYOS_RELEASE_KEY` is the subkey's fingerprint and
   `KARYOS_RELEASE_FINGERPRINT` the primary key's, and
   `KARYOS_RELEASE_PUBKEY` an export that holds the subkey. With the
   primary key's fingerprint in `KARYOS_RELEASE_KEY` the script signs with
   the primary key itself, never with a subkey. The script uses the key
   from the caller's keyring and never creates, imports or exports one.
   It then verifies every signature with `scripts/verify-release.sh`.
   When that verification fails (an export that does not hold the
   subkey, for one), the script exits 1 and the `.asc` files it made stay
   in the directory: remove them before a second attempt, so that no
   signature of a failed attempt is taken for a verified one.
4. `scripts/verify-release.sh [DIR]` is the verify path, for the release
   check and for anyone holding a release:
   - it checks `SHA256SUMS` against the archives;
   - it checks each signature against the release key's armored public
     export, `KARYOS_RELEASE_PUBKEY`, pinned by its full fingerprint in
     `KARYOS_RELEASE_FINGERPRINT`, which is published apart from the
     artifacts;
   - it uses a throwaway keyring, with no keyserver and no network;
   - it checks that every archive holds `THIRD-PARTY-NOTICES.txt` for its
     artifact and target, unchanged since it was written: its last line has
     the SHA-256 of the lines above. The published archives of 0.1.0-alpha.4
     to 0.1.0-alpha.9 have none; the script lists them by name and says so. `scripts/sign-release.sh` signs no
     archive without it, whatever its version.

   It refuses an export that carries a secret key, or that does not hold
   the pinned key, a signature by a revoked or expired key (both in the selftest), and a
   `SHA256SUMS` line whose file name is not plain. `make
   sign-release-check`, part of `make pre-push` (so every gate host needs
   `gpg`), runs both scripts against throwaway keys, with every tampering
   case.
   ADR-0022 was accepted on 2026-12-02 (owner decision D64).

5. `scripts/evidence-release-guards.sh [DIR] [TARGET]` evidences the
   operator guard path against the signed artifacts and nothing else
   (karyos#1464): it verifies the directory with
   `scripts/verify-release.sh` exactly as an operator would, extracts the
   shipped `karyosd` and `karyos-agent` from the verified archives, and
   runs `crates/karyos-agent/tests/release_guard_evidence.rs` against
   those bytes in the Linux Docker harness: a close of one of two guards
   through the shipped agent gates that guard's publications alone, a
   reopen at the closed epoch binds a fresh publication incarnation whose
   positions continue past the seal, the journal evidences both
   operations, and a reopen through an agent without `--journal` is
   refused and never sent. The evidence is of exactly one daemon archive
   and exactly one agent archive of one version and target, and the run
   reports exactly those two digests: a directory holding several sets
   (an x86_64 and an aarch64 one together) is refused unless TARGET, the
   target triple as the archives name it, selects one pair out of it.
   The operator runbook is
   `crates/karyos-agent/GUARD-OPERATIONS.md`. The run needs the trust
   root in the environment as step 4 names it; for a local evidence run
   the selftest's throwaway-key shape serves.

`make libkaryos-release-check` runs steps 1 and 2 into
`target/release-artifacts`; CI's "libkaryos release artifact" job runs it
on every push for x86_64 and aarch64 Linux, so a commit that breaks the
artifact or its conformance run fails before a release. It signs and
publishes nothing.

The soname policy is owner item 48's ruling: the soname carries `0.y`
before 1.0 and the major from 1.0 on (`scripts/package-libkaryos.sh`).
The ABI manifest, `share/karyos/abi-manifest.txt` in the package and
`crates/karyos-ffi/abi/manifest.txt` in the tree, gives every public
struct's size, alignment and field offsets, every constant's value, and
every other declaration of the header (prototypes, inline functions'
signatures, callback and other typedefs) as written; a header it cannot
parse is an error. `make abi-manifest-check` (in pre-push) fails when the
header no longer matches the committed manifest, and when the manifest
differs from the last released one, `crates/karyos-ffi/abi/released/<abi>.txt`,
without a higher ABI version (owner item 48). At each release, the
manifest is copied there as the released ABI version's and committed.

The conformance test kit (`make libkaryos-testkit`) is not a release
package: its `MANIFEST` says `release_package=no` and its `README` says
so. It is never put in a release directory.

### Registry check

Owner item 44 asks for a check of registry control and policy before
publication, under the candidate names of
`quantstratum-docs: owner-decisions/2026-10-21/decisions.md:214` to
`:226`. It is read-only: anonymous requests with a User-Agent naming the
project, no account, and nothing reserved. "Free" means the registry
lists nothing under the name; it is not a reservation, and the names stay
open to anyone until they are published.

| Checked | Registry | Name | Result |
| --- | --- | --- | --- |
| 2026-10-28 | PyPI | `karyos` | free |
| 2026-10-28 | PyPI | `quantstratum-karyos` (fallback) | free |
| 2026-10-28 | NuGet | `Karyos` | free |
| 2026-10-28 | NuGet | `QuantStratum.Karyos` (fallback) | free |
| 2026-10-28 | Maven Central | `com.quantstratum:karyos` | free (no artifact); control of the `com.quantstratum` namespace, which Central verifies by domain, is unknown |
| 2026-10-28 | Maven Central | `io.github.quantstratum` (fallback) | free (no artifact); its control is unknown |
| 2026-10-28 | Go module proxy | `github.com/quantstratum/karyos-go` | free (no public module) |
| 2026-10-28 | GitHub | `quantstratum/karyos-go` | unknown: an anonymous request cannot tell a missing repository from a private one |
| 2026-10-28 | crates.io | `karyos`, `libkaryos` | free |
| 2026-11-23 | PyPI | `karyos`, `quantstratum-karyos` | free (404) |
| 2026-11-23 | NuGet | `Karyos`, `QuantStratum.Karyos` | free (404) |
| 2026-11-23 | Maven Central | `com.quantstratum`, `io.github.quantstratum` | free (no artifact); namespace control still unknown |
| 2026-11-23 | Go module proxy | `github.com/quantstratum/karyos-go` | free (404) |
| 2026-11-23 | GitHub | `quantstratum/karyos-go` | unknown (404 anonymously) |
| 2026-11-23 | crates.io | `libkaryos`, `karyos-trace`, `karyos-codec-derive` | free (404); `karyos` published, owners list names only `joaquinbejar` |

The C++ names (CMake `karyos`; Conan and vcpkg deferred) are not
registry names and are not checked. Each binding's own release repeats
the check for its names before it publishes.

## Publishing to crates.io

The core crates are published to crates.io as alpha prereleases
(quantstratum-docs: `karyos/adr/0068-publish-the-core-crates-to-crates-io-as-alpha.md`).
The four points that were open before the first publication were
answered by the owner on 2026-11-17, when 0.1.0-alpha.3 was published
(karyos#622):

| Point | Answer (2026-11-17) |
| --- | --- |
| Which crates, in which order | The facade and everything it depends on, in dependency order: `karyos-sys`, `karyos-protocol`, `karyos-codec`, `karyos-client`, `karyos-io`, `karyos-archive`, `karyos-cluster`, `karyos`; and, from the alpha after 0.1.0-alpha.3, `karyos-trace` after `karyos-protocol` (its one Karyos dependency) for karyos-insights (ADR-0068, INS-Q4; karyos#997); and, from 0.1.0-alpha.4, `karyos-codec-derive` after `karyos-codec` and before `karyos-archive`, which depends on it since karyos#661 (owner decision 2026-11-23, karyos#1206; ADR-0108), required, with `karyos-codec`, at the exact workspace version (`=0.1.0-alpha.N` in the workspace `Cargo.toml`) so a registry build never mixes a derive of one alpha with the codec runtime of another; and, from 0.1.0-alpha.5, `karyos-cluster-sim` after `karyos-cluster` and before `karyos`: it depends on `karyos-cluster` and `karyos-archive`, and nothing published depends on it (owner decisions D66 and D67, karyos#748, karyos#1342); and, from 0.1.0-alpha.8, `karyos-driver` after `karyos-io` and before `karyos-archive`: it depends on `karyos-sys`, `karyos-protocol`, `karyos-client` and `karyos-io`, and nothing published depends on it. It is published for its first consumer outside the workspace, the Python binding, as an internal and unstable crate that is not supported surface (ADR-0135, owner decisions of 2026-12-08; karyos#1447). Every other crate keeps `publish = false`; and, from the alpha after 0.1.0-alpha.8, `karyos-feed` after `karyos-driver` (no Karyos dependency) and `karyos-sbe` after `karyos-feed` (its one Karyos dependency), for their first consumers outside the workspace, Market Data in MD1 and the Trading Kit in T2 (ADR-0137, owner decisions of 2026-12-19; karyos#1461). Both are internal and unstable, not supported surface. `karyos-sbe` requires `karyos-feed` at the exact workspace version (`=0.1.0-alpha.N`). The owner accepted the procedure of the first upload, ADR-0137 decisions 8 to 10, on 2026-12-22 (D136), and authorised the upload for 0.1.0-alpha.9 only (D140) |
| Version scheme | `0.1.0-alpha.N`, the workspace version, the same for every published crate |
| Ownership | The owner's crates.io account |
| Gate that authorised 0.1.0-alpha.3 | For alpha.3 only, a written exception: `CHANGELOG_RELEASE=1 make pre-push` run locally at the release head, plus `cargo publish --dry-run`, while hosted CI was off (karyos#623). Later releases run the full release gates of this file or record their own written exception |

### Procedure

1. Run the gates of "Release gates" at the release head and record each
   in the Evidence table of the release notes; for a release covered by
   a written exception (as 0.1.0-alpha.3 was), run at least
   `CHANGELOG_RELEASE=1 make pre-push` and name the gates not run.
2. Run the ADR-0033 admission review of the resolved normal and build
   graph of the published crates, `cargo tree --locked -e normal,build`
   over the published packages, and record it below with its date and head.
   A family outside ADR-0033 and its admitted successors blocks the
   publication. The review also runs `cargo deny check` (advisories, bans,
   licenses, sources) at the release head and records its result in the
   row, with the cargo-deny version and the date of the advisory database:
   `make pre-push` and the release gates do not run cargo-deny, and the
   hosted job is informational. An open advisory or a yanked crate blocks
   the publication.
3. Check the crate names. A name not yet published by the owner account
   must be free on crates.io; a published name must be owned by the
   owner account. Record the result below. On 2026-12-08 `karyos-driver`
   was neither: another account (`Gusmtnz78`) had uploaded its
   0.1.0-alpha.4 and was its only owner. The owner decided on 2026-12-08 (ADR-0135 decisions 4
   and 5; karyos#1447):
   - The owner account alone owns it on crates.io, as it does every other
     published crate. `Gusmtnz78` adds `joaquinbejar`, the owner accepts
     the invitation, and then `Gusmtnz78` is removed. The upload of
     0.1.0-alpha.8 waits until the owners list is `joaquinbejar` alone.
   - Its 0.1.0-alpha.4 is not this project's release and is yanked, by its
     uploader or by the owner account once it owns the crate. This
     project's first version of the crate is 0.1.0-alpha.8, and the notes
     of 0.1.0-alpha.8 say so.

4. Run one dry run over all the published crates together:
   `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-feed -p karyos-sbe -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`.
   Cargo packages them as one set and verifies each against the others'
   packaged sources, so it checks the new versions before any is on the
   index; a separate dry run per crate cannot, because a dependant's new
   dependency version is not published yet.
   Then check the packaged requirements of the codec pair: in every
   packaged manifest that names them,
   `tar -xzOf target/package/tmp-crate/<crate>-<version>.crate <crate>-<version>/Cargo.toml`
   (a joint dry run of cargo 1.99 leaves the packaged crates in
   `target/package/tmp-crate/`, and the unpacked trees beside it)
   requires `karyos-codec` and `karyos-codec-derive` as `=<version>`
   (ADR-0108). From 0.1.0-alpha.10 this holds for every requirement of a
   published crate on another one. Any other requirement blocks the upload.
   Then run the same joint dry run again with the facade's features,
   `... -p karyos --features karyos/archive,karyos/cluster`: from
   0.1.0-alpha.7 `karyos::archive` and `karyos::cluster` are published
   surface behind those features (karyos#1427), and a dry run with the
   default features packages `karyos` without compiling them. In the
   packaged `karyos` manifest of that run, check that `karyos-archive` and
   `karyos-cluster` are optional dependencies with the requirement
   `=<version>` of this release, and that its `[features]` names
   `archive = ["dep:karyos-archive"]` and
   `cluster = ["dep:karyos-cluster"]`. A failure blocks the upload. Each
   of the two dry runs is an Evidence row.
5. Merge the release pull request, then compare the merge commit's
   tree with the tree of the head the reviews and the SHA reply approve:
   `git rev-parse <merge commit>^{tree}` prints that tree, or the merge
   commit is not tagged and a pull request that restores the approved
   tree merges first. A release branch that contains its own merge of a
   pull request's head merges main in once that pull request has merged
   into main, before the release pull request merges, and the gates run
   again if that merge changes the tree. With two merge bases GitHub's
   merge can bring back what the branch changed after them: the merge of
   karyos#1442 (`890fc0d7`) restored the changelog fragment its release
   commit had folded, and karyos#1445 removed it before the tag.
   Tag the release, then `cargo publish --locked -p <crate>` in the order
   above. Before publishing the next crate, wait until the previous one
   is in the index: `cargo info <crate>@<version>` (or
   `cargo search <crate>`) shows the new version. A crate whose
   dependency is not yet indexed fails to publish; rerun it once the
   index has it, never skip it.
6. From a scratch project outside the workspace, `cargo new`, add
   `karyos = "=<version>"` and, from 0.1.0-alpha.8,
   `karyos-driver = "=<version>"` and, from 0.1.0-alpha.9,
   `karyos-sbe = "=<version>"`, which also pulls `karyos-feed`, none of
   which a path from `karyos` reaches, then run `cargo build`: the
   published graph resolves and builds from the registry alone. Record the result as an Evidence row.
7. From 0.1.0-alpha.11, write the directories of this release for the
   releases after it (ADR-0152 section 8, karyos#1717): in a clean worktree
   of the tag,
   `cargo test -p karyos-cluster --locked --test release_directories -- --ignored --exact write_the_directories_of_this_release`
   makes `crates/karyos-cluster/tests/directories/<version>.txt`, and a pull
   request adds that file alone. The tests of the next version fail without
   it. The binary that wrote it is had again from the tag.

A published version is never yanked to correct documentation; a
defect fix is a new `alpha.N`.

### Publication of `karyos-feed` and `karyos-sbe`

Publication is enabled for both crates (`publish = true`, karyos#1461).
They are internal and unstable throughout alpha, with no API or
compatibility promise. The owner accepted the procedure of the first
upload, ADR-0137 decisions 8 to 10, on 2026-12-22 (D136) and on the same
day authorised the upload, the tag and the GitHub release of
`v0.1.0-alpha.9` (D140). That authorisation is for 0.1.0-alpha.9 only and
waives no condition: every gate of "Release gates" on the exact release
head, both joint dry runs, the admission review recorded for that head,
the independent review's approval of that head and the name checks below.
The upload order is that of all fourteen crates: `karyos-sys`,
`karyos-protocol`, `karyos-trace`, `karyos-codec`,
`karyos-codec-derive`, `karyos-client`, `karyos-io`, `karyos-driver`,
`karyos-feed`, `karyos-sbe`, `karyos-archive`, `karyos-cluster`,
`karyos-cluster-sim`, `karyos`. The release pull request bumps the
workspace version to `0.1.0-alpha.9` and the `karyos-feed` requirement in
`crates/karyos-sbe/Cargo.toml` to `=0.1.0-alpha.9`.

From 0.1.0-alpha.10 on both names are published, so the state that each
check below expects is "Owned". Each release needs the owner's own approval
of its upload, and moves the `karyos-feed` requirement with the workspace
version, as it does the exact requirements of the workspace `Cargo.toml`.

Before the release pull request, check both names on crates.io. Record the
date, time and anonymous read only answer for each in the "Crate name
check" table. Use these same four states on every check.

- Absent. The registry reports no crate. Record it as absent. The
  [first real upload registers the name](https://doc.rust-lang.org/stable/cargo/reference/publishing.html#before-publishing-a-new-crate).
  A read cannot reserve it. Never upload a placeholder.
- Owned. The only owner is `joaquinbejar`. Record the versions. Treat
  any version unaccounted for by project releases as an incident.
- Collision. The owners list includes another account, or the registry
  rejects the upload because of the name. The owner decides how to
  resolve a collision.
- Uncertain. Any other result, including a timeout, unreadable owners
  list or conflicting answers.

A collision or uncertainty for either name stops both uploads. Follow
steps 1 to 5 above with the following additions.

- Check that the packaged `karyos-sbe` manifest requires `karyos-feed` as
  `=<version>`. The path dependency in `crates/karyos-sbe/Cargo.toml`
  names that version, and each release moves it with the workspace
  version.
- Verify that `THIRD-PARTY-NOTICES.md` with the IronSBE MIT notice is
  present inside the packaged `karyos-sbe` `.crate` archive.
- Include both `-p karyos-feed` and `-p karyos-sbe` in both joint dry
  runs, the default feature run and the `karyos/archive,karyos/cluster`
  facade check.
- Upload only with the gates and the admission review of both crates at
  the exact release head (steps 1 and 2), the independent review's
  approval of that head (step 5) and the owner's explicit publication
  approval for that release.
- From the release tag, check both names again immediately before
  uploading `karyos-feed`. Check `karyos-sbe` again immediately before
  its own upload. A problem at that last check stops `karyos-sbe`.
  Record the answers in the release evidence. Each check must be the
  last step before its upload command. Repeat it if anything intervenes.
- Record the SHA-256 of the actual `.crate` file submitted by each
  command. Never repackage to compute it. Immediately after each upload,
  record the date, time, owners list, version, index entry, yanked status
  and registry checksum. Require `joaquinbejar` alone, the exact version
  visible in the index and not yanked, and a matching checksum. A failed
  or unreadable check stops the release. Only upload `karyos-sbe` once
  `karyos-feed` passes every check.
- Rerun step 5 only for a confirmed dependency indexing failure. Confirm
  that the failed command uploaded nothing, the dependency is now indexed
  and the recorded authorisation still applies to that upload of the same
  version from the same head and tag. For `karyos-sbe`, first verify
  `karyos-feed` again. Repeat the name checks immediately before rerunning
  the command. Never repeat a published version.
- Any other incident stops the release. Preserve partial evidence and
  reconcile the registry state without uploading. An absent version or
  name after a timeout does not establish that the upload failed. Once
  the outcome is conclusive, require an explicit disposition under the
  existing rules. Only the owner can authorise uploads. The earlier
  authorisation alone cannot restart the release.
- After upload, verify a clean scratch project outside the workspace that
  builds from the registry with exact `karyos-sbe = "=<version>"` (which
  also pulls `karyos-feed`).
- Record only real, observed outputs from that release head. Never record
  placeholder or assumed evidence.

### Admission review of the published graph

| Date | Head | Resolved normal and build graph outside the workspace | Result |
| --- | --- | --- | --- |
| 2026-11-19 | `v0.1.0-alpha.3` (b7b37d41) | `thiserror` 2.0.21, `thiserror-impl` 2.0.21 (proc macro), `syn` 3.0.8, `quote` 1.0.47, `proc-macro2` 1.0.107, `unicode-ident` 1.0.26; all from crates.io | Admitted: `thiserror` is an ADR-0033 family for every crate; `syn`, `quote`, `proc-macro2` and `unicode-ident` enter only as the build time graph of the `thiserror-impl` proc macro and ship no runtime code. Licences: MIT OR Apache-2.0, and `unicode-ident` adds Unicode-3.0. Build scripts (`thiserror`, `proc-macro2`, `quote`) compile no C or C++ |
| 2026-11-20 | main `f468d88a`, `karyos-trace` added (karyos#997) | `karyos-trace` reaches `karyos-protocol` and `karyos-sys` (both published), `thiserror` 2.0.21 and its proc macro graph (`thiserror-impl`, `syn` 3.0.8, `quote` 1.0.47, `proc-macro2` 1.0.107, `unicode-ident` 1.0.26): `cargo tree --locked -e normal,build -p karyos-trace` | Admitted: no package outside the 2026-11-19 row; the published graph gains no family |
| 2026-11-23 | release branch for `v0.1.0-alpha.4` (main `536650a5`) | the 2026-11-19 row's packages, plus: through `karyos-protocol`, `sha2` 0.11.1, `hmac` 0.13.0 and `zeroize` 1.9.2 with their graph (`digest` 0.11.3, `block-buffer` 0.12.1, `crypto-common` 0.2.2, `hybrid-array` 0.4.15, `typenum` 1.20.1, `cpufeatures` 0.3.1, `cfg-if` 1.0.5, `libc` 0.2.190, `ctutils` 0.4.8, `cmov` 0.5.4, `subtle` 2.6.1); through `karyos-archive`, `ed25519-dalek` 3.0.0, `curve25519-dalek` 5.0.0, `ed25519` 3.0.0, `signature` 3.0.0 and the build dependencies `rustc_version` 0.4.1 and `semver` 1.0.28; all from crates.io: `cargo tree --locked -e normal,build -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-archive -p karyos-cluster -p karyos` (aarch64; on x86_64 `curve25519-dalek` adds the proc macro `curve25519-dalek-derive` 0.1.1) | Admitted: `sha2`, `hmac` and `zeroize` enter `karyos-protocol` under their R8 record, owner decision D51 (2026-11-23, quantstratum-docs#990, `karyos/reviews/dependency-admission-wire-auth-hmac.md`); `ed25519-dalek` and `sha2` enter `karyos-archive` under owner decision ACS 71206 (2026-11-12, `karyos/reviews/dependency-admission-ed25519-archival.md`, `dependency-admission-sha2.md`); each transitive crate is listed with its record in `deps/dependencies.md`, where this pull request adds `ctutils` and `cmov`, which `digest` 0.11.3 brought with the `hmac` lock and which the D51 record names as `hmac`'s constant time comparison. Licences: MIT OR Apache-2.0, Apache-2.0 OR MIT, BSD-3-Clause (`curve25519-dalek`, `subtle`) and Unicode-3.0 (`unicode-ident`). Build scripts (`libc`, `curve25519-dalek`, and those of the 2026-11-19 row) emit `cfg` flags and compile no C or C++ |
| 2026-12-04 | release branch for `v0.1.0-alpha.5` (main `f7119f41`; main `844fb48d`, merged later for karyos#1348, changes no manifest and no lockfile; the lockfiles then moved `curve25519-dalek` and `pin-project-lite` in this branch, karyos#1345), `karyos-cluster-sim` added (karyos#748) | the 2026-11-23 row's packages, each at the same version except `curve25519-dalek`, which moves from 5.0.0 to 5.1.0 for RUSTSEC-2026-0620 (published 2026-11-29: the AVX-512 IFMA backend of 5.0.0 can return a wrong point; 5.1.0 is admitted in its place by owner decision D78 of 2026-12-04; karyos#1345), less `hmac` 0.13.0, which is now a dev dependency only (`karyos-protocol` writes its HMAC over `sha2`), plus: through `karyos-protocol`, `aes-gcm-siv` 0.12.1, `aes` 0.9.4 and `polyval` 0.7.3 with their graph (`aead` 0.6.1, `cipher` 0.5.2, `inout` 0.2.6, `cpubits` 0.1.1, `ctr` 0.10.1, `universal-hash` 0.6.1; `ctutils` 0.4.8 and `cmov` 0.5.4 now enter under `aes-gcm-siv` and `universal-hash`); `karyos-cluster-sim` reaches `karyos-archive`, `karyos-cluster` (both published) and `thiserror`, and no package of its own; all from crates.io: `cargo tree --locked -e normal,build -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos` (aarch64 macOS; with `--target x86_64-unknown-linux-gnu` or `--target aarch64-unknown-linux-gnu` the graph adds `rustix` 1.1.6, `bitflags` 2.13.2 and `linux-raw-sys` 0.12.1, locked at the same versions at `v0.1.0-alpha.4`, and on x86_64 the proc macro `curve25519-dalek-derive` 0.1.1 with `syn` 2.0.119) | Admitted: `aes-gcm-siv`, with `aes` and `polyval` declared beside it only to enable `zeroize`, enters `karyos-protocol` under its R8 record, owner decision D53 (2026-11-25, `karyos/reviews/dependency-admission-aead-gcm-siv.md`, ADR-0114), which names `aead`, `cipher`, `inout`, `cpubits`, `ctr` and `universal-hash` as the transitive crates admitted with it; `deps/dependencies.md` had the three direct rows, and this pull request adds the six transitive crates, which were missing from the record. No other package is outside the 2026-11-23 row, and `karyos-cluster-sim` adds no family. `rustix`, with `bitflags` and `linux-raw-sys`, is an ADR-0033 family on Linux (`deps/dependencies.md`). Licences: those of the 2026-11-23 row; the nine crates added are MIT OR Apache-2.0 or Apache-2.0 OR MIT. None of the nine has a build script (`deps/dependency-inventory.json`). The optional `uring` and `xdp` features of `karyos-io`, off by default, are outside this default feature graph, as in the earlier rows; their graphs are recorded in `deps/dependencies.md`: the `io-uring` and `aya` rows, and the paragraph on the eight transitive crates of `aya`, which this pull request adds. `cargo deny check` (cargo-deny 0.20.2, advisory database `8dd68b7` of 2026-12-04) at the release tree: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock` and for `eval/raft-candidates/Cargo.lock`. Before the update it failed on advisories, at trees `9bfae167` and `df61a956`, with RUSTSEC-2026-0620 on `curve25519-dalek` 5.0.0 and with `pin-project-lite` 0.2.17, yanked on 2026-12-02 (outside the published graph: it enters under `tracing` and the HTTP stack of the unpublished crates); `cargo update -p curve25519-dalek --precise 5.1.0` and `cargo update -p pin-project-lite` (to 0.2.19) each moved that one package in both lockfiles. 5.1.0 has the licence, the dependencies and the build script of 5.0.0 |
| 2026-12-06 | release branch for `v0.1.0-alpha.6` (main `b23f4269`) | the 2026-12-04 row's packages, each at the same version. Since `v0.1.0-alpha.5` no `Cargo.toml` and no lockfile changed but for the workspace version, and the command of that row, `cargo tree --locked -e normal,build` over the eleven published packages, lists the same packages at `v0.1.0-alpha.5` and at this tree, the workspace version apart: 39 outside the workspace on the x86_64 Linux host, 37 with `--target aarch64-unknown-linux-gnu` and 34 with `--target aarch64-apple-darwin` | Admitted: no package outside the 2026-12-04 row; the published graph gains no family. `cargo deny check` (cargo-deny 0.20.2, advisory database `7720381` of 2026-12-05) at the release tree: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock` and for `eval/raft-candidates/Cargo.lock` |
| 2026-12-07 | release branch for `v0.1.0-alpha.7` (main `cc28e11a` with karyos#1440's head `86f36a4f` merged into it, `312c3311`) | the 2026-12-06 row's packages, each at the same version. Since `v0.1.0-alpha.6` the lockfiles move only the workspace version and `serde_json`, 1.0.154 to 1.0.157 (karyos#1438), which is in no published crate's normal or build graph; the `karyos` facade's manifest now depends by default on `karyos-client` and `thiserror` alone and names `karyos-archive` and `karyos-cluster` as optional dependencies behind its features `archive` and `cluster` (karyos#1416, karyos#1432). The command of the 2026-12-04 row, `cargo tree --locked -e normal,build` over the eleven published packages, lists the same packages at `v0.1.0-alpha.6` and at this tree, the workspace version apart, with the default features and with `--features karyos/archive,karyos/cluster`: 39 outside the workspace on the x86_64 Linux host, 37 with `--target aarch64-unknown-linux-gnu` and 34 with `--target aarch64-apple-darwin`; none is `serde_json` | Admitted: no package outside the 2026-12-04 row; the published graph gains no family. `cargo deny check` (cargo-deny 0.20.2, advisory database `3fb8d8a3` of 2026-12-07) at the release tree: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock` |
| 2026-12-08 | release branch for `v0.1.0-alpha.8` (main `976f2e93`), `karyos-driver` added (karyos#1447) | the 2026-12-07 row's packages, each at the same version. Since `v0.1.0-alpha.7` no lockfile changes a package outside the workspace. `karyos-driver`'s normal dependencies outside the workspace are `ed25519-dalek`, `sha2`, `zeroize` and `thiserror`, already in the published graph. The command of the 2026-12-04 row over the twelve published packages, `karyos-driver` included, at this tree lists the same packages outside the workspace as over the eleven at `v0.1.0-alpha.7`, with the default features and with `--features karyos/archive,karyos/cluster`: 39 on the x86_64 Linux target, 37 with `--target aarch64-unknown-linux-gnu` and 34 with `--target aarch64-apple-darwin` (`--target <triple>`, on studiom4) | Admitted: no package outside the 2026-12-04 row; the published graph gains no family (ADR-0135). `cargo deny check` (cargo-deny 0.20.2, advisory database `35cac1c5` of 2026-12-08) at the release tree: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock` |
| 2026-12-22 | release branch for `v0.1.0-alpha.9` (main `1702333d`), `karyos-feed` and `karyos-sbe` added (karyos#1461) | the 2026-12-08 row's packages, each at the same version, plus seven, all from `karyos-sbe`: `ironsbe-core` 0.9.1 (normal and build) with `crossbeam-queue` 0.3.14 and, through it, `crossbeam-utils` 0.8.23; and on the build side alone `ironsbe-codegen` 0.9.1, `ironsbe-schema` 0.9.1, `quick-xml` 0.42.0 and, through it, `memchr` 2.8.3. `karyos-feed` has no dependency outside the workspace; `thiserror` and its proc macro graph, and the `proc-macro2` and `quote` that `ironsbe-codegen` uses, are already in the 2026-12-08 row. `cargo tree --locked -e normal,build -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-feed -p karyos-sbe -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`, at this tree with `--target <triple>`, lists outside the workspace 46 packages on `x86_64-unknown-linux-gnu` (39 at `v0.1.0-alpha.8`), 44 on `aarch64-unknown-linux-gnu` (37) and 41 on `aarch64-apple-darwin` (34), the same with the default features and with `--features karyos/archive,karyos/cluster`; without the two new crates it lists the packages of `v0.1.0-alpha.8` over its twelve, version by version (aarch64 macOS host, 2026-12-22) | Admitted: the seven enter `karyos-sbe` alone, under its IronSBE record (`karyos/reviews/dependency-admission-ironsbe.md`, owner decision ACS 71206 of 2026-11-12; ADR-0137). Licences, each read from the crate's own manifest: MIT (`ironsbe-core`, `ironsbe-codegen`, `ironsbe-schema`, `quick-xml`), MIT OR Apache-2.0 (`crossbeam-queue`, `crossbeam-utils`), Unlicense OR MIT (`memchr`). Of the seven only `crossbeam-utils` has a build script; it reads the target configuration, sets cfg flags and compiles nothing. `cargo deny check` (cargo-deny 0.20.2, advisory database `29d9e4e8` of 2026-12-22) at the release tree `100b8c82`: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock` |
| 2026-12-27 | release branch for `v0.1.0-alpha.10` (main `be6418b1`; the later merge of main `4ef2c7e8` changes no manifest and no lockfile) | the 2026-12-22 row's packages, each at the same version. Since `v0.1.0-alpha.9` the lockfiles change only the workspace version, and `Cargo.lock` gains the workspace package `karyos-io-conformance`, which is not published and has no dependency outside the workspace but `thiserror`. The command of the 2026-12-22 row lists outside the workspace 46 packages on `x86_64-unknown-linux-gnu`, 44 on `aarch64-unknown-linux-gnu` and 41 on `aarch64-apple-darwin`, the same with the default features and with `--features karyos/archive,karyos/cluster` (aarch64 macOS host, 2026-12-27) | Admitted: no package outside the 2026-12-22 row; the published graph gains no family. `cargo deny check` (cargo-deny 0.20.2, advisory database `a2b2d223` of 2026-12-27) at the release tree `030a4ac8`: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock` |
| 2026-12-31 | release branch for `v0.1.0-alpha.11` (main `d6329be8`) | the 2026-12-27 row's packages, each at the same version. Since `v0.1.0-alpha.10` no lockfile gains or moves a package outside the workspace. The command of the 2026-12-22 row lists outside the workspace 46 packages on `x86_64-unknown-linux-gnu`, 44 on `aarch64-unknown-linux-gnu` and 44 on `aarch64-apple-darwin` (41 at `v0.1.0-alpha.10`), the same with the default features and with `--features karyos/archive,karyos/cluster` (aarch64 macOS host). The three more on macOS are `rustix` 1.1.6 and, through it, `errno` 0.3.14 and `bitflags` 2.13.2: `karyos-io` now has `rustix` there too (karyos#1708), and the Linux graph had the three already | Admitted: `rustix` on macOS under its record (`karyos/reviews/dependency-admission-rustix-macos.md`, a consensus of two AI models under a delegated decision of the owner, 2026-12-28), for `karyos-io` alone. `cargo deny check` (cargo-deny 0.20.2, advisory database `3231c623` of 2026-12-30) at the release tree `35e17b4e`: `advisories ok, bans ok, licenses ok, sources ok`, for `Cargo.lock`, for `eval/raft-candidates/Cargo.lock` and for `bpf/karyos-xdp/Cargo.lock` |

Main after `v0.1.0-alpha.3` adds the ADR-0086 wire authentication
families (`ed25519-dalek`, `sha2` and their graph) to the published
crates; the 2026-11-23 row reviews them for `v0.1.0-alpha.4`.

Main after `v0.1.0-alpha.4` adds the ADR-0114 encrypted profile family
(`aes-gcm-siv` and its graph) to `karyos-protocol`; the 2026-12-04 row
reviews it for `v0.1.0-alpha.5`.

Main after `v0.1.0-alpha.5` changes no manifest and no lockfile; the
2026-12-06 row records that for `v0.1.0-alpha.6`.

Main after `v0.1.0-alpha.6` changes the facade's manifest (karyos#1416,
karyos#1432); pins `serde_json` at 1.0.157 as `karyos-control`'s
dependency and dev-dependency and moves it in two lockfiles
(karyos#1440); and gives `karyos-tools` two dev dependencies, `karyos`
with `archive` (karyos#1427) and `karyos-sys` with `test-hooks`
(karyos#1425). Of these only the facade is published; the 2026-12-07 row
records that for `v0.1.0-alpha.7`.

Main after `v0.1.0-alpha.7` makes `karyos-driver` published
(`publish = true`, karyos#1448) and changes no other manifest and no
lockfile but for the workspace version; the 2026-12-08 row records that
for `v0.1.0-alpha.8`.

Main after `v0.1.0-alpha.8` makes `karyos-feed` and `karyos-sbe`
published (`publish = true`, karyos#1461) and adds the workspace
version requirement to `karyos-feed` in `crates/karyos-sbe/Cargo.toml`;
gives every crate the workspace `homepage`; moves `serde`, with
`serde_core` and `serde_derive`, from the yanked 1.0.229 to 1.0.230 in
`Cargo.lock` and `eval/raft-candidates/Cargo.lock` (karyos#1458) and in
`bpf/karyos-xdp/Cargo.lock` (karyos#1459); and moves OpenRaft to 0.10.2
in the isolated evaluation, `eval/raft-candidates` (karyos#1472). No
published crate's normal or build graph has `serde` or OpenRaft; the
2026-12-22 row records the graph for `v0.1.0-alpha.9`.

Main after `v0.1.0-alpha.9` adds the workspace crate
`karyos-io-conformance` (`publish = false`, karyos#1566), changes no manifest
of a published crate and moves no third party package; the 2026-12-27 row
records that for `v0.1.0-alpha.10`.

Main after `v0.1.0-alpha.10` gives `karyos-io` a normal dependency on
`rustix` on macOS too, which it had on Linux and which is admitted for macOS by
a record of its own, and `karyos-cluster` one on `karyos-codec-derive`, which
is published. The other new edges are dev dependencies. No third party package
moves and none is new in a lockfile.

### Crate name check

| Checked | Names | Result |
| --- | --- | --- |
| 2026-11-17 | the eight published crates | free before publication; published the same day (crates.io `created_at` 2026-11-17) |
| 2026-11-19 | the eight published crates | owned by the owner account: the crates.io owners list of each crate (`cargo owner --list <crate>`) names only `joaquinbejar` |
| 2026-11-20 | `karyos-trace` | free: `https://crates.io/api/v1/crates/karyos-trace` answers 404 (karyos#997) |
| 2026-11-23 | `karyos-trace`, `karyos-codec-derive` | free before publication (404); the other eight owned only by `joaquinbejar` |
| 2026-11-23 | the ten published crates | after the publication of `v0.1.0-alpha.4`: each crate's owners list names only `joaquinbejar`, and each answers version 0.1.0-alpha.4 (karyos#1033, ADR-0108) |
| 2026-12-04 | the eleven published crates | `karyos-cluster-sim` free before publication: `https://crates.io/api/v1/crates/karyos-cluster-sim` answers 404 (karyos#748); the other ten owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.4 as its newest version |
| 2026-12-06 | the eleven published crates | each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.5 as its newest version, with no version yanked and no 0.1.0-alpha.6 (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 13:51Z) |
| 2026-12-07 | the eleven published crates | each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.6 as its newest version (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 15:01Z) |
| 2026-12-08 | `karyos-driver` | not free and not the owner's: `https://crates.io/api/v1/crates/karyos-driver/owners` names only `Gusmtnz78`, who uploaded its one version, 0.1.0-alpha.4, on 2026-11-28; it has no reverse dependencies (anonymous, read only). By the owner's decision of 2026-12-08 its upload waits until the owners list is `joaquinbejar` alone, and the 0.1.0-alpha.4 is yanked (step 3; ADR-0135; karyos#1447) |
| 2026-12-08 | the twelve crates of `v0.1.0-alpha.8` | the eleven of 0.1.0-alpha.7 each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.7 as its newest version; `karyos-driver` still owned only by `Gusmtnz78`, its one version 0.1.0-alpha.4 not yanked (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 14:39Z). Its upload waits for the owners list of step 3 |
| 2026-12-22 | `karyos-feed`, `karyos-sbe` | absent: `https://crates.io/api/v1/crates/karyos-feed` and `https://crates.io/api/v1/crates/karyos-sbe` each answer no crate (anonymous, read only, at 12:59Z). The first real upload registers each name (karyos#1461, ADR-0137) |
| 2026-12-22 | the fourteen crates of `v0.1.0-alpha.9` | `karyos-feed` and `karyos-sbe` still absent: the crate and its owners list each answer 404. The other twelve each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.8 as its newest version; the one version yanked is 0.1.0-alpha.4 of `karyos-driver` (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 19:59Z) |
| 2026-12-27 | the fourteen crates of `v0.1.0-alpha.10` | each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.9 as its newest version, with no 0.1.0-alpha.10; the one version yanked is 0.1.0-alpha.4 of `karyos-driver` (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 17:47Z) |
| 2026-12-30 | the fourteen crates of `v0.1.0-alpha.11` | each owned only by `joaquinbejar` (`/api/v1/crates/<crate>/owners`), each answering 0.1.0-alpha.10 as its newest version, with no 0.1.0-alpha.11; the one version yanked is 0.1.0-alpha.4 of `karyos-driver` (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only, at 23:19Z) |

## After the tag

After a release is tagged, its release notes on `main` only gain dated
Evidence rows and dated errata below the Evidence table; published rows
and statements are never rewritten. Behaviour corrections go in
`CHANGELOG.md`. Decided 2026-10-27 by QS-COORDINATOR under owner
delegation (Joaquín, 2026-10-26),
[karyos#758](https://github.com/quantstratum/karyos/pull/758).
