<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.5

Released 2026-12-04. The third crates.io publication. It adds
`karyos-cluster-sim`, the public simulation surface of the Cluster, to the
published crates (R-CORE-4; owner decisions D66 and D67; karyos#748), and
it is the first release whose `libkaryos` and `karyosd` artifacts are
signed.

## Published crates

In dependency order: `karyos-sys`, `karyos-protocol`, `karyos-trace`,
`karyos-codec`, `karyos-codec-derive`, `karyos-client`, `karyos-io`,
`karyos-archive`, `karyos-cluster`, `karyos-cluster-sim`, `karyos`. Depend
on them by the exact pre-release, for example `karyos = "=0.1.0-alpha.5"`
or `karyos-cluster-sim = "=0.1.0-alpha.5"`; a Cargo pre-release does not
match a plain `0.1` requirement. Every other crate keeps `publish = false`.

`karyos-cluster-sim` is published for the first time. It depends on
`karyos-cluster` and `karyos-archive`, and nothing published depends on
it. `karyos-codec` and `karyos-codec-derive` are still required at the
exact release (`=0.1.0-alpha.5`, ADR-0108).

## Supported API

The `karyos` facade, `karyos-client`, `karyos-archive` and the analysis
surface of `karyos-trace`, as in 0.1.0-alpha.4, plus the C ABI under its
own `0.y.z` rule. New since 0.1.0-alpha.4:

- `karyos-trace` re-exports `Stamp`, `DropRange` and `JournalError` from
  `karyos-protocol` and lists them in its supported surface, so a crate
  that depends only on `karyos-trace` can implement `JournalSource`
  (karyos#1305).
- The C ABI is 0.1.9, with `KARYOS_PROTOCOL_VERSION` 7. ABI 0.1.8 carried
  the admission protocol version 6 (karyos#738); 0.1.9 adds the Cluster
  client, `karyos_cluster_client_*`, with a typed status for every outcome
  of the deduplicated retry (karyos#698).
- The `authenticated` protection class is enabled (owner decision D56,
  karyos#648): `security=authenticated` on one unicast `endpoint`, on a
  manual `destinations` list, on a single-path multicast `group`
  (ADR-0129) and with dynamic registration (ADR-0130; owner decision D62,
  karyos#649).
- `security=encrypted` (AES-256-GCM-SIV, ADR-0114; karyos#650, karyos#651)
  parses on one unicast `endpoint` or a manual `destinations` list, with
  `mtu` at most 1408.

`karyos-cluster-sim` is the public simulation surface of R-CORE-4: a
deterministic, seeded run of the shipped Cluster node under core faults,
with the consumer's service, its history and the core's checks (`run`),
over the scheduler, network, disk and clocks the crate also exposes. Its
check of a guard kill covers the kill only up to its delivery to the
`karyos_cluster::guard_delivery::ManagedPort` the consumer supplies: the
crate has no driver, because `karyos-driver` is not published, so proving
that sends stop after a kill is the consumer's job with its own driver
(owner decision D67).

Every other published crate is internal and unstable in alpha with no
compatibility promise. Supported or not, alpha APIs, wire formats,
shared-memory layouts and the C ABI will change.

## Compatibility with 0.1.0-alpha.4

- **Admission.** The admission protocol version is 7
  (`karyos::PROTOCOL_VERSION`, `KARYOS_PROTOCOL_VERSION` 7): a client or
  driver of 0.1.0-alpha.4 (version 5) is refused at admission with the
  typed `IncompatibleVersion`, in either direction, and each refusal names
  the driver's version. Upgrade clients and the driver together.
- **Frames.** The frame version is 1 on both. A `karyos:udp` publication
  on one release's `karyosd` and a subscription on the other's
  interoperate in both directions (Evidence, the wire compatibility
  matrix).
- **C ABI.** 0.1.9, on the same `0.1` line as 0.1.0-alpha.4's 0.1.7. A
  client compiled against the 0.1.7 header runs on the 0.1.9 library; a
  client compiled against the 0.1.9 header refuses the 0.1.7 library at
  `karyos_abi_version`. The released manifest is
  `crates/karyos-ffi/abi/released/0.1.9.txt`.
- **Source.** `karyos_protocol::channel::ChannelAuthority` has a new
  public field, `require_abort_ack` (karyos#648), and
  `TimedNetworkUnsupported::CancelOnDeadline` is removed: cancel on
  deadline is now served on a timed network publication (karyos#625).
- **Cluster log.** `SessionBounds` is written as version 2 of schema 5
  (karyos#750). This release replays a log whose bounds are version 1
  under the earlier rules; an earlier build stops at a version 2 entry.

`karyos-tools compat column:0.1.0-alpha.4 column:main` decides the pair
surface by surface. The matrix
(`crates/karyos-tools/compat/matrix.toml`) carries 0.1.0-alpha.5 as its
`main` column, not under its own name: it refuses two columns with one
tuple, and its test pins `main` to the build, so at the release head
`main` is this release's tuple. The pull request that first changes
main's tuple copies it into a `0.1.0-alpha.5` column (`RELEASING.md`, the
wire compatibility matrix row). 0.1.0-alpha.3 has no column: it was
released under a written exception without the two-build gate, so no pair
with it was observed, and the matrix lists it as not covered. Recordings,
group journals, Cluster logs and configuration files are not tested
across the two releases.

## Dependencies

The published graph gains the ADR-0114 encrypted profile family through
`karyos-protocol`: `aes-gcm-siv`, with `aes` and `polyval` (owner decision
D53, quantstratum-docs `karyos/reviews/dependency-admission-aead-gcm-siv.md`).
`hmac` leaves it. `karyos-cluster-sim` adds no external package. The
admission review is in `RELEASING.md`, "Admission review of the published
graph". `deps/dependencies.md` now also names the transitive crates of two
families that were admitted but not listed there: six under `aes-gcm-siv`,
and eight under `aya`, which only the optional `xdp` feature of
`karyos-io` reaches.

The lockfiles move two crates for reasons of their own. `curve25519-dalek`
goes from 5.0.0 to 5.1.0 for RUSTSEC-2026-0620: the AVX-512 IFMA backend
of 5.0.0, chosen at compile time on x86_64 with `avx512ifma` and
`avx512vl`, can return a wrong point from a scalar multiplication. Owner
decision D78 (2026-12-04, quantstratum-docs
`owner-decisions/2026-12-04/owner-decisions-2026-12-04.md`) admits 5.1.0
in place of 5.0.0 in the signature graph of `ed25519-dalek`.
`pin-project-lite` goes from 0.2.17, yanked on 2026-12-02, to 0.2.19.
`cargo deny check` is now a step of the publication procedure
(`RELEASING.md`), and its run is an Evidence row.

## libkaryos and karyosd

Attached to the GitHub release of `v0.1.0-alpha.5`, built by
`scripts/release-libkaryos.sh` at the tag for aarch64 and x86_64 Linux and
aarch64 macOS, as in 0.1.0-alpha.4:

- `libkaryos-<abi>-0.1.0-alpha.5-<triple>.tar.gz`: the header, static and
  shared libraries, pkg-config files and the ABI manifest
  (`contents=library`, `excludes=karyosd`).
- `karyosd-0.1.0-alpha.5-<triple>.tar.gz`: the driver daemon alone
  (`contents=karyosd`, `excludes=libkaryos`).
- `SHA256SUMS` per host.

**Signed.** Each archive and each `SHA256SUMS` has a detached, armored
OpenPGP signature beside it, `<file>.asc`, made by
`scripts/sign-release.sh` with the release key (owner decisions D63 and
D64; karyos-deploy ADR-0022, which replaces ADR-0003's `cosign` and
PKCS #11 token). This replaces the signing deferral of 0.1.0-alpha.4.
Verify a release directory offline with `scripts/verify-release.sh`: it
checks `SHA256SUMS` against the archives, then each signature against the
release key's public export, pinned by its full fingerprint. Both
MANIFESTs still say `signed=no`: a signature is a file beside the
archive, never inside it.

## Known limits

**Accepted residual: authenticated multicast (owner decision D65).** On an
authenticated multicast channel an image's sender is the `publisher_id`
its `group` key names, read with `EmbeddedDriver::network_image_sender`;
attribution is by key, never by source address or session id. ADR-0129
binds no session id or address to a key. Before sender A's first verified
SETUP reaches a receiver, another authorised sender B of the same channel
may therefore occupy A's address and session at that receiver. B's data is
always attributed to B, never to A, and A is held off that session only
until B's image retires. The owner accepts this residual; closing it at
the wire would need a new ADR.

## Changes

See the `0.1.0-alpha.5` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about
latency on physical hosts.

The release-gate rows were run on tree `6aa707f3`
(`6aa707f36ca291c5a52d5fa8486c6e4807f78c78`, the head of karyos#1345
before the last edit of this file): main `844fb48d` merged into the
release branch, with the version, changelog, records, released ABI
manifest and matrix column of this release, the two lockfile updates of
"Dependencies" and the admitted version of `curve25519-dalek` in the crate
graph test. The release head differs from that tree only in
documentation, in two files: this file (the last paragraph of
"Dependencies" and this section) and `RELEASING.md` (the record of the
earlier gated trees, in its paragraph on 0.1.0-alpha.5). No crate compiles
or packages either, and no gate reads them: `make fmt-check`,
`make lint-sync`, `make deps-check` and
`CHANGELOG_RELEASE=1 make changelog-check` pass on the release head. Every
row of the first table is for that tree; none is historical. Each job ran
under its host's gate lock with its timeout inside the lock, from a fresh
clone with no target directory and, in Docker, a fresh target volume, at
the pinned toolchain: Rust 1.99.0 on the hosts, with
`RUSTUP_AUTO_INSTALL=0`, and in the `rust:1.99` image, which installs
1.99.0 from `rust-toolchain.toml`.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2 (Darwin 27.2.0) arm64 | tree `6aa707f3` | Exit 0: 322 test suites, 7355 passed, 0 failed, 48 ignored; no warning; `abi manifest: 0.1.9, 22 structs, 172 constants, 84 declarations: matches; the same as released ABI 0.1.9`; 2631 s |
| The Loom models marked `#[ignore]` | `make loom-full`: `RUSTFLAGS="--cfg loom" cargo test -p karyos-sys --release --locked --test 'loom_*' -- --include-ignored` | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0: 212 passed, 0 failed, 0 ignored over the 40 `loom_*` binaries, `a_transferred_gauge_is_never_mixed` included; 1730 s |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked`, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`), in 10 shards of `--exact` names: the 1021 names of `-- --list`, sorted bytewise (`LC_ALL=C sort`), name `i` from 0 to shard `i mod 10 + 1`. The 10 shards ran in parallel inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0 on every shard: 1019 passed, 0 failed, 2 ignored. Shard 1: 102 passed, 1 ignored, 1703 s; shards 2 to 9: 102 passed each, in 617 s, 681 s, 498 s, 575 s, 878 s, 913 s, 802 s and 1497 s; shard 10: 101 passed, 1 ignored, 1040 s. The names the shards ran are exactly the 1021 of the list, none missing and none twice. 1717 s under the lock: 11 s for the list step, 1706 s for the shards |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked`, same Miri and rustc, in shards per `crates/karyos-ffi/MIRI.md`: 6 library shards of `--exact` names (the 199 names of `-- --list`, sorted bytewise, name `i` from 0 to shard `i mod 6 + 1`), one shard for the integration tests (`--test abi --test cluster_alloc --test conformance --test connect --test driver --test outcomes`) and one for the doc tests (`--doc`). The 8 shards ran in parallel inside one hold of the host lock, each with its own timeout of 3600 s | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0 on every shard: 155 passed, 0 failed, 71 ignored. Library, 139 passed and 60 ignored: shard 1, 25 passed, 9 ignored, 310 s; shard 2, 25 and 8, 639 s; shard 3, 21 and 12, 152 s; shard 4, 23 and 10, 783 s; shard 5, 22 and 11, 373 s; shard 6, 23 and 10, 264 s. The names the library shards ran are exactly the 199 of the list, none missing and none twice. Integration, 16 passed and 11 ignored in 272 s: `abi` 5 passed; `cluster_alloc` 1; `conformance` 4 passed, 8 ignored; `driver` 6 passed, 3 ignored; `connect` and `outcomes` run nothing on macOS. Doc tests: none, 1 s. The ignored tests are the ones the crate marks `ignore` under Miri (`MIRI.md`). 798 s under the lock: 11 s for the list step, 787 s for the shards |
| The simulator sweep | `make sim`: `KARYOS_SIM_SEED= KARYOS_SIM_SEEDS=2000 cargo test -p karyos-sim --release --locked --test scenarios --test uring_model --test xdp_model` (seeds 1 to 2000) | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 binaries; 28 s |
| The Linux tests | `scripts/linux-test.sh --clean --workspace --all-features --locked --no-fail-fast` | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `6aa707f3` | Exit 0: 269 test suites, 7641 passed, 0 failed, 62 ignored; 2951 s |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, clippy 0.1.99 (`b940084d7e`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `6aa707f3` | Exit 0, no warnings; 66 s |
| The netem tests | `scripts/netem-test.sh` (Docker with `NET_ADMIN`; profile `limit 100000 loss 2% reorder 10% 50% delay 1ms duplicate 1%`) | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `6aa707f3` | Exit 0: 13 passed, 0 failed, 0 ignored: the 12 tests of `net::e2e::netem`, N1 to N11 with two for N6, and `net::netem::netem_shapes_the_loopback`; 79 s |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0 each: libkaryos 0.1.9, soname `@rpath/libkaryos.0.1.dylib`, protocol 7, 79 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles with `KARYOS_E_CLOSED`; 33 s, 2 s and 2 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'` |
| The binding conformance suite | `scripts/linux-test.sh --clean -p karyos-ffi --all-features --locked --test conformance` | swarmer03 and flumix, each Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `6aa707f3` | Exit 0 on each host: 14 passed, 0 failed, 0 ignored, `every_scenario_passes_at_the_library_abi_version` included; 145 s on swarmer03 (load average 1.00 at the start) and 140 s on flumix (9.52). An earlier run at this tree failed on one test under host load: karyos#1351 and the dated line under this table |
| The wire compatibility matrix | `KARYOS_COMPAT_TARGET=karyos-compat-target-rel-a5-gate4 scripts/compat-test.sh <worktree of v0.1.0-alpha.4> 0.1.0-alpha.4` | swarmer03, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `6aa707f3` against `v0.1.0-alpha.4` (`72e0b812`) | Exit 0, 0 failures. Admission: refused in both directions, `IncompatibleVersion { driver: Some(5) }` for this tree's client on the 0.1.0-alpha.4 driver and `IncompatibleVersion { driver: Some(7) }` the other way; the negative check with no driver is not a refusal (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions, and in both same-build controls. C ABI: a 0.1.7 header's client runs on the 0.1.9 library; a 0.1.9 header's client refuses the 0.1.7 library. 241 s |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0: 2 passed, 0 failed (`cnc::journal_tests`); 7 s |
| Advisories, bans, licences and sources | `cargo deny check` and `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check`, cargo-deny 0.20.2, advisory database `8dd68b7` of 2026-12-04 | studiom4, macOS 27.2 arm64 | tree `6aa707f3` | Exit 0 each: `advisories ok, bans ok, licenses ok, sources ok` for `Cargo.lock` and for `eval/raft-candidates/Cargo.lock`; no error, and only `warning[duplicate]` diagnostics (3 and 18); 1 s each |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos`, cargo 1.99.0 | swarmer03, Linux 7.0.0-44-generic x86_64, clean clone | tree `6aa707f3` | Exit 0: 11 crates packaged and verified against one another's packaged sources, each upload aborted by the dry run; 112 s |
| Packaged requirements of the codec pair | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.5.crate <crate>-0.1.0-alpha.5/Cargo.toml` for each of the 11 | swarmer03 | tree `6aa707f3` | `karyos-archive` requires `karyos-codec` and `karyos-codec-derive` as `=0.1.0-alpha.5`; `karyos-cluster` requires `karyos-codec` as `=0.1.0-alpha.5`; no other packaged manifest names either (ADR-0108) |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners`, anonymous, read only | crates.io, 2026-12-04 | n/a | `karyos-cluster-sim` free (404); the other ten owned only by `joaquinbejar`, each at 0.1.0-alpha.4 |

2026-12-04: the first run of the binding conformance suite at tree
`6aa707f3`, on swarmer03, failed, exit 101 after 151 s, with 13 passed and
1 failed. `the_runner_keeps_its_karyosd_client_served_between_scenarios`
gave up at its 20 s deadline for a client of the `karyosd` it had started
(`archive-replay provisioning: no client of karyosd (status 303)`,
`KARYOS_E_TIMEOUT`) while other jobs loaded the host; four minutes later
its load average was 3.62, 5.31 and 4.40 over 1, 5 and 15 minutes. Nothing
changed between that run and the next ones: the test alone passed at the
same tree (79 s), the two full runs of the row above passed, and the same
test passed in the Linux tests row on flumix. karyos#1351 tracks the
test's sensitivity to host load; this release does not fix it.

### The earlier gated trees

The gates ran on three trees before the one above. Each time the tree
moved, it changed something a gate compiles or checks, so every gate was
run again from the start. The rows below are history, not run at the
release head; every other gate passed on the tree its row names, and the
table above replaces them.

- `9bfae167` (`9bfae167b12d7e7b08b6d43dd83e8d371aea5b2f`: main `f7119f41`
  with this release's changes). Two gates failed, each with an issue of
  its own. karyos#1348 fixed both on main, in `karyos-driver`,
  `karyos-sys` and `scripts/netem-test.sh`, and the release branch merged
  main `844fb48d`.
- `df61a956` (`df61a956e0b2c7783fc3cf79a680c63814134bb4`). Every gate
  passed. The review of karyos#1345 then found what `cargo deny check`,
  not yet a step of the procedure, reports on that tree: an open advisory
  on a locked crate, RUSTSEC-2026-0620 on `curve25519-dalek` 5.0.0, and a
  yanked one, `pin-project-lite` 0.2.17. The tree moved to update both in
  the two lockfiles, which changes what `karyos-archive` and
  `karyos-driver` compile.
- `65d50d0d` (`65d50d0d1264fa65d1e40c519e74d898802c9759`). The local gate
  and the Linux tests failed on one test of `karyos-tools`, which admits
  the cryptographic crates of the graph at exact versions and still named
  `curve25519-dalek` 5.0.0. Owner decision D78 admitted 5.1.0 in its
  place, and the tree moved to say so in that test.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| Miri, `karyos-ffi` (history, not run at the release head) | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked` in 6 library shards, an integration shard and a doc shard | studiom4, macOS 27.2 arm64 | tree `9bfae167` | Failed, exit 1 in the six library shards and the integration shard: every test that builds an `EmbeddedDriver` ended its test binary with `unsupported operation: open not available when isolation is enabled`, at the read of `/proc/sys/kernel/random/boot_id` in `karyos_driver::managed_store::boot_id`; one such test run alone failed the same way. karyos#1346, fixed by karyos#1348 |
| The netem tests (history, not run at the release head) | `scripts/netem-test.sh` | flumix, Linux 7.0.0-44-generic x86_64 | tree `9bfae167` | Failed, exit 1 after 0 s, before Docker started: `tr: range-endpoints of '.-\012' are in reverse collating sequence order`, from the script's line 26 (`tr -c 'A-Za-z0-9_.-\n' '-'`, there since `d8a07206`), which the Linux `tr` refuses; no test ran. karyos#1347, fixed by karyos#1348 |
| Advisories, bans, licences and sources (history, not run at the release head) | `cargo deny check` and `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check`, cargo-deny 0.20.2, advisory database `8dd68b7` of 2026-12-04 | studiom4, macOS 27.2 arm64 | tree `df61a956` | Failed, exit 1 each, `advisories FAILED, bans ok, licenses ok, sources ok`, on two errors: `error[vulnerability]`, RUSTSEC-2026-0620 on `curve25519-dalek` 5.0.0, and `error[yanked]` on `pin-project-lite` 0.2.17. Fixed in this release by the two lockfile updates |
| The local gate (history, not run at the release head) | `CHANGELOG_RELEASE=1 make pre-push` | studiom4, macOS 27.2 arm64 | tree `65d50d0d` | Failed, exit 2 after 1600 s, in `make test`: 6816 passed and 1 failed over the 224 suites run before the stop. The failed test is `the_encrypted_class_graph_has_no_c_build_and_only_admitted_crypto` of `karyos-tools` (`tests/crate_graph.rs`): `H12: cryptographic crates not admitted at these versions: [("curve25519-dalek", "5.1.0")]`; alone it failed the same way. Fixed in this release under owner decision D78 |
| The Linux tests (history, not run at the release head) | `scripts/linux-test.sh --clean --workspace --all-features --locked --no-fail-fast` | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64 | tree `65d50d0d` | Failed, exit 101 after 2776 s: 269 test suites, 7640 passed, 1 failed, 62 ignored; the failed test is the same one |

2026-12-04: until karyos#1348, `scripts/netem-test.sh` could not start
from a Linux host, whose `tr` refuses the set of its line 26; it starts
from macOS, whose `tr` accepts it.

The command of the forward-compatible error codes check is the corrected
one: as `RELEASING.md` had it, with both test names before `--`, cargo
1.99 refuses it (`unexpected argument`) and runs no test. This release
corrects it there, and the path of the packaged crates of a joint dry
run (`target/package/tmp-crate/`).

The tag, the crates.io publication, the scratch project build from the
registry and the conformance runs on the signed `libkaryos` artifacts come
after this file; they are recorded in the GitHub release of
`v0.1.0-alpha.5` and, here, as dated rows (`RELEASING.md`, "After the
tag").

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). The tag `v0.1.0-alpha.5` is
on `b2389c22b13316d89f38e841137ac9d1d2f155ae`, the merge of karyos#1345.
Its tree is the tree of the reviewed head, `8d9e8387`, which differs from
the gated tree `6aa707f3` in the two documentation files named above.

| Date | Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-12-04 | Conformance on the released `libkaryos` artifact, aarch64 macOS | `make libkaryos-release-check`: `scripts/release-libkaryos.sh`, then `scripts/conformance-package.sh <libkaryos tarball>` | studiom4, macOS 27.2 (Darwin 27.2.0) arm64, rustc 1.99.0 | `v0.1.0-alpha.5` (`b2389c22`), clean clone | Exit 0, 74 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.5-aarch64-apple-darwin.tar.gz (sha256 705b70c94db051863c054662b03bfb89caee9255c23f44c66c6bbbbdb1a272f8), ABI 0.1.9, core b2389c22b13316d89f38e841137ac9d1d2f155ae: test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.20s (exit 0)` |
| 2026-12-04 | Conformance on the released `libkaryos` artifact, aarch64 Linux | the same | studiom4, Docker `rust:1.99`, kernel 6.8.0-117-generic aarch64, rustc 1.99.0 | `v0.1.0-alpha.5` (`b2389c22`), clean clone | Exit 0, 150 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.5-aarch64-unknown-linux-gnu.tar.gz (sha256 e594bc532d5cf33223cde1d45647121d586a5d2b5af421f1cf557596b231d79b), ABI 0.1.9, core b2389c22b13316d89f38e841137ac9d1d2f155ae: test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 38.69s (exit 0)` |
| 2026-12-04 | Conformance on the released `libkaryos` artifact, x86_64 Linux | the same | flumix, Docker `rust:1.99`, kernel 7.0.0-44-generic x86_64, rustc 1.99.0 | `v0.1.0-alpha.5` (`b2389c22`), clean clone | Exit 0, 278 s: `conformance against libkaryos-0.1.9-0.1.0-alpha.5-x86_64-unknown-linux-gnu.tar.gz (sha256 b3591c348d7677e8a63734aac30739402f7d78a3a607fe1946032a4ab9580b2d), ABI 0.1.9, core b2389c22b13316d89f38e841137ac9d1d2f155ae: test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 61.90s (exit 0)` |
| 2026-12-05 | The release key, the trust root of the signatures | n/a (owner decision D84) | n/a | n/a | Full fingerprint `706B03A2175635DF09E065C15782A6A9361489B6`. The owner chose this key on 2026-12-05 (owner decision D84); D63 names it only as the key on the owner's Studio M5 host. It is an OpenPGP primary key, created on 2022-03-07 and expiring on 2038-03-03, and the signatures are made by the primary key itself. This file on `main` is the copy of the fingerprint that counts, apart from the download location (karyos-deploy ADR-0022, point 3). `karyos-release-key.asc`, attached to the release, is the key's armored public export (sha256 `89dfa85afe0e15a16dc8b5e3c4d871d9697e04012bfc268380a874e97a2a9187`); it holds no secret key |
| 2026-12-05 | Signing of the artifacts | `scripts/sign-release.sh <directory>` for the directory of each of the three triples, with `KARYOS_RELEASE_KEY` the fingerprint above and `KARYOS_RELEASE_PUBKEY` the public export; the script signs, then runs `scripts/verify-release.sh` on the directory | the owner's Studio M5 host | the two scripts of `v0.1.0-alpha.5` (`b2389c22`) | Exit 0 for each directory, at 08:29Z: three `signed:` and three `verified:` lines each, nine detached signatures in all (`<file>.asc` for the two archives and the `SHA256SUMS` of each triple). Run by the team lead on the owner's word, with the owner's key (owner decision D80), and reported by the team lead. The archives are those of the three conformance rows above: no SHA-256 changed |
| 2026-12-05 | The GitHub pre-release of `v0.1.0-alpha.5` | n/a | GitHub | tag `v0.1.0-alpha.5` (`b2389c22`) | 21 assets, uploaded at 08:30Z; the pre-release was published at 09:13:33Z, once the crates were in the index. The assets: the six archives and their six `.asc`; `SHA256SUMS-<triple>` and `SHA256SUMS-<triple>.asc` for the three triples; `karyos-0.1.9.h`; `abi-manifest-0.1.9.txt`; `karyos-release-key.asc`. A release holds one asset per name, so each triple's `SHA256SUMS` is attached as `SHA256SUMS-<triple>`, byte for byte the file that was signed; a verifier gives it its name back (below) |
| 2026-12-05 | The crates.io publication | `cargo +1.99.0 publish --locked -p <crate>` for each of the eleven crates, in the order of "Published crates"; after each, `cargo +1.99.0 info <crate>@0.1.0-alpha.5` from a directory outside the workspace, before the next | studiom4, macOS 27.2 arm64, cargo 1.99.0 | `v0.1.0-alpha.5` (`b2389c22`), clean clone | Exit 0, 09:11:36Z to 09:12:58Z: each crate was packaged, verified by cargo, uploaded and then shown by the index at 0.1.0-alpha.5. crates.io gives these upload times: `karyos-sys` 09:11:42Z, `karyos-protocol` 09:11:51Z, `karyos-trace` 09:11:59Z, `karyos-codec` 09:12:04Z, `karyos-codec-derive` 09:12:09Z, `karyos-client` 09:12:15Z, `karyos-io` 09:12:23Z, `karyos-archive` 09:12:32Z, `karyos-cluster` 09:12:44Z, `karyos-cluster-sim` 09:12:50Z, `karyos` 09:12:56Z, and 0.1.0-alpha.5 as the newest version of each, none yanked (`https://crates.io/api/v1/crates/<crate>`, anonymous, read only). The owner authorised the publication on 2026-12-05 (owner decision D79) |
| 2026-12-05 | The scratch project build | `cargo +1.99.0 new --vcs none --bin karyos-scratch` outside the workspace, `karyos = "=0.1.0-alpha.5"` in its `Cargo.toml`, `cargo +1.99.0 build` | studiom4, macOS 27.2 arm64, cargo 1.99.0 | crates.io, 0.1.0-alpha.5 | Exit 0, 8 s: 80 packages locked, each from the crates.io registry, none by path or git. Ten Karyos crates resolve to 0.1.0-alpha.5, the facade and the nine it depends on; `karyos-cluster-sim` is not among them, since nothing published depends on it |
| 2026-12-05 | Verification of the published assets | The six archives, the three checksum files, their nine signatures and `karyos-release-key.asc`, downloaded from `https://github.com/quantstratum/karyos/releases/download/v0.1.0-alpha.5/<asset>`; each triple's files in an empty directory, with `SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and `SHA256SUMS.asc`; then `KARYOS_RELEASE_PUBKEY=karyos-release-key.asc KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 scripts/verify-release.sh <directory>` | studiom4, macOS 27.2 arm64, GnuPG 2.5.24 | the script of `v0.1.0-alpha.5` (`b2389c22`), clean clone | Exit 0 for each of the three directories, at 10:03Z: 9 of 9 `verified:` lines, and each `SHA256SUMS` is byte for byte the one of the build. With a fingerprint that differs in its last digit the script exits 1: `verify-release: KARYOS_RELEASE_PUBKEY does not hold the pinned key`. The team lead ran the same check from the uploaded names before the pre-release was published, 9 of 9 |

2026-12-05: the cause of the failed conformance run recorded above
(karyos#1351) was found, and fixed on main by karyos#1353, after this
release. The runner connected to the `karyosd` it had started before that
`karyosd` served: its start waits for the host's disk (the Archive agent's
`fdatasync` and `fsync` calls), which took up to 10.7 s under a disk
stress, and each connect made before it gave up after its own 5 s with
`KARYOS_E_TIMEOUT`. The runner now waits for the line `karyosd started`
before it connects, stops at once when `karyosd` exits, and says what it
saw when it fails. The fix changes the conformance runner and
`FORMAT.md`; in the shipped code it adds one comment. It is not in
0.1.0-alpha.5.

2026-12-05: how to verify the artifacts of one triple offline. The release
key's full fingerprint is:

```
706B 03A2 1756 35DF 09E0  65C1 5782 A6A9 3614 89B6
```

Put the triple's two archives and their `.asc` files in an empty
directory, with `SHA256SUMS-<triple>` renamed to `SHA256SUMS` and
`SHA256SUMS-<triple>.asc` to `SHA256SUMS.asc`, and run from a checkout of
the tag:

```sh
KARYOS_RELEASE_PUBKEY=karyos-release-key.asc \
KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 \
scripts/verify-release.sh DIR
```

It prints one `verified:` line per archive and one for `SHA256SUMS`, and
exits 0. Take the fingerprint from this file, not from beside the
downloads: the script refuses a public export that does not hold the key
of that fingerprint. "`SHA256SUMS` per host", in "libkaryos and karyosd"
above, is these three `SHA256SUMS-<triple>` files.
