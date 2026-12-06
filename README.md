<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos

Karyos is a low-latency messaging transport written in Rust. Applications
publish and subscribe to message streams through log buffers in shared
memory, managed by a media driver that runs embedded in the application or
as a separate process. Correctness under pauses, crashes and concurrent
writers is designed first and checked with model checking, Miri and a
deterministic simulator. `unsafe` code is confined to the two lowest
crates, and the default build compiles no C.

## Status: 0.1.0-alpha.6

This is an early alpha for evaluation, not for production. APIs, wire
formats, shared-memory layouts and the C ABI will change without notice.

Eleven crates are published to crates.io at this version, in dependency
order: `karyos-sys`, `karyos-protocol`, `karyos-trace`, `karyos-codec`,
`karyos-codec-derive`, `karyos-client`, `karyos-io`, `karyos-archive`,
`karyos-cluster`, `karyos-cluster-sim` and `karyos`. Depend on them by the
exact pre-release, for example `karyos = "=0.1.0-alpha.6"`: a Cargo
pre-release does not match a plain `0.1` requirement. The `libkaryos` and
`karyosd` archives for aarch64 and x86_64 Linux and aarch64 macOS are
attached to the GitHub release of `v0.1.0-alpha.6`, each with a detached
OpenPGP signature that `scripts/verify-release.sh` checks.

What the alpha contains:

- **Embedded driver (all platforms).** In-process publication and
  subscription over log buffers: exclusive and concurrent publication,
  claims with a commit deadline, required, optional and observer
  readers with copy delivery, rejoin policies, losing a required
  participant, stream sealing and removal, and mapping generations with
  a cutover.
- **Cross-process IPC (Linux).** Admission of client processes over a
  Unix socket and cross-process data streams over sealed shared-memory
  regions, run by the `karyosd` daemon.
- **UDP transport.** Unicast and multicast channels, reliable and
  unreliable, with lanes, multicast flow control, guards and timed sends
  on the software route and, on Linux, on the `etf` route. Multicast
  redundant paths run on real sockets on Linux. The `authenticated`
  protection class and the `encrypted` profile (AES-256-GCM-SIV) cover the
  channels the release notes name. The `io_uring` and AF_XDP backends of
  `karyos-io` are Linux only and behind its `uring` and `xdp` features,
  off by default.
- **Archive and replay.** Recordings, replay and the live merge,
  recording groups with deterministic replay and an output diff, and
  the Archive in `karyosd` with `karyos-catalog` and `karyos-replay`,
  with integrity journals that `karyos-catalog verify` checks, and
  retention.
- **Cluster.** The Cluster node (`karyos_cluster::node::ClusterNode`) on
  a custom Raft core, with its durable log, deduplication and snapshots,
  and `karyos-cluster-sim`, the deterministic simulation of that node
  under faults.
- **Management.** The local management agent (`karyos-agent`), its
  Prometheus exporter and the operator tools.
- **C ABI.** `libkaryos` at ABI 0.1.9 with a conformance suite. The
  language bindings are not part of this release.
- **Building blocks:** a deterministic simulator and a benchmark harness.

Supported API: the `karyos` facade, `karyos-client`, `karyos-archive` and
the analysis surface of `karyos-trace`, and the C ABI under its own `0.y.z`
rule; `karyos-cluster-sim` is the public simulation surface of the Cluster.
The facade's `karyos::embedded` module is excepted: it gives the driver's
in-process handles and is not part of the supported surface (owner
decision D83 of 2026-12-05). Every other crate is internal and unstable in
alpha, with no compatibility promise.

The release notes list what is new since 0.1.0-alpha.5, what changes for
an operator, the compatibility with it, the known limits and the evidence
behind each claim:
[RELEASE-NOTES-0.1.0-alpha.6.md](RELEASE-NOTES-0.1.0-alpha.6.md). The
limits of each feature above are in [CHANGELOG.md](CHANGELOG.md).

## Platforms

| Platform | What runs | Evidence for this alpha |
| --- | --- | --- |
| Linux, aarch64 | All alpha features, including cross-process IPC, the UDP transport, the Archive in `karyosd` and the conformance suite's Linux scenarios | Not run by this alpha's release gates; the conformance run on the released aarch64 Linux `libkaryos` archive is recorded after the tag (release notes, Evidence) |
| Linux, x86_64 | All alpha features | Docker (`rust:1.99`) on kernel 7.0.0-44-generic x86_64: the workspace tests with every feature, Clippy, the netem tests, the conformance suite and the two-build wire compatibility gate against 0.1.0-alpha.5 pass (release notes, Evidence) |
| macOS, arm64 | Embedded driver, the UDP transport and `libkaryos`; cross-process IPC and the Archive daemon are Linux only | macOS 27.2 on Apple silicon: `make pre-push`, the Loom models, Miri on `karyos-sys` and `karyos-ffi`, the simulator sweep and the `libkaryos` checks pass (release notes, Evidence) |

Docker and virtual machines give functional evidence only. No latency or
throughput figure is claimed for this alpha.

## Build and test

Requirements: the Rust toolchain pinned in `rust-toolchain.toml` (rustup
installs it); Python 3 for the dependency inventory check (`make
deps-check`, part of `make pre-push`); for `make miri`, the nightly
toolchain pinned in the Makefile with its Miri component (`rustup
toolchain install <nightly> --component miri`); Docker to run the
Linux tests from macOS; and, on Apple Silicon only, a `protoc` 3.x that
runs for the Raft candidates' evaluation (`make raft-eval`, part of `make
pre-push`): Homebrew's `protobuf@21` (`brew install protobuf@21`) or
Rosetta 2 (`softwareupdate --install-rosetta`), which runs the x86_64
`protoc` 3.9.0 the evaluation's lockfile pins. On Linux the pinned one runs
natively; `PROTOC` overrides the choice (see `eval/raft-candidates`). The
C header `crates/karyos-ffi/include/karyos.h` is generated: `make
header-check`, part of `make pre-push`, needs cbindgen at exactly 0.29.4
(`cargo install cbindgen --version 0.29.4 --locked`, or `CBINDGEN` set to
its path), a maintainer tool and no dependency of any crate; `make header`
regenerates the header after a change to `karyos-ffi`'s C surface.

```sh
make test            # cargo test --workspace --locked
make lint            # clippy, warnings denied
make loom            # Loom models of the atomic protocols (karyos-sys)
make miri            # Miri on karyos-sys (pinned nightly in the Makefile)
make sim             # deterministic simulator scenarios
make bench           # benchmark harness (results are indicative only)
make header          # regenerate the C header with cbindgen 0.29.4
make pre-push        # the full local gate
scripts/linux-test.sh                     # cargo test in a Linux container
scripts/linux-test.sh -p karyos-sys --locked  # any cargo test arguments
make linux-gate      # the Linux gate of a head (below)
```

Each tree gets its own Docker target volume (25 to 50 GB once warm),
labelled `karyos.linux-target=1` and `karyos.root=<tree path>`. Before
each run, `scripts/linux-test.sh` and `scripts/netem-test.sh` remove by
exact name every labelled target volume whose tree no longer exists on the
host and that no container uses; unlabelled volumes are never touched, and
`KARYOS_LINUX_KEEP_VOLUMES=1` skips the pruning. From a one-off clone (a
gate on a fresh checkout), pass `--clean` first (or set
`KARYOS_LINUX_CLEAN=1`) to remove the tree's volume once the tests finish:

```sh
scripts/linux-test.sh --clean --workspace --all-features --locked --no-fail-fast
```

`make linux-gate` (`scripts/linux-gate.sh --clean`, on a Linux host with
Docker) is the Linux gate of a head: that workspace run, then six steps
that give the tests what Docker's default container refuses, and require
it: the `io_uring` tests under `ci/seccomp/io-uring.json`, the AF_XDP
tests with the capabilities they need, the two checks that the default
container denies each, the etf qdisc tests with `CAP_NET_ADMIN` and the
Archive's immutable copy tests with `CAP_LINUX_IMMUTABLE`. A test that
cannot run where it is says so on one line of the log,
`KARYOS-SKIP <family>: <test>: <reason>`; the gate counts those lines
after the workspace run, and a later step fails on one, on fewer tests
passed than its floor, or on a failed run. It ends with one line a step
and the tree's head and changed files. `scripts/linux-gate.sh --list`
prints each step's environment and command, and `--only <step>` runs
one. The gate asks Docker for the capabilities in that table and
nothing wider, sets no sysctl and installs nothing on the host: a host
that cannot give a step what it needs fails that step. A gate is of a
head: it refuses to start on a tree with changed or untracked files,
unless `--allow-dirty` says that the run is a development run, and its
last line then says `DIRTY TREE: not a gate result`.

CI runs on every push to `main` and every pull request, and is
informational: a merge waits on the local gates above, not on CI
(ADR-0046).
The gates a release runs, and how their results are recorded, are in
[RELEASING.md](RELEASING.md).

The cross-process control path is exercised by the Linux tests of
`karyos-driver`: `tests/admission.rs` (admission in one process),
`tests/processes.rs` (child processes killed, stopped and restarted) and
`tests/admission_platform.rs` (modes, owners, stale files, backlog, size
seals, descriptor counts):

```sh
scripts/linux-test.sh -p karyos-driver --locked
```

A driver opens its admission socket with `EmbeddedDriver::with_ipc` and
serves it from `do_work`; a client process attaches with
`karyos_client::ipc::attach`. There is no example binary yet.

## Crates

| Crate | Purpose | Status in this alpha |
| --- | --- | --- |
| `karyos-sys` | Shared-memory mappings, atomic views, log buffers, rings, broadcast buffer, counters, conflation table, record journal; one of two crates allowed `unsafe` | Implemented |
| `karyos-protocol` | Frame layouts, flyweights, CnC and admission messages | Implemented for IPC |
| `karyos-client` | Publications, subscriptions, client conductor | Implemented for the embedded driver; remote attach for the control path |
| `karyos-driver` | Driver conductor, embedded driver, admission server | Embedded driver and admission server |
| `karyos-trace` | Trace records, sampling, clock calibration, histograms | Library only, not yet on the data path |
| `karyos-sim` | Deterministic simulator | Implemented for phase 1 scenarios |
| `karyos-bench` | Benchmark harness | Implemented |
| `karyos` | Public facade | Re-exports the client API only |
| `karyos-feed` | A/B arbitration of external exchange feeds, pure and with no dependency | The arbiter; no feed adapter yet |
| `karyos-io`, `karyos-codec`, `karyos-archive`, `karyos-cluster`, `karyos-tools` | Network I/O backends (the other crate allowed `unsafe`), codec, Archive, Cluster, `karyosd` and tools | Scaffolds for later phases |

## Documentation

The specification, architecture decision records and design documents
live in a separate repository; source comments cite them as
`quantstratum-docs: karyos/<path>`.

## License

Apache License, Version 2.0: see [LICENSE.md](LICENSE.md). Support and
services are offered separately and never restrict the rights the license
grants.
