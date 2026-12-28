<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos

Karyos is a low-latency messaging transport written in Rust. Applications
publish and subscribe to message streams through log buffers in shared
memory, managed by a media driver that runs embedded in the application or
as a separate process. Correctness under pauses, crashes and concurrent
writers is designed first and checked with model checking, Miri and a
deterministic simulator. The libraries' `unsafe` code is confined to
`karyos-sys`, `karyos-io` and the boundary module `abi` of `karyos-ffi`
(the crate table below; `karyos-ffi`'s tests also call its C ABI through
`unsafe`), and the default build compiles no C.

## Status: 0.1.0-alpha.10

This is an early alpha for evaluation, not for production. APIs, wire
formats, shared-memory layouts and the C ABI will change without notice.

Fourteen crates are published to crates.io at this version, in dependency
order: `karyos-sys`, `karyos-protocol`, `karyos-trace`, `karyos-codec`,
`karyos-codec-derive`, `karyos-client`, `karyos-io`, `karyos-driver`,
`karyos-feed`, `karyos-sbe`, `karyos-archive`, `karyos-cluster`,
`karyos-cluster-sim` and `karyos`.
`karyos-driver`, published from 0.1.0-alpha.8, is internal and unstable,
for a driver in the consumer's own process, and not supported surface
(karyos#1447). `karyos-feed` and `karyos-sbe`, published from
0.1.0-alpha.9, are internal and unstable too, for external market data
feeds, and not supported surface (karyos#1461). Depend on them by the
exact pre-release, for example `karyos = "=0.1.0-alpha.10"`: a Cargo
pre-release does not match a plain `0.1` requirement. The `libkaryos` and
`karyosd` archives for aarch64 and x86_64 Linux and aarch64 macOS, and the
`karyos-agent` archives for the two Linux targets, are attached to the
GitHub release of `v0.1.0-alpha.10`, each with a detached OpenPGP signature
that `scripts/verify-release.sh` checks.

Every release from 0.1.0-alpha.2 to 0.1.0-alpha.9 has a fault that this one
corrects: after one send error an idle network publication with one lane on one
path sends no more heartbeats, and its receivers drop it (karyos#1677; release
notes, "The idle heartbeat fault", also for more lanes or paths).

A driver and its clients of 0.1.0-alpha.8 or earlier do not attach to
those of this release over IPC: upgrade them together. Those of
0.1.0-alpha.9 do (release notes, "Compatibility with 0.1.0-alpha.9").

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
  under faults. No binary of the release hosts a node: `karyosd` runs
  none, and a product embeds the node in its own process.
- **Management.** The local management agent (`karyos-agent`), its
  Prometheus exporter and the operator tools.
- **C ABI.** `libkaryos` at ABI 0.1.10 with a conformance suite. The
  language bindings are not part of this release.
- **Building blocks:** a deterministic simulator and a benchmark harness.

Supported API: the `karyos` facade, `karyos-client`, `karyos-archive` and
the analysis surface of `karyos-trace`, and the C ABI under its own `0.y.z`
rule; `karyos-cluster-sim` is the public simulation surface of the Cluster.
The facade's `karyos::embedded` module is excepted: it gives the driver's
in-process handles and is not part of the supported surface (owner
decision D83 of 2026-12-05). A concurrent IPC writer is supported at the
facade's root, as `ConcurrentPublisher` and `ConcurrentPublisherClaim`
(owner decision D133 of 2026-12-22, karyos#1480). Behind two features that
are off by default, the facade also exports the Archive's client (`karyos::archive`, feature
`archive`) and the Cluster's client (`karyos::cluster`, feature
`cluster`), the APIs the C ABI's Archive and Cluster client calls wrap, for
a product or a language binding on the facade alone (karyos#1427).
`karyos::archive` is supported as `karyos-archive`'s client surface is;
`karyos::cluster` is alpha, with no compatibility promise yet. Every other
crate is internal and unstable in alpha, with no compatibility promise. One
part of them has a promise of its own: the network backend contract, which is
`karyos_io::backend` and the few items elsewhere that it names. It has a
version, 1.0, and a backend written for it keeps building and working over
every release that serves the same major (karyos#1673).

The release notes list what is new since 0.1.0-alpha.9, what changes for
an operator, the compatibility with it, the known limits and the evidence
behind each claim:
[RELEASE-NOTES-0.1.0-alpha.10.md](RELEASE-NOTES-0.1.0-alpha.10.md). The
limits of each feature above are in [CHANGELOG.md](CHANGELOG.md).

## Platforms

| Platform | What runs | Evidence for this alpha |
| --- | --- | --- |
| Linux, aarch64 | All alpha features, including cross-process IPC, the UDP transport, the Archive in `karyosd` and the conformance suite's Linux scenarios | Not run by this alpha's release gates; the conformance run on the released aarch64 Linux `libkaryos` archive is recorded after the tag (release notes, Evidence) |
| Linux, x86_64 | All alpha features | The release gates that run in Docker (`rust:1.99`): the workspace tests with every feature, the immutable attribute's tests, Clippy, the netem tests, the conformance suite and the two-build wire compatibility gate against 0.1.0-alpha.9. The release notes, Evidence, give each result |
| macOS, arm64 | Embedded driver, the UDP transport and `libkaryos`; cross-process IPC and the Archive daemon are Linux only | The release gates that run on Apple silicon: `make pre-push`, the Loom models, Miri on `karyos-sys` and `karyos-ffi`, the simulator sweep and the `libkaryos` checks. The release notes, Evidence, give each result |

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
| `karyos-sys` | Shared-memory mappings, atomic views, log buffers, rings, broadcast buffer, counters, conflation table, record journal, cross-process regions; one of three crates allowed `unsafe` | Implemented |
| `karyos-protocol` | Frame layouts, flyweights, CnC, admission and network control messages, channel URIs | Implemented |
| `karyos-client` | Publications, subscriptions, conflated views, client conductor | Implemented for the embedded driver and, on Linux, for a driver in another process |
| `karyos-driver` | Driver conductor, embedded driver, admission server, network sender and receiver agents | Implemented; `karyosd` runs it as a process (Linux) |
| `karyos-io` | Network I/O backends and the contract for them; allowed `unsafe` | The sockets backend on Linux and macOS; the `io_uring` and AF_XDP backends behind features, Linux only |
| `karyos-trace` | Trace records, sampling, clock calibration, histograms, the trace report | On the data path through the driver's and the clients' trace hooks; its analysis surface is supported |
| `karyos-codec`, `karyos-codec-derive` | The message codec runtime of ADR-0036 and its derive macro | Implemented; the Archive's and the Cluster's messages use it |
| `karyos-archive` | Recording, catalog, replay, recording groups, integrity journals, retention, replication | Implemented; in a product's process or in `karyosd` |
| `karyos-tiering` | The Archive's object storage client (S3 over TLS 1.3) and the `karyos-tiering` binary, offline tiering of an Archive directory | Implemented |
| `karyos-cluster` | Consensus, the Cluster node, service container, snapshots, replicated guards, standby | Implemented; a product's own process hosts the node, `karyosd` does not |
| `karyos-cluster-sim` | Deterministic simulation of a Cluster | The public simulation surface |
| `karyos` | Public facade | Re-exports the client API, with the clocks of timed publications (`karyos::schedule`); behind the `archive` and `cluster` features, off by default, the Archive's client (supported, as `karyos-archive`'s client surface is) and the Cluster's client (alpha, no compatibility promise yet); never the Archive's server side or the Cluster's node |
| `karyos-ffi` | The C ABI, `libkaryos`; allowed `unsafe` in its boundary module `abi` only | ABI 0.1.10: clients, publications, subscriptions, the Archive's client and the Cluster client |
| `karyos-tools` | `karyosd` and the operational binaries (`karyos-stat`, `karyos-errors`, `karyos-trace`, `karyos-catalog`, `karyos-replay`, `karyos-backup`, and `karyos-tools` with `probe`, `calibrate`, `compat`, `upgrade-evidence` and `replay diff`) | Implemented |
| `karyos-agent` | Per-host management agent, API v1, Prometheus exporter (`karyos-agent`, `karyos-exporter`) | Implemented; attach is Linux only |
| `karyos-otlp` | OTLP export of the agent's metrics | Implemented |
| `karyos-control` | The agent's API v1 relayed over mutual TLS 1.3 | Implemented |
| `karyos-io-conformance` | The conformance suite of the network backend contract, with a backend in memory to test it | Internal and not published |
| `karyos-feed` | A/B arbitration of external exchange feeds, pure and with no dependency | The arbiter; the feed adapters are `karyos-sbe`'s |
| `karyos-sbe` | SBE 1.0 framing and feed adapters, through IronSBE | Implemented |
| `karyos-sim` | Deterministic simulator | The data path scenarios and the Raft evaluation harness; no backend ring models |
| `karyos-bench` | Benchmark harness | Implemented |

## Documentation

The specification, architecture decision records and design documents
live in a separate repository; source comments cite them as
`quantstratum-docs: karyos/<path>`.

## Website

The [Karyos website](https://karyos.quantstratum.com) explains the design and
how to get started. Karyos is developed by
[QuantStratum](https://quantstratum.com/en), which builds exchange and
trading software.

## License

Apache License, Version 2.0: see [LICENSE.md](LICENSE.md). Support and
services are offered separately and never restrict the rights the license
grants.
