<!-- SPDX-License-Identifier: Apache-2.0 -->

# Raft candidates: evaluation workspace

Adapters of ADR-0043's Raft candidates behind the C5 harness's
`ConsensusCore` (`crates/karyos-sim/src/harness/core.rs`). **Evaluation
only**: this crate is its own workspace with its own `Cargo.lock` and
`deny.toml`, is never published, and no crate of the core depends on it
(quantstratum-docs:
karyos/reviews/dependency-admission-raft-candidates-evaluation.md;
`make shipped-graph-check` proves it). Nothing here selects a core, and
the runtime admission of the selected core is a separate record.

Run it with `make raft-eval` from the repository root (part of
`make pre-push`), which runs `check.sh`: format, clippy, docs and tests,
all `--locked`.

**Its lockfile follows the workspace.** This workspace depends on
workspace crates (`karyos-sim`, `karyos-cluster`), so a PR that changes
the workspace dependency graph also refreshes `Cargo.lock` here, offline,
to the workspace's exact pins (`cargo metadata --offline` in this
directory); `make raft-eval` runs `--locked` and fails otherwise
(`rules/global_rules.md`, Dependencies).

## Current evaluation reference (karyos#1472, evaluation only)

karyos#1472 moved the evaluation reference of OpenRaft from the historical
C5 baseline (`0.10.0-alpha.37`) to `0.10.2`, admitted for this isolated
evaluation only (quantstratum-docs:
karyos/reviews/dependency-admission-raft-candidates-0.10.2.md; owner
decision of 2026-12-22, quantstratum-docs#1502; evaluation manifest
karyos/evaluations/1472-openraft-0.10.2-port.md). It admits nothing to a
shipped graph and does not change the C5 comparison.

- **Effective features at `0.10.2`.** `openraft` `=0.10.2` is declared
  with `default-features = false` (leaving `tokio-rt` and `clap` off) and
  resolves with no features enabled. `openraft-rt` `=0.10.2` is declared
  with `default-features = false` and transitively activates its empty
  `default` feature through `openraft`, while `single-threaded` stays
  off. `openraft-macros` `0.10.2` is pinned in `Cargo.lock` and resolves
  with no features enabled. `chrono` is absent from
  `eval/raft-candidates/Cargo.lock`.
- **Dependency delta.** `quorum-set` moves from 0.2.3 to 0.6.2 with
  OpenRaft, and `chrono` leaves `Cargo.lock` with the platform crates it
  brought in.
- **Adapter differences from `0.10.0-alpha.37`.**
  - `RaftNetworkV2::append_entries` returns `AppendResult<C>`
    (`Result<Option<LogId>, AppendError<C>>`) in place of
    `AppendEntriesResponse`. The adapter's `AppendAnswer` keeps the four
    wire tags and bytes of `0.10.0-alpha.37`, and each answer is checked
    against the request it echoes: an acknowledgement that is not a
    prefix of that request never counts as progress.
  - `EntryPayload`, `StoredMembership`, `SnapshotMeta` and `Snapshot`
    take the membership type in place of separate `NodeId` and `Node`
    parameters, and `Config.backoff` is an `Option<String>`.
  - `VoteRequest` replaces the `leadership_transfer` flag with
    `leadership_transfer_from`, the vote of the leader that authorised the
    transfer. The wire carries it: without it, a voter under a live lease
    that has not received the transfer notice refuses the target.
  - `openraft_rt::Instant` adds `checked_add` and `checked_sub`, and
    `SimInstant` counts nanoseconds while the clock advances in whole
    milliseconds, so the `Duration::from_nanos(1)` past the lease in
    `ElectionDeadline` wakes on the next tick instead of stalling.
  - `AsyncRuntime::spawn_blocking` runs inline: its default would start an
    OS thread outside the executor.
- **Historical versus current data.** All C5 findings, measurements, and
  methods below were recorded against the historical admitted
  `0.10.0-alpha.37` baseline and are retained verbatim as historical
  evidence. Any output produced at the `0.10.2` pin is diagnostic
  only and never scores for C5.
- **Mutex ownership.** The adapter wraps the inner mutex in
  an `Arc`. Each call to `lock` returns a
  `futures_util::lock::OwnedMutexGuard<T>` that retains the inner mutex
  independently. At the 0.10.2 pin a lifecycle check with the
  previous borrowed guard produced two diagnostics under default Miri
  when the last owner dropped. See `tests/sim_mutex.rs` for the
  regression cases. This change adds one allocation at construction
  and atomic reference count operations at acquisition and release.
  The historical `502b597399cb5805e9e5ff54fd1e4a8f4017df43` adapter used
  a borrowed `futures_util::lock::MutexGuard`. Its measurements apply
  only to that revision. This check covers the local adapter only.

## Evaluation manifest

| Item | Value |
| --- | --- |
| `raft` | `=0.7.0`, default features off, `protobuf-codec` (`raft-proto` 0.7.0, `protobuf` 2.28.0) |
| `openraft` (current reference, karyos#1472, evaluation only) | `=0.10.2` declared with default features off (no `tokio-rt` or `clap`, resolves with no features enabled), `openraft-rt` `=0.10.2` declared with default features off (transitively activates its empty `default` feature through `openraft`, `single-threaded` off), and `openraft-macros` `0.10.2` pinned in `Cargo.lock` (resolves with no features enabled). `chrono` is absent from `Cargo.lock`. Admission record `karyos/reviews/dependency-admission-raft-candidates-0.10.2.md` and manifest `karyos/evaluations/1472-openraft-0.10.2-port.md` (owner decision of 2026-12-22, quantstratum-docs#1502). |
| `openraft` (historical admitted C5 baseline, karyos#690) | `=0.10.0-alpha.37`, default features off (no `tokio-rt`), with `openraft-rt` `=0.10.0-alpha.37` and `openraft-macros` pinned to 0.10.0-alpha.37 in `Cargo.lock`. Pinned for historical C5 reproduction at commit `502b597399cb5805e9e5ff54fd1e4a8f4017df43`. |
| Runtime | `executor::SimRuntime`: the bounded, manually pumped executor behind `openraft-rt`'s `AsyncRuntime`; no Tokio anywhere in the graph (`check.sh` fails if one appears) |
| Variant | baseline for both: the crates.io releases, no local patch (`raft_rs::VARIANT`, `openraft_core::VARIANT`) |
| Patch records | none |
| `protoc` (condition 5) | 3.9.0, the prebuilt binary bundled in `protobuf-build` 0.14.1 from crates.io (checksum pinned by `Cargo.lock`); `protoc-osx-x86_64` (SHA-256 `5baf2162793b6608f2361c083c53e276ea84c2ed2adcf400ec07bb524399f4dc`), on macOS aarch64 a native protoc 3.x is preferred (Homebrew's `protobuf@21`, libprotoc 3.21, then a 3.x `protoc` on `PATH`), then that x86_64 binary under Rosetta 2; with none of them `check.sh` fails and says how to get one, it never skips; `protoc-linux-x86_64` or `protoc-linux-aarch_64` on Linux. `PROTOC` overrides it (a path or a command on `PATH`, resolved to an absolute file). `check.sh` refuses anything but 3.1 or later in 3.x before building and prints the version, path and SHA-256 it used. A system `protoc` 4.x or later is refused by `raft-proto` |
| Toolchain | the repository's `rust-toolchain.toml` (1.99.0) |
| Advisories ignored here only (condition 4) | RUSTSEC-2024-0437 (`protobuf` 2.28.0), RUSTSEC-2025-0057 (`fxhash` 0.2.1) |
| Historical expired amendment (karyos#690, removed in karyos#1471) | RUSTSEC-2026-0543 (`chrono` 0.4.45). Expired no later than the C5 v3 comparison freeze and removed from `deny.toml`. Remains an open finding on the historical `0.10.0-alpha.37` graph. |
| Current advisory status (karyos#1472) | `chrono` is absent at the `0.10.2` pin. `deny.toml` and `check-deny-policy.py` stay unchanged and continue to reject RUSTSEC-2026-0543. |

## Reproduction instructions and limitations

### Historical C5 comparison reproduction (not at the current pin)

Instructions and test commands that claim to generate C5 comparison
evidence or run-record scores are historical and do not apply at the
current `0.10.2` pin.
To reproduce the historical C5 comparison on the admitted
`openraft` `0.10.0-alpha.37` baseline, check out commit
`502b597399cb5805e9e5ff54fd1e4a8f4017df43`. The historical findings,
measurements, and methods recorded below belong to that baseline and are
retained verbatim.

### Current harness-only reproduction (karyos#1472, diagnostic only)

Every command below validates the `openraft` `0.10.2` evaluation
harness only. All emitted lines are diagnostic only and never score for
C5.

- **Evaluation workspace gate (automated).** Run `make raft-eval` from
  the repository root (or `eval/raft-candidates/check.sh`; part of
  `make pre-push`). It resolves and verifies `protoc` 3.x, verifies
  Tokio is absent from `eval/raft-candidates`, and runs `fmt`, `clippy`
  (`--all-targets --locked -- -D warnings`), `doc`, and the default
  `--release --locked` test suite (including `tests/sim_mutex.rs`
  natively).
- **Advisory policy and shipped-graph checks (automated).** Run
  `python3 -I eval/raft-candidates/check-deny-policy.py eval/raft-candidates/deny.toml`
  (run in CI `format`) and `make shipped-graph-check` (part of
  `make pre-push`) from the repository root.
- **Bundled `protoc` selection.** When `PROTOC` is unset,
  `eval/raft-candidates/check.sh` locates the locked `protobuf-build`
  0.14.1 package via `cargo metadata --format-version 1 --locked` and
  selects its bundled `protoc` 3.9.0 binary: `protoc-linux-x86_64` on
  Linux x86_64, `protoc-linux-aarch_64` on Linux aarch64, and
  `protoc-osx-x86_64` on macOS x86_64. On macOS arm64 (Apple Silicon),
  `check.sh` prefers a native `protoc` 3.x (Homebrew `protobuf@21`, then
  a 3.x `protoc` on `PATH`) before falling back to `protoc-osx-x86_64`
  under Rosetta 2. Direct `cargo` invocations outside `check.sh` (such
  as manual Miri, targeted `cargo test`, or `cargo clippy` runs) do not
  perform this discovery, so set `PROTOC` explicitly to a usable
  `protoc` 3.1+ (3.x) binary (such as the bundled `protobuf-build`
  0.14.1 binary in the local Cargo registry cache or Homebrew
  `protobuf@21`); `raft-proto` rejects `protoc` 4.x.
- **Narrow Miri regression for `SimMutex` (automated in CI `eval-miri`).**
  Run from the repository root with the narrow `check.sh` mode:

  ```sh
  eval/raft-candidates/check.sh --miri-sim-mutex
  ```

  This mode reuses the root `Makefile`'s pinned `MIRI_TOOLCHAIN`
  (`nightly-2026-10-11`, requiring the `miri` and `rust-src` components),
  runs the same `protoc` 3.x discovery/identity and Tokio-ban checks as
  the native gate (verifying `libprotoc 3.9.0` SHA-256
  `30c6f9b5c03fb4ad7c2f0ad2efa0297c1f4e349726b6c968a029a277e864d48e` when
  the default bundled Linux x86_64 binary is selected, without
  restricting authorized native `protoc` 3.x), invokes default Miri
  (`MIRIFLAGS` overrides are refused) with `--locked` in a fresh isolated
  target directory under build output so stale generated protobuf is
  never reused, and requires all ten lifecycle tests in
  `tests/sim_mutex.rs` to run and pass with zero ignored, filtered, or
  mismatched names. Add `CARGO_NET_OFFLINE=true` (and optionally
  `CARGO_BUILD_JOBS=2`) for offline runs. In CI, the dedicated Linux
  `eval-miri` job in `.github/workflows/ci.yml` runs this command
  separately from shipped `make miri` and its matrix; it is not part of
  `make raft-eval` or `make pre-push`.
- **Automated versus manual summary.** Automated checks cover
  `make raft-eval` (`check.sh` with no arguments),
  `eval/raft-candidates/check.sh --miri-sim-mutex` (CI `eval-miri` job,
  separate from `make pre-push` and `make miri`), `check-deny-policy.py`,
  and `make shipped-graph-check`. Manual checks cover the optional
  `#[ignore]`d harness suites below.
- **Optional ignored harness suites (manual, diagnostic only, never scored).**
  Run from `eval/raft-candidates` with `--release --locked` and
  `-- --ignored --nocapture` when needed.
  - Corpus suite (`cargo test --release --locked --test corpus -- --ignored --nocapture`)
    supports `KARYOS_C5_SEEDS=FIRST..=LAST`, `KARYOS_C5_CORES`,
    `KARYOS_C5_PROFILE`, `KARYOS_C5_REPETITIONS`, and `KARYOS_C5_OUT`. It
    writes `1472-harness-<core>-<first>-<last>.jsonl` and
    `1472-harness-<core>-<first>-<last>.traces/` and stamps every line
    `"evidence":"harness validation, not C5 evidence"` regardless of
    profile or git status.
  - W2 byte-case oracle (`cargo test --release --locked --test w2_bytes -- --ignored --nocapture the_byte_case_over_the_corpus_seeds`)
    writes `1472-harness-w2-bytes-<core>-<first>-<last>.jsonl` stamped
    `"evidence":"#1472 harness-only w2-bytes"`.
  - Simulator allocation probe (`cargo test --release --locked --test allocation -- --ignored --nocapture the_c5_v3_allocation_lines`)
    emits lines stamped `"evidence":"#1472 harness-only simulator"`.
  - Real-process matrices (`cargo test --release --locked --test real_processes -- --ignored --nocapture w1_full_matrix`
    and `w2_full`) emit lines stamped
    `"evidence":"#1472 harness-only processes"`.

### Limitations

- **Diagnostic only.** The admission of `0.10.2` covers this isolated
  evaluation only (quantstratum-docs#1502). Output produced at
  the `0.10.2` pin never scores for C5 and does not replace historical C5
  evidence.
- **Platform clock scope.** Cross-process safety checks over merged
  timestamps (`workloads::outcome`) run only on Linux where processes
  share `CLOCK_MONOTONIC`. Other platforms run per-server smoke and held
  checks only.
- **Single-host process runs.** Real-process runs execute on one host and
  are functional checks rather than multi-host failure-domain or
  performance measurements.
- **Narrow Miri regression scope (`eval-miri`).**
  `eval/raft-candidates/check.sh --miri-sim-mutex` and the CI `eval-miri`
  job verify only the ten `tests/sim_mutex.rs` lifecycle tests under
  default Miri on Linux x86_64, separately from shipped `make miri` and
  `make pre-push`. They do not run Miri over the rest of
  `eval/raft-candidates`, simulator workloads, or real-process tests, and
  CI remains informational (ADR-0046).
- **Offline and toolchain prerequisites.** Offline runs require
  `CARGO_NET_OFFLINE=true`, a populated Cargo cache, and a usable
  `protoc` 3.x binary as enforced by `check.sh`. Running
  `check.sh --miri-sim-mutex` also requires the root `Makefile`'s pinned
  `MIRI_TOOLCHAIN` (`nightly-2026-10-11`) with the `miri` and `rust-src`
  components installed.
- **Adapter scope.** Neither `raft` nor `openraft` implements W5 snapshot
  compaction or install through the adapter, and `openraft` `0.10.2` runs
  on `executor::SimRuntime` with no Tokio.

The sections below retain the historical C5 measurements, methods, and
`#1471` policy evidence verbatim from the admitted `0.10.0-alpha.37`
baseline.

## Findings, `raft` 0.7.0 (karyos#678)

| Gate or workload | Finding |
| --- | --- |
| W1 | passes, every skeleton case, four seeds |
| W2 | see karyos#679 below |
| W3 | safety holds for every fault; every case but the leader crash completes. The leader crash is a liveness gap of the harness's client (it re-targets only on a redirect, and the crashed server 0 never restarts), allowed by the case |
| W4 | passes; repeated failed flushes (a lost durable majority) are a no-leader gap, as for the reference |
| W5 | snapshot cases not demonstrated (no compaction or install yet, karyos#679); the retry after a leader change keeps safety and does not show the deduplicated retry |
| W6 | passes, every case, four seeds |
| Determinism | a seed reproduces its run, observations included: both adapters run the C5 v2 manifest's timing, heartbeat 5 ticks and election timeouts in [15, 30) ticks. OpenRaft draws its timeout at every reset from the runtime's `thread_rng`, which the adapter seeds per node; raft-rs draws from an unseeded `rand::thread_rng`, so its range is one tick wide and each server has a fixed value in [15, 30), spread by its position in the voter set, no two equal (the manifest's fallback, reported as raft-rs's timing deviation) |
| Pre-vote | raft-rs's `pre_vote`, tested against a control without it, which a returning follower deposes |
| Allocation | **fails the gate**, measured in the simulator only: W1, 32 clients, seed 1: 113 entries past the warm-up, 5,701 allocations and 2,547 frees, 51 and 23 per entry. Messages pass in memory there, so raft-rs's protobuf encoding and decoding, which ADR-0043's replication boundary includes and the real-process path performs (`src/raft_rs.rs`, `Wire`), is not counted: the full-boundary figure is outstanding |
| Durability, recovery | the harness's C4 checks pass under W4's crashes and torn writes |
| Storage | raft-rs reads a `MemStorage` mirror of what C4 made durable; under declared limits the adapter reads each append's logged entries again through the harness's metered log before it leaves, and holds it back when the duty's budget cannot cover them (karyos#975) |
| Real processes | demonstrated: `tests/real_processes.rs` runs three `raft-eval-node` processes, each running `RaftRs` (the type the simulator tests drive, unchanged) through the harness's `drive`, over C4's log on real files (`StdDisk`) and UDP on the loopback; they elect a leader and all apply the same 20 commands in the same order. The runner maps 10 ms of the process clock to a tick: at 1 ms a tick an election times out before a vote's `fsync` and no leader is elected |
| Panics | raft-rs asserts its own invariants and unwraps its storage lock; none fired in these runs |

## Findings, `openraft` 0.10.0-alpha.37 on the manual executor (karyos#690)

| Gate or workload | Finding |
| --- | --- |
| Executor | feasible: every OpenRaft task runs on the node's executor inside the harness's calls, at most 4,096 polls a call; the virtual clock moves only on a tick; no call in the tests hit the budget |
| W1, W3, W4, W6 | the same results as `raft`, the same cases and seeds: W1, W4 and W6 pass, W3 keeps safety with the leader crash the harness client's gap, W4's lost durable majority a no-leader gap |
| W2, W5 | see karyos#679 below |
| Determinism | a seed reproduces its run, and the same calls reproduce every node's executor interleaving (trace digest), asserted |
| Pre-vote | OpenRaft's own pre-vote handler on the receiving node, reached through the adapter's RPC; never the trait's default, which synthesises a grant; tested against a control without it |
| Restart of a leader | the durable vote is C4's `HardState`, which has no place for OpenRaft's `committed` bit, so `enable_leader_restore` is off: a restarted leader always stands for a new election, as in standard Raft (a finding for the comparison) |
| Allocation | **fails the gate**, measured in the simulator only, at head 44dc4c88 (`tests/allocation.rs`, studiom4): W1, 32 clients, seed 1: 114 entries past the warm-up, 38,853 allocations and 32,521 frees, 341 and 286 per entry. All of OpenRaft's tasks run on the calling thread inside the core's calls, so the probe counts them. It also counts the adapter's request encoding in `step`, where `Request::eq` serializes both requests (`openraft_wire::request_bytes`) to correlate an answer; it does not count the real-process path's datagram framing and decoding. The figure moves with the adapter: earlier heads measured 44,710 and 41,035 allocations |
| Adapter settings | RPC answers wait at least 30 ticks, the longest election timeout (OpenRaft's sequential append stream does not time an RPC out, and its own 5-tick TTL is shorter than a round trip on the slower links); retries back off 5, 10, 20 then up to 30 ticks, scaled to the 5-tick heartbeat instead of OpenRaft's 200 ms default. The same for every workload |
| Real processes | demonstrated for every variant (C5 v2, "Processes"; karyos#691): `raft-eval-node` servers and `raft-eval-client` clients run raft-rs, OpenRaft (on its executor, inside the core's calls, its RPCs encoded by `openraft_wire` since OpenRaft's `serde` feature is not admitted) and the custom core (`custom_wire`) over real files, UDP between servers and TCP from clients. `tests/real_processes.rs` runs W1 on 3 and 5 processes and W2 on 3, each judged by `workloads::pass` over the merged, stamped histories (Linux: one host's `CLOCK_MONOTONIC`), and a 3- and 5-process smoke run of every variant on every platform, judged per server; each run reports the allocation probe per stage |

## Findings, W2 and W5 on both adapters (karyos#679)

The same cases, limits, schedules and seeds for both; nothing is tuned per
candidate (the parameters are plan issue 062's to freeze).

| Workload | `raft` 0.7.0 | `openraft` 0.10.0-alpha.37 |
| --- | --- | --- |
| W2 limits taken | `recover_with`: one entry per append and at most `in_flight_entries` appends unacknowledged; queue and in-flight bytes refused in `propose`; `in_flight_entries = 0` refused as `Unsupported` | `recover_with`: `max_payload_entries = in_flight_entries`, one append in flight per follower (its sequential stream); queue and in-flight bytes refused in `propose`; `in_flight_entries = 0` refused as `Unsupported` |
| W2 queue burst | refused with typed `Backpressure(Queue)`, nothing else refused; passes | the same; passes |
| W2 in-flight burst, nominal | pass | pass |
| W2 in-flight caps under delayed acknowledgements | **not strict**: raft-rs frees a full window's slot when a heartbeat answer arrives (its recovery from lost acknowledgements), so a second append can leave before the first is acknowledged, past both caps; pinned by `window::a_heartbeat_answer_frees_a_full_window_slot`; left to the candidate, since holding it in the adapter would stall a follower whose acknowledgements were lost (karyos#975) | **not strict across RPC timeouts**: one append in flight per follower while it is answered (its sequential stream), but the adapter fails an RPC after `RPC_TIMEOUT` ticks and OpenRaft then sends the next append while the first may still be in flight or unacknowledged; documented, not tested (karyos#975) |
| W2 slow follower | pass | pass. The typed `NotBehind` this row gave before karyos#1363 was the adapter dropping the writes OpenRaft refused under a just elected leader, not OpenRaft's catch-up; the recorded figures and what they rested on are in quantstratum-docs: karyos/evaluations/c5-raft-comparison-v1-report.md, the note of 2026-12-06, added by quantstratum/quantstratum-docs#1204 |
| W2 log-read burst | **pass** on the metered bytes (karyos#975): the follower catches up under the 64 KiB per-duty budget, appends the budget cannot cover held back and resent by raft-rs | **pass** on the metered bytes (karyos#1040). The typed `NotBehind` this row gave before karyos#1363 had the slow follower's cause, the adapter dropping refused writes (the same note) |
| W2 log-read limit | **honoured through the harness's metered log** (karyos#975): each append's logged entries are read back through it and charged | **honoured through the harness's metered log** (karyos#1040): each append's logged entries are read back through it and charged; an append the budget cannot cover is lost and its RPC retried after the timeout |
| W2 in-flight bytes | not reached at 256 B payloads by W2 v1 (`W2::IN_FLIGHT_BYTES`). Neither candidate meters a follower's bytes in flight, so the adapter keeps the cap by entry size: a command over `in_flight_bytes / in_flight_entries` is refused with typed `Backpressure(InFlightBytes)`, even within the cap; asserted with 256 B values against 8 entries and 1 KiB | the same |
| W5 snapshot cases | `NotYet`: no compaction or install through the core; refused as `Unsupported`, follow-up plan issue 065 | the same |
| W5 lost reply, leader change, retry | runs, keeps safety, **retry not shown**: the frozen schedule assumes the reference's leader, server 0 from step 0; moved 30 steps later it shows the retry | runs, keeps safety, **retry not shown**: OpenRaft's first leader need not be server 0 |
| Reproducibility | every W2 case reproduces from its seed, asserted | the same |

**The custom core (ADR-0105).** W5's install part, `NotYet` for both
candidates above, runs through the custom core, which compacts, installs
and recovers over a snapshot (karyos#682): every W5 snapshot case passes on
every seed, each with a compaction, and only version 1's handover retry is
not demonstrated, since the core takes no handover
(`crates/karyos-sim/tests/custom.rs`,
`w5_snapshots_pass_and_the_handover_retry_is_not_demonstrated`); version 2's
retry relative to whoever leads is its own case
(`lost_reply_whoever_leads`). W2 under declared limits passes
(`tests/workloads.rs`, `custom_w2_honours_its_limits`), and the v2 byte
case reaches its bound within the cap (`tests/w2_bytes.rs`). On real
processes every W2 case passes for all three variants, raft-rs and
OpenRaft refusing the v2 byte case with a typed `InFlightBytes`
(`tests/real_processes.rs`, `w2_full`).

**Inputs to the C5 decision (karyos#691).** Weigh, besides the gates
above: the in-flight caps are **strict on neither candidate**: not on
`raft` 0.7.0 under acknowledgements delayed past a heartbeat (pinned by a
test), and not on OpenRaft across an RPC timeout (pinned by `tests/in_flight.rs`, karyos#1040); log
reads are metered through the harness for both (karyos#975,
karyos#1040); the log-read burst passes for both (the typed `NotBehind`
given for OpenRaft before karyos#1363 was its adapter dropping the writes
OpenRaft refused: quantstratum-docs: karyos/evaluations/c5-raft-comparison-v1-report.md, the note of 2026-12-06, added by quantstratum/quantstratum-docs#1204); the byte cap is kept by entry size in both (a command over its
share is refused even within the cap). Tracked in
karyos#975 (the first two).

## Candidate-backed negative cases of the harness checks (karyos#976)

`tests/checks.rs` wraps the `raft` adapter in mutants, each breaking one rule, and asserts the check that names it. Where no mutant exists, the check keeps its fixture negative case in `crates/karyos-sim/tests/harness.rs`, for the reason below. The C5 decision (#691) is asked to accept these reasons, or to name the fault injection that closes each.

| Check (`Violation`) | Candidate-backed | Reason when not |
| --- | --- | --- |
| `DivergentPrefix`, `ReplyBeforeDurableMajority`, `Contract` (gap), `OldTermCommit`, `Contract` (`TruncateBelowCommit`) | yes (karyos#678) | |
| `PositionsOutOfOrder` | yes: a core that reports no last index over a written log | |
| `CorePanicked` (karyos#976) | yes: a core that panics at its tenth Ready, caught at the harness's core boundary whatever the core; reported only when no other check names a cause | |
| `AppliedNotDurable` | yes, fault-injected (karyos#1038): a driver that applies a Ready's fresh entries before it writes them | |
| `ReleasedBeforePersisted` | yes, fault-injected (karyos#1038): a driver that releases `after_persist` before the sync | |
| `DivergentResponse` | yes, fault-injected (karyos#1038): one server's service alters its answers | |
| `NotLinearizable` | yes, fault-injected (karyos#1038): a client that records a read with a value no one wrote | |
| `DurableLost` | yes, fault-injected (karyos#976): a disk that acknowledges file syncs without making them durable, crashed and restarted; the restarted log no longer holds what was reported durable. The real core panics over the loss afterwards, and the harness now catches a core's panic at its core boundary (`Observation::CorePanicked`), so the run completes and the check sees what came before | |
| `CommittedTruncated` | yes (karyos#976): a server that never stores a commit, so C4's log has none to refuse, truncates entries the cluster applied. The run's first verdict is the contract breach that follows (its next append is not the next index), so the test asks `durable_kept` directly over the same run's observations | |
| `Undecided`, `MalformedHistory` | no | properties of C3 and of the client history the harness records, not of a core |
| `Unverified` | no | a run property (a crashed server never restarted), set by the case, not the core |
| `QuorumOfVoters`, `ConfigurationNotFromLog`, `LearnerBehind`, `ConfigurationConflict` | yes, through the custom core (ADR-0121, ADR-0125): harness-side mutants of the custom core in `crates/karyos-sim/tests/membership_elections.rs`: `quorum_of_voters_catches_learners_reported_as_voters`, `configuration_from_log_catches_a_restart_under_the_bootstrap`, `learner_caught_up_catches_a_lagging_promotion` and `configuration_from_log_catches_one_entry_reported_as_two_configurations` | the raft and openraft adapters take no configuration change |
| `StandbyEffect`, `ReplyAfterFencing`, `OldGenerationReply`, `FeedMismatch`, `VerifiedLost`, `GapMisreported`, `GenerationBack` | yes, planted in the custom core's records: `crates/karyos-sim/tests/standby_custom.rs` runs the standby, lease and promotion path (W6) on the custom core and plants each violation in the record of that run (`a_standby_reply_before_a_promotion_is_caught_on_the_core` and its siblings) | the feed and fencing are the harness's, around the core, so the cases are planted in the record rather than core-side mutants; a core-side mutant cannot change what the feed or the lease releases |

## Process runs on a stalled host (karyos#1383)

A host that does not run the servers for longer than an election
timeout (another project's build, a disk that stalls a sync) can fail a
liveness check that the cores would meet on a host that ran them. The
real-process runs therefore measure their own stall, say so, and run a
case once more when a liveness check failed on a run that stalled;
every other check fails the run whatever the host did.

- **What each run checks.** The simulator's safety checks first
  (`check::all` through `workloads::outcome`: one leader a term, a
  linearizable history, no divergent prefix, and the rest), never
  excused, on Linux only: they read every process's records in the order
  of their stamps, and only Linux gives the processes one clock
  (`w1::ONE_CLOCK`); elsewhere `host_monotonic_ns` in
  `crates/karyos-sys/src/host_clock.rs` counts from each process's own
  origin,
  so the smoke and held runs there are judged per server only, as
  before. Then, by kind of run:
  - a **smoke run** (`w1::smoke_judged`): every server up, no proposal
    a core accepted and in no log entry, no two servers with different
    states at the same applied index, never excused; its liveness is
    every client finished within the case's steps, then the servers at
    one state, and no request a client sent again having heard nothing
    since it last sent it (a silent retry: the client waited out its
    retry delay of 400 ticks, which a stall that long, or datagrams the
    host dropped while a server was stopped, also gives; none of the 792
    runs measured below had one);
  - a **W1 run** (`w1::w1_judged`): the simulator's pass conditions
    (`workloads::pass`), whose failure is never excused, except a
    client unfinished where the case expects every one to finish
    (`Failed::Liveness`), which is its liveness once the smoke run's
    checks above hold;
  - a **held run** (`w1::held_run_judged`): its end first, never
    excused: every server up and the same state at the same applied
    index, no proposal lost, no silent retry, no request left with a
    server that no longer leads the term that took it, and one hold
    only, whose server refused a request it had taken once deposed. Its
    liveness is the election alone: a server took a request and was
    held, another server led a later term within the hold's bound, and
    the held server was deposed. A run in which no server took any
    request has no hold, and fails that check. Its clients need not
    finish, since the hold spends some of the steps: a request still
    unanswered with the server that leads the term that took it is
    accounted for, and only once the run has passed every check above is
    a client whose last request no server took counted: it left no mark,
    and the run passes printing "held run inconclusive on recovery" with
    how many such clients. That is not the stalled host's verdict, which
    is never a pass.
- **What a run measures.** Each server keeps every pass of its loop of
  `PAUSE_FLOOR_MS` (50 ms) or longer, with the part of it its disk syncs
  took and the part the tests' own hold took (`process::Pause`; `pause`
  and `pauses` lines). A run is **stalled** when a server's pass, the
  hold left out, took `STALL_MS` or longer. The stall is read from the
  servers' own records and from nothing else: not the host's load, not
  the environment, so nothing a caller sets turns a failure into
  anything else.
- **`STALL_MS`: 150 ms**, the shortest election timeout of all three
  cores (15 ticks: raft-rs's `ELECTION_TICKS`, OpenRaft's `ELECTION_MS`,
  the custom core's `ELECTION_MIN`): below it no core's timer fires for
  a pause alone. Measured for this choice (2026-12-06, the nine liveness
  tests, every run diagnosed): on Linux hosts with no build beside
  (flumix and xaskar, `tsc`, load 2 to 20, 297 runs) no smoke run had a
  pass of 50 ms or longer, and the longest beside a held run's hold was
  7.7 ms; beside another project's CI at load 61 to 148, 85 ms. On
  studiom4 beside a looping release build and another project's CI
  (load 13 to 104, 225 runs, none failed) 15 runs had a pass of 150 ms
  or longer, the longest 448 ms. The four runs that failed on studiom4
  on 2026-12-06 had passes of 293, 559, 685 and 747 ms: every one is a
  stall at 150 ms, and a rule at the longest timeout, 300 ms, would have
  missed the first.
- **The verdict** (`w1::settled`). A run that fails a check that is
  never excused fails the test at once. A liveness failure on a run that
  did not stall fails it at once too, as before. A liveness failure on a
  stalled run is **inconclusive: host stalled**, printed with the
  figures, and the case is run once more inside the same test: the
  second run must pass; a second inconclusive run, or any failure, fails
  the test with both records. `make raft-eval` prints the count of
  inconclusive verdicts at its end, and the count of acceptances not
  shown (below) (`check.sh`).
- **The held run's hold** (`HOLD_TICKS`). The held server stays stopped
  until another server records that it leads a later term, and for
  `HOLD_TICKS` at most: 300 ticks, ten of the longest election timeout,
  under the clients' retry delay of 400. Measured from the hold to the
  next leader: on those Linux hosts raft-rs 19 to 21 ticks, the custom
  core 22 to 23, OpenRaft 48 to 66; on studiom4 under the load above 20
  to 23, 19 to 26 and 49 to 56; on swarmer03 beside 96 busy loops with
  the tests niced (OpenRaft only, karyos#1369) up to 98, where a fixed
  hold of 100 ticks was outlasted twice in 100 runs. A run in which no
  other server leads within the bound fails, unless its servers stalled.
- **Which path refused a request.** Each window of a server's traffic
  splits the requests it turned away by cause (a follower's redirect, no
  leader known, the core's own refusal while it read as leading, the
  OpenRaft adapter's vote guard, undecided, busy, taken and refused once
  it stopped leading, down), and records the leaderships that began and
  ended inside it and the adapter calls its work budget cut short; the
  diagnosis sums them.
- **The clock source.** Each run's evidence line and diagnosis name the
  host's clock source (Linux; elsewhere "not named").
- **Acceptance** (`*_a_stalled_smoke_run_is_run_again_and_a_defect_still_fails`,
  `*_a_stalled_held_run_is_run_again_and_a_defect_still_fails`, each
  core, and `custom_a_stalled_w1_run_is_run_again_and_a_defect_still_fails`
  on Linux, where W1's runs on processes are made): a stall injected
  into the run's own servers (`RAFT_EVAL_STALL`, set only by these
  tests) gives inconclusive then pass, or inconclusive twice and fail;
  a cluster that cannot elect, or a leader that is never deposed
  (`RAFT_EVAL_SEVER`), on a host that did not stall, fails at its first
  run.
  - The clean second run needs a host that does not stall, and studiom4
    at load 16 beside another project's CI stalled one: its servers
    measured passes of 271 to 662 ms.
  - When the judge measures that stall in the clean run, with no fault
    injected, the test prints a counted verdict line
    (`raft-eval verdict: inconclusive: host stalled: acceptance ...`) and
    makes the scenario again, three times at most.
  - If all three are stalled, the acceptance is not shown on that host
    and the test does not fail. Its lines are in the count of
    inconclusive verdicts, and `check.sh` counts the last one apart:
    `raft-eval: acceptance not shown (host stalled every clean run): N`.
    A SHA reply reports both counts.
  - Any other failure of the scenario fails the test at once.

  The judges' unit tests show a safety violation of the simulator
  failing each kind of run on Linux whatever else holds.
- **Added and not changed.** Before karyos#1383 the smoke and held runs
  did not read the simulator's safety checks, and the smoke run did not
  count silent retries; both are judged now, the safety checks on Linux. Not changed: the 6 s bound
  of the smoke runs, the clients' retry delay of 400 ticks, every other
  check on a run that did not stall, and the allocation figures of the evidence lines (main and this
  change, 8 runs of each variant a side on one host, within each other's
  run-to-run range).

## Amendment: RUSTSEC-2026-0543 (`chrono` unmaintained), karyos#690

This section is retained verbatim as the historical `#1471` policy
record from when `eval/raft-candidates/Cargo.lock` still pinned
`openraft` `0.10.0-alpha.37`. At the current `0.10.2`
reference pin (karyos#1472), `chrono` is absent from `eval/raft-candidates/Cargo.lock`,
while `eval/raft-candidates/deny.toml` and
`eval/raft-candidates/check-deny-policy.py` remain unchanged. Historical
reproduction of the `0.10.0-alpha.37` baseline requires commit
`502b597399cb5805e9e5ff54fd1e4a8f4017df43`.

Published after the admission record, which found no advisory in the
`openraft` graph. Handled as an explicitly reviewed amendment of that
evaluation admission, never as a workspace waiver.

- **Path.** `chrono` 0.4.45 is a **non-optional** `[dependencies]` entry
  of `openraft` 0.10.0-alpha.37 and of its proc macro `openraft-macros`
  0.10.0-alpha.37 (requirement `0.4`, default features).
  `cargo tree -i chrono -e normal,build` shows those two as the only paths
  (verified at 0.10.0-alpha.37). `Cargo.lock` resolves `display-more`
  0.2.7, which has no dependency on `chrono`. Features resolved: `default`, `std`, `alloc`,
  `clock`, `now`, `oldtime`, `iana-time-zone`, `wasmbind`, `winapi`,
  `windows-link` (the last three only on wasm32 and Windows targets).
  Targets: every target; on the supported Linux and macOS ones it builds
  `chrono` and `iana-time-zone` (with `core-foundation-sys` on macOS).
- **Status (expired, karyos#1471).** This amendment is historical and
  expired. Under karyos#959 (issuecomment-6976562162), the temporary
  ignore ended at the first of three triggers. The C5 v3 comparison
  manifest froze under quantstratum-docs#1070 at `16f57c50` on 2026-11-26,
  and the comparison completed under karyos#691 on 2026-11-28. Expiry
  therefore occurred no later than that independently known freeze,
  without inferring that the freeze was necessarily the earliest trigger.
- **Exception removed and open finding.** `eval/raft-candidates/deny.toml`
  no longer ignores RUSTSEC-2026-0543, and no new exception is granted.
  The CI `format` job runs `eval/raft-candidates/check-deny-policy.py`
  against `eval/raft-candidates/deny.toml` and fails if RUSTSEC-2026-0543
  returns, if the ignore list differs from the two condition 4 advisories,
  or if `[advisories]` controls are weakened. Because
  `eval/raft-candidates/Cargo.lock` still pins `openraft` and
  `openraft-macros` at `0.10.0-alpha.37` with `chrono` 0.4.45,
  RUSTSEC-2026-0543 remains an open finding on the evaluation graph.
- **Why the evaluation baseline kept it.** `openraft` and
  `openraft-macros` depend on `chrono` directly and unconditionally, with
  no feature to turn it off. Removing it would require replacing or
  patching `openraft`, which would no longer be the admitted baseline. The
  evaluation kept that pinned baseline and recorded the advisory as a
  finding of the comparison and an input to the runtime admission (plan
  issue 074). Keeping this locked baseline serves historical reproduction
  only and does not waive RUSTSEC-2026-0543 or grant permission to adopt
  `openraft`.
- **Isolation.** Only this unpublished evaluation workspace resolves
  `chrono`, no crate of the core depends on `karyos-raft-eval`, and
  `make shipped-graph-check` refuses `openraft`, `openraft-macros`,
  `openraft-rt` and `karyos-raft-eval` in every shipped graph. The root
  `deny.toml` has never ignored RUSTSEC-2026-0543.
- **Provenance.** Codex agreed the route (process only) in ACS 77218. The
  owner admitted the evaluation graph with `chrono`, evaluation scope
  only, in karyos#959 (issuecomment-6976562162).
- **Upstream.** databendlabs/openraft#2387, "remove the chrono
  dependency", merged to main on 2026-11-18 (closes #2384), was not yet
  released when the amendment was recorded, and `openraft` 0.10.0 on
  crates.io still depended on `chrono`. This stack keeps the admitted
  baseline, `0.10.0-alpha.37`, and does not move to `0.10.0`.
- **Historical expiry terms.** The owner's admission, and with it the
  ignore, ended at the first of `openraft` dropping `chrono` (a release
  containing #2387, expected 0.10.1, confirmed by an empty
  `cargo tree -i chrono -e normal,build`), any change of the `openraft`
  version (re-reviewing the advisory against the new graph rather than
  carrying the ignore over), or the comparison's freeze (plan issue 062).
  Expiry occurred no later than the v3 manifest freeze at `16f57c50` on
  2026-11-26.
