// SPDX-License-Identifier: Apache-2.0

//! Three-child-process `SIGKILL` diagnostic integration probe for
//! `karyos-cluster` (karyos#1487, parent karyos#15;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).
//!
//! **Claim boundary (verbatim):**
//! This proves real OS processes, real SIGKILL, real per-node disk resume and
//! the same counter oracle. It does not prove production transport, timing,
//! partitions, membership change or power-loss durability: SIGKILL keeps the
//! page cache, so a missing fsync stays invisible.
//!
//! **Explicit exclusions and scope limitations:**
//! - **Diagnostic evidence only:** JSON-line events report schema version 3,
//!   attribution (`issue: 1487`, `parent_issue: 15`), OS, architecture, actual
//!   seed, diagnostic status (`evidence_status: "diagnostic_only"`), and a
//!   validated 40-hex source revision from `KARYOS_PROCESS_PROBE_REVISION` (or
//!   `"unknown"` when unset or invalid; never invented).
//! - **Synchronized inter-duty termination, not mid-write:** the coordinator
//!   hub sends `SIGKILL` between synchronous IPC command/response turns, so
//!   child processes terminate between completed [`ClusterNode`] duties rather
//!   than mid-`write` or mid-`fsync` inside a single duty.
//! - **No follower forwarding coverage:** client `RegisterClient` and `Propose`
//!   commands target the observed leader (handling `NotLeader` redirects if
//!   leadership moves). Follower forwarding (`Forward`/`Relay`) is wired in the
//!   IPC layer but is not actively exercised as a test scenario here.
//! - **Not network emulation or a benchmark:** seeded bounded reorder and rare
//!   bounded peer-frame drop (explicitly capped at `6` drops **per trial**,
//!   reported as `fault_drop_budget_per_trial`) inject hub-ordering diversity
//!   only. No transport, timing, partition, membership, or throughput claims
//!   are made.
//! - **Public observation boundary for unapplied entries:** [`ClusterNode`]
//!   publicly exposes applied entry identities (`identities()`, `kinds()`,
//!   `Context::index()`, `Context::term()`), core positions (`received()`,
//!   `committed()`, `term()`, `leads()`), and emitted `CoreMessage::Append`
//!   entries in outboxes, but does not expose a public read API for arbitrary
//!   unapplied on-disk log entries. Consequently:
//!   - Applied entries (including everything at or before a new leader's
//!     committed-and-applied current-term no-op barrier) are attested by exact
//!     `(term, index, op_id, payload_digest)` identity.
//!   - For Failpoint A pre-kill majority persistence on a follower where
//!     `applied < k <= received`, persistence through `k` is attested by
//!     `core.received() >= k` plus leader `committed >= k`; exact identity on
//!     that follower is attested once applied.
//!   - For Failpoint B pre-kill leader-only presence, exact `(term0, k, op_id)`
//!     is attested by the leader's unrouted `CoreMessage::Append` outbox entry
//!     decoded through [`Envelope::decode`], together with `core.received() == k`
//!     and `committed < k`.
//!
//! **Reproducibility scope and canonical evidence (schema 3):**
//! - Trial seeds are derived deterministically from `KARYOS_PROCESS_PROBE_SEED`
//!   and the trial index, and failpoints alternate deterministically across
//!   trials (`post_replication_reply_held` on even trials,
//!   `pre_replication_kill` on odd trials).
//! - OS-assigned child PIDs, parent PID, temporary directory nonces, and the
//!   preserved raw PID-bearing checksums (`pre_retry_snapshot_hash` in
//!   `phase2_recovery`, `phase3_pre_retry_snapshot_hash` in
//!   `phase4_trial_complete`) vary across runs. Every capture point also checks
//!   that live `(node_id, pid)` pairs map 1-to-1 to that run's expected spawn
//!   table (distinct non-zero PIDs, exact live subset).
//! - Alongside the preserved raw PID-bearing checksums, schema 3 emits
//!   deterministic PID-independent canonical observation checksums for
//!   cross-host and repeated-seed equality:
//!   - `phase2_recovery`: `pre_retry_canonical_snapshot_hash` (domain
//!     `karyos.probe.canonical.frozen_snapshot`, schema `3`).
//!   - `phase4_trial_complete`: `phase3_pre_retry_canonical_snapshot_hash`
//!     (frozen-snapshot domain) and `final_canonical_history_hash` (domain
//!     `karyos.probe.canonical.final_history`, schema `3`).
//!   - `no_fault_baseline` and `summary`: `canonical_history_hash` and
//!     `no_fault_baseline_canonical_history_hash` (final-history domain).
//! - Canonical checksums use ordered node ordinals instead of OS PIDs in a
//!   complete, tagged, explicit little-endian, length-bounded representation
//!   covering consensus positions, applied operations, entry identities, entry
//!   kinds, and encoded dedup sessions. They use the local non-cryptographic
//!   FNV-1a helper for deterministic equality and mutation detection and do
//!   not claim cryptographic integrity.
//!
//! **Pre-trial no-fault baseline:**
//! - Before fault trial 0, the probe runs exactly one short no-fault baseline
//!   (`no_fault_baseline`, `NO_FAULT_BASELINE_OPS = 4`) across 3 real child
//!   processes with an explicit zero transport fault budget
//!   (`fault_drop_budget: 0`, `reorders_enabled: false`), zero kills
//!   (`kills_issued: 0`), single-attempt registration and proposals with zero
//!   redirects (including no pre-proposal leader lookup), the same actual
//!   leader, term, and `leads == true` status verified from registration
//!   through the final matched history, directly accounted measured attempts
//!   and answers (`retry_count: 0`, `dedup_retained_count: 0`), all-node
//!   history/identity/kind/session agreement, verified clean shutdown
//!   (`clean_shutdown: true`), and verified directory cleanup
//!   (`cleanup_verified: true`).
//! - The baseline uses its own derived seed and temporary directory, stays
//!   completely separate from the 1..=20 fault trial counts, branch counts,
//!   and fault trial RNG, and emits a `probe_failure` marker with
//!   `failed_stage: "no_fault_baseline"` if it fails (withholding `summary`).
//!
//! **Scoped explicit second retry (same leader and term):**
//! - The first retry after each failover already exercises a new leader and
//!   term. The explicit second retry is deliberately scoped to the same
//!   leader and term for a local no-overapplication comparison: it requires a
//!   single attempt with no pre-proposal leader lookup and no in-flight
//!   redirect, pre/post checks the same valid leading node and term, and
//!   verifies a `Retained` reply with exact bytes, valid retained identity,
//!   and zero reapplication.
//! - Leadership or term instability (including a valid `NotLeader` redirect,
//!   step-down, term change, or `WireAnswer::Unknown`) is classified
//!   explicitly as `inconclusive` rather than corruption and fails closed with
//!   a `probe_failure` marker and no hidden retry, distinct from invalid
//!   answers or state mutation.
//!
//! **Schema 3 key reference (JSON-line events):**
//! - `config`: `schema_version` (`3`), `trials`, `ops_per_phase`,
//!   `no_fault_baseline_ops` (`4`), `seed`, `fault_drop_budget_per_trial`
//!   (`6`), `parent_pid`, `os`, `arch`, `source_revision`.
//! - `no_fault_baseline`: `schema_version`, `seed`, `parent_pid`,
//!   `child_pids`, `leader`, `term`, `fault_drop_budget` (`0`),
//!   `reorders_enabled` (`false`), `kills_issued` (`0`), `acked_ops` (`4`),
//!   `retry_count` (`0`), `dedup_retained_count` (`0`),
//!   `matched_applied_index`, `histories_match`, `reorders` (`0`),
//!   `fault_drops` (`0`), `canonical_history_hash`, `clean_shutdown`,
//!   `cleanup_verified`.
//! - `phase2_recovery`: preserves `pre_retry_snapshot_hash` and adds
//!   `pre_retry_canonical_snapshot_hash`.
//! - `phase4_trial_complete`: preserves `phase3_pre_retry_snapshot_hash` and
//!   adds `phase3_pre_retry_canonical_snapshot_hash` and
//!   `final_canonical_history_hash`.
//! - `summary`: `schema_version` (`3`), `no_fault_baseline_passed`,
//!   `no_fault_baseline_acked_ops`,
//!   `no_fault_baseline_canonical_history_hash`, plus all existing fault-trial
//!   counts and thresholds unchanged.
//! - `probe_failure`: `failed_stage` (`"phase0"`, `"no_fault_baseline"`,
//!   `"trial"`, or `"summary_validation"`), `trial`, `trial_seed`,
//!   `trials_completed_before_failure`, `failure_marker` (`true`).
//!
//! **Controls, process limits, and cleanup guarantees:**
//! - **Phase 0 and live controls:** ten in-memory Phase 0 negative controls
//!   verify codec bounds, oracle adjudication, illegal ledger transitions,
//!   missing-op fresh retry rejection, branch/reply/overapply checks, prefix
//!   divergence, and foreign `PeerGate` rejection before any child is spawned;
//!   each trial also sends a live foreign-cluster frame to node 0 over IPC.
//! - **Summary consistency and failure markers:** `summary` reports distinct
//!   Phase 2 and Phase 3 counts and phase-specific booleans validated by pure
//!   helpers against observed per-trial outcomes and expected counts. Any
//!   panic emits a `probe_failure` marker with the current trial and seed,
//!   withholds any `summary` pass event, and propagates the original panic.
//! - **Hub-and-spoke process isolation limits:** the parent test is coordinator
//!   and router; each child process wraps one real [`ClusterNode`] running
//!   [`Custom`] over [`StdDisk`] in its own per-trial directory under
//!   `std::env::temp_dir()`. Children are spawned exclusively by re-executing
//!   [`std::env::current_exe`] with
//!   `--ignored --exact physical_process_probe_child_worker --nocapture` over
//!   anonymous bounded pipes (no shell, no sockets, no network, no `unsafe`).
//!   Children run under the current host user with no container, VM, or sandbox
//!   isolation and share the host filesystem and OS page cache.
//! - **Owned-handle signaling:** process termination uses ONLY
//!   [`std::process::Child::kill`] after checking live state via `try_wait`
//!   (never re-signaling exited children, process groups, other users, or host
//!   services), followed by bounded reap (`try_wait`) asserting
//!   `ExitStatusExt::signal() == Some(9)` before any reopen on that directory.
//! - **Enforced cleanup:** normal completion after all children are reaped
//!   verifies that every helper thread (`stderr`, `stdout`, `writer`) finishes
//!   and joins without error, and explicitly verifies and removes only each
//!   owned trial directory without symlink traversal before emitting
//!   `phase4_trial_complete`. Unwind paths retain bounded best-effort cleanup
//!   with no panics in `Drop`. If the parent process itself is abruptly killed
//!   with `SIGKILL`, children exit on `stdin` EOF while the temporary directory
//!   remains on disk because `Drop` does not run.
//! - **Test-local wire codec:** `physical_process_probe::protocol` is strictly
//!   nonproduction and test-local: it encodes only the 6 [`CoreMessage`]
//!   variants and entries, wrapped in the public [`karyos_cluster::peer_frame`]
//!   header and checked by [`PeerGate`] on every child delivery.
//!
//! **Parameters (bounded, validated environment variables):**
//! - `KARYOS_PROCESS_PROBE`: must be `1` to run the ignored parent probe. Leave
//!   unset when running regular unit tests.
//! - `KARYOS_PROCESS_PROBE_TRIALS`: `1..=20` (default `4`).
//! - `KARYOS_PROCESS_PROBE_OPS_PER_PHASE`: `1..=64` (default `4`).
//! - `KARYOS_PROCESS_PROBE_SEED`: `u64` in decimal or `0x` hex
//!   (default `0x0015_0001`).
//! - `KARYOS_PROCESS_PROBE_REVISION`: optional 40-hex-character git commit hash
//!   provided by the coordinator; unset or invalid values are reported as
//!   `"unknown"`.
//!
//! The run stops with a failure once it exceeds its wall budget: 180 s plus
//! half a second for each operation per phase and trial (220 s for 20 trials
//! of 4 operations).
//!
//! **Prerequisites:**
//! - macOS or Linux, the toolchain of `rust-toolchain.toml` and the committed
//!   `Cargo.lock`. No network, container, privilege or extra tool is needed.
//! - A clean checkout (`git status --porcelain` prints nothing): the probe
//!   reports the revision it is given and cannot check it against the sources.
//! - `TMPDIR` naming a private, empty directory on a real disk. A `tmpfs`
//!   would keep the logs in memory. The run leaves it empty when it passes.
//!
//! **Unit tests** (the evidence checker and its negative controls; the kill
//! checks also start a few short lived `sh` and `cat` children):
//! ```text
//! cargo test --locked -p karyos-cluster --test physical_process_probe
//! ```
//!
//! **Full 20-trial run.** Keep the whole log as raw evidence. Use fewer trials
//! for a smoke run. Repeat with `RUST_TEST_THREADS=1` to cover the serial
//! libtest banner. Always pass `--exact physical_process_sigkill_probe`: the
//! other ignored entry is the child worker and refuses to run on its own.
//! ```text
//! mkdir -m 700 /path/on/disk/probe-tmp
//! TMPDIR=/path/on/disk/probe-tmp \
//!   KARYOS_PROCESS_PROBE=1 \
//!   KARYOS_PROCESS_PROBE_TRIALS=20 \
//!   KARYOS_PROCESS_PROBE_OPS_PER_PHASE=4 \
//!   KARYOS_PROCESS_PROBE_SEED=0x5ced0001 \
//!   KARYOS_PROCESS_PROBE_REVISION="$(git rev-parse HEAD)" \
//!   cargo test --release --locked -p karyos-cluster --test physical_process_probe \
//!   -- --ignored --exact physical_process_sigkill_probe --nocapture > probe.log 2>&1
//! ```
//!
//! **Comparing two runs.** Runs of one revision, seed, trial count and
//! operation count must be equal once the host names, the process identifiers
//! and the two checksums that cover process identifiers are removed. Apply this
//! to each log and `diff` the results:
//! ```text
//! grep '^{' probe.log | sed -E 's/"(os|arch|parent_pid|child_pids|killed_pids?|reopened_pids?|(phase3_)?pre_retry_snapshot_hash)":("[^"]*"|\[[^]]*\]|[0-9]+),//g'
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

mod physical_process_probe {
    mod orchestrator;
    mod phases;
    mod process;
    mod protocol;
    mod report;
    mod service;
    mod verify;

    pub(super) fn run_probe() {
        phases::run_probe();
    }

    pub(super) fn run_child_worker() {
        process::run_child_worker();
    }
}

// ============================================================================
// Test entry points (both #[ignore]d by default)
// ============================================================================

#[test]
#[ignore = "spawns owned OS child processes and sends SIGKILL; run with KARYOS_PROCESS_PROBE=1 --exact"]
fn physical_process_sigkill_probe() {
    physical_process_probe::run_probe();
}

#[test]
#[ignore = "internal owned child worker spawned only by physical_process_sigkill_probe"]
fn physical_process_probe_child_worker() {
    physical_process_probe::run_child_worker();
}
