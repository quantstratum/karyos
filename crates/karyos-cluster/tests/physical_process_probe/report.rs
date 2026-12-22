// SPDX-License-Identifier: Apache-2.0

//! Structured JSON-line event reporting, schema metadata, failure markers,
//! and pure summary-consistency validation for the physical process probe
//! (karyos#1487, parent karyos#15;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::fmt::Write as _;
use std::io::Write;

use karyos_cluster::driver::NodeId;

use super::protocol::MAX_ENTRY_PAYLOAD_BYTES;
use super::service::{
    NO_FAULT_BASELINE_OPS, OpIdentity, ProbeConfig, SERVERS, baseline_seed_for, trial_seed_for,
};
use super::verify::{FrozenPreRetrySnapshot, LeaderKillFailpoint, PreKillCapture, SnapshotClass};

pub(super) const SCHEMA_VERSION: u32 = 3;
pub(super) const ISSUE_NUMBER: u32 = 1487;
pub(super) const PARENT_ISSUE_NUMBER: u32 = 15;
pub(super) const EVIDENCE_STATUS: &str = "diagnostic_only";

pub(super) const CLAIM_BOUNDARY: &str = "This proves real OS processes, real SIGKILL, real per-node disk resume and the same counter oracle. It does not prove production transport, timing, partitions, membership change or power-loss durability: SIGKILL keeps the page cache, so a missing fsync stays invisible.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NoFaultBaselineOutcome {
    pub(super) baseline_seed: u64,
    pub(super) child_pids: [u32; SERVERS as usize],
    pub(super) leader: NodeId,
    pub(super) term: u64,
    pub(super) fault_drop_budget: u64,
    pub(super) reorders_enabled: bool,
    pub(super) kills_issued: u64,
    pub(super) acked_ops: usize,
    pub(super) retry_count: u64,
    pub(super) dedup_retained_count: u64,
    pub(super) matched_applied_index: u64,
    pub(super) reorders: u64,
    pub(super) fault_drops: u64,
    pub(super) canonical_history_hash: u64,
    pub(super) clean_shutdown: bool,
    pub(super) cleanup_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PhaseFaultCounts {
    pub(super) reorders: u64,
    pub(super) fault_drops: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TrialOutcome {
    pub(super) trial: usize,
    pub(super) trial_seed: u64,
    pub(super) phase2_preserved_retained: bool,
    pub(super) phase2_absent_fresh_applied: bool,
    pub(super) phase3_preserved_retained: bool,
    pub(super) phase3_absent_fresh_applied: bool,
    pub(super) total_acked_ops: usize,
    pub(super) redirects: u64,
    pub(super) phase1_faults: PhaseFaultCounts,
    pub(super) phase2_faults: PhaseFaultCounts,
    pub(super) phase3_faults: PhaseFaultCounts,
}

pub(super) struct Phase1BaselineReport {
    pub(super) trial: usize,
    pub(super) trial_seed: u64,
    pub(super) leader: NodeId,
    pub(super) term: u64,
    pub(super) acked_ops: usize,
    pub(super) matched_applied_index: u64,
    pub(super) faults: PhaseFaultCounts,
}

pub(super) struct Phase2RecoveryReport<'a> {
    pub(super) trial: usize,
    pub(super) trial_seed: u64,
    pub(super) chosen_failpoint: LeaderKillFailpoint,
    pub(super) frozen: &'a FrozenPreRetrySnapshot,
    pub(super) snapshot_class: SnapshotClass,
    pub(super) first_retry_outcome: &'a str,
    pub(super) observed_branch: &'a str,
    pub(super) pre_kill_identity: OpIdentity,
    pub(super) resolved_identity: OpIdentity,
    pub(super) retry_attempts: usize,
    pub(super) reopened_node: NodeId,
    pub(super) reopened_pid: u32,
    pub(super) acked_ops: usize,
    pub(super) matched_applied_index: u64,
    pub(super) faults: PhaseFaultCounts,
}

pub(super) struct Phase4TrialCompleteReport<'a> {
    pub(super) trial: usize,
    pub(super) trial_seed: u64,
    pub(super) chosen_failpoint: LeaderKillFailpoint,
    pub(super) reopened_pids: [u32; SERVERS as usize],
    pub(super) frozen: &'a FrozenPreRetrySnapshot,
    pub(super) snapshot_class: SnapshotClass,
    pub(super) first_retry_outcome: &'a str,
    pub(super) observed_branch: &'a str,
    pub(super) pre_kill_identity: OpIdentity,
    pub(super) resolved_identity: OpIdentity,
    pub(super) whole_retry_attempts: usize,
    pub(super) total_acked_ops: usize,
    pub(super) final_applied_index: u64,
    pub(super) final_canonical_history_hash: u64,
    pub(super) terms_observed: usize,
    pub(super) redirects: u64,
    pub(super) phase1_faults: PhaseFaultCounts,
    pub(super) phase2_faults: PhaseFaultCounts,
    pub(super) phase3_faults: PhaseFaultCounts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SummaryReport {
    pub(super) seed: u64,
    pub(super) source_revision: String,
    pub(super) fault_drop_budget_per_trial: u64,
    pub(super) no_fault_baseline_passed: bool,
    pub(super) no_fault_baseline_acked_ops: usize,
    pub(super) no_fault_baseline_canonical_history_hash: u64,
    pub(super) trials_completed: usize,
    pub(super) total_acked_all: usize,
    pub(super) phase2_observed_preserved_retained: bool,
    pub(super) phase2_observed_absent_fresh_applied: bool,
    pub(super) phase3_observed_preserved_retained: bool,
    pub(super) phase3_observed_absent_fresh_applied: bool,
    pub(super) phase2_preserved_retained_count: usize,
    pub(super) phase2_absent_fresh_applied_count: usize,
    pub(super) phase3_preserved_retained_count: usize,
    pub(super) phase3_absent_fresh_applied_count: usize,
    pub(super) total_redirects: u64,
    pub(super) total_p1_reorders: u64,
    pub(super) total_p1_drops: u64,
    pub(super) total_p2_reorders: u64,
    pub(super) total_p2_drops: u64,
    pub(super) total_p3_reorders: u64,
    pub(super) total_p3_drops: u64,
}

pub(super) fn expected_acked_ops_per_trial(ops_per_phase: u64) -> Result<usize, String> {
    let per_phase = usize::try_from(ops_per_phase)
        .map_err(|_| format!("ops_per_phase {ops_per_phase} overflows usize"))?;
    per_phase
        .checked_mul(3)
        .and_then(|v| v.checked_add(2))
        .ok_or_else(|| format!("expected ops per trial overflow for ops_per_phase={ops_per_phase}"))
}

pub(super) fn validate_no_fault_baseline(
    cfg: &ProbeConfig,
    baseline: &NoFaultBaselineOutcome,
) -> Result<(), String> {
    let expected_seed = baseline_seed_for(cfg.seed);
    if baseline.baseline_seed != expected_seed {
        return Err(format!(
            "no-fault baseline seed mismatch: got {}, expected {expected_seed}",
            baseline.baseline_seed
        ));
    }
    if baseline.fault_drop_budget != 0 || baseline.reorders_enabled {
        return Err(format!(
            "no-fault baseline must disable transport faults: fault_drop_budget={} reorders_enabled={}",
            baseline.fault_drop_budget, baseline.reorders_enabled
        ));
    }
    if baseline.kills_issued != 0 || baseline.reorders != 0 || baseline.fault_drops != 0 {
        return Err(format!(
            "no-fault baseline observed faults/kills: kills={} reorders={} drops={}",
            baseline.kills_issued, baseline.reorders, baseline.fault_drops
        ));
    }
    if baseline.retry_count != 0 || baseline.dedup_retained_count != 0 {
        return Err(format!(
            "no-fault baseline observed retry/dedup: retry_count={} dedup_retained_count={}",
            baseline.retry_count, baseline.dedup_retained_count
        ));
    }
    let expected_ops = usize::try_from(NO_FAULT_BASELINE_OPS).unwrap();
    if baseline.acked_ops != expected_ops {
        return Err(format!(
            "no-fault baseline acked_ops mismatch: got {}, expected {expected_ops}",
            baseline.acked_ops
        ));
    }
    if !baseline.clean_shutdown || !baseline.cleanup_verified {
        return Err(format!(
            "no-fault baseline incomplete teardown: clean_shutdown={} cleanup_verified={}",
            baseline.clean_shutdown, baseline.cleanup_verified
        ));
    }
    Ok(())
}

/// Validates that `summary` is completely consistent with `cfg`, the pre-trial
/// no-fault `baseline`, the actual observed per-trial `outcomes`, expected
/// per-trial op counts, and the per-trial fault drop budget.
pub(super) fn validate_summary_consistency(
    cfg: &ProbeConfig,
    baseline: &NoFaultBaselineOutcome,
    outcomes: &[TrialOutcome],
    summary: &SummaryReport,
    fault_drop_budget_per_trial: u64,
) -> Result<(), String> {
    validate_no_fault_baseline(cfg, baseline)?;
    if !summary.no_fault_baseline_passed {
        return Err("summary reports no_fault_baseline_passed=false".to_owned());
    }
    if summary.no_fault_baseline_acked_ops != baseline.acked_ops {
        return Err(format!(
            "summary no_fault_baseline_acked_ops mismatch: summary reports {}, observed {}",
            summary.no_fault_baseline_acked_ops, baseline.acked_ops
        ));
    }
    if summary.no_fault_baseline_canonical_history_hash != baseline.canonical_history_hash {
        return Err("summary no_fault_baseline_canonical_history_hash mismatch".to_owned());
    }
    if cfg.trials == 0 {
        return Err("invalid config: trials must be >= 1".to_owned());
    }
    if outcomes.len() != cfg.trials {
        return Err(format!(
            "stale or incomplete trial outcomes: observed {}, expected {}",
            outcomes.len(),
            cfg.trials
        ));
    }
    if summary.trials_completed != cfg.trials {
        return Err(format!(
            "stale summary trials_completed: summary reports {}, expected {}",
            summary.trials_completed, cfg.trials
        ));
    }
    if summary.seed != cfg.seed {
        return Err(format!(
            "summary seed mismatch: summary reports {}, expected {}",
            summary.seed, cfg.seed
        ));
    }
    if summary.source_revision != cfg.source_revision {
        return Err(format!(
            "summary source_revision mismatch: summary reports {:?}, expected {:?}",
            summary.source_revision, cfg.source_revision
        ));
    }
    if summary.fault_drop_budget_per_trial != fault_drop_budget_per_trial {
        return Err(format!(
            "summary fault_drop_budget_per_trial mismatch: summary reports {}, expected {}",
            summary.fault_drop_budget_per_trial, fault_drop_budget_per_trial
        ));
    }

    let expected_per_trial = expected_acked_ops_per_trial(cfg.ops_per_phase)?;
    let mut p2_preserved = 0usize;
    let mut p2_absent = 0usize;
    let mut p3_preserved = 0usize;
    let mut p3_absent = 0usize;
    let mut total_acked = 0usize;
    let mut total_redirects = 0u64;
    let mut total_p1_reorders = 0u64;
    let mut total_p1_drops = 0u64;
    let mut total_p2_reorders = 0u64;
    let mut total_p2_drops = 0u64;
    let mut total_p3_reorders = 0u64;
    let mut total_p3_drops = 0u64;

    for (idx, outcome) in outcomes.iter().enumerate() {
        if outcome.trial != idx {
            return Err(format!(
                "outcome trial index mismatch at position {idx}: got {}",
                outcome.trial
            ));
        }
        let expected_seed = trial_seed_for(cfg.seed, idx);
        if outcome.trial_seed != expected_seed {
            return Err(format!(
                "outcome trial {idx} seed mismatch: got {}, expected {expected_seed}",
                outcome.trial_seed
            ));
        }
        if outcome.phase2_preserved_retained == outcome.phase2_absent_fresh_applied {
            return Err(format!(
                "trial {idx} invalid phase 2 branch flags: preserved_retained={} absent_fresh_applied={}",
                outcome.phase2_preserved_retained, outcome.phase2_absent_fresh_applied
            ));
        }
        if outcome.phase3_preserved_retained == outcome.phase3_absent_fresh_applied {
            return Err(format!(
                "trial {idx} invalid phase 3 branch flags: preserved_retained={} absent_fresh_applied={}",
                outcome.phase3_preserved_retained, outcome.phase3_absent_fresh_applied
            ));
        }
        if outcome.total_acked_ops != expected_per_trial {
            return Err(format!(
                "trial {idx} acked ops mismatch: observed {}, expected {expected_per_trial}",
                outcome.total_acked_ops
            ));
        }
        let trial_drops = outcome
            .phase1_faults
            .fault_drops
            .checked_add(outcome.phase2_faults.fault_drops)
            .and_then(|v| v.checked_add(outcome.phase3_faults.fault_drops))
            .ok_or_else(|| format!("trial {idx} fault drop sum overflow"))?;
        if trial_drops > fault_drop_budget_per_trial {
            return Err(format!(
                "trial {idx} fault drops {trial_drops} exceeded per-trial budget {fault_drop_budget_per_trial}"
            ));
        }

        p2_preserved += usize::from(outcome.phase2_preserved_retained);
        p2_absent += usize::from(outcome.phase2_absent_fresh_applied);
        p3_preserved += usize::from(outcome.phase3_preserved_retained);
        p3_absent += usize::from(outcome.phase3_absent_fresh_applied);
        total_acked = total_acked
            .checked_add(outcome.total_acked_ops)
            .ok_or_else(|| "total_acked_ops overflow".to_owned())?;
        total_redirects = total_redirects
            .checked_add(outcome.redirects)
            .ok_or_else(|| "total_redirects overflow".to_owned())?;
        total_p1_reorders = total_p1_reorders
            .checked_add(outcome.phase1_faults.reorders)
            .ok_or_else(|| "total_p1_reorders overflow".to_owned())?;
        total_p1_drops = total_p1_drops
            .checked_add(outcome.phase1_faults.fault_drops)
            .ok_or_else(|| "total_p1_drops overflow".to_owned())?;
        total_p2_reorders = total_p2_reorders
            .checked_add(outcome.phase2_faults.reorders)
            .ok_or_else(|| "total_p2_reorders overflow".to_owned())?;
        total_p2_drops = total_p2_drops
            .checked_add(outcome.phase2_faults.fault_drops)
            .ok_or_else(|| "total_p2_drops overflow".to_owned())?;
        total_p3_reorders = total_p3_reorders
            .checked_add(outcome.phase3_faults.reorders)
            .ok_or_else(|| "total_p3_reorders overflow".to_owned())?;
        total_p3_drops = total_p3_drops
            .checked_add(outcome.phase3_faults.fault_drops)
            .ok_or_else(|| "total_p3_drops overflow".to_owned())?;
    }

    if summary.phase2_preserved_retained_count != p2_preserved
        || summary.phase2_absent_fresh_applied_count != p2_absent
    {
        return Err(format!(
            "summary phase 2 counts mismatch: summary=({}, {}), observed=({p2_preserved}, {p2_absent})",
            summary.phase2_preserved_retained_count, summary.phase2_absent_fresh_applied_count
        ));
    }
    if summary.phase3_preserved_retained_count != p3_preserved
        || summary.phase3_absent_fresh_applied_count != p3_absent
    {
        return Err(format!(
            "summary phase 3 counts mismatch: summary=({}, {}), observed=({p3_preserved}, {p3_absent})",
            summary.phase3_preserved_retained_count, summary.phase3_absent_fresh_applied_count
        ));
    }
    if summary.phase2_observed_preserved_retained != (p2_preserved > 0)
        || summary.phase2_observed_absent_fresh_applied != (p2_absent > 0)
    {
        return Err(format!(
            "summary phase 2 booleans inconsistent with counts: booleans=({}, {}), counts=({p2_preserved}, {p2_absent})",
            summary.phase2_observed_preserved_retained,
            summary.phase2_observed_absent_fresh_applied
        ));
    }
    if summary.phase3_observed_preserved_retained != (p3_preserved > 0)
        || summary.phase3_observed_absent_fresh_applied != (p3_absent > 0)
    {
        return Err(format!(
            "summary phase 3 booleans inconsistent with counts: booleans=({}, {}), counts=({p3_preserved}, {p3_absent})",
            summary.phase3_observed_preserved_retained,
            summary.phase3_observed_absent_fresh_applied
        ));
    }
    if cfg.trials >= 2
        && !(summary.phase2_observed_preserved_retained
            && summary.phase2_observed_absent_fresh_applied)
    {
        return Err(format!(
            "both phase 2 real-evidence branches must be observed across >= 2 trials (preserved_retained={p2_preserved}, absent_fresh_applied={p2_absent})"
        ));
    }
    if summary.total_acked_all != total_acked {
        return Err(format!(
            "summary total_acked_ops mismatch: summary reports {}, observed {total_acked}",
            summary.total_acked_all
        ));
    }
    if summary.total_redirects != total_redirects
        || summary.total_p1_reorders != total_p1_reorders
        || summary.total_p1_drops != total_p1_drops
        || summary.total_p2_reorders != total_p2_reorders
        || summary.total_p2_drops != total_p2_drops
        || summary.total_p3_reorders != total_p3_reorders
        || summary.total_p3_drops != total_p3_drops
    {
        return Err(
            "summary redirect or fault totals do not match observed trial outcomes".to_owned(),
        );
    }

    Ok(())
}

/// Builds a [`SummaryReport`] from observed baseline and trial outcomes and
/// validates its consistency before returning it.
pub(super) fn build_and_validate_summary(
    cfg: &ProbeConfig,
    baseline: &NoFaultBaselineOutcome,
    outcomes: &[TrialOutcome],
    fault_drop_budget_per_trial: u64,
) -> Result<SummaryReport, String> {
    let mut phase2_preserved_retained_count = 0usize;
    let mut phase2_absent_fresh_applied_count = 0usize;
    let mut phase3_preserved_retained_count = 0usize;
    let mut phase3_absent_fresh_applied_count = 0usize;
    let mut total_acked_all = 0usize;
    let mut total_redirects = 0u64;
    let mut total_p1_reorders = 0u64;
    let mut total_p1_drops = 0u64;
    let mut total_p2_reorders = 0u64;
    let mut total_p2_drops = 0u64;
    let mut total_p3_reorders = 0u64;
    let mut total_p3_drops = 0u64;

    for outcome in outcomes {
        phase2_preserved_retained_count += usize::from(outcome.phase2_preserved_retained);
        phase2_absent_fresh_applied_count += usize::from(outcome.phase2_absent_fresh_applied);
        phase3_preserved_retained_count += usize::from(outcome.phase3_preserved_retained);
        phase3_absent_fresh_applied_count += usize::from(outcome.phase3_absent_fresh_applied);
        total_acked_all = total_acked_all
            .checked_add(outcome.total_acked_ops)
            .ok_or_else(|| "total_acked_all overflow".to_owned())?;
        total_redirects = total_redirects
            .checked_add(outcome.redirects)
            .ok_or_else(|| "total_redirects overflow".to_owned())?;
        total_p1_reorders = total_p1_reorders
            .checked_add(outcome.phase1_faults.reorders)
            .ok_or_else(|| "total_p1_reorders overflow".to_owned())?;
        total_p1_drops = total_p1_drops
            .checked_add(outcome.phase1_faults.fault_drops)
            .ok_or_else(|| "total_p1_drops overflow".to_owned())?;
        total_p2_reorders = total_p2_reorders
            .checked_add(outcome.phase2_faults.reorders)
            .ok_or_else(|| "total_p2_reorders overflow".to_owned())?;
        total_p2_drops = total_p2_drops
            .checked_add(outcome.phase2_faults.fault_drops)
            .ok_or_else(|| "total_p2_drops overflow".to_owned())?;
        total_p3_reorders = total_p3_reorders
            .checked_add(outcome.phase3_faults.reorders)
            .ok_or_else(|| "total_p3_reorders overflow".to_owned())?;
        total_p3_drops = total_p3_drops
            .checked_add(outcome.phase3_faults.fault_drops)
            .ok_or_else(|| "total_p3_drops overflow".to_owned())?;
    }

    let summary = SummaryReport {
        seed: cfg.seed,
        source_revision: cfg.source_revision.clone(),
        fault_drop_budget_per_trial,
        no_fault_baseline_passed: true,
        no_fault_baseline_acked_ops: baseline.acked_ops,
        no_fault_baseline_canonical_history_hash: baseline.canonical_history_hash,
        trials_completed: outcomes.len(),
        total_acked_all,
        phase2_observed_preserved_retained: phase2_preserved_retained_count > 0,
        phase2_observed_absent_fresh_applied: phase2_absent_fresh_applied_count > 0,
        phase3_observed_preserved_retained: phase3_preserved_retained_count > 0,
        phase3_observed_absent_fresh_applied: phase3_absent_fresh_applied_count > 0,
        phase2_preserved_retained_count,
        phase2_absent_fresh_applied_count,
        phase3_preserved_retained_count,
        phase3_absent_fresh_applied_count,
        total_redirects,
        total_p1_reorders,
        total_p1_drops,
        total_p2_reorders,
        total_p2_drops,
        total_p3_reorders,
        total_p3_drops,
    };
    validate_summary_consistency(
        cfg,
        baseline,
        outcomes,
        &summary,
        fault_drop_budget_per_trial,
    )?;
    Ok(summary)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub(super) fn emit_config(
    stdout: &mut impl Write,
    cfg: &ProbeConfig,
    fault_drop_budget_per_trial: u64,
) {
    // Emit a separate leading newline so any partial libtest banner
    // (`test physical_process_sigkill_probe ... ` without trailing newline)
    // is terminated before the first JSON-line event.
    stdout.write_all(b"\n").unwrap();
    writeln!(
        stdout,
        "{{\"event\":\"config\",\"schema_version\":{SCHEMA_VERSION},\"probe\":\"physical_process_sigkill_probe\",\"issue\":{ISSUE_NUMBER},\"parent_issue\":{PARENT_ISSUE_NUMBER},\"evidence_status\":\"{EVIDENCE_STATUS}\",\"diagnostic_only\":true,\"servers\":{SERVERS},\"trials\":{},\"ops_per_phase\":{},\"no_fault_baseline_ops\":{NO_FAULT_BASELINE_OPS},\"seed\":{},\"fault_drop_budget_per_trial\":{fault_drop_budget_per_trial},\"parent_pid\":{},\"os\":\"{}\",\"arch\":\"{}\",\"source_revision\":\"{}\",\"termination_model\":\"synchronized_inter_duty_not_mid_write\",\"follower_forwarding_covered\":false,\"claim_boundary\":\"{CLAIM_BOUNDARY}\"}}",
        cfg.trials,
        cfg.ops_per_phase,
        cfg.seed,
        std::process::id(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        json_escape(&cfg.source_revision),
    )
    .unwrap();
    stdout.flush().unwrap();
}

pub(super) fn emit_no_fault_baseline(stdout: &mut impl Write, r: &NoFaultBaselineOutcome) {
    writeln!(
        stdout,
        "{{\"event\":\"no_fault_baseline\",\"schema_version\":{SCHEMA_VERSION},\"seed\":{},\"parent_pid\":{},\"child_pids\":[{},{},{}],\"leader\":{},\"term\":{},\"fault_drop_budget\":{},\"reorders_enabled\":{},\"kills_issued\":{},\"acked_ops\":{},\"retry_count\":{},\"dedup_retained_count\":{},\"matched_applied_index\":{},\"histories_match\":true,\"reorders\":{},\"fault_drops\":{},\"canonical_history_hash\":\"{:016x}\",\"clean_shutdown\":{},\"cleanup_verified\":{}}}",
        r.baseline_seed,
        std::process::id(),
        r.child_pids[0],
        r.child_pids[1],
        r.child_pids[2],
        r.leader,
        r.term,
        r.fault_drop_budget,
        r.reorders_enabled,
        r.kills_issued,
        r.acked_ops,
        r.retry_count,
        r.dedup_retained_count,
        r.matched_applied_index,
        r.reorders,
        r.fault_drops,
        r.canonical_history_hash,
        r.clean_shutdown,
        r.cleanup_verified,
    )
    .unwrap();
}

pub(super) fn emit_phase0_self_checks(stdout: &mut impl Write, codec_variants_checked: usize) {
    writeln!(
        stdout,
        "{{\"event\":\"phase0_self_checks\",\"codec_variants_checked\":{codec_variants_checked},\"max_entry_payload_bytes\":{MAX_ENTRY_PAYLOAD_BYTES},\"negative_control_dropped_ack\":\"rejected\",\"negative_control_duplicated_op\":\"rejected\",\"negative_control_unsent_present\":\"rejected\",\"negative_control_illegal_ledger_transition\":\"rejected\",\"negative_control_missing_held_op_fresh_retry\":\"rejected\",\"negative_control_inconsistent_branch\":\"rejected\",\"negative_control_reply_mutation\":\"rejected\",\"negative_control_overapply_overshoot\":\"rejected\",\"negative_control_prefix_divergence\":\"rejected\",\"negative_control_foreign_peergate\":\"rejected\"}}",
    )
    .unwrap();
}

pub(super) fn emit_phase0_handshake(
    stdout: &mut impl Write,
    trial: usize,
    trial_seed: u64,
    initial_pids: [Option<u32>; SERVERS as usize],
    chosen_failpoint: LeaderKillFailpoint,
) {
    writeln!(
        stdout,
        "{{\"event\":\"phase0_handshake\",\"trial\":{trial},\"seed\":{trial_seed},\"parent_pid\":{},\"child_pids\":[{},{},{}],\"chosen_failpoint\":\"{}\"}}",
        std::process::id(),
        initial_pids[0].unwrap(),
        initial_pids[1].unwrap(),
        initial_pids[2].unwrap(),
        chosen_failpoint.as_str()
    )
    .unwrap();
}

pub(super) fn emit_phase1_baseline(stdout: &mut impl Write, r: &Phase1BaselineReport) {
    writeln!(
        stdout,
        "{{\"event\":\"phase1_baseline\",\"trial\":{},\"seed\":{},\"leader\":{},\"term\":{},\"acked_ops\":{},\"matched_applied_index\":{},\"histories_match\":true,\"phase1_reorders\":{},\"phase1_fault_drops\":{}}}",
        r.trial,
        r.trial_seed,
        r.leader,
        r.term,
        r.acked_ops,
        r.matched_applied_index,
        r.faults.reorders,
        r.faults.fault_drops
    )
    .unwrap();
}

pub(super) fn emit_phase2_leader_sigkill(
    stdout: &mut impl Write,
    trial: usize,
    trial_seed: u64,
    pre_kill: &PreKillCapture,
    killed_pid: u32,
    killed_sig: i32,
    discarded_frames: usize,
) {
    let routed_json = pre_kill
        .routed_frames_for_k
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    writeln!(
        stdout,
        "{{\"event\":\"phase2_leader_sigkill\",\"trial\":{trial},\"seed\":{trial_seed},\"chosen_failpoint\":\"{}\",\"killed_node\":{},\"killed_pid\":{killed_pid},\"pre_kill_term\":{},\"pre_kill_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"reply_enqueued_to_client\":{},\"routed_frames_for_k\":{routed_json},\"unrouted_peer_append_frames\":{},\"confirmed_signal\":{killed_sig},\"discarded_frames\":{discarded_frames}}}",
        pre_kill.failpoint.as_str(),
        pre_kill.leader,
        pre_kill.leader_term,
        pre_kill.op_identity.term,
        pre_kill.op_identity.index,
        pre_kill.op_identity.op_id,
        pre_kill.reply_enqueued_to_client,
        pre_kill.unrouted_peer_append_frames,
    )
    .unwrap();
}

pub(super) fn emit_phase2_recovery(stdout: &mut impl Write, r: &Phase2RecoveryReport<'_>) {
    writeln!(
        stdout,
        "{{\"event\":\"phase2_recovery\",\"trial\":{},\"seed\":{},\"chosen_failpoint\":\"{}\",\"successor_leader\":{},\"successor_term\":{},\"pre_retry_barrier_noop_index\":{},\"pre_retry_snapshot_hash\":\"{:016x}\",\"pre_retry_canonical_snapshot_hash\":\"{:016x}\",\"pre_retry_snapshot_class\":\"{}\",\"first_retry_outcome\":\"{}\",\"observed_branch\":\"{}\",\"pre_kill_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"resolved_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"retry_attempts\":{},\"reopened_node\":{},\"reopened_pid\":{},\"acked_ops\":{},\"matched_applied_index\":{},\"histories_match\":true,\"phase2_reorders\":{},\"phase2_fault_drops\":{}}}",
        r.trial,
        r.trial_seed,
        r.chosen_failpoint.as_str(),
        r.frozen.leader,
        r.frozen.leader_term,
        r.frozen.barrier_noop_index,
        r.frozen.snapshot_hash,
        r.frozen.canonical_snapshot_hash,
        r.snapshot_class.as_str(),
        r.first_retry_outcome,
        r.observed_branch,
        r.pre_kill_identity.term,
        r.pre_kill_identity.index,
        r.pre_kill_identity.op_id,
        r.resolved_identity.term,
        r.resolved_identity.index,
        r.resolved_identity.op_id,
        r.retry_attempts,
        r.reopened_node,
        r.reopened_pid,
        r.acked_ops,
        r.matched_applied_index,
        r.faults.reorders,
        r.faults.fault_drops
    )
    .unwrap();
}

pub(super) fn emit_phase3_whole_cluster_sigkill(
    stdout: &mut impl Write,
    trial: usize,
    trial_seed: u64,
    pre_kill: &PreKillCapture,
    killed_all: [(u32, i32); SERVERS as usize],
) {
    let routed_json = pre_kill
        .routed_frames_for_k
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    writeln!(
        stdout,
        "{{\"event\":\"phase3_whole_cluster_sigkill\",\"trial\":{trial},\"seed\":{trial_seed},\"chosen_failpoint\":\"{}\",\"pre_kill_leader\":{},\"pre_kill_term\":{},\"pre_kill_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"reply_enqueued_to_client\":{},\"routed_frames_for_k\":{routed_json},\"unrouted_peer_append_frames\":{},\"killed_pids\":[{},{},{}],\"confirmed_signals\":[{},{},{}]}}",
        pre_kill.failpoint.as_str(),
        pre_kill.leader,
        pre_kill.leader_term,
        pre_kill.op_identity.term,
        pre_kill.op_identity.index,
        pre_kill.op_identity.op_id,
        pre_kill.reply_enqueued_to_client,
        pre_kill.unrouted_peer_append_frames,
        killed_all[0].0,
        killed_all[1].0,
        killed_all[2].0,
        killed_all[0].1,
        killed_all[1].1,
        killed_all[2].1,
    )
    .unwrap();
}

pub(super) fn emit_phase4_trial_complete(
    stdout: &mut impl Write,
    r: &Phase4TrialCompleteReport<'_>,
) {
    writeln!(
        stdout,
        "{{\"event\":\"phase4_trial_complete\",\"trial\":{},\"seed\":{},\"chosen_failpoint\":\"{}\",\"reopened_pids\":[{},{},{}],\"reopen_leader\":{},\"reopen_term\":{},\"phase3_pre_retry_barrier_noop_index\":{},\"phase3_pre_retry_snapshot_hash\":\"{:016x}\",\"phase3_pre_retry_canonical_snapshot_hash\":\"{:016x}\",\"phase3_pre_retry_snapshot_class\":\"{}\",\"phase3_first_retry_outcome\":\"{}\",\"phase3_observed_branch\":\"{}\",\"phase3_pre_kill_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"phase3_resolved_identity\":{{\"term\":{},\"index\":{},\"op_id\":{}}},\"whole_retry_attempts\":{},\"total_acked_ops\":{},\"final_applied_index\":{},\"final_canonical_history_hash\":\"{:016x}\",\"histories_match\":true,\"terms_with_unique_leader\":{},\"redirects\":{},\"phase1_reorders\":{},\"phase1_fault_drops\":{},\"phase2_reorders\":{},\"phase2_fault_drops\":{},\"phase3_reorders\":{},\"phase3_fault_drops\":{}}}",
        r.trial,
        r.trial_seed,
        r.chosen_failpoint.as_str(),
        r.reopened_pids[0],
        r.reopened_pids[1],
        r.reopened_pids[2],
        r.frozen.leader,
        r.frozen.leader_term,
        r.frozen.barrier_noop_index,
        r.frozen.snapshot_hash,
        r.frozen.canonical_snapshot_hash,
        r.snapshot_class.as_str(),
        r.first_retry_outcome,
        r.observed_branch,
        r.pre_kill_identity.term,
        r.pre_kill_identity.index,
        r.pre_kill_identity.op_id,
        r.resolved_identity.term,
        r.resolved_identity.index,
        r.resolved_identity.op_id,
        r.whole_retry_attempts,
        r.total_acked_ops,
        r.final_applied_index,
        r.final_canonical_history_hash,
        r.terms_observed,
        r.redirects,
        r.phase1_faults.reorders,
        r.phase1_faults.fault_drops,
        r.phase2_faults.reorders,
        r.phase2_faults.fault_drops,
        r.phase3_faults.reorders,
        r.phase3_faults.fault_drops,
    )
    .unwrap();
}

pub(super) fn emit_summary(stdout: &mut impl Write, s: &SummaryReport) {
    writeln!(
        stdout,
        "{{\"event\":\"summary\",\"schema_version\":{SCHEMA_VERSION},\"issue\":{ISSUE_NUMBER},\"parent_issue\":{PARENT_ISSUE_NUMBER},\"status\":\"passed\",\"evidence_status\":\"{EVIDENCE_STATUS}\",\"diagnostic_only\":true,\"os\":\"{}\",\"arch\":\"{}\",\"source_revision\":\"{}\",\"seed\":{},\"fault_drop_budget_per_trial\":{},\"no_fault_baseline_passed\":{},\"no_fault_baseline_acked_ops\":{},\"no_fault_baseline_canonical_history_hash\":\"{:016x}\",\"trials_completed\":{},\"total_acked_ops\":{},\"phase2_observed_preserved_retained\":{},\"phase2_observed_absent_fresh_applied\":{},\"phase3_observed_preserved_retained\":{},\"phase3_observed_absent_fresh_applied\":{},\"phase2_preserved_retained_count\":{},\"phase2_absent_fresh_applied_count\":{},\"phase3_preserved_retained_count\":{},\"phase3_absent_fresh_applied_count\":{},\"total_redirects\":{},\"phase1_reorders\":{},\"phase1_fault_drops\":{},\"phase2_reorders\":{},\"phase2_fault_drops\":{},\"phase3_reorders\":{},\"phase3_fault_drops\":{},\"total_reorders\":{},\"total_fault_drops\":{},\"all_histories_matched\":true,\"termination_model\":\"synchronized_inter_duty_not_mid_write\",\"follower_forwarding_covered\":false,\"claim_boundary\":\"{CLAIM_BOUNDARY}\"}}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        json_escape(&s.source_revision),
        s.seed,
        s.fault_drop_budget_per_trial,
        s.no_fault_baseline_passed,
        s.no_fault_baseline_acked_ops,
        s.no_fault_baseline_canonical_history_hash,
        s.trials_completed,
        s.total_acked_all,
        s.phase2_observed_preserved_retained,
        s.phase2_observed_absent_fresh_applied,
        s.phase3_observed_preserved_retained,
        s.phase3_observed_absent_fresh_applied,
        s.phase2_preserved_retained_count,
        s.phase2_absent_fresh_applied_count,
        s.phase3_preserved_retained_count,
        s.phase3_absent_fresh_applied_count,
        s.total_redirects,
        s.total_p1_reorders,
        s.total_p1_drops,
        s.total_p2_reorders,
        s.total_p2_drops,
        s.total_p3_reorders,
        s.total_p3_drops,
        s.total_p1_reorders + s.total_p2_reorders + s.total_p3_reorders,
        s.total_p1_drops + s.total_p2_drops + s.total_p3_drops,
    )
    .unwrap();
}

pub(super) fn emit_probe_failure(
    stdout: &mut impl Write,
    cfg: &ProbeConfig,
    failed_stage: &str,
    trial: Option<usize>,
    trial_seed: Option<u64>,
    trials_completed_before_failure: usize,
    reason: &str,
) {
    let trial_json = trial.map_or_else(|| "null".to_owned(), |t| t.to_string());
    let trial_seed_json = trial_seed.map_or_else(|| "null".to_owned(), |s| s.to_string());
    let _ = writeln!(
        stdout,
        "{{\"event\":\"probe_failure\",\"schema_version\":{SCHEMA_VERSION},\"issue\":{ISSUE_NUMBER},\"parent_issue\":{PARENT_ISSUE_NUMBER},\"status\":\"failed\",\"evidence_status\":\"{EVIDENCE_STATUS}\",\"diagnostic_only\":true,\"failure_marker\":true,\"failed_stage\":\"{}\",\"trial\":{trial_json},\"trial_seed\":{trial_seed_json},\"seed\":{},\"trials_completed_before_failure\":{trials_completed_before_failure},\"os\":\"{}\",\"arch\":\"{}\",\"source_revision\":\"{}\",\"reason\":\"{}\"}}",
        json_escape(failed_stage),
        cfg.seed,
        std::env::consts::OS,
        std::env::consts::ARCH,
        json_escape(&cfg.source_revision),
        json_escape(reason),
    );
    let _ = stdout.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(trials: usize) -> ProbeConfig {
        ProbeConfig {
            trials,
            ops_per_phase: 4,
            seed: 0x0015_0001,
            source_revision: "dd8bc1180123456789abcdef0123456789abcdef".to_owned(),
        }
    }

    fn sample_baseline(cfg: &ProbeConfig) -> NoFaultBaselineOutcome {
        NoFaultBaselineOutcome {
            baseline_seed: baseline_seed_for(cfg.seed),
            child_pids: [2000, 2001, 2002],
            leader: 0,
            term: 1,
            fault_drop_budget: 0,
            reorders_enabled: false,
            kills_issued: 0,
            acked_ops: usize::try_from(NO_FAULT_BASELINE_OPS).unwrap(),
            retry_count: 0,
            dedup_retained_count: 0,
            matched_applied_index: 6,
            reorders: 0,
            fault_drops: 0,
            canonical_history_hash: 0x1234_5678_9abc_def0,
            clean_shutdown: true,
            cleanup_verified: true,
        }
    }

    fn sample_outcome(
        cfg: &ProbeConfig,
        trial: usize,
        p2_preserved: bool,
        p3_preserved: bool,
    ) -> TrialOutcome {
        TrialOutcome {
            trial,
            trial_seed: trial_seed_for(cfg.seed, trial),
            phase2_preserved_retained: p2_preserved,
            phase2_absent_fresh_applied: !p2_preserved,
            phase3_preserved_retained: p3_preserved,
            phase3_absent_fresh_applied: !p3_preserved,
            total_acked_ops: expected_acked_ops_per_trial(cfg.ops_per_phase).unwrap(),
            redirects: 1,
            phase1_faults: PhaseFaultCounts {
                reorders: 2,
                fault_drops: 1,
            },
            phase2_faults: PhaseFaultCounts {
                reorders: 3,
                fault_drops: 2,
            },
            phase3_faults: PhaseFaultCounts {
                reorders: 4,
                fault_drops: 1,
            },
        }
    }

    #[test]
    fn kill_events_report_the_captured_reply_and_routing_state() {
        let capture = PreKillCapture {
            failpoint: LeaderKillFailpoint::PreReplicationKill,
            leader: 0,
            leader_term: 2,
            op_identity: OpIdentity {
                term: 2,
                index: 7,
                op_id: 3,
            },
            expected_tag: 33,
            held_reply: None,
            reply_enqueued_to_client: true,
            routed_frames_for_k: Some(2),
            unrouted_peer_append_frames: 1,
            dumps: Vec::new(),
        };
        let mut leader_kill = Vec::new();
        emit_phase2_leader_sigkill(&mut leader_kill, 0, 1, &capture, 10, 9, 0);
        let mut whole_kill = Vec::new();
        emit_phase3_whole_cluster_sigkill(
            &mut whole_kill,
            0,
            1,
            &capture,
            [(10, 9), (11, 9), (12, 9)],
        );
        for event in [leader_kill, whole_kill] {
            let text = String::from_utf8(event).unwrap();
            assert!(
                text.contains("\"reply_enqueued_to_client\":true,\"routed_frames_for_k\":2"),
                "{text}"
            );
        }
    }

    #[test]
    fn summary_consistency_accepts_valid_outcomes_and_distinguishes_phase2_and_phase3() {
        let cfg = sample_cfg(2);
        let baseline = sample_baseline(&cfg);
        let outcomes = vec![
            sample_outcome(&cfg, 0, true, true),
            sample_outcome(&cfg, 1, false, true),
        ];
        let summary = build_and_validate_summary(&cfg, &baseline, &outcomes, 6).unwrap();
        assert!(summary.no_fault_baseline_passed);
        assert_eq!(summary.no_fault_baseline_acked_ops, 4);
        assert_eq!(summary.trials_completed, 2);
        assert_eq!(summary.total_acked_all, 28);
        assert!(summary.phase2_observed_preserved_retained);
        assert!(summary.phase2_observed_absent_fresh_applied);
        assert!(summary.phase3_observed_preserved_retained);
        assert!(!summary.phase3_observed_absent_fresh_applied);
        assert_eq!(summary.phase2_preserved_retained_count, 1);
        assert_eq!(summary.phase2_absent_fresh_applied_count, 1);
        assert_eq!(summary.phase3_preserved_retained_count, 2);
        assert_eq!(summary.phase3_absent_fresh_applied_count, 0);

        let mut out = Vec::new();
        emit_summary(&mut out, &summary);
        let line = String::from_utf8(out).unwrap();
        assert!(line.contains("\"schema_version\":3"));
        assert!(line.contains("\"issue\":1487"));
        assert!(line.contains("\"parent_issue\":15"));
        assert!(line.contains("\"evidence_status\":\"diagnostic_only\""));
        assert!(line.contains("\"fault_drop_budget_per_trial\":6"));
        assert!(line.contains("\"no_fault_baseline_passed\":true"));
        assert!(line.contains("\"no_fault_baseline_acked_ops\":4"));
        assert!(line.contains("\"no_fault_baseline_canonical_history_hash\":\"123456789abcdef0\""));
        assert!(line.contains("\"phase2_observed_preserved_retained\":true"));
        assert!(line.contains("\"phase2_observed_absent_fresh_applied\":true"));
        assert!(line.contains("\"phase3_observed_preserved_retained\":true"));
        assert!(line.contains("\"phase3_observed_absent_fresh_applied\":false"));
        assert!(!line.contains("\"observed_preserved_retained\""));
        assert!(!line.contains("\"observed_absent_fresh_applied\""));

        let mut base_out = Vec::new();
        emit_no_fault_baseline(&mut base_out, &baseline);
        let base_line = String::from_utf8(base_out).unwrap();
        assert!(base_line.contains("\"event\":\"no_fault_baseline\""));
        assert!(base_line.contains("\"schema_version\":3"));
        assert!(base_line.contains("\"fault_drop_budget\":0"));
        assert!(base_line.contains("\"reorders_enabled\":false"));
        assert!(base_line.contains("\"kills_issued\":0"));
        assert!(base_line.contains("\"retry_count\":0"));
        assert!(base_line.contains("\"dedup_retained_count\":0"));
        assert!(base_line.contains("\"canonical_history_hash\":\"123456789abcdef0\""));
        assert!(base_line.contains("\"clean_shutdown\":true"));
        assert!(base_line.contains("\"cleanup_verified\":true"));
    }

    #[test]
    fn summary_consistency_rejects_stale_tampered_and_inconsistent_summaries() {
        let cfg = sample_cfg(2);
        let baseline = sample_baseline(&cfg);
        let outcomes = vec![
            sample_outcome(&cfg, 0, true, true),
            sample_outcome(&cfg, 1, false, false),
        ];
        let valid = build_and_validate_summary(&cfg, &baseline, &outcomes, 6).unwrap();

        // Non-zero fault budget or retry/kill in no-fault baseline rejected.
        let mut bad_base_budget = baseline;
        bad_base_budget.fault_drop_budget = 1;
        let err = build_and_validate_summary(&cfg, &bad_base_budget, &outcomes, 6).unwrap_err();
        assert!(err.contains("disable transport faults"), "err={err}");

        let mut bad_base_kill = baseline;
        bad_base_kill.kills_issued = 1;
        let err = build_and_validate_summary(&cfg, &bad_base_kill, &outcomes, 6).unwrap_err();
        assert!(err.contains("observed faults/kills"), "err={err}");

        let mut bad_base_retry = baseline;
        bad_base_retry.retry_count = 1;
        let err = build_and_validate_summary(&cfg, &bad_base_retry, &outcomes, 6).unwrap_err();
        assert!(err.contains("observed retry/dedup"), "err={err}");

        let mut bad_base_cleanup = baseline;
        bad_base_cleanup.cleanup_verified = false;
        let err = build_and_validate_summary(&cfg, &bad_base_cleanup, &outcomes, 6).unwrap_err();
        assert!(err.contains("incomplete teardown"), "err={err}");

        // Stale trials_completed rejected.
        let mut stale = valid.clone();
        stale.trials_completed = 1;
        let err = validate_summary_consistency(&cfg, &baseline, &outcomes, &stale, 6).unwrap_err();
        assert!(err.contains("stale summary trials_completed"), "err={err}");

        // Incomplete outcomes slice rejected.
        let err =
            validate_summary_consistency(&cfg, &baseline, &outcomes[..1], &valid, 6).unwrap_err();
        assert!(
            err.contains("stale or incomplete trial outcomes"),
            "err={err}"
        );

        // Tampered Phase 2 boolean rejected.
        let mut bad_p2_bool = valid.clone();
        bad_p2_bool.phase2_observed_preserved_retained = false;
        let err =
            validate_summary_consistency(&cfg, &baseline, &outcomes, &bad_p2_bool, 6).unwrap_err();
        assert!(err.contains("phase 2 booleans inconsistent"), "err={err}");

        // Tampered Phase 3 boolean rejected.
        let mut bad_p3_bool = valid.clone();
        bad_p3_bool.phase3_observed_absent_fresh_applied = false;
        let err =
            validate_summary_consistency(&cfg, &baseline, &outcomes, &bad_p3_bool, 6).unwrap_err();
        assert!(err.contains("phase 3 booleans inconsistent"), "err={err}");

        // Missing Phase 2 branch across >= 2 trials rejected.
        let one_branch_outcomes = vec![
            sample_outcome(&cfg, 0, true, true),
            sample_outcome(&cfg, 1, true, false),
        ];
        let err = build_and_validate_summary(&cfg, &baseline, &one_branch_outcomes, 6).unwrap_err();
        assert!(
            err.contains("both phase 2 real-evidence branches"),
            "err={err}"
        );

        // Wrong acked ops count rejected.
        let mut bad_acked = valid.clone();
        bad_acked.total_acked_all -= 1;
        let err =
            validate_summary_consistency(&cfg, &baseline, &outcomes, &bad_acked, 6).unwrap_err();
        assert!(err.contains("total_acked_ops mismatch"), "err={err}");

        // Per-trial fault drop budget overflow rejected.
        let mut over_budget = outcomes.clone();
        over_budget[0].phase1_faults.fault_drops = 7;
        let err = build_and_validate_summary(&cfg, &baseline, &over_budget, 6).unwrap_err();
        assert!(err.contains("exceeded per-trial budget"), "err={err}");

        // Impossible per-trial branch flags (both true) rejected.
        let mut both_true = outcomes;
        both_true[0].phase2_absent_fresh_applied = true;
        let err = build_and_validate_summary(&cfg, &baseline, &both_true, 6).unwrap_err();
        assert!(err.contains("invalid phase 2 branch flags"), "err={err}");
    }

    #[test]
    fn emit_config_separates_json_line_after_preexisting_libtest_partial_and_plain_banners() {
        let cfg = sample_cfg(2);

        // Case 1: preexisting partial libtest banner without trailing newline.
        let mut partial_buf = b"running 1 test\ntest physical_process_sigkill_probe ... ".to_vec();
        emit_config(&mut partial_buf, &cfg, 6);
        let partial_text = String::from_utf8(partial_buf).unwrap();
        let partial_lines: Vec<&str> = partial_text.lines().collect();
        assert_eq!(partial_lines.len(), 3, "lines={partial_lines:?}");
        assert_eq!(partial_lines[0], "running 1 test");
        assert_eq!(partial_lines[1], "test physical_process_sigkill_probe ... ");
        assert!(
            partial_lines[2].starts_with("{\"event\":\"config\","),
            "config JSON must start at column 0: {:?}",
            partial_lines[2]
        );
        assert!(partial_lines[2].ends_with('}'));

        // Case 2: plain banner already ending with newline.
        let mut plain_buf = b"running 1 test\n".to_vec();
        emit_config(&mut plain_buf, &cfg, 6);
        let plain_text = String::from_utf8(plain_buf).unwrap();
        let plain_lines: Vec<&str> = plain_text.lines().collect();
        assert_eq!(plain_lines.len(), 3, "lines={plain_lines:?}");
        assert_eq!(plain_lines[0], "running 1 test");
        assert_eq!(plain_lines[1], "");
        assert!(
            plain_lines[2].starts_with("{\"event\":\"config\","),
            "config JSON must start at column 0: {:?}",
            plain_lines[2]
        );
        assert!(plain_lines[2].ends_with('}'));
    }
}
