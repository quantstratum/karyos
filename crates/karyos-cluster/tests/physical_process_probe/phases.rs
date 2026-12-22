// SPDX-License-Identifier: Apache-2.0

//! Phase controls for the physical process probe: Phase 0 codec/oracle/gate
//! self-checks (ten negative controls) and Phases 1 through 4 across real child
//! processes (karyos#1487;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::Instant;

use karyos_cluster::Entry;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::{AppendOutcome, Message as CoreMessage};
use karyos_cluster::custom::Message as CustomMessage;
use karyos_cluster::dedup::Request;
use karyos_cluster::driver::NodeId;
use karyos_cluster::peer_frame::{Admission, PeerGate};

use super::orchestrator::{
    ELECTION_DEADLINE_TICKS, FAULT_DROP_BUDGET_PER_TRIAL, PreKillSnapshot, ProcessClusterHost,
    pre_kill_snapshot_from_dump,
};
use super::process::SIGKILL_SIGNAL;
use super::protocol::{
    IpcCommand, IpcResponse, MAX_ENTRY_PAYLOAD_BYTES, NodeDump, NodeStatus, WireAnswer,
    admit_and_decode_peer_frame, decode_custom_message_framed, encode_custom_message_framed,
    wrap_peer_frame,
};
use super::report::{
    NoFaultBaselineOutcome, Phase1BaselineReport, Phase2RecoveryReport, Phase4TrialCompleteReport,
    PhaseFaultCounts, TrialOutcome, build_and_validate_summary, emit_config,
    emit_no_fault_baseline, emit_phase0_handshake, emit_phase0_self_checks, emit_phase1_baseline,
    emit_phase2_leader_sigkill, emit_phase2_recovery, emit_phase3_whole_cluster_sigkill,
    emit_phase4_trial_complete, emit_probe_failure, emit_summary,
};
use super::service::{
    AppliedOp, CLIENT, EntryKind, FNV1A_EMPTY, NO_FAULT_BASELINE_OPS, OpIdentity, ProbeConfig,
    REPLY_BYTES, SERVERS, SplitMix64, TrialDirs, baseline_seed_for, cluster_id_for_trial,
    decode_reply, encode_command, make_tag, next_unique_nonce, trial_seed_for,
};
use super::verify::{
    CoordinatorLedger, FrozenPreRetrySnapshot, LeaderKillFailpoint, NoFaultBaselineTracker,
    PreKillCapture, SecondRetryError, SnapshotClass, adjudicate_ledger, check_no_prefix_divergence,
    classify_frozen_snapshot, find_applied_op_identity, hash_canonical_final_history,
    hash_canonical_frozen_snapshot, hash_frozen_snapshot, validate_capture_process_identity,
    verify_first_retry, verify_pre_kill_capture, verify_second_retry,
};

// ============================================================================
// Phase 0: Self-checks and ten negative controls
// ============================================================================

fn run_phase0_self_checks(stdout: &mut impl std::io::Write) {
    // 1. Codec round-trip for all 6 CoreMessage variants, including empty and
    //    maximum-size entry payloads, plus strict rejection of malformed input.
    let max_payload = vec![0xA5u8; MAX_ENTRY_PAYLOAD_BYTES];
    let samples = vec![
        CustomMessage {
            core: CoreMessage::PreVote {
                term: 4,
                last_index: 9,
                last_term: 3,
                round: 2,
            },
            entries: Vec::new(),
        },
        CustomMessage {
            core: CoreMessage::PreVoteReply {
                term: 4,
                granted: true,
                round: 2,
            },
            entries: Vec::new(),
        },
        CustomMessage {
            core: CoreMessage::Vote {
                term: 4,
                last_index: 9,
                last_term: 3,
            },
            entries: Vec::new(),
        },
        CustomMessage {
            core: CoreMessage::VoteReply {
                term: 4,
                granted: false,
            },
            entries: Vec::new(),
        },
        CustomMessage {
            core: CoreMessage::Append {
                term: 5,
                prev_index: 9,
                prev_term: 4,
                entries: 2,
                commit: 8,
                epoch: 7,
            },
            entries: vec![
                Entry {
                    index: 10,
                    term: 5,
                    event_time: 100,
                    payload: Vec::new(),
                },
                Entry {
                    index: 11,
                    term: 5,
                    event_time: 101,
                    payload: max_payload,
                },
            ],
        },
        CustomMessage {
            core: CoreMessage::AppendReply {
                term: 5,
                outcome: AppendOutcome::Accepted { index: 11 },
                epoch: 7,
            },
            entries: Vec::new(),
        },
        CustomMessage {
            core: CoreMessage::AppendReply {
                term: 5,
                outcome: AppendOutcome::Rejected { probe: 5, hint: 6 },
                epoch: 7,
            },
            entries: Vec::new(),
        },
    ];

    for sample in &samples {
        let encoded = encode_custom_message_framed(sample).unwrap();
        let decoded = decode_custom_message_framed(&encoded).unwrap();
        assert_eq!(&decoded, sample, "codec round-trip mismatch");
        // Truncated prefix must be rejected.
        assert!(decode_custom_message_framed(&encoded[..encoded.len() - 1]).is_none());
        // Trailing byte must be rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_custom_message_framed(&trailing).is_none());
    }
    // Oversized payload must be rejected on encode.
    let oversized = CustomMessage {
        core: CoreMessage::Append {
            term: 1,
            prev_index: 0,
            prev_term: 0,
            entries: 1,
            commit: 0,
            epoch: 0,
        },
        entries: vec![Entry {
            index: 1,
            term: 1,
            event_time: 1,
            payload: vec![0u8; MAX_ENTRY_PAYLOAD_BYTES + 1],
        }],
    };
    assert!(encode_custom_message_framed(&oversized).is_none());
    // Unknown tag and invalid bool rejected.
    let mut bad_tag = Vec::new();
    bad_tag.extend_from_slice(&1u32.to_le_bytes());
    bad_tag.push(99);
    assert!(decode_custom_message_framed(&bad_tag).is_none());

    // 2. Vacuous-oracle negative control: doctored ledger must fail adjudication.
    let make_dump = |id: NodeId, term: u64, leads: bool, history: Vec<AppliedOp>| {
        let mut identities: Vec<(u64, u64, u64)> = history
            .iter()
            .map(|op| (op.index, op.term, op.op_id ^ op.tag))
            .collect();
        let mut kinds: Vec<(u64, EntryKind)> = history
            .iter()
            .map(|op| (op.index, EntryKind::Request))
            .collect();
        let max_idx = history.iter().map(|op| op.index).max().unwrap_or(1);
        let top_idx = if history.iter().all(|op| op.term < term) {
            // Current-term barrier no-op follows strictly older-term history.
            let noop_idx = max_idx + 1;
            identities.push((noop_idx, term, FNV1A_EMPTY));
            kinds.push((noop_idx, EntryKind::Core));
            noop_idx
        } else {
            max_idx
        };
        NodeDump {
            status: NodeStatus {
                pid: 1000 + id,
                node_id: id,
                is_up: true,
                halted: false,
                early_sends: 0,
                term,
                leads,
                received: Some(top_idx),
                committed: Some(top_idx),
                applied: Some(top_idx),
                apply_count: u64::try_from(history.len()).unwrap(),
                gate_dropped: 0,
            },
            history,
            identities,
            kinds,
            sessions_encoded: vec![1, 2, 3],
            disk_manifest_hash: 42,
        }
    };
    let make_reply = |ordinal: u64, op_id: u64| {
        let mut b = [0u8; REPLY_BYTES];
        b[0..8].copy_from_slice(&ordinal.to_le_bytes());
        b[8..16].copy_from_slice(&op_id.to_le_bytes());
        b.to_vec()
    };
    let good_op1 = AppliedOp {
        ordinal: 1,
        client: u64::from(CLIENT),
        op_id: 1,
        tag: 11,
        term: 2,
        index: 4,
    };
    let good_op2 = AppliedOp {
        ordinal: 2,
        client: u64::from(CLIENT),
        op_id: 2,
        tag: 22,
        term: 2,
        index: 5,
    };
    let mut ledger = CoordinatorLedger::default();
    ledger
        .record_fresh_acked(1, 11, 1, good_op1.identity(), make_reply(1, 1))
        .unwrap();
    ledger
        .record_fresh_acked(2, 22, 2, good_op2.identity(), make_reply(2, 2))
        .unwrap();
    ledger.record_unsent(99, 999).unwrap();

    // 2a. Dropped ack must fail with length/counter mismatch.
    let dropped_dumps = vec![
        make_dump(0, 2, true, vec![good_op1]),
        make_dump(1, 2, false, vec![good_op1]),
        make_dump(2, 2, false, vec![good_op1]),
    ];
    let err = adjudicate_ledger(&ledger, &dropped_dumps).unwrap_err();
    assert!(
        err.contains("counter/history length mismatch"),
        "negative control 2a failed with wrong error class: {err}"
    );

    // 2b. Duplicated op at a distinct log index must fail at duplicate-op guard.
    let dup_op1 = AppliedOp {
        ordinal: 2,
        index: 5,
        ..good_op1
    };
    let dup_dumps = vec![
        make_dump(0, 2, true, vec![good_op1, dup_op1]),
        make_dump(1, 2, false, vec![good_op1, dup_op1]),
        make_dump(2, 2, false, vec![good_op1, dup_op1]),
    ];
    let err = adjudicate_ledger(&ledger, &dup_dumps).unwrap_err();
    assert!(
        err.contains("duplicate op 1"),
        "negative control 2b failed with wrong error class: {err}"
    );

    // 2c. Unsent op present at matching history length must exercise the unsent ID guard.
    let unsent_present = AppliedOp {
        ordinal: 2,
        client: u64::from(CLIENT),
        op_id: 99,
        tag: 999,
        term: 2,
        index: 5,
    };
    let unsent_dumps = vec![
        make_dump(0, 2, true, vec![good_op1, unsent_present]),
        make_dump(1, 2, false, vec![good_op1, unsent_present]),
        make_dump(2, 2, false, vec![good_op1, unsent_present]),
    ];
    let err = adjudicate_ledger(&ledger, &unsent_dumps).unwrap_err();
    assert!(
        err.contains("unsent op 99"),
        "negative control 2c failed with wrong error class: {err}"
    );

    // 2d. Illegal ledger transitions must fail with intended transition errors.
    let err = ledger
        .resolve_ambiguous_acked(
            55,
            555,
            3,
            OpIdentity {
                term: 2,
                index: 6,
                op_id: 55,
            },
            make_reply(3, 55),
        )
        .unwrap_err();
    assert!(
        err.contains("illegal ledger transition for unknown op 55"),
        "negative control 2d (unknown op) failed with wrong error class: {err}"
    );
    let err = ledger
        .resolve_ambiguous_acked(
            99,
            999,
            3,
            OpIdentity {
                term: 2,
                index: 6,
                op_id: 99,
            },
            make_reply(3, 99),
        )
        .unwrap_err();
    assert!(
        err.contains("illegal ledger transition for op 99"),
        "negative control 2d (unsent op) failed with wrong error class: {err}"
    );

    // 2e. H1/H2 synthetic negative control: missing held op + fresh retry with
    //     identical ordinal and reply bytes MUST be rejected by BOTH the frozen
    //     pre-retry snapshot classifier AND the first-retry predicate.
    let held_op3 = AppliedOp {
        ordinal: 3,
        client: u64::from(CLIENT),
        op_id: 3,
        tag: 33,
        term: 2,
        index: 7,
    };
    let held_reply3 = make_reply(3, 3);
    let pre_kill_a = PreKillCapture {
        failpoint: LeaderKillFailpoint::PostReplicationReplyHeld,
        leader: 0,
        leader_term: 2,
        op_identity: held_op3.identity(),
        expected_tag: 33,
        held_reply: Some(held_reply3.clone()),
        reply_enqueued_to_client: false,
        routed_frames_for_k: None,
        unrouted_peer_append_frames: 0,
        dumps: vec![
            make_dump(0, 2, true, vec![good_op1, good_op2, held_op3]),
            make_dump(1, 2, false, vec![good_op1, good_op2, held_op3]),
            make_dump(2, 2, false, vec![good_op1, good_op2]),
        ],
    };
    assert_eq!(
        verify_pre_kill_capture(&pre_kill_a, 2),
        Ok(()),
        "phase 0 pre_kill_a fixture should be valid"
    );
    let lost_dumps = vec![
        make_dump(1, 3, true, vec![good_op1, good_op2]),
        make_dump(2, 3, false, vec![good_op1, good_op2]),
    ];
    let lost_noop_idx = lost_dumps[0].status.applied.unwrap();
    let lost_pids = [
        None,
        Some(lost_dumps[0].status.pid),
        Some(lost_dumps[1].status.pid),
    ];
    let lost_snapshot = FrozenPreRetrySnapshot {
        leader: 1,
        leader_term: 3,
        barrier_noop_index: lost_noop_idx,
        expected_pids: lost_pids,
        snapshot_hash: hash_frozen_snapshot(1, 3, lost_noop_idx, &lost_dumps),
        canonical_snapshot_hash: hash_canonical_frozen_snapshot(
            1,
            3,
            lost_noop_idx,
            &lost_dumps,
            lost_pids,
        )
        .unwrap(),
        dumps: lost_dumps,
    };
    let err = classify_frozen_snapshot(&lost_snapshot, &pre_kill_a, &ledger, false).unwrap_err();
    assert!(
        err.contains("Failpoint A") && err.contains("Absent"),
        "negative control 2e (snapshot) failed with wrong error class: {err}"
    );
    // Even if someone bypassed snapshot classification and tried a fresh Applied
    // retry with identical ordinal=3 and identical reply bytes at a new (term=3, index=8):
    let reapplied_op3 = AppliedOp {
        ordinal: 3,
        client: u64::from(CLIENT),
        op_id: 3,
        tag: 33,
        term: 3,
        index: 8,
    };
    let reapplied_dump = make_dump(1, 3, true, vec![good_op1, good_op2, reapplied_op3]);
    let err = verify_first_retry(
        SnapshotClass::Absent,
        &pre_kill_a,
        1,
        3,
        2,
        &WireAnswer::Applied(held_reply3.clone()),
        &reapplied_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("Absent snapshot class is forbidden"),
        "negative control 2e (first retry) failed with wrong error class: {err}"
    );

    // 2f. Inconsistent branch, identity shift, reply mutation, and overapply/overshoot.
    let preserved_dump = make_dump(1, 3, true, vec![good_op1, good_op2, held_op3]);
    // Preserved snapshot + Applied retry must fail.
    let err = verify_first_retry(
        SnapshotClass::PreservedApplied,
        &pre_kill_a,
        1,
        3,
        3,
        &WireAnswer::Applied(held_reply3.clone()),
        &preserved_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("MUST be Retained"),
        "negative control 2f (PreservedApplied + Applied) failed with wrong error class: {err}"
    );
    // Preserved snapshot + Retained retry at wrong (term, index) must fail.
    let err = verify_first_retry(
        SnapshotClass::PreservedApplied,
        &pre_kill_a,
        1,
        3,
        3,
        &WireAnswer::Retained(held_reply3.clone()),
        &reapplied_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("wrong identity"),
        "negative control 2f (shifted identity) failed with wrong error class: {err}"
    );
    // Preserved snapshot + mutated Retained reply bytes must fail.
    let mut mutated_reply = held_reply3.clone();
    mutated_reply[0] ^= 0xFF;
    let err = verify_first_retry(
        SnapshotClass::PreservedApplied,
        &pre_kill_a,
        1,
        3,
        3,
        &WireAnswer::Retained(mutated_reply.clone()),
        &preserved_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("Retained bytes mutated"),
        "negative control 2f (mutated Retained reply) failed with wrong error class: {err}"
    );
    // Overapply on Retained first retry (apply_count moved from 2 to 3) must fail.
    let err = verify_first_retry(
        SnapshotClass::PreservedApplied,
        &pre_kill_a,
        1,
        3,
        2,
        &WireAnswer::Retained(held_reply3.clone()),
        &preserved_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("Retained retry overapplied"),
        "negative control 2f (Retained overapply) failed with wrong error class: {err}"
    );
    // Second retry mutation and overapply must fail as InvalidAnswer.
    let err = verify_second_retry(
        held_op3.identity(),
        &held_reply3,
        1,
        3,
        3,
        1,
        &WireAnswer::Retained(mutated_reply),
        &preserved_dump,
    )
    .unwrap_err();
    assert!(
        matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("second retry reply mutated")),
        "negative control 2f (second retry mutation) failed with wrong error class: {err}"
    );
    let err = verify_second_retry(
        held_op3.identity(),
        &held_reply3,
        1,
        3,
        2,
        1,
        &WireAnswer::Retained(held_reply3.clone()),
        &preserved_dump,
    )
    .unwrap_err();
    assert!(
        matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("second retry overapplied")),
        "negative control 2f (second retry overapply) failed with wrong error class: {err}"
    );
    // Absent snapshot (Failpoint B) + Retained retry must fail.
    let pre_kill_b = PreKillCapture {
        failpoint: LeaderKillFailpoint::PreReplicationKill,
        leader: 0,
        leader_term: 2,
        op_identity: OpIdentity {
            term: 2,
            index: 6,
            op_id: 3,
        },
        expected_tag: 33,
        held_reply: None,
        reply_enqueued_to_client: false,
        routed_frames_for_k: Some(0),
        unrouted_peer_append_frames: 2,
        dumps: vec![
            make_dump(0, 2, true, vec![good_op1, good_op2]),
            make_dump(1, 2, false, vec![good_op1, good_op2]),
            make_dump(2, 2, false, vec![good_op1, good_op2]),
        ],
    };
    let err = verify_first_retry(
        SnapshotClass::Absent,
        &pre_kill_b,
        1,
        3,
        2,
        &WireAnswer::Retained(held_reply3),
        &reapplied_dump,
        3,
    )
    .unwrap_err();
    assert!(
        err.contains("MUST be Applied"),
        "negative control 2f (Absent + Retained) failed with wrong error class: {err}"
    );
    // Applied prefix divergence between two live nodes must fail.
    let mut diverged_op2 = good_op2;
    diverged_op2.tag ^= 1;
    let diverged_dumps = vec![
        make_dump(0, 2, true, vec![good_op1, good_op2]),
        make_dump(1, 2, false, vec![good_op1, diverged_op2]),
    ];
    let err = check_no_prefix_divergence(&diverged_dumps).unwrap_err();
    assert!(
        err.contains("applied history prefix diverged"),
        "negative control 2f (prefix divergence) failed with wrong error class: {err}"
    );

    // 3. Vacuous-gate negative control: foreign ClusterId frame rejected by PeerGate.
    let own_cluster = ClusterId([0x11; 32]);
    let foreign_cluster = ClusterId([0x22; 32]);
    let mut gate = PeerGate::new(own_cluster);
    let foreign_frame = wrap_peer_frame(foreign_cluster, 1, &samples[0]).unwrap();
    let (adm, msg) = admit_and_decode_peer_frame(&mut gate, &foreign_frame);
    assert_ne!(
        adm,
        Admission::Admit,
        "foreign cluster frame must be rejected"
    );
    assert!(msg.is_none());
    assert_eq!(gate.dropped(), 1);
    let own_frame = wrap_peer_frame(own_cluster, 1, &samples[0]).unwrap();
    let (adm_ok, msg_ok) = admit_and_decode_peer_frame(&mut gate, &own_frame);
    assert_eq!(adm_ok, Admission::Admit);
    assert_eq!(msg_ok, Some((1, samples[0].clone())));

    emit_phase0_self_checks(stdout, samples.len());
}

// ============================================================================
// Pre-trial no-fault baseline: real child processes, explicit zero transport
// fault budget, no kills, no retry/dedup, verified clean shutdown and cleanup
// ============================================================================

fn run_no_fault_baseline(
    cfg: &ProbeConfig,
    global_deadline: Instant,
    stdout: &mut impl std::io::Write,
) -> NoFaultBaselineOutcome {
    let baseline_seed = baseline_seed_for(cfg.seed);
    let mut base_rng = SplitMix64::new(baseline_seed);
    let dir_nonce = next_unique_nonce(&mut base_rng);
    let cluster_id = cluster_id_for_trial(baseline_seed, 0, dir_nonce);
    let tick_rotation = u32::try_from(baseline_seed % u64::from(SERVERS)).unwrap();

    // Declare `dirs` BEFORE `host` so Rust drops `host` before removing `dirs`.
    let dirs = TrialDirs::new_baseline(cfg.seed, dir_nonce);
    let mut host = ProcessClusterHost::new_no_fault(
        &dirs,
        cluster_id,
        tick_rotation,
        baseline_seed,
        global_deadline,
    );
    assert_eq!(
        host.fault_drop_budget(),
        0,
        "no-fault baseline must have fault_drop_budget == 0"
    );
    assert!(
        !host.reorders_enabled(),
        "no-fault baseline must disable peer frame reorders"
    );

    let initial_pids = host.pids();
    let child_pids = [
        initial_pids[0].unwrap(),
        initial_pids[1].unwrap(),
        initial_pids[2].unwrap(),
    ];

    let mut ledger = CoordinatorLedger::default();
    let (leader, term) = host.wait_for_leader(ELECTION_DEADLINE_TICKS);
    let initial_leader_status = host.refresh_status(leader);
    let mut tracker = NoFaultBaselineTracker::new(leader, term, &initial_leader_status)
        .unwrap_or_else(|e| panic!("no-fault baseline initial leader check failed: {e}"));

    let (epoch, reg_attempts, reg_post_status) = host.register_client_strict(leader, term);
    tracker
        .record_registration(reg_attempts, host.redirects_observed, &reg_post_status)
        .unwrap_or_else(|e| panic!("no-fault baseline registration check failed: {e}"));

    for seq in 1..=NO_FAULT_BASELINE_OPS {
        let tag = make_tag(baseline_seed, 0, 0, seq);
        let payload = encode_command(seq, tag);
        let req = Request::new(u64::from(CLIENT), epoch, seq, seq);
        let (ans_leader, answer, attempts) =
            host.submit_no_fault_request(leader, term, req, &payload);
        let dump = host.dump_node(ans_leader);
        let reply = tracker
            .record_propose_outcome(
                seq,
                ans_leader,
                &answer,
                attempts,
                host.redirects_observed,
                &dump,
            )
            .unwrap_or_else(|e| panic!("no-fault baseline op {seq} check failed: {e}"));
        let (ordinal, reply_op) = decode_reply(&reply);
        assert_eq!(reply_op, seq, "no-fault baseline op_id mismatch");
        let expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
        assert_eq!(ordinal, expected_ord, "no-fault baseline ordinal mismatch");
        assert_eq!(
            dump.status.apply_count, expected_ord,
            "no-fault baseline apply_count mismatch on node {ans_leader}"
        );
        let op_id_rec = find_applied_op_identity(&dump, seq);
        assert_eq!(
            op_id_rec.term, term,
            "no-fault baseline op {seq} applied in changed term {} (expected {term})",
            op_id_rec.term
        );
        ledger
            .record_fresh_acked(seq, tag, ordinal, op_id_rec, reply)
            .unwrap();
    }

    let matched_applied_index = host.wait_for_all_catchup(ledger.acked_count());
    let dumps = host.dump_all();
    assert_eq!(
        host.pids(),
        initial_pids,
        "no-fault baseline child PIDs changed without kills"
    );
    validate_capture_process_identity(&dumps, initial_pids, SERVERS as usize)
        .unwrap_or_else(|e| panic!("no-fault baseline process identity check failed: {e}"));
    adjudicate_ledger(&ledger, &dumps)
        .unwrap_or_else(|e| panic!("no-fault baseline adjudication failed: {e}"));
    let canonical_history_hash = hash_canonical_final_history(&dumps, initial_pids)
        .unwrap_or_else(|e| panic!("no-fault baseline canonical history hash failed: {e}"));

    let reorders = host.reorders_applied;
    let fault_drops = host.fault_drops_applied;
    let fault_drop_budget = host.fault_drop_budget();
    let reorders_enabled = host.reorders_enabled();
    let (retry_count, dedup_retained_count) = tracker
        .finalize(
            NO_FAULT_BASELINE_OPS,
            &dumps,
            host.redirects_observed,
            reorders,
            fault_drops,
        )
        .unwrap_or_else(|e| {
            panic!("no-fault baseline final stability/accounting check failed: {e}")
        });

    let acked_ops = ledger.acked_count();
    let kills_issued = host.kills_issued();
    host.shutdown_all_cleanly();
    drop(host);
    dirs.cleanup_checked()
        .unwrap_or_else(|e| panic!("no-fault baseline directory cleanup failed: {e}"));

    let outcome = NoFaultBaselineOutcome {
        baseline_seed,
        child_pids,
        leader,
        term,
        fault_drop_budget,
        reorders_enabled,
        kills_issued,
        acked_ops,
        retry_count,
        dedup_retained_count,
        matched_applied_index,
        reorders,
        fault_drops,
        canonical_history_hash,
        clean_shutdown: true,
        cleanup_verified: true,
    };
    emit_no_fault_baseline(stdout, &outcome);
    outcome
}

// ============================================================================
// Trial runner: Phases 1 through 4 across real test-spawned child processes
// ============================================================================

fn run_trial(
    cfg: &ProbeConfig,
    trial: usize,
    global_deadline: Instant,
    stdout: &mut impl std::io::Write,
) -> TrialOutcome {
    let trial_seed = trial_seed_for(cfg.seed, trial);
    let mut trial_rng = SplitMix64::new(trial_seed);
    let dir_nonce = next_unique_nonce(&mut trial_rng);
    let cluster_id = cluster_id_for_trial(cfg.seed, trial, dir_nonce);
    let tick_rotation = u32::try_from(trial_seed % u64::from(SERVERS)).unwrap();

    // Alternate failpoint deterministically so both dedup/ambiguity branches
    // are guaranteed to run across >= 2 trials.
    let chosen_failpoint = if trial.is_multiple_of(2) {
        LeaderKillFailpoint::PostReplicationReplyHeld
    } else {
        LeaderKillFailpoint::PreReplicationKill
    };

    // Declare `dirs` BEFORE `host` so Rust drops `host` (killing and reaping all
    // children) BEFORE removing the private temporary directory.
    let dirs = TrialDirs::new(cfg.seed, trial, dir_nonce);
    let mut host = ProcessClusterHost::new_fresh(
        &dirs,
        cluster_id,
        tick_rotation,
        trial_seed,
        global_deadline,
    );

    let initial_pids = host.pids();
    emit_phase0_handshake(stdout, trial, trial_seed, initial_pids, chosen_failpoint);

    // Live child PeerGate negative control on node 0: send a foreign-cluster
    // frame over the real IPC pipe and confirm the child rejects it.
    {
        let foreign_cluster = ClusterId([cluster_id.0[0] ^ 0xFF; 32]);
        let dummy = CustomMessage {
            core: CoreMessage::Vote {
                term: 99,
                last_index: 0,
                last_term: 0,
            },
            entries: Vec::new(),
        };
        let foreign_frame = wrap_peer_frame(foreign_cluster, 1, &dummy).unwrap();
        let resp = host.nodes[0].as_mut().unwrap().call(
            &IpcCommand::DeliverPeer {
                from: 1,
                frame: foreign_frame,
            },
            global_deadline,
        );
        let IpcResponse::DeliverPeer {
            admitted,
            gate_dropped,
            ..
        } = resp
        else {
            panic!("expected DeliverPeer response for live negative control");
        };
        assert!(!admitted, "live child PeerGate admitted foreign frame");
        assert!(
            gate_dropped >= 1,
            "live child PeerGate did not count foreign drop"
        );
    }

    let mut ledger = CoordinatorLedger::default();
    let mut next_seq: u64 = 1;
    // Record an unsent sentinel op in the ledger (never submitted).
    ledger
        .record_unsent(999_999, make_tag(cfg.seed, trial, 99, 999_999))
        .unwrap();

    // ========================================================================
    // Phase 1: Baseline election, client registration, N increments, dump
    // ========================================================================
    let p1_reorders_start = host.reorders_applied;
    let p1_drops_start = host.fault_drops_applied;

    let (leader1, term1) = host.wait_for_leader(ELECTION_DEADLINE_TICKS);
    let epoch = host.register_client(leader1);

    for _ in 0..cfg.ops_per_phase {
        let seq = next_seq;
        next_seq += 1;
        let tag = make_tag(cfg.seed, trial, 1, seq);
        let payload = encode_command(seq, tag);
        let req = Request::new(u64::from(CLIENT), epoch, seq, seq);
        let (ans_leader, answer, _) = host.submit_request(leader1, req, &payload);
        let WireAnswer::Applied(reply) = answer else {
            panic!("phase 1 op {seq} expected Applied, got {answer:?}");
        };
        let (ordinal, reply_op) = decode_reply(&reply);
        assert_eq!(reply_op, seq);
        let expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
        assert_eq!(ordinal, expected_ord);
        let dump = host.dump_node(ans_leader);
        assert!(
            dump.status.apply_count <= expected_ord,
            "phase 1 immediate overshoot on node {ans_leader}: {} > {expected_ord}",
            dump.status.apply_count
        );
        let op_id_rec = find_applied_op_identity(&dump, seq);
        ledger
            .record_fresh_acked(seq, tag, ordinal, op_id_rec, reply)
            .unwrap();
    }
    let baseline_applied = host.wait_for_all_catchup(ledger.acked_count());
    let baseline_dumps = host.dump_all();
    validate_capture_process_identity(&baseline_dumps, host.pids(), SERVERS as usize)
        .unwrap_or_else(|e| panic!("phase 1 baseline process identity check failed: {e}"));
    adjudicate_ledger(&ledger, &baseline_dumps)
        .unwrap_or_else(|e| panic!("phase 1 baseline adjudication failed: {e}"));

    let phase1_faults = PhaseFaultCounts {
        reorders: host.reorders_applied - p1_reorders_start,
        fault_drops: host.fault_drops_applied - p1_drops_start,
    };

    emit_phase1_baseline(
        stdout,
        &Phase1BaselineReport {
            trial,
            trial_seed,
            leader: leader1,
            term: term1,
            acked_ops: ledger.acked_count(),
            matched_applied_index: baseline_applied,
            faults: phase1_faults,
        },
    );

    // ========================================================================
    // Phase 2: Leader SIGKILL (seeded failpoint), pre-retry barrier & frozen
    //          snapshot, strict retry/dedup, 2-node ops, reopen & catchup
    // ========================================================================
    let p2_reorders_start = host.reorders_applied;
    let p2_drops_start = host.fault_drops_applied;

    let (initial_kill_leader, _) = host.wait_for_leader(ELECTION_DEADLINE_TICKS);
    let ambig_seq = next_seq;
    next_seq += 1;
    let ambig_tag = make_tag(cfg.seed, trial, 2, ambig_seq);
    let ambig_payload = encode_command(ambig_seq, ambig_tag);
    let ambig_req = Request::new(u64::from(CLIENT), epoch, ambig_seq, ambig_seq);
    let p2_prior_acked = ledger.acked_count();

    let pre_kill_p2 = match chosen_failpoint {
        LeaderKillFailpoint::PostReplicationReplyHeld => {
            let (kill_leader, kill_term, held_reply) =
                host.submit_withholding_reply(initial_kill_leader, ambig_req, &ambig_payload);
            let dumps = host.dump_all();
            let leader_dump = &dumps[kill_leader as usize];
            let op_identity = find_applied_op_identity(leader_dump, ambig_seq);
            let capture = PreKillCapture {
                failpoint: chosen_failpoint,
                leader: kill_leader,
                leader_term: kill_term,
                op_identity,
                expected_tag: ambig_tag,
                held_reply: Some(held_reply.clone()),
                reply_enqueued_to_client: host.client_reply_pending(),
                routed_frames_for_k: None,
                unrouted_peer_append_frames: 0,
                dumps,
            };
            verify_pre_kill_capture(&capture, p2_prior_acked)
                .unwrap_or_else(|e| panic!("phase 2 Failpoint A pre-kill capture failed: {e}"));
            validate_capture_process_identity(&capture.dumps, host.pids(), SERVERS as usize)
                .unwrap_or_else(|e| {
                    panic!("phase 2 Failpoint A pre-kill process identity check failed: {e}")
                });
            ledger
                .record_ambiguous(ambig_seq, ambig_tag, op_identity, Some(held_reply))
                .unwrap();
            capture
        }
        LeaderKillFailpoint::PreReplicationKill => {
            let kill_leader = initial_kill_leader;
            let (op_identity, unrouted_frames) =
                host.propose_without_routing(kill_leader, ambig_req, &ambig_payload);
            let dumps = host.dump_all();
            let kill_term = dumps[kill_leader as usize].status.term;
            let capture = PreKillCapture {
                failpoint: chosen_failpoint,
                leader: kill_leader,
                leader_term: kill_term,
                op_identity,
                expected_tag: ambig_tag,
                held_reply: None,
                reply_enqueued_to_client: host.client_reply_pending(),
                routed_frames_for_k: Some(host.pending_routes()),
                unrouted_peer_append_frames: unrouted_frames,
                dumps,
            };
            verify_pre_kill_capture(&capture, p2_prior_acked)
                .unwrap_or_else(|e| panic!("phase 2 Failpoint B pre-kill capture failed: {e}"));
            validate_capture_process_identity(&capture.dumps, host.pids(), SERVERS as usize)
                .unwrap_or_else(|e| {
                    panic!("phase 2 Failpoint B pre-kill process identity check failed: {e}")
                });
            ledger
                .record_ambiguous(ambig_seq, ambig_tag, op_identity, None)
                .unwrap();
            capture
        }
    };

    let kill_leader = pre_kill_p2.leader;
    let kill_term = pre_kill_p2.leader_term;
    let pre_kill_leader_snap =
        pre_kill_snapshot_from_dump(&pre_kill_p2.dumps[kill_leader as usize]);

    let (killed_pid, killed_sig, discarded_frames) = host.sigkill_node(kill_leader);
    assert_eq!(killed_sig, SIGKILL_SIGNAL);

    emit_phase2_leader_sigkill(
        stdout,
        trial,
        trial_seed,
        &pre_kill_p2,
        killed_pid,
        killed_sig,
        discarded_frames,
    );

    // Wait for successor leader's current-term no-op committed & applied barrier
    // and freeze the pre-retry snapshot BEFORE any retry frame exists.
    let frozen_p2 =
        host.wait_for_current_term_barrier_and_freeze(kill_term, ELECTION_DEADLINE_TICKS);
    let succ_leader = frozen_p2.leader;
    assert_ne!(
        succ_leader, kill_leader,
        "successor must differ from killed leader"
    );
    let p2_snapshot_class = classify_frozen_snapshot(&frozen_p2, &pre_kill_p2, &ledger, false)
        .unwrap_or_else(|e| panic!("phase 2 frozen pre-retry snapshot rejected: {e}"));
    let p2_pre_retry_apply_count = frozen_p2
        .dumps
        .iter()
        .find(|d| d.status.node_id == succ_leader)
        .unwrap()
        .status
        .apply_count;

    // First retry on the exact frozen successor leader and term, checked
    // strictly against frozen snapshot class.
    let (p2_retry_leader, retry_ans, retry_attempts) = host.submit_assessed_first_retry(
        succ_leader,
        frozen_p2.leader_term,
        ambig_req,
        &ambig_payload,
    );
    let p2_first_retry_outcome = match &retry_ans {
        WireAnswer::Retained(_) => "retained",
        WireAnswer::Applied(_) => "applied",
        other => panic!("unexpected phase 2 first retry answer: {other:?}"),
    };
    let p2_post_retry_dump = host.dump_node(p2_retry_leader);
    let p2_expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
    let (p2_resolved_id, retry_reply, p2_observed_branch) = verify_first_retry(
        p2_snapshot_class,
        &pre_kill_p2,
        succ_leader,
        frozen_p2.leader_term,
        p2_pre_retry_apply_count,
        &retry_ans,
        &p2_post_retry_dump,
        p2_expected_ord,
    )
    .unwrap_or_else(|e| panic!("phase 2 first retry predicate failed: {e}"));
    ledger
        .resolve_ambiguous_acked(
            ambig_seq,
            ambig_tag,
            p2_expected_ord,
            p2_resolved_id,
            retry_reply.clone(),
        )
        .unwrap();

    // Explicit second retry deliberately scoped to the SAME leader and term
    // for a local no-overapplication comparison (single attempt, no redirect).
    let (p2_retry2_leader, retained_ans, p2_retry2_attempts) = host.submit_assessed_second_retry(
        p2_retry_leader,
        frozen_p2.leader_term,
        ambig_req,
        &ambig_payload,
    );
    let p2_post_second_dump = host.dump_node(p2_retry2_leader);
    verify_second_retry(
        p2_resolved_id,
        &retry_reply,
        p2_retry_leader,
        frozen_p2.leader_term,
        p2_post_retry_dump.status.apply_count,
        p2_retry2_attempts,
        &retained_ans,
        &p2_post_second_dump,
    )
    .unwrap_or_else(|e| panic!("phase 2 second retry predicate failed ({e})"));

    // Derive Phase 2 observation flags strictly from checked observations.
    let phase2_preserved_retained = p2_observed_branch == "preserved_retained";
    let phase2_absent_fresh_applied = p2_observed_branch == "absent_fresh_applied";

    // Continue with ops on the 2 surviving nodes.
    let mut current_p2_leader = p2_retry2_leader;
    for _ in 0..cfg.ops_per_phase {
        let seq = next_seq;
        next_seq += 1;
        let tag = make_tag(cfg.seed, trial, 3, seq);
        let payload = encode_command(seq, tag);
        let req = Request::new(u64::from(CLIENT), epoch, seq, seq);
        let (ans_leader, ans, _) = host.submit_request(current_p2_leader, req, &payload);
        current_p2_leader = ans_leader;
        let WireAnswer::Applied(reply) = ans else {
            panic!("phase 2 continued op {seq} expected Applied, got {ans:?}");
        };
        let (ordinal, reply_op) = decode_reply(&reply);
        assert_eq!(reply_op, seq);
        let expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
        assert_eq!(ordinal, expected_ord);
        let dump = host.dump_node(ans_leader);
        assert!(
            dump.status.apply_count <= expected_ord,
            "phase 2 immediate overshoot on node {ans_leader}: {} > {expected_ord}",
            dump.status.apply_count
        );
        let op_id_rec = find_applied_op_identity(&dump, seq);
        ledger
            .record_fresh_acked(seq, tag, ordinal, op_id_rec, reply)
            .unwrap();
    }

    // Reopen killed leader on its SAME private directory and verify catchup.
    let reopened_pid = host.reopen_node(&dirs, kill_leader, pre_kill_leader_snap);
    let phase2_applied = host.wait_for_all_catchup(ledger.acked_count());
    let phase2_dumps = host.dump_all();
    validate_capture_process_identity(&phase2_dumps, host.pids(), SERVERS as usize)
        .unwrap_or_else(|e| panic!("phase 2 post-catchup process identity check failed: {e}"));
    adjudicate_ledger(&ledger, &phase2_dumps)
        .unwrap_or_else(|e| panic!("phase 2 post-catchup adjudication failed: {e}"));

    let phase2_faults = PhaseFaultCounts {
        reorders: host.reorders_applied - p2_reorders_start,
        fault_drops: host.fault_drops_applied - p2_drops_start,
    };

    emit_phase2_recovery(
        stdout,
        &Phase2RecoveryReport {
            trial,
            trial_seed,
            chosen_failpoint,
            frozen: &frozen_p2,
            snapshot_class: p2_snapshot_class,
            first_retry_outcome: p2_first_retry_outcome,
            observed_branch: p2_observed_branch,
            pre_kill_identity: pre_kill_p2.op_identity,
            resolved_identity: p2_resolved_id,
            retry_attempts,
            reopened_node: kill_leader,
            reopened_pid,
            acked_ops: ledger.acked_count(),
            matched_applied_index: phase2_applied,
            faults: phase2_faults,
        },
    );

    // ========================================================================
    // Phase 3: Whole-cluster SIGKILL with Propose in flight, reopen all 3,
    //          current-term barrier & frozen snapshot, strict retry, next ops
    // ========================================================================
    let p3_reorders_start = host.reorders_applied;
    let p3_drops_start = host.fault_drops_applied;

    let (initial_whole_leader, _) = host.wait_for_leader(ELECTION_DEADLINE_TICKS);
    let whole_ambig_seq = next_seq;
    next_seq += 1;
    let whole_ambig_tag = make_tag(cfg.seed, trial, 4, whole_ambig_seq);
    let whole_ambig_payload = encode_command(whole_ambig_seq, whole_ambig_tag);
    let whole_ambig_req = Request::new(u64::from(CLIENT), epoch, whole_ambig_seq, whole_ambig_seq);
    let p3_prior_acked = ledger.acked_count();

    let pre_kill_p3 = match chosen_failpoint {
        LeaderKillFailpoint::PostReplicationReplyHeld => {
            let (whole_leader, whole_term, held_reply) = host.submit_withholding_reply(
                initial_whole_leader,
                whole_ambig_req,
                &whole_ambig_payload,
            );
            let dumps = host.dump_all();
            let leader_dump = &dumps[whole_leader as usize];
            let op_identity = find_applied_op_identity(leader_dump, whole_ambig_seq);
            let capture = PreKillCapture {
                failpoint: chosen_failpoint,
                leader: whole_leader,
                leader_term: whole_term,
                op_identity,
                expected_tag: whole_ambig_tag,
                held_reply: Some(held_reply.clone()),
                reply_enqueued_to_client: host.client_reply_pending(),
                routed_frames_for_k: None,
                unrouted_peer_append_frames: 0,
                dumps,
            };
            verify_pre_kill_capture(&capture, p3_prior_acked)
                .unwrap_or_else(|e| panic!("phase 3 Failpoint A pre-kill capture failed: {e}"));
            validate_capture_process_identity(&capture.dumps, host.pids(), SERVERS as usize)
                .unwrap_or_else(|e| {
                    panic!("phase 3 Failpoint A pre-kill process identity check failed: {e}")
                });
            ledger
                .record_ambiguous(
                    whole_ambig_seq,
                    whole_ambig_tag,
                    op_identity,
                    Some(held_reply),
                )
                .unwrap();
            capture
        }
        LeaderKillFailpoint::PreReplicationKill => {
            let whole_leader = initial_whole_leader;
            let (op_identity, unrouted_frames) =
                host.propose_without_routing(whole_leader, whole_ambig_req, &whole_ambig_payload);
            let dumps = host.dump_all();
            let whole_term = dumps[whole_leader as usize].status.term;
            let capture = PreKillCapture {
                failpoint: chosen_failpoint,
                leader: whole_leader,
                leader_term: whole_term,
                op_identity,
                expected_tag: whole_ambig_tag,
                held_reply: None,
                reply_enqueued_to_client: host.client_reply_pending(),
                routed_frames_for_k: Some(host.pending_routes()),
                unrouted_peer_append_frames: unrouted_frames,
                dumps,
            };
            verify_pre_kill_capture(&capture, p3_prior_acked)
                .unwrap_or_else(|e| panic!("phase 3 Failpoint B pre-kill capture failed: {e}"));
            validate_capture_process_identity(&capture.dumps, host.pids(), SERVERS as usize)
                .unwrap_or_else(|e| {
                    panic!("phase 3 Failpoint B pre-kill process identity check failed: {e}")
                });
            ledger
                .record_ambiguous(whole_ambig_seq, whole_ambig_tag, op_identity, None)
                .unwrap();
            capture
        }
    };

    let whole_term = pre_kill_p3.leader_term;
    let pre_kill_all: [PreKillSnapshot; SERVERS as usize] = [
        pre_kill_snapshot_from_dump(&pre_kill_p3.dumps[0]),
        pre_kill_snapshot_from_dump(&pre_kill_p3.dumps[1]),
        pre_kill_snapshot_from_dump(&pre_kill_p3.dumps[2]),
    ];

    let killed_all = host.sigkill_all_three();
    for &(pid, sig) in &killed_all {
        assert_eq!(sig, SIGKILL_SIGNAL, "expected SIGKILL on pid {pid}");
    }

    emit_phase3_whole_cluster_sigkill(stdout, trial, trial_seed, &pre_kill_p3, killed_all);

    // Reopen all 3 child processes from their SAME private directories.
    let mut reopened_pids = [0u32; SERVERS as usize];
    for id in 0..SERVERS {
        reopened_pids[id as usize] = host.reopen_node(&dirs, id, pre_kill_all[id as usize]);
    }

    // Wait for reopened leader's current-term no-op committed & applied barrier
    // and freeze the pre-retry snapshot BEFORE any retry frame exists.
    let frozen_p3 =
        host.wait_for_current_term_barrier_and_freeze(whole_term, ELECTION_DEADLINE_TICKS);
    let reopen_leader = frozen_p3.leader;
    // For Failpoint B with all 3 reopened, the original leader MAY win recovery
    // and commit its suffix, so both PreservedApplied and Absent are justified
    // strictly by the frozen pre-retry snapshot.
    let p3_snapshot_class = classify_frozen_snapshot(&frozen_p3, &pre_kill_p3, &ledger, true)
        .unwrap_or_else(|e| panic!("phase 3 frozen pre-retry snapshot rejected: {e}"));
    let p3_pre_retry_apply_count = frozen_p3
        .dumps
        .iter()
        .find(|d| d.status.node_id == reopen_leader)
        .unwrap()
        .status
        .apply_count;

    // Retry the ambiguous op on the exact frozen reopened leader and term.
    let (p3_retry_leader, whole_retry_ans, whole_retry_attempts) = host
        .submit_assessed_first_retry(
            reopen_leader,
            frozen_p3.leader_term,
            whole_ambig_req,
            &whole_ambig_payload,
        );
    let p3_first_retry_outcome = match &whole_retry_ans {
        WireAnswer::Retained(_) => "retained",
        WireAnswer::Applied(_) => "applied",
        other => panic!("unexpected phase 3 first retry answer: {other:?}"),
    };
    let p3_post_retry_dump = host.dump_node(p3_retry_leader);
    let p3_expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
    let (p3_resolved_id, whole_retry_reply, p3_observed_branch) = verify_first_retry(
        p3_snapshot_class,
        &pre_kill_p3,
        reopen_leader,
        frozen_p3.leader_term,
        p3_pre_retry_apply_count,
        &whole_retry_ans,
        &p3_post_retry_dump,
        p3_expected_ord,
    )
    .unwrap_or_else(|e| panic!("phase 3 first retry predicate failed: {e}"));
    ledger
        .resolve_ambiguous_acked(
            whole_ambig_seq,
            whole_ambig_tag,
            p3_expected_ord,
            p3_resolved_id,
            whole_retry_reply.clone(),
        )
        .unwrap();

    // Explicit second retry deliberately scoped to the SAME leader and term
    // after whole-cluster restart (single attempt, no redirect).
    let (p3_retry2_leader, whole_retained, p3_retry2_attempts) = host.submit_assessed_second_retry(
        p3_retry_leader,
        frozen_p3.leader_term,
        whole_ambig_req,
        &whole_ambig_payload,
    );
    let p3_post_second_dump = host.dump_node(p3_retry2_leader);
    verify_second_retry(
        p3_resolved_id,
        &whole_retry_reply,
        p3_retry_leader,
        frozen_p3.leader_term,
        p3_post_retry_dump.status.apply_count,
        p3_retry2_attempts,
        &whole_retained,
        &p3_post_second_dump,
    )
    .unwrap_or_else(|e| panic!("phase 3 second retry predicate failed ({e})"));

    let phase3_preserved_retained = p3_observed_branch == "preserved_retained";
    let phase3_absent_fresh_applied = p3_observed_branch == "absent_fresh_applied";

    // Commit next acknowledged operations on the reopened cluster.
    let mut current_p3_leader = p3_retry2_leader;
    for _ in 0..cfg.ops_per_phase {
        let seq = next_seq;
        next_seq += 1;
        let tag = make_tag(cfg.seed, trial, 5, seq);
        let payload = encode_command(seq, tag);
        let req = Request::new(u64::from(CLIENT), epoch, seq, seq);
        let (ans_leader, ans, _) = host.submit_request(current_p3_leader, req, &payload);
        current_p3_leader = ans_leader;
        let WireAnswer::Applied(reply) = ans else {
            panic!("phase 3 post-reopen op {seq} expected Applied, got {ans:?}");
        };
        let (ordinal, reply_op) = decode_reply(&reply);
        assert_eq!(reply_op, seq);
        let expected_ord = u64::try_from(ledger.acked_count() + 1).unwrap();
        assert_eq!(ordinal, expected_ord);
        let dump = host.dump_node(ans_leader);
        assert!(
            dump.status.apply_count <= expected_ord,
            "phase 3 immediate overshoot on node {ans_leader}: {} > {expected_ord}",
            dump.status.apply_count
        );
        let op_id_rec = find_applied_op_identity(&dump, seq);
        ledger
            .record_fresh_acked(seq, tag, ordinal, op_id_rec, reply)
            .unwrap();
    }

    let final_applied = host.wait_for_all_catchup(ledger.acked_count());
    let final_dumps = host.dump_all();

    let phase3_faults = PhaseFaultCounts {
        reorders: host.reorders_applied - p3_reorders_start,
        fault_drops: host.fault_drops_applied - p3_drops_start,
    };

    // ========================================================================
    // Phase 4: Final adjudication, canonical history digest, and clean shutdown
    // ========================================================================
    adjudicate_ledger(&ledger, &final_dumps)
        .unwrap_or_else(|e| panic!("phase 4 final adjudication failed: {e}"));
    let final_canonical_history_hash = hash_canonical_final_history(&final_dumps, host.pids())
        .unwrap_or_else(|e| panic!("phase 4 canonical final history validation failed: {e}"));

    let total_acked_ops = ledger.acked_count();
    let redirects = host.redirects_observed;
    let terms_observed = host.term_leaders.len();
    host.shutdown_all_cleanly();
    drop(host);
    dirs.cleanup_checked()
        .unwrap_or_else(|e| panic!("phase 4 trial {trial} directory cleanup failed: {e}"));

    emit_phase4_trial_complete(
        stdout,
        &Phase4TrialCompleteReport {
            trial,
            trial_seed,
            chosen_failpoint,
            reopened_pids,
            frozen: &frozen_p3,
            snapshot_class: p3_snapshot_class,
            first_retry_outcome: p3_first_retry_outcome,
            observed_branch: p3_observed_branch,
            pre_kill_identity: pre_kill_p3.op_identity,
            resolved_identity: p3_resolved_id,
            whole_retry_attempts,
            total_acked_ops,
            final_applied_index: final_applied,
            final_canonical_history_hash,
            terms_observed,
            redirects,
            phase1_faults,
            phase2_faults,
            phase3_faults,
        },
    );

    TrialOutcome {
        trial,
        trial_seed,
        phase2_preserved_retained,
        phase2_absent_fresh_applied,
        phase3_preserved_retained,
        phase3_absent_fresh_applied,
        total_acked_ops,
        redirects,
        phase1_faults,
        phase2_faults,
        phase3_faults,
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn run_probe_with<W, B, F>(
    cfg: &ProbeConfig,
    stdout: &mut W,
    mut run_baseline_fn: B,
    mut run_trial_fn: F,
) where
    W: std::io::Write,
    B: FnMut(&ProbeConfig, &mut W) -> NoFaultBaselineOutcome,
    F: FnMut(&ProbeConfig, usize, u64, &mut W) -> TrialOutcome,
{
    emit_config(stdout, cfg, FAULT_DROP_BUDGET_PER_TRIAL);

    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| run_phase0_self_checks(stdout))) {
        let reason = panic_payload_message(payload.as_ref());
        emit_probe_failure(stdout, cfg, "phase0", None, None, 0, &reason);
        resume_unwind(payload);
    }

    let baseline_seed = baseline_seed_for(cfg.seed);
    let baseline = match catch_unwind(AssertUnwindSafe(|| run_baseline_fn(cfg, stdout))) {
        Ok(outcome) => outcome,
        Err(payload) => {
            let reason = panic_payload_message(payload.as_ref());
            emit_probe_failure(
                stdout,
                cfg,
                "no_fault_baseline",
                None,
                Some(baseline_seed),
                0,
                &reason,
            );
            resume_unwind(payload);
        }
    };

    let mut outcomes = Vec::with_capacity(cfg.trials);
    for trial in 0..cfg.trials {
        let trial_seed = trial_seed_for(cfg.seed, trial);
        match catch_unwind(AssertUnwindSafe(|| {
            run_trial_fn(cfg, trial, trial_seed, stdout)
        })) {
            Ok(outcome) => outcomes.push(outcome),
            Err(payload) => {
                let reason = panic_payload_message(payload.as_ref());
                emit_probe_failure(
                    stdout,
                    cfg,
                    "trial",
                    Some(trial),
                    Some(trial_seed),
                    outcomes.len(),
                    &reason,
                );
                resume_unwind(payload);
            }
        }
    }

    let summary =
        match build_and_validate_summary(cfg, &baseline, &outcomes, FAULT_DROP_BUDGET_PER_TRIAL) {
            Ok(summary) => summary,
            Err(err) => {
                emit_probe_failure(
                    stdout,
                    cfg,
                    "summary_validation",
                    None,
                    None,
                    outcomes.len(),
                    &err,
                );
                panic!("summary consistency validation failed: {err}");
            }
        };

    emit_summary(stdout, &summary);
}

pub(super) fn run_probe() {
    let cfg = ProbeConfig::from_env();
    let global_deadline = Instant::now() + cfg.wall_budget();
    let mut stdout = std::io::stdout().lock();
    run_probe_with(
        &cfg,
        &mut stdout,
        |c, out| run_no_fault_baseline(c, global_deadline, out),
        |c, trial, _seed, out| run_trial(c, trial, global_deadline, out),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::physical_process_probe::report::expected_acked_ops_per_trial;

    #[test]
    fn phase0_self_checks_execute_and_report_all_ten_controls() {
        let mut out = Vec::new();
        run_phase0_self_checks(&mut out);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"event\":\"phase0_self_checks\""));
        for control in [
            "negative_control_dropped_ack",
            "negative_control_duplicated_op",
            "negative_control_unsent_present",
            "negative_control_illegal_ledger_transition",
            "negative_control_missing_held_op_fresh_retry",
            "negative_control_inconsistent_branch",
            "negative_control_reply_mutation",
            "negative_control_overapply_overshoot",
            "negative_control_prefix_divergence",
            "negative_control_foreign_peergate",
        ] {
            let expected = format!("\"{control}\":\"rejected\"");
            assert!(
                text.contains(&expected),
                "missing {expected} in phase0_self_checks output: {text}"
            );
        }
    }

    fn stub_baseline(cfg: &ProbeConfig) -> NoFaultBaselineOutcome {
        NoFaultBaselineOutcome {
            baseline_seed: baseline_seed_for(cfg.seed),
            child_pids: [3000, 3001, 3002],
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
            canonical_history_hash: 0xfeed_face_cafe_beef,
            clean_shutdown: true,
            cleanup_verified: true,
        }
    }

    #[test]
    fn no_fault_baseline_failure_emits_failure_marker_and_skips_trials_and_summary() {
        let cfg = ProbeConfig {
            trials: 2,
            ops_per_phase: 4,
            seed: 0x0015_0001,
            source_revision: "unknown".to_owned(),
        };
        let expected_base_seed = baseline_seed_for(cfg.seed);
        let mut out = Vec::new();
        let mut trial_invocations = 0usize;

        let caught = catch_unwind(AssertUnwindSafe(|| {
            run_probe_with(
                &cfg,
                &mut out,
                |_c, _w| panic!("injected baseline failure"),
                |_c, _trial, _seed, _w| {
                    trial_invocations += 1;
                    unreachable!("fault trials must not run after baseline failure")
                },
            );
        }));

        let payload = caught.expect_err("baseline panic must be propagated");
        assert_eq!(
            panic_payload_message(payload.as_ref()),
            "injected baseline failure"
        );
        assert_eq!(trial_invocations, 0);

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"event\":\"config\""));
        assert!(text.contains("\"event\":\"phase0_self_checks\""));
        assert!(text.contains("\"event\":\"probe_failure\""));
        assert!(text.contains("\"failed_stage\":\"no_fault_baseline\""));
        assert!(text.contains("\"trial\":null"));
        assert!(text.contains(&format!("\"trial_seed\":{expected_base_seed}")));
        assert!(text.contains("\"trials_completed_before_failure\":0"));
        assert!(
            !text.contains("\"event\":\"summary\""),
            "baseline failure must never emit a pass summary: {text}"
        );
    }

    #[test]
    fn probe_failure_emits_marker_with_trial_and_seed_without_pass_summary_and_propagates_panic() {
        let cfg = ProbeConfig {
            trials: 2,
            ops_per_phase: 4,
            seed: 0x0015_0001,
            source_revision: "unknown".to_owned(),
        };
        let expected_ops = expected_acked_ops_per_trial(cfg.ops_per_phase).unwrap();
        let expected_trial1_seed = trial_seed_for(cfg.seed, 1);
        let mut out = Vec::new();

        let caught = catch_unwind(AssertUnwindSafe(|| {
            run_probe_with(
                &cfg,
                &mut out,
                |c, _w| stub_baseline(c),
                |_c, trial, trial_seed, _w| {
                    if trial == 1 {
                        panic!("injected trial 1 failure");
                    }
                    TrialOutcome {
                        trial,
                        trial_seed,
                        phase2_preserved_retained: true,
                        phase2_absent_fresh_applied: false,
                        phase3_preserved_retained: true,
                        phase3_absent_fresh_applied: false,
                        total_acked_ops: expected_ops,
                        redirects: 0,
                        phase1_faults: PhaseFaultCounts {
                            reorders: 1,
                            fault_drops: 0,
                        },
                        phase2_faults: PhaseFaultCounts {
                            reorders: 1,
                            fault_drops: 1,
                        },
                        phase3_faults: PhaseFaultCounts {
                            reorders: 0,
                            fault_drops: 0,
                        },
                    }
                },
            );
        }));

        let payload = caught.expect_err("original trial panic must be propagated");
        assert_eq!(
            panic_payload_message(payload.as_ref()),
            "injected trial 1 failure"
        );

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"event\":\"config\""));
        assert!(text.contains("\"event\":\"phase0_self_checks\""));
        assert!(text.contains("\"event\":\"probe_failure\""));
        assert!(text.contains("\"failure_marker\":true"));
        assert!(text.contains("\"status\":\"failed\""));
        assert!(text.contains("\"failed_stage\":\"trial\""));
        assert!(text.contains("\"trial\":1"));
        assert!(text.contains(&format!("\"trial_seed\":{expected_trial1_seed}")));
        assert!(text.contains("\"trials_completed_before_failure\":1"));
        assert!(
            !text.contains("\"event\":\"summary\""),
            "failure output must never emit a pass summary: {text}"
        );
    }

    #[test]
    fn summary_validation_failure_emits_failure_marker_and_withholds_pass_summary() {
        let cfg = ProbeConfig {
            trials: 2,
            ops_per_phase: 4,
            seed: 0x0015_0001,
            source_revision: "unknown".to_owned(),
        };
        let expected_ops = expected_acked_ops_per_trial(cfg.ops_per_phase).unwrap();
        let mut out = Vec::new();

        let caught = catch_unwind(AssertUnwindSafe(|| {
            run_probe_with(
                &cfg,
                &mut out,
                |c, _w| stub_baseline(c),
                |_c, trial, trial_seed, _w| TrialOutcome {
                    trial,
                    trial_seed,
                    // Deliberately omit the absent_fresh_applied branch across both trials.
                    phase2_preserved_retained: true,
                    phase2_absent_fresh_applied: false,
                    phase3_preserved_retained: true,
                    phase3_absent_fresh_applied: false,
                    total_acked_ops: expected_ops,
                    redirects: 0,
                    phase1_faults: PhaseFaultCounts {
                        reorders: 0,
                        fault_drops: 0,
                    },
                    phase2_faults: PhaseFaultCounts {
                        reorders: 0,
                        fault_drops: 0,
                    },
                    phase3_faults: PhaseFaultCounts {
                        reorders: 0,
                        fault_drops: 0,
                    },
                },
            );
        }));

        let payload = caught.expect_err("summary validation failure must panic");
        assert!(
            panic_payload_message(payload.as_ref())
                .contains("summary consistency validation failed")
        );

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"event\":\"probe_failure\""));
        assert!(text.contains("\"failed_stage\":\"summary_validation\""));
        assert!(text.contains("\"failure_marker\":true"));
        assert!(
            !text.contains("\"event\":\"summary\""),
            "invalid summary must never emit a pass summary: {text}"
        );
    }

    #[test]
    fn inconclusive_second_retry_instability_emits_failure_marker_and_withholds_summary() {
        let cfg = ProbeConfig {
            trials: 2,
            ops_per_phase: 4,
            seed: 0x0015_0001,
            source_revision: "unknown".to_owned(),
        };
        let mut out = Vec::new();

        let caught = catch_unwind(AssertUnwindSafe(|| {
            run_probe_with(
                &cfg,
                &mut out,
                |c, _w| stub_baseline(c),
                |_c, _trial, _trial_seed, _w| {
                    let err = SecondRetryError::Inconclusive(
                        "second retry leader/term changed on node 1".to_owned(),
                    );
                    panic!("phase 2 second retry predicate failed ({err})");
                },
            );
        }));

        let payload = caught.expect_err("inconclusive second retry must fail closed");
        let msg = panic_payload_message(payload.as_ref());
        assert!(msg.contains("inconclusive"), "unexpected panic msg: {msg}");

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"event\":\"probe_failure\""));
        assert!(text.contains("\"failure_marker\":true"));
        assert!(text.contains("\"status\":\"failed\""));
        assert!(text.contains("\"failed_stage\":\"trial\""));
        assert!(text.contains("inconclusive"));
        assert!(
            !text.contains("\"event\":\"summary\""),
            "inconclusive instability must never emit a pass summary: {text}"
        );
    }
}
