// SPDX-License-Identifier: Apache-2.0

//! Independent coordinator ledger, pre-kill capture verification, frozen
//! pre-retry snapshot classification, retry predicates, and final history
//! adjudication (karyos#1487;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::collections::{BTreeMap, BTreeSet};

use karyos_cluster::driver::NodeId;

use super::protocol::{MAX_FRAME_BYTES, NodeDump, NodeStatus, WireAnswer};
use super::report::SCHEMA_VERSION;
use super::service::{
    AppliedOp, CLIENT, EntryKind, FNV1A_EMPTY, OpIdentity, REPLY_BYTES, SERVERS, decode_reply,
};

pub(super) const MAX_CANONICAL_HISTORY_LEN: usize = 4096;
pub(super) const MAX_CANONICAL_IDENTITIES_LEN: usize = 8192;
pub(super) const MAX_CANONICAL_KINDS_LEN: usize = 8192;
pub(super) const MAX_CANONICAL_SESSIONS_BYTES: usize = MAX_FRAME_BYTES;

const CANONICAL_DOMAIN_FROZEN_SNAPSHOT: &[u8] = b"karyos.probe.canonical.frozen_snapshot";
const CANONICAL_DOMAIN_FINAL_HISTORY: &[u8] = b"karyos.probe.canonical.final_history";

fn decode_reply_checked(bytes: &[u8]) -> Result<(u64, u64), String> {
    if bytes.len() != REPLY_BYTES {
        return Err(format!(
            "unexpected reply length: expected {REPLY_BYTES}, got {}",
            bytes.len()
        ));
    }
    Ok(decode_reply(bytes))
}

fn validate_dump_node_ids(dumps: &[NodeDump], min_count: usize) -> Result<(), String> {
    if dumps.len() < min_count || dumps.len() > SERVERS as usize {
        return Err(format!(
            "invalid dump count: expected {min_count}..={SERVERS}, got {}",
            dumps.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for dump in dumps {
        let id = dump.status.node_id;
        if id >= SERVERS {
            return Err(format!("invalid node_id {id} (must be < {SERVERS})"));
        }
        if !seen.insert(id) {
            return Err(format!("repeated node_id {id} in dumps"));
        }
    }
    Ok(())
}

fn check_op_in_records(dump: &NodeDump, op: &AppliedOp, context: &str) -> Result<(), String> {
    if !dump
        .identities
        .iter()
        .any(|&(e_idx, e_term, _)| e_idx == op.index && e_term == op.term)
    {
        return Err(format!(
            "{context}: op {} at ({}, {}) missing from node {} applied identities",
            op.op_id, op.term, op.index, dump.status.node_id
        ));
    }
    if !dump
        .kinds
        .iter()
        .any(|&(e_idx, kind)| e_idx == op.index && kind == EntryKind::Request)
    {
        return Err(format!(
            "{context}: op {} at index {} missing Request kind on node {}",
            op.op_id, op.index, dump.status.node_id
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaderKillFailpoint {
    PostReplicationReplyHeld,
    PreReplicationKill,
}

impl LeaderKillFailpoint {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::PostReplicationReplyHeld => "post_replication_reply_held",
            Self::PreReplicationKill => "pre_replication_kill",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SnapshotClass {
    PreservedApplied,
    PreservedUnapplied,
    Absent,
}

impl SnapshotClass {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::PreservedApplied => "preserved_applied",
            Self::PreservedUnapplied => "preserved_unapplied",
            Self::Absent => "absent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OpState {
    Unsent {
        op_id: u64,
        tag: u64,
    },
    Ambiguous {
        op_id: u64,
        tag: u64,
        pre_kill_identity: OpIdentity,
        held_reply: Option<Vec<u8>>,
    },
    Acked {
        op_id: u64,
        tag: u64,
        ordinal: u64,
        identity: OpIdentity,
        reply: Vec<u8>,
    },
}

#[derive(Debug, Clone, Default)]
pub(super) struct CoordinatorLedger {
    ops: BTreeMap<u64, OpState>,
}

impl CoordinatorLedger {
    pub(super) fn record_unsent(&mut self, op_id: u64, tag: u64) -> Result<(), String> {
        if self.ops.contains_key(&op_id) {
            return Err(format!("duplicate op_id {op_id} in ledger (record_unsent)"));
        }
        self.ops.insert(op_id, OpState::Unsent { op_id, tag });
        Ok(())
    }

    pub(super) fn record_ambiguous(
        &mut self,
        op_id: u64,
        tag: u64,
        pre_kill_identity: OpIdentity,
        held_reply: Option<Vec<u8>>,
    ) -> Result<(), String> {
        if pre_kill_identity.op_id != op_id {
            return Err(format!(
                "ambiguous identity op_id {} != {op_id}",
                pre_kill_identity.op_id
            ));
        }
        if pre_kill_identity.term == 0 || pre_kill_identity.index == 0 {
            return Err(format!(
                "invalid zero term/index in ambiguous identity: {pre_kill_identity:?}"
            ));
        }
        if let Some(ref held) = held_reply {
            let (_, reply_op) = decode_reply_checked(held)?;
            if reply_op != op_id {
                return Err(format!(
                    "held reply op_id {reply_op} != ambiguous op_id {op_id}"
                ));
            }
        }
        if self.ops.contains_key(&op_id) {
            return Err(format!(
                "duplicate op_id {op_id} in ledger (record_ambiguous)"
            ));
        }
        self.ops.insert(
            op_id,
            OpState::Ambiguous {
                op_id,
                tag,
                pre_kill_identity,
                held_reply,
            },
        );
        Ok(())
    }

    pub(super) fn record_fresh_acked(
        &mut self,
        op_id: u64,
        tag: u64,
        ordinal: u64,
        identity: OpIdentity,
        reply: Vec<u8>,
    ) -> Result<(), String> {
        if identity.op_id != op_id {
            return Err(format!(
                "acked identity op_id {} != {op_id}",
                identity.op_id
            ));
        }
        if identity.term == 0 || identity.index == 0 {
            return Err(format!(
                "invalid zero term/index in acked identity: {identity:?}"
            ));
        }
        if self.ops.contains_key(&op_id) {
            return Err(format!(
                "duplicate op_id {op_id} in ledger (record_fresh_acked)"
            ));
        }
        let expected_ord = u64::try_from(self.acked_count() + 1).unwrap();
        if ordinal != expected_ord {
            return Err(format!(
                "fresh ack ordinal mismatch for op {op_id}: expected {expected_ord}, got {ordinal}"
            ));
        }
        let (reply_ord, reply_op) = decode_reply_checked(&reply)?;
        if reply_ord != ordinal || reply_op != op_id {
            return Err(format!(
                "fresh ack reply mismatch for op {op_id}: expected ({ordinal}, {op_id}), got ({reply_ord}, {reply_op})"
            ));
        }
        self.ops.insert(
            op_id,
            OpState::Acked {
                op_id,
                tag,
                ordinal,
                identity,
                reply,
            },
        );
        Ok(())
    }

    pub(super) fn resolve_ambiguous_acked(
        &mut self,
        op_id: u64,
        tag: u64,
        ordinal: u64,
        identity: OpIdentity,
        reply: Vec<u8>,
    ) -> Result<(), String> {
        if identity.op_id != op_id {
            return Err(format!(
                "resolved identity op_id {} != {op_id}",
                identity.op_id
            ));
        }
        if identity.term == 0 || identity.index == 0 {
            return Err(format!(
                "invalid zero term/index in resolved identity: {identity:?}"
            ));
        }
        let expected_ord = u64::try_from(self.acked_count() + 1).unwrap();
        if ordinal != expected_ord {
            return Err(format!(
                "resolved ordinal mismatch for op {op_id}: expected {expected_ord}, got {ordinal}"
            ));
        }
        let (reply_ord, reply_op) = decode_reply_checked(&reply)?;
        if reply_ord != ordinal || reply_op != op_id {
            return Err(format!(
                "resolved reply mismatch for op {op_id}: expected ({ordinal}, {op_id}), got ({reply_ord}, {reply_op})"
            ));
        }
        match self.ops.get(&op_id) {
            Some(OpState::Ambiguous {
                tag: prev_tag,
                held_reply,
                ..
            }) => {
                if *prev_tag != tag {
                    return Err(format!(
                        "tag mismatch resolving ambiguous op {op_id}: expected {prev_tag}, got {tag}"
                    ));
                }
                if let Some(expected_reply) = held_reply
                    && expected_reply != &reply
                {
                    return Err(format!(
                        "held reply mismatch resolving ambiguous op {op_id}"
                    ));
                }
            }
            Some(other) => {
                return Err(format!(
                    "illegal ledger transition for op {op_id}: expected Ambiguous, found {other:?}"
                ));
            }
            None => {
                return Err(format!(
                    "illegal ledger transition for unknown op {op_id}: not recorded Ambiguous"
                ));
            }
        }
        self.ops.insert(
            op_id,
            OpState::Acked {
                op_id,
                tag,
                ordinal,
                identity,
                reply,
            },
        );
        Ok(())
    }

    pub(super) fn acked_count(&self) -> usize {
        self.ops
            .values()
            .filter(|s| matches!(s, OpState::Acked { .. }))
            .count()
    }

    fn sorted_acked(&self) -> Vec<(u64, u64, u64, OpIdentity)> {
        let mut expected: Vec<(u64, u64, u64, OpIdentity)> = self
            .ops
            .values()
            .filter_map(|s| match s {
                OpState::Acked {
                    op_id,
                    tag,
                    ordinal,
                    identity,
                    ..
                } => Some((*ordinal, *op_id, *tag, *identity)),
                _ => None,
            })
            .collect();
        expected.sort_by_key(|&(ordinal, _, _, _)| ordinal);
        expected
    }

    fn unsent_ids(&self) -> BTreeSet<u64> {
        self.ops
            .values()
            .filter_map(|s| match s {
                OpState::Unsent { op_id, .. } => Some(*op_id),
                _ => None,
            })
            .collect()
    }
}

/// Complete pre-kill evidence across all 3 nodes for a single kill/retry phase.
#[derive(Debug, Clone)]
pub(super) struct PreKillCapture {
    pub(super) failpoint: LeaderKillFailpoint,
    pub(super) leader: NodeId,
    pub(super) leader_term: u64,
    pub(super) op_identity: OpIdentity,
    pub(super) expected_tag: u64,
    pub(super) held_reply: Option<Vec<u8>>,
    pub(super) reply_enqueued_to_client: bool,
    pub(super) routed_frames_for_k: Option<usize>,
    pub(super) unrouted_peer_append_frames: usize,
    pub(super) dumps: Vec<NodeDump>,
}

/// Verifies pre-kill invariants for Failpoint A or Failpoint B before `SIGKILL`.
pub(super) fn verify_pre_kill_capture(
    capture: &PreKillCapture,
    prior_acked_count: usize,
) -> Result<(), String> {
    validate_dump_node_ids(&capture.dumps, SERVERS as usize)?;
    if capture.leader >= SERVERS {
        return Err(format!(
            "pre-kill capture has invalid leader node_id {}",
            capture.leader
        ));
    }
    if capture.reply_enqueued_to_client {
        return Err("pre-kill capture violated: reply frame was enqueued to client".to_owned());
    }
    for dump in &capture.dumps {
        if !dump.status.is_up || dump.status.halted || dump.status.early_sends != 0 {
            return Err(format!(
                "pre-kill capture node {} unhealthy: up={} halted={} early_sends={}",
                dump.status.node_id, dump.status.is_up, dump.status.halted, dump.status.early_sends
            ));
        }
    }
    let leader_dump = capture
        .dumps
        .iter()
        .find(|d| d.status.node_id == capture.leader)
        .ok_or_else(|| format!("leader {} missing from pre-kill capture", capture.leader))?;
    if !leader_dump.status.leads {
        return Err(format!(
            "pre-kill capture rejected: leader {} stepped down (leads=false)",
            capture.leader
        ));
    }
    if leader_dump.status.term != capture.leader_term {
        return Err(format!(
            "pre-kill capture term mismatch: capture.leader_term={} != leader status term={}",
            capture.leader_term, leader_dump.status.term
        ));
    }
    if capture.op_identity.term != capture.leader_term {
        return Err(format!(
            "pre-kill capture operation term mismatch: op_identity.term={} != capture.leader_term={}",
            capture.op_identity.term, capture.leader_term
        ));
    }
    if capture.leader_term == 0 || capture.op_identity.index == 0 {
        return Err(format!(
            "pre-kill capture has invalid zero term/index: term={} index={}",
            capture.leader_term, capture.op_identity.index
        ));
    }
    for dump in &capture.dumps {
        if dump.status.node_id != capture.leader
            && dump.status.leads
            && dump.status.term == capture.leader_term
        {
            return Err(format!(
                "pre-kill capture same-term dual leader: node {} and node {} both lead term {}",
                capture.leader, dump.status.node_id, capture.leader_term
            ));
        }
    }
    check_no_prefix_divergence(&capture.dumps)?;

    let k = capture.op_identity.index;
    let term0 = capture.op_identity.term;
    let r = capture.op_identity.op_id;
    let prior_u64 = u64::try_from(prior_acked_count).unwrap();

    match capture.failpoint {
        LeaderKillFailpoint::PostReplicationReplyHeld => {
            let expected_ord = prior_u64 + 1;
            let Some(ref held) = capture.held_reply else {
                return Err("Failpoint A requires Some(held_reply)".to_owned());
            };
            let (reply_ord, reply_op) = decode_reply_checked(held)?;
            if reply_ord != expected_ord || reply_op != r {
                return Err(format!(
                    "Failpoint A held reply mismatch: expected ({expected_ord}, {r}), got ({reply_ord}, {reply_op})"
                ));
            }
            if leader_dump.status.committed.unwrap_or(0) < k {
                return Err(format!(
                    "Failpoint A requires leader commit >= {k}, got {:?}",
                    leader_dump.status.committed
                ));
            }
            if leader_dump.status.applied.unwrap_or(0) < k {
                return Err(format!(
                    "Failpoint A requires leader applied >= {k}, got {:?}",
                    leader_dump.status.applied
                ));
            }
            let persisted_majority = capture
                .dumps
                .iter()
                .filter(|d| d.status.received.unwrap_or(0) >= k)
                .count();
            if persisted_majority < 2 {
                return Err(format!(
                    "Failpoint A requires majority received >= {k}, got {persisted_majority}/3"
                ));
            }
            let matches_on_leader: Vec<&AppliedOp> = leader_dump
                .history
                .iter()
                .filter(|op| op.op_id == r)
                .collect();
            if matches_on_leader.len() != 1 {
                return Err(format!(
                    "Failpoint A requires op {r} once on leader, found {}",
                    matches_on_leader.len()
                ));
            }
            let op = matches_on_leader[0];
            if op.term != term0
                || op.index != k
                || op.client != u64::from(CLIENT)
                || op.tag != capture.expected_tag
                || op.ordinal != expected_ord
            {
                return Err(format!(
                    "Failpoint A leader op identity/client mismatch: got {op:?}, expected client={} term={term0} idx={k} tag={} ord={expected_ord}",
                    u64::from(CLIENT),
                    capture.expected_tag
                ));
            }
            check_op_in_records(leader_dump, op, "Failpoint A pre-kill leader")?;
            for dump in &capture.dumps {
                if dump.status.apply_count > expected_ord
                    || dump.history.len() > prior_acked_count + 1
                {
                    return Err(format!(
                        "Failpoint A pre-kill overshoot on node {}: apply_count={} history_len={}",
                        dump.status.node_id,
                        dump.status.apply_count,
                        dump.history.len()
                    ));
                }
                if dump.status.applied.unwrap_or(0) >= k {
                    let found: Vec<&AppliedOp> =
                        dump.history.iter().filter(|h| h.op_id == r).collect();
                    if found.len() != 1
                        || found[0].identity() != capture.op_identity
                        || found[0].client != u64::from(CLIENT)
                        || found[0].tag != capture.expected_tag
                        || found[0].ordinal != expected_ord
                    {
                        return Err(format!(
                            "Failpoint A node {} applied >= {k} but op {r} identity/client diverged: {found:?}",
                            dump.status.node_id
                        ));
                    }
                    check_op_in_records(dump, found[0], "Failpoint A pre-kill node")?;
                }
            }
            Ok(())
        }
        LeaderKillFailpoint::PreReplicationKill => {
            if capture.held_reply.is_some() {
                return Err("Failpoint B must not have held_reply".to_owned());
            }
            if capture.routed_frames_for_k != Some(0) {
                return Err(format!(
                    "Failpoint B requires 0 routed frames for index {k}, got {:?}",
                    capture.routed_frames_for_k
                ));
            }
            if capture.unrouted_peer_append_frames == 0 {
                return Err(
                    "Failpoint B requires at least one unrouted peer Append frame carrying k"
                        .to_owned(),
                );
            }
            if leader_dump.status.received != Some(k) {
                return Err(format!(
                    "Failpoint B requires leader received == Some({k}), got {:?}",
                    leader_dump.status.received
                ));
            }
            if leader_dump.status.committed.unwrap_or(0) >= k
                || leader_dump.status.applied.unwrap_or(0) >= k
            {
                return Err(format!(
                    "Failpoint B requires leader committed/applied < {k}, got committed={:?} applied={:?}",
                    leader_dump.status.committed, leader_dump.status.applied
                ));
            }
            for dump in &capture.dumps {
                if dump.history.iter().any(|op| op.op_id == r) {
                    return Err(format!(
                        "Failpoint B requires op {r} absent from all histories, found on node {}",
                        dump.status.node_id
                    ));
                }
                if dump.status.apply_count > prior_u64 || dump.history.len() > prior_acked_count {
                    return Err(format!(
                        "Failpoint B pre-kill overshoot on node {}: apply_count={} history_len={}",
                        dump.status.node_id,
                        dump.status.apply_count,
                        dump.history.len()
                    ));
                }
                if dump.status.node_id != capture.leader && dump.status.received.unwrap_or(0) >= k {
                    return Err(format!(
                        "Failpoint B requires follower {} received < {k}, got {:?}",
                        dump.status.node_id, dump.status.received
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Validates that captured `dumps` map 1-to-1 to the run's expected live
/// spawn table (`expected_pids`): non-zero distinct PIDs, exact live node
/// subset, and exact `(node_id, pid)` correspondence.
pub(super) fn validate_capture_process_identity(
    dumps: &[NodeDump],
    expected_pids: [Option<u32>; SERVERS as usize],
    min_live: usize,
) -> Result<(), String> {
    let mut expected_live = 0usize;
    let mut seen_expected_pids = BTreeSet::new();
    for (slot, pid_opt) in expected_pids.iter().enumerate() {
        if let Some(pid) = *pid_opt {
            if pid == 0 {
                return Err(format!(
                    "expected spawn table has invalid zero pid for node {slot}"
                ));
            }
            if !seen_expected_pids.insert(pid) {
                return Err(format!(
                    "expected spawn table contains duplicate pid {pid} (node {slot})"
                ));
            }
            expected_live += 1;
        }
    }
    if expected_live < min_live || expected_live > SERVERS as usize {
        return Err(format!(
            "expected spawn table live count {expected_live} out of bounds ({min_live}..={SERVERS})"
        ));
    }

    validate_dump_node_ids(dumps, min_live)?;
    if dumps.len() != expected_live {
        return Err(format!(
            "capture subset mismatch: expected {expected_live} live nodes, got {}",
            dumps.len()
        ));
    }

    let mut seen_dump_pids = BTreeSet::new();
    for dump in dumps {
        let id = dump.status.node_id;
        let pid = dump.status.pid;
        if pid == 0 {
            return Err(format!("capture rejected: invalid zero pid on node {id}"));
        }
        if !seen_dump_pids.insert(pid) {
            return Err(format!(
                "capture rejected: duplicate pid {pid} across captured dumps"
            ));
        }
        let Some(exp_pid) = expected_pids[id as usize] else {
            return Err(format!(
                "capture rejected: unexpected dump for offline node {id} (pid {pid})"
            ));
        };
        if pid != exp_pid {
            if let Some(owner) = expected_pids.iter().position(|p| *p == Some(pid)) {
                return Err(format!(
                    "capture rejected: misassigned pid {pid} on node {id} (expected pid {exp_pid}; pid belongs to node {owner})"
                ));
            }
            return Err(format!(
                "capture rejected: foreign pid {pid} on node {id} (expected pid {exp_pid})"
            ));
        }
    }
    Ok(())
}

fn validate_canonical_dump_history(dump: &NodeDump) -> Result<(), String> {
    let id = dump.status.node_id;
    if !dump.status.is_up || dump.status.halted || dump.status.early_sends != 0 {
        return Err(format!(
            "malformed history: node {id} unhealthy (up={} halted={} early_sends={})",
            dump.status.is_up, dump.status.halted, dump.status.early_sends
        ));
    }
    if dump.history.len() > MAX_CANONICAL_HISTORY_LEN {
        return Err(format!(
            "malformed history: node {id} history len {} exceeds bound {MAX_CANONICAL_HISTORY_LEN}",
            dump.history.len()
        ));
    }
    if dump.identities.len() > MAX_CANONICAL_IDENTITIES_LEN {
        return Err(format!(
            "malformed history: node {id} identities len {} exceeds bound {MAX_CANONICAL_IDENTITIES_LEN}",
            dump.identities.len()
        ));
    }
    if dump.kinds.len() > MAX_CANONICAL_KINDS_LEN {
        return Err(format!(
            "malformed history: node {id} kinds len {} exceeds bound {MAX_CANONICAL_KINDS_LEN}",
            dump.kinds.len()
        ));
    }
    if dump.sessions_encoded.len() > MAX_CANONICAL_SESSIONS_BYTES {
        return Err(format!(
            "malformed history: node {id} sessions len {} exceeds bound {MAX_CANONICAL_SESSIONS_BYTES}",
            dump.sessions_encoded.len()
        ));
    }
    let hist_len_u64 = u64::try_from(dump.history.len())
        .map_err(|_| format!("malformed history: node {id} history len overflows u64"))?;
    if dump.status.apply_count != hist_len_u64 {
        return Err(format!(
            "malformed history: node {id} apply_count {} != history len {hist_len_u64}",
            dump.status.apply_count
        ));
    }
    if dump.identities.len() != dump.kinds.len() {
        return Err(format!(
            "malformed history: node {id} identities len {} != kinds len {}",
            dump.identities.len(),
            dump.kinds.len()
        ));
    }

    let mut prev_rec_idx = 0u64;
    for (pos, (&(id_idx, id_term, _), &(kind_idx, _))) in
        dump.identities.iter().zip(dump.kinds.iter()).enumerate()
    {
        if id_idx == 0 || id_term == 0 {
            return Err(format!(
                "malformed history: node {id} has zero index/term ({id_idx}, {id_term}) at record {pos}"
            ));
        }
        if id_idx <= prev_rec_idx {
            return Err(format!(
                "malformed history: node {id} non-increasing identity index {id_idx} <= {prev_rec_idx}"
            ));
        }
        if id_idx != kind_idx {
            return Err(format!(
                "malformed history: node {id} identity index {id_idx} != kind index {kind_idx}"
            ));
        }
        prev_rec_idx = id_idx;
    }

    let mut seen_op_ids = BTreeSet::new();
    let mut prev_op_index = 0u64;
    let mut prev_op_term = 0u64;
    for (pos, op) in dump.history.iter().enumerate() {
        let expected_ord = u64::try_from(pos + 1).unwrap();
        if op.ordinal != expected_ord {
            return Err(format!(
                "malformed history: node {id} op {} ordinal {} != expected {expected_ord}",
                op.op_id, op.ordinal
            ));
        }
        if op.client != u64::from(CLIENT) {
            return Err(format!(
                "malformed history: invalid client {} for op {} on node {id} (expected {})",
                op.client,
                op.op_id,
                u64::from(CLIENT)
            ));
        }
        if op.term == 0 || op.index == 0 {
            return Err(format!(
                "malformed history: node {id} op {} has zero term/index ({}, {})",
                op.op_id, op.term, op.index
            ));
        }
        if op.index <= prev_op_index {
            return Err(format!(
                "malformed history: node {id} non-increasing op index {} <= {prev_op_index}",
                op.index
            ));
        }
        if op.term < prev_op_term {
            return Err(format!(
                "malformed history: node {id} regressing op term {} < {prev_op_term}",
                op.term
            ));
        }
        if !seen_op_ids.insert(op.op_id) {
            return Err(format!(
                "malformed history: node {id} duplicate op_id {}",
                op.op_id
            ));
        }
        check_op_in_records(dump, op, "malformed history")?;
        prev_op_index = op.index;
        prev_op_term = op.term;
    }

    if prev_op_index > 0 && dump.status.applied.unwrap_or(0) < prev_op_index {
        return Err(format!(
            "malformed history: node {id} applied {:?} < last history op index {prev_op_index}",
            dump.status.applied
        ));
    }
    if prev_rec_idx > 0 && dump.status.applied.unwrap_or(0) < prev_rec_idx {
        return Err(format!(
            "malformed history: node {id} applied {:?} < last identity index {prev_rec_idx}",
            dump.status.applied
        ));
    }
    Ok(())
}

/// Computes a non-cryptographic, domain-separated, schema-tagged FNV-1a
/// canonical observation checksum over `sorted_dumps` (ordered by `node_id`).
///
/// Uses ordered node ordinals (`0..sorted_dumps.len()`) instead of OS PIDs,
/// explicit little-endian byte order, explicit section boundary tags, and
/// explicit length prefixes. This is a diagnostic equality and mutation
/// observation checksum, not a cryptographic integrity guarantee.
fn mix_canonical_dumps(
    domain: &[u8],
    schema_version: u32,
    header_fields: &[u64],
    sorted_dumps: &[&NodeDump],
) -> u64 {
    const FNV1A_PRIME: u64 = 0x0100_0000_01b3;
    const TAG_DOMAIN: u64 = 0x434E_4F4E_0000_0001;
    const TAG_SCHEMA: u64 = 0x434E_4F4E_0000_0002;
    const TAG_HEADER: u64 = 0x434E_4F4E_0000_0003;
    const TAG_NODE: u64 = 0x434E_4F4E_0000_0004;
    const TAG_HISTORY: u64 = 0x434E_4F4E_0000_0005;
    const TAG_IDENTITIES: u64 = 0x434E_4F4E_0000_0006;
    const TAG_KINDS: u64 = 0x434E_4F4E_0000_0007;
    const TAG_SESSIONS: u64 = 0x434E_4F4E_0000_0008;
    const TAG_END: u64 = 0x434E_4F4E_0000_00FF;

    fn mix_bytes(h: &mut u64, bytes: &[u8]) {
        for &b in bytes {
            *h = (*h ^ u64::from(b)).wrapping_mul(FNV1A_PRIME);
        }
    }
    fn mix_u64(h: &mut u64, v: u64) {
        mix_bytes(h, &v.to_le_bytes());
    }
    fn mix_opt_u64(h: &mut u64, v: Option<u64>) {
        match v {
            None => mix_bytes(h, &[0u8]),
            Some(val) => {
                mix_bytes(h, &[1u8]);
                mix_u64(h, val);
            }
        }
    }

    let mut h: u64 = FNV1A_EMPTY;
    mix_u64(&mut h, TAG_DOMAIN);
    mix_u64(&mut h, u64::try_from(domain.len()).unwrap());
    mix_bytes(&mut h, domain);

    mix_u64(&mut h, TAG_SCHEMA);
    mix_bytes(&mut h, &schema_version.to_le_bytes());

    mix_u64(&mut h, TAG_HEADER);
    mix_u64(&mut h, u64::try_from(header_fields.len()).unwrap());
    for &field in header_fields {
        mix_u64(&mut h, field);
    }
    mix_u64(&mut h, u64::try_from(sorted_dumps.len()).unwrap());

    for (node_ordinal, d) in sorted_dumps.iter().enumerate() {
        mix_u64(&mut h, TAG_NODE);
        mix_u64(&mut h, u64::try_from(node_ordinal).unwrap());
        mix_u64(&mut h, u64::from(d.status.node_id));
        mix_bytes(
            &mut h,
            &[u8::from(d.status.is_up), u8::from(d.status.halted)],
        );
        mix_u64(&mut h, d.status.early_sends);
        mix_u64(&mut h, d.status.term);
        mix_bytes(&mut h, &[u8::from(d.status.leads)]);
        mix_opt_u64(&mut h, d.status.received);
        mix_opt_u64(&mut h, d.status.committed);
        mix_opt_u64(&mut h, d.status.applied);
        mix_u64(&mut h, d.status.apply_count);
        mix_u64(&mut h, d.status.gate_dropped);

        mix_u64(&mut h, TAG_HISTORY);
        mix_u64(&mut h, u64::try_from(d.history.len()).unwrap());
        for op in &d.history {
            mix_u64(&mut h, op.ordinal);
            mix_u64(&mut h, op.client);
            mix_u64(&mut h, op.op_id);
            mix_u64(&mut h, op.tag);
            mix_u64(&mut h, op.term);
            mix_u64(&mut h, op.index);
        }

        mix_u64(&mut h, TAG_IDENTITIES);
        mix_u64(&mut h, u64::try_from(d.identities.len()).unwrap());
        for &(idx, term, digest) in &d.identities {
            mix_u64(&mut h, idx);
            mix_u64(&mut h, term);
            mix_u64(&mut h, digest);
        }

        mix_u64(&mut h, TAG_KINDS);
        mix_u64(&mut h, u64::try_from(d.kinds.len()).unwrap());
        for &(idx, kind) in &d.kinds {
            mix_u64(&mut h, idx);
            mix_bytes(&mut h, &[kind as u8]);
        }

        mix_u64(&mut h, TAG_SESSIONS);
        mix_u64(&mut h, u64::try_from(d.sessions_encoded.len()).unwrap());
        mix_bytes(&mut h, &d.sessions_encoded);
    }
    mix_u64(&mut h, TAG_END);
    h
}

/// Validates spawn-table process identity and history structure, then computes
/// the deterministic PID-independent canonical observation checksum for a
/// frozen pre-retry snapshot (schema 3, frozen-snapshot domain).
pub(super) fn hash_canonical_frozen_snapshot(
    leader: NodeId,
    leader_term: u64,
    barrier_noop_index: u64,
    dumps: &[NodeDump],
    expected_pids: [Option<u32>; SERVERS as usize],
) -> Result<u64, String> {
    if leader >= SERVERS {
        return Err(format!(
            "canonical frozen snapshot invalid leader node_id {leader}"
        ));
    }
    if leader_term == 0 || barrier_noop_index == 0 {
        return Err(format!(
            "canonical frozen snapshot invalid zero term/barrier ({leader_term}, {barrier_noop_index})"
        ));
    }
    validate_capture_process_identity(dumps, expected_pids, 2)?;
    for dump in dumps {
        validate_canonical_dump_history(dump)?;
    }
    check_no_prefix_divergence(dumps)?;
    if !dumps.iter().any(|d| d.status.node_id == leader) {
        return Err(format!(
            "canonical frozen snapshot missing leader node {leader}"
        ));
    }
    let mut sorted: Vec<&NodeDump> = dumps.iter().collect();
    sorted.sort_by_key(|d| d.status.node_id);
    Ok(mix_canonical_dumps(
        CANONICAL_DOMAIN_FROZEN_SNAPSHOT,
        SCHEMA_VERSION,
        &[u64::from(leader), leader_term, barrier_noop_index],
        &sorted,
    ))
}

/// Validates spawn-table process identity, structural history invariants, and
/// exact cross-node agreement across all `SERVERS` nodes, then computes the
/// deterministic PID-independent canonical observation checksum for a final
/// caught-up cluster history (schema 3, final-history domain).
pub(super) fn hash_canonical_final_history(
    dumps: &[NodeDump],
    expected_pids: [Option<u32>; SERVERS as usize],
) -> Result<u64, String> {
    validate_capture_process_identity(dumps, expected_pids, SERVERS as usize)?;
    for dump in dumps {
        validate_canonical_dump_history(dump)?;
    }
    check_no_prefix_divergence(dumps)?;
    let mut sorted: Vec<&NodeDump> = dumps.iter().collect();
    sorted.sort_by_key(|d| d.status.node_id);
    let reference = sorted[0];
    for dump in &sorted[1..] {
        if dump.status.applied != reference.status.applied
            || dump.status.apply_count != reference.status.apply_count
            || dump.history != reference.history
            || dump.identities != reference.identities
            || dump.kinds != reference.kinds
            || dump.sessions_encoded != reference.sessions_encoded
        {
            return Err(format!(
                "malformed final history: node {} does not match node {}",
                dump.status.node_id, reference.status.node_id
            ));
        }
    }
    Ok(mix_canonical_dumps(
        CANONICAL_DOMAIN_FINAL_HISTORY,
        SCHEMA_VERSION,
        &[],
        &sorted,
    ))
}

/// Frozen pre-retry snapshot captured AFTER the new leader's current-term no-op
/// is committed and applied, and BEFORE any retry frame exists.
///
/// - `snapshot_hash` is the raw PID-bearing non-cryptographic FNV-1a checksum
///   computed by [`hash_frozen_snapshot`] (varies across runs with OS PIDs).
/// - `canonical_snapshot_hash` is the PID-independent canonical FNV-1a
///   observation checksum computed by [`hash_canonical_frozen_snapshot`] over
///   ordered node ordinals for cross-host and repeated-seed equality.
#[derive(Debug, Clone)]
pub(super) struct FrozenPreRetrySnapshot {
    pub(super) leader: NodeId,
    pub(super) leader_term: u64,
    pub(super) barrier_noop_index: u64,
    pub(super) expected_pids: [Option<u32>; SERVERS as usize],
    pub(super) dumps: Vec<NodeDump>,
    pub(super) snapshot_hash: u64,
    pub(super) canonical_snapshot_hash: u64,
}

/// Computes a raw PID-bearing non-cryptographic FNV-1a checksum over the
/// frozen pre-retry snapshot.
///
/// Includes each live node's OS process ID (`d.status.pid`), consensus
/// positions, applied history (including `client`), entry identities, entry
/// kinds, and encoded dedup sessions with explicit section boundary tags.
/// Therefore the checksum is deterministic for a given captured snapshot but
/// varies across separate runs with different OS-assigned PIDs. It is a
/// diagnostic observation checksum, not a cryptographic integrity guarantee.
pub(super) fn hash_frozen_snapshot(
    leader: NodeId,
    leader_term: u64,
    barrier_noop_index: u64,
    dumps: &[NodeDump],
) -> u64 {
    const FNV1A_PRIME: u64 = 0x0100_0000_01b3;
    const TAG_HEADER: u64 = 0x4652_5A4E_0000_0001;
    const TAG_DUMP: u64 = 0x4652_5A4E_0000_0002;
    const TAG_HISTORY: u64 = 0x4652_5A4E_0000_0003;
    const TAG_IDENTITIES: u64 = 0x4652_5A4E_0000_0004;
    const TAG_KINDS: u64 = 0x4652_5A4E_0000_0005;
    const TAG_SESSIONS: u64 = 0x4652_5A4E_0000_0006;
    const TAG_END: u64 = 0x4652_5A4E_0000_00FF;

    fn mix_bytes(h: &mut u64, bytes: &[u8]) {
        for &b in bytes {
            *h = (*h ^ u64::from(b)).wrapping_mul(FNV1A_PRIME);
        }
    }
    fn mix_u64(h: &mut u64, v: u64) {
        mix_bytes(h, &v.to_le_bytes());
    }
    fn mix_opt_u64(h: &mut u64, v: Option<u64>) {
        match v {
            None => mix_bytes(h, &[0u8]),
            Some(val) => {
                mix_bytes(h, &[1u8]);
                mix_u64(h, val);
            }
        }
    }

    let mut h: u64 = FNV1A_EMPTY;
    mix_u64(&mut h, TAG_HEADER);
    mix_u64(&mut h, u64::from(leader));
    mix_u64(&mut h, leader_term);
    mix_u64(&mut h, barrier_noop_index);
    mix_u64(&mut h, u64::try_from(dumps.len()).unwrap());

    for d in dumps {
        mix_u64(&mut h, TAG_DUMP);
        mix_u64(&mut h, u64::from(d.status.node_id));
        mix_u64(&mut h, u64::from(d.status.pid));
        mix_bytes(
            &mut h,
            &[u8::from(d.status.is_up), u8::from(d.status.halted)],
        );
        mix_u64(&mut h, d.status.early_sends);
        mix_u64(&mut h, d.status.term);
        mix_bytes(&mut h, &[u8::from(d.status.leads)]);
        mix_opt_u64(&mut h, d.status.received);
        mix_opt_u64(&mut h, d.status.committed);
        mix_opt_u64(&mut h, d.status.applied);
        mix_u64(&mut h, d.status.apply_count);
        mix_u64(&mut h, d.status.gate_dropped);
        mix_u64(&mut h, d.disk_manifest_hash);

        mix_u64(&mut h, TAG_HISTORY);
        mix_u64(&mut h, u64::try_from(d.history.len()).unwrap());
        for op in &d.history {
            mix_u64(&mut h, op.ordinal);
            mix_u64(&mut h, op.client);
            mix_u64(&mut h, op.op_id);
            mix_u64(&mut h, op.tag);
            mix_u64(&mut h, op.term);
            mix_u64(&mut h, op.index);
        }

        mix_u64(&mut h, TAG_IDENTITIES);
        mix_u64(&mut h, u64::try_from(d.identities.len()).unwrap());
        for &(idx, term, digest) in &d.identities {
            mix_u64(&mut h, idx);
            mix_u64(&mut h, term);
            mix_u64(&mut h, digest);
        }

        mix_u64(&mut h, TAG_KINDS);
        mix_u64(&mut h, u64::try_from(d.kinds.len()).unwrap());
        for &(idx, kind) in &d.kinds {
            mix_u64(&mut h, idx);
            mix_bytes(&mut h, &[kind as u8]);
        }

        mix_u64(&mut h, TAG_SESSIONS);
        mix_u64(&mut h, u64::try_from(d.sessions_encoded.len()).unwrap());
        mix_bytes(&mut h, &d.sessions_encoded);
    }
    mix_u64(&mut h, TAG_END);
    h
}

/// Checks that no two live nodes have diverging applied histories, entry
/// identities, or entry kinds on their shared applied prefix.
pub(super) fn check_no_prefix_divergence(dumps: &[NodeDump]) -> Result<(), String> {
    validate_dump_node_ids(dumps, 1)?;
    for i in 0..dumps.len() {
        for j in (i + 1)..dumps.len() {
            let a = &dumps[i];
            let b = &dumps[j];
            let shared_hist = a.history.len().min(b.history.len());
            if a.history[..shared_hist] != b.history[..shared_hist] {
                return Err(format!(
                    "applied history prefix diverged between node {} and node {} (shared_len={shared_hist})",
                    a.status.node_id, b.status.node_id
                ));
            }
            let shared_ids = a.identities.len().min(b.identities.len());
            if a.identities[..shared_ids] != b.identities[..shared_ids] {
                return Err(format!(
                    "applied entry identity prefix diverged between node {} and node {} (shared_len={shared_ids})",
                    a.status.node_id, b.status.node_id
                ));
            }
            let shared_kinds = a.kinds.len().min(b.kinds.len());
            if a.kinds[..shared_kinds] != b.kinds[..shared_kinds] {
                return Err(format!(
                    "applied entry kind prefix diverged between node {} and node {} (shared_len={shared_kinds})",
                    a.status.node_id, b.status.node_id
                ));
            }
        }
    }
    Ok(())
}

/// Classifies preservation of `pre_kill.op_identity` strictly from the frozen
/// pre-retry snapshot (never from the chosen failpoint or retry reply).
pub(super) fn classify_frozen_snapshot(
    snapshot: &FrozenPreRetrySnapshot,
    pre_kill: &PreKillCapture,
    ledger: &CoordinatorLedger,
    allow_preserved_for_b: bool,
) -> Result<SnapshotClass, String> {
    validate_dump_node_ids(&snapshot.dumps, 2)?;
    if snapshot.leader >= SERVERS {
        return Err(format!(
            "frozen snapshot has invalid leader node_id {}",
            snapshot.leader
        ));
    }
    let expected_hash = hash_frozen_snapshot(
        snapshot.leader,
        snapshot.leader_term,
        snapshot.barrier_noop_index,
        &snapshot.dumps,
    );
    if snapshot.snapshot_hash != expected_hash {
        return Err("frozen snapshot hash mismatch".to_owned());
    }
    let expected_canonical_hash = hash_canonical_frozen_snapshot(
        snapshot.leader,
        snapshot.leader_term,
        snapshot.barrier_noop_index,
        &snapshot.dumps,
        snapshot.expected_pids,
    )?;
    if snapshot.canonical_snapshot_hash != expected_canonical_hash {
        return Err("frozen snapshot canonical hash mismatch".to_owned());
    }
    if pre_kill.op_identity.term != pre_kill.leader_term {
        return Err(format!(
            "frozen snapshot pre-kill term mismatch: op_identity.term={} != leader_term={}",
            pre_kill.op_identity.term, pre_kill.leader_term
        ));
    }
    if snapshot.leader_term <= pre_kill.leader_term {
        return Err(format!(
            "frozen snapshot leader term {} did not advance past pre-kill term {}",
            snapshot.leader_term, pre_kill.leader_term
        ));
    }
    let leader_dump = snapshot
        .dumps
        .iter()
        .find(|d| d.status.node_id == snapshot.leader)
        .ok_or_else(|| format!("leader {} missing from frozen snapshot", snapshot.leader))?;
    if !leader_dump.status.leads || leader_dump.status.term != snapshot.leader_term {
        return Err(format!(
            "node {} in frozen snapshot is not leader of term {}",
            snapshot.leader, snapshot.leader_term
        ));
    }
    for dump in &snapshot.dumps {
        if dump.status.node_id != snapshot.leader
            && dump.status.leads
            && dump.status.term == snapshot.leader_term
        {
            return Err(format!(
                "frozen snapshot same-term dual leader: node {} and node {} both lead term {}",
                snapshot.leader, dump.status.node_id, snapshot.leader_term
            ));
        }
    }
    let term_acks = snapshot
        .dumps
        .iter()
        .filter(|d| d.status.term == snapshot.leader_term)
        .count();
    if term_acks < 2 {
        return Err(format!(
            "frozen snapshot term {} not acknowledged by a majority ({term_acks})",
            snapshot.leader_term
        ));
    }
    // Verify current-term no-op committed & applied barrier on leader.
    if snapshot.barrier_noop_index == 0 {
        return Err("frozen snapshot barrier_noop_index must be > 0".to_owned());
    }
    if leader_dump.status.committed.unwrap_or(0) < snapshot.barrier_noop_index
        || leader_dump.status.applied.unwrap_or(0) < snapshot.barrier_noop_index
    {
        return Err(format!(
            "leader barrier no-op {} not committed/applied (committed={:?}, applied={:?})",
            snapshot.barrier_noop_index, leader_dump.status.committed, leader_dump.status.applied
        ));
    }
    let barrier_ids: Vec<&(u64, u64, u64)> = leader_dump
        .identities
        .iter()
        .filter(|&&(idx, _, _)| idx == snapshot.barrier_noop_index)
        .collect();
    if barrier_ids.len() != 1
        || *barrier_ids[0]
            != (
                snapshot.barrier_noop_index,
                snapshot.leader_term,
                FNV1A_EMPTY,
            )
    {
        return Err(format!(
            "leader barrier no-op ({}, term={}) missing or inconsistent in applied identities: {barrier_ids:?}",
            snapshot.barrier_noop_index, snapshot.leader_term
        ));
    }
    let barrier_kinds: Vec<&(u64, EntryKind)> = leader_dump
        .kinds
        .iter()
        .filter(|&&(idx, _)| idx == snapshot.barrier_noop_index)
        .collect();
    if barrier_kinds.len() != 1
        || *barrier_kinds[0] != (snapshot.barrier_noop_index, EntryKind::Core)
    {
        return Err(format!(
            "leader barrier no-op ({}, term={}) missing or inconsistent in applied kinds: {barrier_kinds:?}",
            snapshot.barrier_noop_index, snapshot.leader_term
        ));
    }

    check_no_prefix_divergence(&snapshot.dumps)?;

    let unsent = ledger.unsent_ids();
    for dump in &snapshot.dumps {
        if !dump.status.is_up || dump.status.halted || dump.status.early_sends != 0 {
            return Err(format!(
                "node {} unhealthy in frozen snapshot",
                dump.status.node_id
            ));
        }
        for op in &dump.history {
            if op.client != u64::from(CLIENT) {
                return Err(format!(
                    "invalid client {} for op {} in frozen snapshot on node {} (expected {})",
                    op.client,
                    op.op_id,
                    dump.status.node_id,
                    u64::from(CLIENT)
                ));
            }
            if unsent.contains(&op.op_id) {
                return Err(format!(
                    "unsent op {} appeared in frozen snapshot on node {}",
                    op.op_id, dump.status.node_id
                ));
            }
        }
    }

    // Verify every applied op on the leader is strictly before the current-term
    // barrier and backed by applied identities and Request kind.
    for op in &leader_dump.history {
        if op.term >= snapshot.leader_term || op.index >= snapshot.barrier_noop_index {
            return Err(format!(
                "inconsistent post-barrier evidence: leader history op {op:?} is not strictly before barrier ({}, term={})",
                snapshot.barrier_noop_index, snapshot.leader_term
            ));
        }
        check_op_in_records(leader_dump, op, "frozen snapshot leader")?;
    }

    // Verify exact expected inherited history of all previously acked ops.
    let prior_acked = ledger.sorted_acked();
    let prior_len = prior_acked.len();
    if leader_dump.history.len() < prior_len {
        return Err(format!(
            "frozen snapshot lost previously acked prefix: expected >= {prior_len}, got {}",
            leader_dump.history.len()
        ));
    }
    for (idx, &(exp_ord, exp_op, exp_tag, exp_id)) in prior_acked.iter().enumerate() {
        let got = leader_dump.history[idx];
        if got.ordinal != exp_ord
            || got.client != u64::from(CLIENT)
            || got.op_id != exp_op
            || got.tag != exp_tag
            || got.identity() != exp_id
        {
            return Err(format!(
                "inherited history mismatch at {idx}: expected (ord={exp_ord}, client={}, id={exp_id:?}, tag={exp_tag}), got {got:?}",
                u64::from(CLIENT)
            ));
        }
    }

    let r = pre_kill.op_identity.op_id;
    let matches: Vec<&AppliedOp> = leader_dump
        .history
        .iter()
        .filter(|op| op.op_id == r)
        .collect();
    if matches.len() > 1 {
        return Err(format!(
            "duplicate occurrence ({}) of op {r} in frozen snapshot",
            matches.len()
        ));
    }

    let class = if let Some(found) = matches.first() {
        let expected_ord = u64::try_from(prior_len + 1).unwrap();
        if found.identity() != pre_kill.op_identity
            || found.client != u64::from(CLIENT)
            || found.tag != pre_kill.expected_tag
            || found.ordinal != expected_ord
        {
            return Err(format!(
                "frozen snapshot op {r} identity/client/tag/ordinal mismatch: expected client={} id={:?} tag={} ord={expected_ord}, got {found:?}",
                u64::from(CLIENT),
                pre_kill.op_identity,
                pre_kill.expected_tag
            ));
        }
        if leader_dump.history.len() != prior_len + 1
            || leader_dump.status.apply_count != expected_ord
        {
            return Err(format!(
                "frozen snapshot overshoot with preserved op {r}: history_len={} apply_count={} expected={expected_ord}",
                leader_dump.history.len(),
                leader_dump.status.apply_count
            ));
        }
        if pre_kill.failpoint == LeaderKillFailpoint::PreReplicationKill && !allow_preserved_for_b {
            return Err(format!(
                "unreplicated op {r} unexpectedly present while original leader {} is offline",
                pre_kill.leader
            ));
        }
        SnapshotClass::PreservedApplied
    } else {
        // A previous-term entry already retained before a current-term applied
        // barrier cannot remain unapplied on the leader. Reject inconsistent
        // post-barrier evidence instead of returning PreservedUnapplied via
        // received indexes only.
        let k = pre_kill.op_identity.index;
        let term0 = pre_kill.op_identity.term;
        if leader_dump.status.applied.unwrap_or(0) < k
            && leader_dump.status.received.unwrap_or(0) >= k
        {
            return Err(format!(
                "inconsistent post-barrier evidence: leader applied {:?} < op index {k} <= received {:?} after applied barrier {}",
                leader_dump.status.applied,
                leader_dump.status.received,
                snapshot.barrier_noop_index
            ));
        }
        if leader_dump
            .identities
            .iter()
            .any(|&(idx, t, _)| idx == k && t == term0)
        {
            return Err(format!(
                "inconsistent post-barrier evidence: leader identities contain ({k}, term={term0}) while op {r} is absent from applied history"
            ));
        }
        for dump in &snapshot.dumps {
            if dump.status.node_id != snapshot.leader && dump.history.iter().any(|op| op.op_id == r)
            {
                return Err(format!(
                    "inconsistent post-barrier evidence: op {r} present on follower {} while absent on leader {}",
                    dump.status.node_id, snapshot.leader
                ));
            }
        }
        let prior_u64 = u64::try_from(prior_len).unwrap();
        if leader_dump.history.len() != prior_len || leader_dump.status.apply_count != prior_u64 {
            return Err(format!(
                "frozen snapshot overshoot with absent op {r}: history_len={} apply_count={} expected={prior_len}",
                leader_dump.history.len(),
                leader_dump.status.apply_count
            ));
        }
        SnapshotClass::Absent
    };

    if pre_kill.failpoint == LeaderKillFailpoint::PostReplicationReplyHeld
        && class == SnapshotClass::Absent
    {
        return Err(format!(
            "Failpoint A (held committed write {:?}) classified Absent in frozen pre-retry snapshot",
            pre_kill.op_identity
        ));
    }

    Ok(class)
}

/// Verifies the first retry outcome strictly against the frozen pre-retry
/// snapshot classification (replacing the masking `Applied | Retained` check).
#[allow(
    clippy::too_many_arguments,
    reason = "explicit diagnostic inputs prevent cross-leader or term conflation"
)]
pub(super) fn verify_first_retry(
    class: SnapshotClass,
    pre_kill: &PreKillCapture,
    pre_retry_leader: NodeId,
    pre_retry_term: u64,
    pre_retry_apply_count: u64,
    answer: &WireAnswer,
    post_retry_leader_dump: &NodeDump,
    expected_ordinal: u64,
) -> Result<(OpIdentity, Vec<u8>, &'static str), String> {
    if pre_retry_leader >= SERVERS || post_retry_leader_dump.status.node_id >= SERVERS {
        return Err(format!(
            "first retry invalid node_id: pre_retry_leader={pre_retry_leader}, post_retry_node={}",
            post_retry_leader_dump.status.node_id
        ));
    }
    if post_retry_leader_dump.status.node_id != pre_retry_leader {
        return Err(format!(
            "first retry cross-leader mismatch: pre-retry leader was {pre_retry_leader}, post-retry dump is node {}",
            post_retry_leader_dump.status.node_id
        ));
    }
    if !post_retry_leader_dump.status.leads || post_retry_leader_dump.status.term != pre_retry_term
    {
        return Err(format!(
            "first retry leader/term changed: expected node {pre_retry_leader} leading term {pre_retry_term}, got leads={} term={}",
            post_retry_leader_dump.status.leads, post_retry_leader_dump.status.term
        ));
    }
    if !post_retry_leader_dump.status.is_up
        || post_retry_leader_dump.status.halted
        || post_retry_leader_dump.status.early_sends != 0
    {
        return Err(format!(
            "first retry leader {} unhealthy",
            post_retry_leader_dump.status.node_id
        ));
    }
    if class == SnapshotClass::PreservedUnapplied {
        return Err(
            "inconsistent post-barrier snapshot class PreservedUnapplied: a previous-term entry retained before a current-term applied barrier cannot remain unapplied on the leader"
                .to_owned(),
        );
    }

    let r = pre_kill.op_identity.op_id;
    let expected_len = usize::try_from(expected_ordinal).unwrap();
    if post_retry_leader_dump.history.len() != expected_len
        || post_retry_leader_dump.status.apply_count != expected_ordinal
    {
        return Err(format!(
            "first retry overshoot/undershoot on leader: history_len={} apply_count={} expected={expected_ordinal}",
            post_retry_leader_dump.history.len(),
            post_retry_leader_dump.status.apply_count
        ));
    }
    let matches: Vec<&AppliedOp> = post_retry_leader_dump
        .history
        .iter()
        .filter(|op| op.op_id == r)
        .collect();
    if matches.len() != 1 {
        return Err(format!(
            "op {r} must occur exactly once after first retry, found {}",
            matches.len()
        ));
    }
    let applied_op = *matches[0];
    if applied_op.ordinal != expected_ordinal
        || applied_op.client != u64::from(CLIENT)
        || applied_op.tag != pre_kill.expected_tag
    {
        return Err(format!(
            "op {r} ordinal/client/tag mismatch after first retry: expected client={} tag={} ord={expected_ordinal}, got {applied_op:?}",
            u64::from(CLIENT),
            pre_kill.expected_tag
        ));
    }
    check_op_in_records(post_retry_leader_dump, &applied_op, "first retry leader")?;

    match class {
        SnapshotClass::PreservedApplied => {
            let WireAnswer::Retained(reply) = answer else {
                return Err(format!(
                    "first retry for {class:?} op {r} MUST be Retained, got {answer:?}"
                ));
            };
            if let Some(ref held) = pre_kill.held_reply
                && reply != held
            {
                return Err(format!(
                    "first retry Retained bytes mutated for op {r}: got {reply:?}, expected {held:?}"
                ));
            }
            let (reply_ord, reply_op) = decode_reply_checked(reply)?;
            if reply_ord != expected_ordinal || reply_op != r {
                return Err(format!(
                    "first retry Retained reply decode mismatch: expected ({expected_ordinal}, {r}), got ({reply_ord}, {reply_op})"
                ));
            }
            if applied_op.identity() != pre_kill.op_identity {
                return Err(format!(
                    "preserved op {r} resolved to wrong identity {:?}, expected {:?}",
                    applied_op.identity(),
                    pre_kill.op_identity
                ));
            }
            if post_retry_leader_dump.status.apply_count != pre_retry_apply_count {
                return Err(format!(
                    "Retained retry overapplied: apply_count moved from {pre_retry_apply_count} to {}",
                    post_retry_leader_dump.status.apply_count
                ));
            }
            Ok((pre_kill.op_identity, reply.clone(), "preserved_retained"))
        }
        SnapshotClass::PreservedUnapplied => {
            Err("inconsistent post-barrier snapshot class PreservedUnapplied".to_owned())
        }
        SnapshotClass::Absent => {
            if pre_kill.failpoint != LeaderKillFailpoint::PreReplicationKill {
                return Err(format!(
                    "Absent snapshot class is forbidden for failpoint {:?}",
                    pre_kill.failpoint
                ));
            }
            let WireAnswer::Applied(reply) = answer else {
                return Err(format!(
                    "first retry for Absent op {r} MUST be Applied, got {answer:?}"
                ));
            };
            let (reply_ord, reply_op) = decode_reply_checked(reply)?;
            if reply_ord != expected_ordinal || reply_op != r {
                return Err(format!(
                    "first retry Applied reply decode mismatch: expected ({expected_ordinal}, {r}), got ({reply_ord}, {reply_op})"
                ));
            }
            let resolved_id = applied_op.identity();
            if resolved_id == pre_kill.op_identity
                || resolved_id.term <= pre_kill.op_identity.term
                || resolved_id.term != pre_retry_term
            {
                return Err(format!(
                    "fresh Applied op {r} must resolve to a new current-term ({pre_retry_term}) higher-term identity, got {resolved_id:?} vs pre-kill {:?}",
                    pre_kill.op_identity
                ));
            }
            if post_retry_leader_dump.status.apply_count != pre_retry_apply_count + 1 {
                return Err(format!(
                    "fresh Applied retry expected apply_count {}, got {}",
                    pre_retry_apply_count + 1,
                    post_retry_leader_dump.status.apply_count
                ));
            }
            Ok((resolved_id, reply.clone(), "absent_fresh_applied"))
        }
    }
}

/// Direct accounting and leader/term stability tracker for the pre-trial
/// no-fault baseline. Rejects any redirect (including during registration or
/// pre-proposal lookup), any leader or term change, any stale leader
/// (`leads == false`), any retry (`attempts != 1`), any dedup `Retained`
/// reply, and any transport fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NoFaultBaselineTracker {
    expected_leader: NodeId,
    expected_term: u64,
    register_attempts: usize,
    propose_attempts: usize,
    applied_answers: u64,
    retry_count: u64,
    dedup_retained_count: u64,
}

impl NoFaultBaselineTracker {
    pub(super) fn new(
        leader: NodeId,
        term: u64,
        initial_status: &NodeStatus,
    ) -> Result<Self, String> {
        if leader >= SERVERS {
            return Err(format!("no-fault baseline invalid leader node_id {leader}"));
        }
        if term == 0 {
            return Err("no-fault baseline invalid zero term".to_owned());
        }
        Self::check_leader_status(leader, term, initial_status, "initial election")?;
        Ok(Self {
            expected_leader: leader,
            expected_term: term,
            register_attempts: 0,
            propose_attempts: 0,
            applied_answers: 0,
            retry_count: 0,
            dedup_retained_count: 0,
        })
    }

    fn check_leader_status(
        expected_leader: NodeId,
        expected_term: u64,
        status: &NodeStatus,
        stage: &str,
    ) -> Result<(), String> {
        if !status.is_up || status.halted || status.early_sends != 0 {
            return Err(format!(
                "no-fault baseline ({stage}): node {} unhealthy (up={} halted={} early_sends={})",
                status.node_id, status.is_up, status.halted, status.early_sends
            ));
        }
        if status.node_id != expected_leader {
            return Err(format!(
                "no-fault baseline ({stage}): changed leader: expected node {expected_leader}, got node {}",
                status.node_id
            ));
        }
        if !status.leads {
            return Err(format!(
                "no-fault baseline ({stage}): stale leader node {expected_leader} (leads=false, term={})",
                status.term
            ));
        }
        if status.term != expected_term {
            return Err(format!(
                "no-fault baseline ({stage}): changed term on node {expected_leader}: expected term {expected_term}, got term {}",
                status.term
            ));
        }
        Ok(())
    }

    pub(super) fn record_registration(
        &mut self,
        attempts: usize,
        redirects_observed: u64,
        post_status: &NodeStatus,
    ) -> Result<(), String> {
        if attempts == 0 {
            return Err("no-fault baseline registration recorded zero attempts".to_owned());
        }
        let extra = u64::try_from(attempts - 1)
            .map_err(|_| "no-fault baseline registration attempts overflow".to_owned())?;
        self.register_attempts = self
            .register_attempts
            .checked_add(attempts)
            .ok_or_else(|| "no-fault baseline register_attempts overflow".to_owned())?;
        self.retry_count = self
            .retry_count
            .checked_add(extra)
            .ok_or_else(|| "no-fault baseline retry_count overflow".to_owned())?;

        if redirects_observed != 0 {
            return Err(format!(
                "no-fault baseline redirected registration: redirects_observed={redirects_observed}"
            ));
        }
        if attempts != 1 {
            return Err(format!(
                "no-fault baseline registration unexpected retry: attempts={attempts} retry_count={}",
                self.retry_count
            ));
        }
        Self::check_leader_status(
            self.expected_leader,
            self.expected_term,
            post_status,
            "registration",
        )
    }

    pub(super) fn record_propose_outcome(
        &mut self,
        seq: u64,
        ans_leader: NodeId,
        answer: &WireAnswer,
        attempts: usize,
        redirects_observed: u64,
        post_dump: &NodeDump,
    ) -> Result<Vec<u8>, String> {
        if attempts == 0 {
            return Err(format!("no-fault baseline op {seq} recorded zero attempts"));
        }
        let extra = u64::try_from(attempts - 1)
            .map_err(|_| format!("no-fault baseline op {seq} attempts overflow"))?;
        self.propose_attempts = self
            .propose_attempts
            .checked_add(attempts)
            .ok_or_else(|| "no-fault baseline propose_attempts overflow".to_owned())?;
        self.retry_count = self
            .retry_count
            .checked_add(extra)
            .ok_or_else(|| "no-fault baseline retry_count overflow".to_owned())?;

        if redirects_observed != 0 {
            return Err(format!(
                "no-fault baseline op {seq} observed redirect(s): redirects_observed={redirects_observed}"
            ));
        }
        if attempts != 1 {
            return Err(format!(
                "no-fault baseline op {seq} unexpected retry: attempts={attempts} retry_count={}",
                self.retry_count
            ));
        }
        if ans_leader != self.expected_leader {
            return Err(format!(
                "no-fault baseline op {seq} changed leader: expected node {}, got node {ans_leader}",
                self.expected_leader
            ));
        }
        Self::check_leader_status(
            self.expected_leader,
            self.expected_term,
            &post_dump.status,
            &format!("op {seq}"),
        )?;

        match answer {
            WireAnswer::Applied(reply) => {
                self.applied_answers = self
                    .applied_answers
                    .checked_add(1)
                    .ok_or_else(|| "no-fault baseline applied_answers overflow".to_owned())?;
                Ok(reply.clone())
            }
            WireAnswer::Retained(_) => {
                self.dedup_retained_count = self
                    .dedup_retained_count
                    .checked_add(1)
                    .ok_or_else(|| "no-fault baseline dedup_retained_count overflow".to_owned())?;
                Err(format!(
                    "no-fault baseline op {seq} returned unexpected dedup Retained (dedup_retained_count={})",
                    self.dedup_retained_count
                ))
            }
            other => Err(format!(
                "no-fault baseline op {seq} expected Applied, got {other:?}"
            )),
        }
    }

    pub(super) fn finalize(
        &self,
        expected_ops: u64,
        dumps: &[NodeDump],
        redirects_observed: u64,
        reorders: u64,
        fault_drops: u64,
    ) -> Result<(u64, u64), String> {
        validate_dump_node_ids(dumps, SERVERS as usize)?;
        if redirects_observed != 0 {
            return Err(format!(
                "no-fault baseline observed redirects: redirects_observed={redirects_observed}"
            ));
        }
        if reorders != 0 || fault_drops != 0 {
            return Err(format!(
                "no-fault baseline observed transport faults: reorders={reorders} fault_drops={fault_drops}"
            ));
        }
        let expected_ops_usize = usize::try_from(expected_ops)
            .map_err(|_| format!("expected_ops {expected_ops} overflows usize"))?;
        if self.register_attempts != 1 {
            return Err(format!(
                "no-fault baseline register_attempts mismatch: got {}, expected 1",
                self.register_attempts
            ));
        }
        if self.propose_attempts != expected_ops_usize {
            return Err(format!(
                "no-fault baseline propose_attempts mismatch: got {}, expected {expected_ops_usize}",
                self.propose_attempts
            ));
        }
        if self.applied_answers != expected_ops {
            return Err(format!(
                "no-fault baseline applied_answers mismatch: got {}, expected {expected_ops}",
                self.applied_answers
            ));
        }
        if self.retry_count != 0 {
            return Err(format!(
                "no-fault baseline observed retries: retry_count={}",
                self.retry_count
            ));
        }
        if self.dedup_retained_count != 0 {
            return Err(format!(
                "no-fault baseline observed dedup retained replies: dedup_retained_count={}",
                self.dedup_retained_count
            ));
        }

        let leader_dump = dumps
            .iter()
            .find(|d| d.status.node_id == self.expected_leader)
            .ok_or_else(|| {
                format!(
                    "no-fault baseline final history missing leader node {}",
                    self.expected_leader
                )
            })?;
        Self::check_leader_status(
            self.expected_leader,
            self.expected_term,
            &leader_dump.status,
            "final matched history",
        )?;

        for dump in dumps {
            if dump.status.term != self.expected_term {
                return Err(format!(
                    "no-fault baseline final history changed term on node {}: expected term {}, got term {}",
                    dump.status.node_id, self.expected_term, dump.status.term
                ));
            }
            if dump.status.node_id != self.expected_leader && dump.status.leads {
                return Err(format!(
                    "no-fault baseline final history changed leader: node {} also leads term {}",
                    dump.status.node_id, dump.status.term
                ));
            }
            for op in &dump.history {
                if op.term != self.expected_term {
                    return Err(format!(
                        "no-fault baseline final history op {} on node {} applied in changed term {} (expected {})",
                        op.op_id, dump.status.node_id, op.term, self.expected_term
                    ));
                }
            }
        }

        Ok((self.retry_count, self.dedup_retained_count))
    }
}

/// Explicit failure classification for the scoped same-leader/same-term
/// explicit second retry: distinguishes legitimate inability to prove the
/// local no-overapplication property (instability) from invalid answers or
/// state corruption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SecondRetryError {
    /// Leadership or term changed before, during, or after the second retry,
    /// or the cluster returned `WireAnswer::Unknown` or required multiple
    /// attempts. This is instability rather than corruption; it fails closed
    /// with a failure marker and no hidden retry.
    Inconclusive(String),
    /// The leader returned an invalid answer (e.g. `Applied` instead of
    /// `Retained`, mutated reply bytes), reapplied the command, lost or
    /// mutated the retained op identity, or reported an unhealthy node.
    InvalidAnswer(String),
}

impl std::fmt::Display for SecondRetryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inconclusive(msg) => write!(f, "inconclusive: {msg}"),
            Self::InvalidAnswer(msg) => write!(f, "invalid answer: {msg}"),
        }
    }
}

/// Verifies the explicit second retry on the SAME leader and term is a single
/// attempt returning `Retained` at the exact resolved identity with identical
/// reply bytes and zero reapplication.
///
/// Explicitly separates instability (`SecondRetryError::Inconclusive`) from
/// invalid answers or state corruption (`SecondRetryError::InvalidAnswer`).
#[allow(
    clippy::too_many_arguments,
    reason = "explicit diagnostic inputs prevent cross-leader or term conflation"
)]
pub(super) fn verify_second_retry(
    resolved_identity: OpIdentity,
    first_retry_reply: &[u8],
    pre_second_leader: NodeId,
    pre_second_term: u64,
    pre_second_apply_count: u64,
    attempts: usize,
    answer: &WireAnswer,
    post_second_leader_dump: &NodeDump,
) -> Result<(), SecondRetryError> {
    if pre_second_leader >= SERVERS || post_second_leader_dump.status.node_id >= SERVERS {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry invalid node_id: pre_second_leader={pre_second_leader}, post_second_node={}",
            post_second_leader_dump.status.node_id
        )));
    }
    if pre_second_term == 0 {
        return Err(SecondRetryError::InvalidAnswer(
            "second retry invalid zero pre_second_term".to_owned(),
        ));
    }
    if !post_second_leader_dump.status.is_up
        || post_second_leader_dump.status.halted
        || post_second_leader_dump.status.early_sends != 0
    {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry leader {} unhealthy",
            post_second_leader_dump.status.node_id
        )));
    }
    if attempts != 1 {
        return Err(SecondRetryError::Inconclusive(format!(
            "second retry of op {} required {attempts} attempts (expected single attempt without redirect/retry)",
            resolved_identity.op_id
        )));
    }
    if post_second_leader_dump.status.node_id != pre_second_leader {
        return Err(SecondRetryError::Inconclusive(format!(
            "second retry cross-leader change: pre-second leader was {pre_second_leader}, post-second dump is node {} (cannot prove same-leader/same-term local property)",
            post_second_leader_dump.status.node_id
        )));
    }
    if !post_second_leader_dump.status.leads
        || post_second_leader_dump.status.term != pre_second_term
    {
        return Err(SecondRetryError::Inconclusive(format!(
            "second retry leader/term changed on node {pre_second_leader}: expected leads=true term={pre_second_term}, got leads={} term={} (cannot prove same-leader/same-term local property)",
            post_second_leader_dump.status.leads, post_second_leader_dump.status.term
        )));
    }
    if matches!(answer, WireAnswer::Unknown) {
        return Err(SecondRetryError::Inconclusive(format!(
            "second retry of op {} returned WireAnswer::Unknown",
            resolved_identity.op_id
        )));
    }
    let WireAnswer::Retained(reply2) = answer else {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry of op {} expected Retained, got {answer:?}",
            resolved_identity.op_id
        )));
    };
    if reply2 != first_retry_reply {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry reply mutated for op {}",
            resolved_identity.op_id
        )));
    }
    if post_second_leader_dump.status.apply_count != pre_second_apply_count {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry overapplied: apply_count moved from {pre_second_apply_count} to {}",
            post_second_leader_dump.status.apply_count
        )));
    }
    let matches: Vec<&AppliedOp> = post_second_leader_dump
        .history
        .iter()
        .filter(|op| op.op_id == resolved_identity.op_id)
        .collect();
    if matches.len() != 1
        || matches[0].identity() != resolved_identity
        || matches[0].client != u64::from(CLIENT)
    {
        return Err(SecondRetryError::InvalidAnswer(format!(
            "second retry identity/client check failed for op {}: found {matches:?}, expected client={} id={resolved_identity:?}",
            resolved_identity.op_id,
            u64::from(CLIENT)
        )));
    }
    check_op_in_records(post_second_leader_dump, matches[0], "second retry leader")
        .map_err(SecondRetryError::InvalidAnswer)?;
    Ok(())
}

/// Independent oracle adjudication: checks all three node dumps against the
/// coordinator ledger and cross-node state/log identity.
pub(super) fn adjudicate_ledger(
    ledger: &CoordinatorLedger,
    dumps: &[NodeDump],
) -> Result<(), String> {
    validate_dump_node_ids(dumps, SERVERS as usize)?;
    for state in ledger.ops.values() {
        if let OpState::Ambiguous { op_id, .. } = state {
            return Err(format!("unresolved ambiguous op {op_id} at adjudication"));
        }
    }

    let expected_acked = ledger.sorted_acked();
    let unsent_ids = ledger.unsent_ids();

    let reference = &dumps[0];
    for dump in dumps {
        if !dump.status.is_up || dump.status.halted || dump.status.early_sends != 0 {
            return Err(format!(
                "node {} unhealthy: up={} halted={} early_sends={}",
                dump.status.node_id, dump.status.is_up, dump.status.halted, dump.status.early_sends
            ));
        }
        if dump.status.applied != reference.status.applied {
            return Err(format!(
                "applied index mismatch: node {}={:?}, node {}={:?}",
                reference.status.node_id,
                reference.status.applied,
                dump.status.node_id,
                dump.status.applied
            ));
        }
        if dump.status.apply_count != reference.status.apply_count {
            return Err(format!(
                "apply_count mismatch: node {}={}, node {}={}",
                reference.status.node_id,
                reference.status.apply_count,
                dump.status.node_id,
                dump.status.apply_count
            ));
        }
        if dump.history != reference.history {
            return Err(format!(
                "history mismatch between node {} and node {}",
                reference.status.node_id, dump.status.node_id
            ));
        }
        if dump.identities != reference.identities {
            return Err(format!(
                "applied entry identities mismatch between node {} and node {}",
                reference.status.node_id, dump.status.node_id
            ));
        }
        if dump.kinds != reference.kinds {
            return Err(format!(
                "applied entry kinds mismatch between node {} and node {}",
                reference.status.node_id, dump.status.node_id
            ));
        }
        if dump.sessions_encoded != reference.sessions_encoded {
            return Err(format!(
                "dedup session table mismatch between node {} and node {}",
                reference.status.node_id, dump.status.node_id
            ));
        }
    }

    let mut seen_identity_indexes = BTreeSet::new();
    for &(e_idx, _, _) in &reference.identities {
        if !seen_identity_indexes.insert(e_idx) {
            return Err(format!(
                "duplicate index {e_idx} in node applied identities"
            ));
        }
    }

    let expected_len = expected_acked.len();
    if reference.history.len() != expected_len
        || reference.status.apply_count != u64::try_from(expected_len).unwrap()
    {
        return Err(format!(
            "counter/history length mismatch: expected {expected_len}, got history={} apply_count={}",
            reference.history.len(),
            reference.status.apply_count
        ));
    }

    let mut seen_op_ids = BTreeSet::new();
    let mut seen_positions = BTreeSet::new();
    for (idx, op) in reference.history.iter().enumerate() {
        if unsent_ids.contains(&op.op_id) {
            return Err(format!("unsent op {} appeared in history", op.op_id));
        }
        if !seen_op_ids.insert(op.op_id) {
            return Err(format!("duplicate op {} in history", op.op_id));
        }
        if !seen_positions.insert((op.term, op.index)) {
            return Err(format!(
                "duplicate log position ({}, {}) in history",
                op.term, op.index
            ));
        }
        if op.client != u64::from(CLIENT) {
            return Err(format!(
                "history entry {idx} has invalid client {} (expected {})",
                op.client,
                u64::from(CLIENT)
            ));
        }
        let (exp_ordinal, exp_op_id, exp_tag, exp_identity) = expected_acked[idx];
        if op.ordinal != exp_ordinal
            || op.op_id != exp_op_id
            || op.tag != exp_tag
            || op.identity() != exp_identity
        {
            return Err(format!(
                "history entry {idx} mismatch: expected (ord={exp_ordinal}, id={exp_identity:?}, tag={exp_tag}), got {op:?}"
            ));
        }
        check_op_in_records(reference, op, "adjudication")?;
    }

    Ok(())
}

pub(super) fn find_applied_op_identity(dump: &NodeDump, op_id: u64) -> OpIdentity {
    let matches: Vec<&AppliedOp> = dump.history.iter().filter(|op| op.op_id == op_id).collect();
    assert_eq!(
        matches.len(),
        1,
        "expected op {op_id} exactly once on node {}, found {}",
        dump.status.node_id,
        matches.len()
    );
    matches[0].identity()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::physical_process_probe::protocol::NodeStatus;

    fn make_reply(ordinal: u64, op_id: u64) -> Vec<u8> {
        let mut b = [0u8; REPLY_BYTES];
        b[0..8].copy_from_slice(&ordinal.to_le_bytes());
        b[8..16].copy_from_slice(&op_id.to_le_bytes());
        b.to_vec()
    }

    fn make_dump(id: NodeId, term: u64, leads: bool, history: Vec<AppliedOp>) -> NodeDump {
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
    }

    fn pids_from_dumps(dumps: &[NodeDump]) -> [Option<u32>; SERVERS as usize] {
        let mut table = [None; SERVERS as usize];
        for d in dumps {
            if (d.status.node_id as usize) < SERVERS as usize {
                table[d.status.node_id as usize] = Some(d.status.pid);
            }
        }
        table
    }

    fn base_ops_and_ledger() -> (AppliedOp, AppliedOp, CoordinatorLedger) {
        let op1 = AppliedOp {
            ordinal: 1,
            client: u64::from(CLIENT),
            op_id: 1,
            tag: 11,
            term: 2,
            index: 4,
        };
        let op2 = AppliedOp {
            ordinal: 2,
            client: u64::from(CLIENT),
            op_id: 2,
            tag: 22,
            term: 2,
            index: 5,
        };
        let mut ledger = CoordinatorLedger::default();
        ledger
            .record_fresh_acked(1, 11, 1, op1.identity(), make_reply(1, 1))
            .unwrap();
        ledger
            .record_fresh_acked(2, 22, 2, op2.identity(), make_reply(2, 2))
            .unwrap();
        (op1, op2, ledger)
    }

    #[test]
    fn pre_kill_capture_rejects_stepped_down_leader_and_term_mismatches() {
        let (op1, op2, _) = base_ops_and_ledger();
        let held_op3 = AppliedOp {
            ordinal: 3,
            client: u64::from(CLIENT),
            op_id: 3,
            tag: 33,
            term: 2,
            index: 7,
        };
        let valid_capture = PreKillCapture {
            failpoint: LeaderKillFailpoint::PostReplicationReplyHeld,
            leader: 0,
            leader_term: 2,
            op_identity: held_op3.identity(),
            expected_tag: 33,
            held_reply: Some(make_reply(3, 3)),
            reply_enqueued_to_client: false,
            routed_frames_for_k: None,
            unrouted_peer_append_frames: 0,
            dumps: vec![
                make_dump(0, 2, true, vec![op1, op2, held_op3]),
                make_dump(1, 2, false, vec![op1, op2, held_op3]),
                make_dump(2, 2, false, vec![op1, op2]),
            ],
        };
        assert_eq!(
            verify_pre_kill_capture(&valid_capture, 2),
            Ok(()),
            "valid_capture fixture should pass verify_pre_kill_capture"
        );

        // Stepped-down leader rejected.
        let mut stepped_down = valid_capture.clone();
        stepped_down.dumps[0].status.leads = false;
        let err = verify_pre_kill_capture(&stepped_down, 2).unwrap_err();
        assert!(err.contains("stepped down"), "unexpected err: {err}");

        // Leader status term mismatch rejected.
        let mut status_term_mismatch = valid_capture.clone();
        status_term_mismatch.dumps[0].status.term = 3;
        let err = verify_pre_kill_capture(&status_term_mismatch, 2).unwrap_err();
        assert!(err.contains("term mismatch"), "unexpected err: {err}");

        // Operation term mismatch rejected.
        let mut op_term_mismatch = valid_capture.clone();
        op_term_mismatch.op_identity.term = 1;
        let err = verify_pre_kill_capture(&op_term_mismatch, 2).unwrap_err();
        assert!(
            err.contains("operation term mismatch"),
            "unexpected err: {err}"
        );

        // Repeated node_id rejected.
        let mut repeated_id = valid_capture.clone();
        repeated_id.dumps[2].status.node_id = 1;
        let err = verify_pre_kill_capture(&repeated_id, 2).unwrap_err();
        assert!(err.contains("repeated node_id"), "unexpected err: {err}");

        // Invalid node_id rejected.
        let mut invalid_id = valid_capture;
        invalid_id.dumps[2].status.node_id = SERVERS;
        let err = verify_pre_kill_capture(&invalid_id, 2).unwrap_err();
        assert!(err.contains("invalid node_id"), "unexpected err: {err}");
    }

    #[test]
    fn a_capture_whose_reply_or_frames_escaped_the_failpoint_is_rejected() {
        let (op1, op2, _) = base_ops_and_ledger();
        let leaderless = make_dump(1, 2, false, vec![op1, op2]);
        let k = leaderless.status.received.unwrap() + 1;
        let mut leader = make_dump(0, 2, true, vec![op1, op2]);
        leader.status.received = Some(k);
        let capture = PreKillCapture {
            failpoint: LeaderKillFailpoint::PreReplicationKill,
            leader: 0,
            leader_term: 2,
            op_identity: OpIdentity {
                term: 2,
                index: k,
                op_id: 3,
            },
            expected_tag: 33,
            held_reply: None,
            reply_enqueued_to_client: false,
            routed_frames_for_k: Some(0),
            unrouted_peer_append_frames: 2,
            dumps: vec![leader, leaderless, make_dump(2, 2, false, vec![op1, op2])],
        };
        assert_eq!(verify_pre_kill_capture(&capture, 2), Ok(()));

        let mut replied = capture.clone();
        replied.reply_enqueued_to_client = true;
        let err = verify_pre_kill_capture(&replied, 2).unwrap_err();
        assert!(err.contains("enqueued to client"), "unexpected err: {err}");

        let mut routed = capture;
        routed.routed_frames_for_k = Some(1);
        let err = verify_pre_kill_capture(&routed, 2).unwrap_err();
        assert!(err.contains("0 routed frames"), "unexpected err: {err}");
    }

    #[test]
    fn adjudicate_ledger_rejects_empty_identities_for_nonempty_history_and_bad_node_ids() {
        let (op1, op2, ledger) = base_ops_and_ledger();
        let valid_dumps = vec![
            make_dump(0, 2, true, vec![op1, op2]),
            make_dump(1, 2, false, vec![op1, op2]),
            make_dump(2, 2, false, vec![op1, op2]),
        ];
        assert_eq!(
            adjudicate_ledger(&ledger, &valid_dumps),
            Ok(()),
            "valid_dumps fixture should pass adjudicate_ledger"
        );

        // Empty identities on a nonempty history must fail (no conditional bypass).
        let mut empty_ids = valid_dumps.clone();
        for d in &mut empty_ids {
            d.identities.clear();
        }
        let err = adjudicate_ledger(&ledger, &empty_ids).unwrap_err();
        assert!(
            err.contains("missing from node") && err.contains("applied identities"),
            "unexpected err: {err}"
        );

        // Missing write rejected.
        let missing_write = vec![
            make_dump(0, 2, true, vec![op1]),
            make_dump(1, 2, false, vec![op1]),
            make_dump(2, 2, false, vec![op1]),
        ];
        let err = adjudicate_ledger(&ledger, &missing_write).unwrap_err();
        assert!(
            err.contains("counter/history length mismatch"),
            "unexpected err: {err}"
        );

        // Repeated node_id rejected.
        let mut repeated = valid_dumps.clone();
        repeated[2].status.node_id = 0;
        let err = adjudicate_ledger(&ledger, &repeated).unwrap_err();
        assert!(err.contains("repeated node_id"), "unexpected err: {err}");

        // Invalid node_id rejected.
        let mut invalid = valid_dumps;
        invalid[2].status.node_id = 99;
        let err = adjudicate_ledger(&ledger, &invalid).unwrap_err();
        assert!(err.contains("invalid node_id"), "unexpected err: {err}");
    }

    #[test]
    fn invalid_client_is_rejected_across_capture_snapshot_retries_and_adjudication() {
        let (op1, op2, ledger) = base_ops_and_ledger();
        let bad_client = u64::from(CLIENT) + 1;
        let held_op3 = AppliedOp {
            ordinal: 3,
            client: bad_client,
            op_id: 3,
            tag: 33,
            term: 2,
            index: 7,
        };
        let held_reply3 = make_reply(3, 3);

        // Pre-kill capture rejects wrong client on leader.
        let capture_bad_client = PreKillCapture {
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
                make_dump(0, 2, true, vec![op1, op2, held_op3]),
                make_dump(1, 2, false, vec![op1, op2, held_op3]),
                make_dump(2, 2, false, vec![op1, op2]),
            ],
        };
        let err = verify_pre_kill_capture(&capture_bad_client, 2).unwrap_err();
        assert!(err.contains("client"), "unexpected err: {err}");

        // Frozen snapshot rejects wrong client.
        let snap_dumps = vec![
            make_dump(1, 3, true, vec![op1, op2, held_op3]),
            make_dump(2, 3, false, vec![op1, op2, held_op3]),
        ];
        let noop_idx = snap_dumps[0].status.applied.unwrap();
        let snap_pids = pids_from_dumps(&snap_dumps);
        let snap = FrozenPreRetrySnapshot {
            leader: 1,
            leader_term: 3,
            barrier_noop_index: noop_idx,
            expected_pids: snap_pids,
            snapshot_hash: hash_frozen_snapshot(1, 3, noop_idx, &snap_dumps),
            canonical_snapshot_hash: 0,
            dumps: snap_dumps.clone(),
        };
        let err = classify_frozen_snapshot(&snap, &capture_bad_client, &ledger, false).unwrap_err();
        assert!(err.contains("invalid client"), "unexpected err: {err}");

        // First retry rejects wrong client.
        let err = verify_first_retry(
            SnapshotClass::PreservedApplied,
            &capture_bad_client,
            1,
            3,
            3,
            &WireAnswer::Retained(held_reply3.clone()),
            &snap_dumps[0],
            3,
        )
        .unwrap_err();
        assert!(err.contains("client"), "unexpected err: {err}");

        // Second retry rejects wrong client as InvalidAnswer.
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &snap_dumps[0],
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("client")),
            "unexpected err: {err}"
        );

        // Adjudication rejects wrong client.
        let mut bad_op2 = op2;
        bad_op2.client = bad_client;
        let bad_dumps = vec![
            make_dump(0, 2, true, vec![op1, bad_op2]),
            make_dump(1, 2, false, vec![op1, bad_op2]),
            make_dump(2, 2, false, vec![op1, bad_op2]),
        ];
        let err = adjudicate_ledger(&ledger, &bad_dumps).unwrap_err();
        assert!(err.contains("invalid client"), "unexpected err: {err}");
    }

    #[test]
    fn cross_leader_and_term_mismatch_rejected_in_retry_predicates() {
        let (op1, op2, _) = base_ops_and_ledger();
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
                make_dump(0, 2, true, vec![op1, op2, held_op3]),
                make_dump(1, 2, false, vec![op1, op2, held_op3]),
                make_dump(2, 2, false, vec![op1, op2]),
            ],
        };
        let node2_dump = make_dump(2, 3, true, vec![op1, op2, held_op3]);

        // Pre-retry leader was 1, post-retry dump is node 2 -> must reject.
        let err = verify_first_retry(
            SnapshotClass::PreservedApplied,
            &pre_kill_a,
            1,
            3,
            3,
            &WireAnswer::Retained(held_reply3.clone()),
            &node2_dump,
            3,
        )
        .unwrap_err();
        assert!(
            err.contains("cross-leader mismatch"),
            "unexpected err: {err}"
        );

        // Term changed on same leader -> must reject.
        let node1_term4 = make_dump(1, 4, true, vec![op1, op2, held_op3]);
        let err = verify_first_retry(
            SnapshotClass::PreservedApplied,
            &pre_kill_a,
            1,
            3,
            3,
            &WireAnswer::Retained(held_reply3.clone()),
            &node1_term4,
            3,
        )
        .unwrap_err();
        assert!(err.contains("leader/term changed"), "unexpected err: {err}");

        // Second retry cross-leader change -> classified Inconclusive (instability, not corruption).
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &node2_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("cross-leader change")),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn second_retry_distinguishes_instability_inconclusive_from_invalid_answers() {
        let (op1, op2, _) = base_ops_and_ledger();
        let held_op3 = AppliedOp {
            ordinal: 3,
            client: u64::from(CLIENT),
            op_id: 3,
            tag: 33,
            term: 2,
            index: 7,
        };
        let held_reply3 = make_reply(3, 3);
        let valid_dump = make_dump(1, 3, true, vec![op1, op2, held_op3]);

        // Happy path: same leader (1), same term (3), leads=true, single attempt,
        // Retained with exact bytes and zero reapplication.
        assert_eq!(
            verify_second_retry(
                held_op3.identity(),
                &held_reply3,
                1,
                3,
                3,
                1,
                &WireAnswer::Retained(held_reply3.clone()),
                &valid_dump,
            ),
            Ok(())
        );

        // --- Inconclusive (legitimate inability to prove local property) ---
        // 1. Leader stepped down (leads == false).
        let mut stepped_down = valid_dump.clone();
        stepped_down.status.leads = false;
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &stepped_down,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("leader/term changed")),
            "expected Inconclusive for stepped-down leader, got {err}"
        );

        // 2. Term changed on the same node.
        let mut term_changed = valid_dump.clone();
        term_changed.status.term = 4;
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &term_changed,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("leader/term changed")),
            "expected Inconclusive for changed term, got {err}"
        );

        // 3. Different leader node (redirected).
        let other_leader = make_dump(2, 3, true, vec![op1, op2, held_op3]);
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &other_leader,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("cross-leader change")),
            "expected Inconclusive for changed leader, got {err}"
        );

        // 4. Hidden retry (attempts != 1).
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            2,
            &WireAnswer::Retained(held_reply3.clone()),
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("required 2 attempts")),
            "expected Inconclusive for multiple attempts, got {err}"
        );

        // 5. WireAnswer::Unknown.
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Unknown,
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::Inconclusive(ref msg) if msg.contains("WireAnswer::Unknown")),
            "expected Inconclusive for Unknown answer, got {err}"
        );

        // --- InvalidAnswer (protocol violation / state corruption) ---
        // 1. Applied instead of Retained.
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Applied(held_reply3.clone()),
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("expected Retained")),
            "expected InvalidAnswer for Applied on second retry, got {err}"
        );

        // 2. Mutated reply bytes.
        let mut mutated_reply = held_reply3.clone();
        mutated_reply[0] ^= 0x5A;
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(mutated_reply),
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("reply mutated")),
            "expected InvalidAnswer for mutated reply, got {err}"
        );

        // 3. Overapplication / reapplication (apply_count moved).
        let err = verify_second_retry(
            held_op3.identity(),
            &held_reply3,
            1,
            3,
            2,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("overapplied")),
            "expected InvalidAnswer for overapply, got {err}"
        );

        // 4. Shifted / wrong retained identity.
        let wrong_id = OpIdentity {
            term: 3,
            index: 8,
            op_id: 3,
        };
        let err = verify_second_retry(
            wrong_id,
            &held_reply3,
            1,
            3,
            3,
            1,
            &WireAnswer::Retained(held_reply3.clone()),
            &valid_dump,
        )
        .unwrap_err();
        assert!(
            matches!(err, SecondRetryError::InvalidAnswer(ref msg) if msg.contains("identity/client")),
            "expected InvalidAnswer for wrong retained identity, got {err}"
        );
    }

    #[test]
    fn no_fault_baseline_tracker_rejects_redirects_leader_term_stale_retry_and_retained() {
        let op1 = AppliedOp {
            ordinal: 1,
            client: u64::from(CLIENT),
            op_id: 1,
            tag: 11,
            term: 2,
            index: 4,
        };
        let op2 = AppliedOp {
            ordinal: 2,
            client: u64::from(CLIENT),
            op_id: 2,
            tag: 22,
            term: 2,
            index: 5,
        };
        let leader_dump_0 = make_dump(0, 2, true, vec![]);
        let leader_dump_1 = make_dump(0, 2, true, vec![op1]);
        let leader_dump_2 = make_dump(0, 2, true, vec![op1, op2]);
        let final_dumps = vec![
            leader_dump_2.clone(),
            make_dump(1, 2, false, vec![op1, op2]),
            make_dump(2, 2, false, vec![op1, op2]),
        ];

        // Happy path: direct accounting produces (retry_count=0, dedup_retained_count=0).
        let mut tracker = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        tracker
            .record_registration(1, 0, &leader_dump_0.status)
            .unwrap();
        let r1 = tracker
            .record_propose_outcome(
                1,
                0,
                &WireAnswer::Applied(make_reply(1, 1)),
                1,
                0,
                &leader_dump_1,
            )
            .unwrap();
        assert_eq!(r1, make_reply(1, 1));
        let r2 = tracker
            .record_propose_outcome(
                2,
                0,
                &WireAnswer::Applied(make_reply(2, 2)),
                1,
                0,
                &leader_dump_2,
            )
            .unwrap();
        assert_eq!(r2, make_reply(2, 2));
        assert_eq!(tracker.finalize(2, &final_dumps, 0, 0, 0), Ok((0, 0)));

        // 1. Redirected registration rejected.
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        let err = t
            .record_registration(1, 1, &leader_dump_0.status)
            .unwrap_err();
        assert!(
            err.contains("redirected registration"),
            "unexpected err: {err}"
        );
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        let err = t
            .record_registration(2, 0, &leader_dump_0.status)
            .unwrap_err();
        assert!(err.contains("unexpected retry"), "unexpected err: {err}");

        // 2. Stale leader (leads=false) rejected at init, registration, op, and final history.
        let mut stale_status = leader_dump_0.status.clone();
        stale_status.leads = false;
        let err = NoFaultBaselineTracker::new(0, 2, &stale_status).unwrap_err();
        assert!(err.contains("stale leader"), "unexpected err: {err}");

        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        let err = t.record_registration(1, 0, &stale_status).unwrap_err();
        assert!(err.contains("stale leader"), "unexpected err: {err}");

        let mut stale_op_dump = leader_dump_1.clone();
        stale_op_dump.status.leads = false;
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        t.record_registration(1, 0, &leader_dump_0.status).unwrap();
        let err = t
            .record_propose_outcome(
                1,
                0,
                &WireAnswer::Applied(make_reply(1, 1)),
                1,
                0,
                &stale_op_dump,
            )
            .unwrap_err();
        assert!(err.contains("stale leader"), "unexpected err: {err}");

        let mut stale_final = final_dumps.clone();
        stale_final[0].status.leads = false;
        let err = tracker.finalize(2, &stale_final, 0, 0, 0).unwrap_err();
        assert!(err.contains("stale leader"), "unexpected err: {err}");

        // 3. Changed leader rejected on op and final history.
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        t.record_registration(1, 0, &leader_dump_0.status).unwrap();
        let err = t
            .record_propose_outcome(
                1,
                1,
                &WireAnswer::Applied(make_reply(1, 1)),
                1,
                0,
                &leader_dump_1,
            )
            .unwrap_err();
        assert!(err.contains("changed leader"), "unexpected err: {err}");

        let mut changed_final_leader = final_dumps.clone();
        changed_final_leader[1].status.leads = true;
        let err = tracker
            .finalize(2, &changed_final_leader, 0, 0, 0)
            .unwrap_err();
        assert!(err.contains("changed leader"), "unexpected err: {err}");

        // 4. Changed term rejected at registration, op, and final history.
        let mut term3_status = leader_dump_0.status.clone();
        term3_status.term = 3;
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        let err = t.record_registration(1, 0, &term3_status).unwrap_err();
        assert!(err.contains("changed term"), "unexpected err: {err}");

        let mut term3_dump = leader_dump_1.clone();
        term3_dump.status.term = 3;
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        t.record_registration(1, 0, &leader_dump_0.status).unwrap();
        let err = t
            .record_propose_outcome(
                1,
                0,
                &WireAnswer::Applied(make_reply(1, 1)),
                1,
                0,
                &term3_dump,
            )
            .unwrap_err();
        assert!(err.contains("changed term"), "unexpected err: {err}");

        let mut term3_final = final_dumps.clone();
        term3_final[2].status.term = 3;
        let err = tracker.finalize(2, &term3_final, 0, 0, 0).unwrap_err();
        assert!(err.contains("changed term"), "unexpected err: {err}");

        // 5. Unexpected retry and unexpected Retained rejected (and directly accounted).
        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        t.record_registration(1, 0, &leader_dump_0.status).unwrap();
        let err = t
            .record_propose_outcome(
                1,
                0,
                &WireAnswer::Applied(make_reply(1, 1)),
                2,
                0,
                &leader_dump_1,
            )
            .unwrap_err();
        assert!(
            err.contains("unexpected retry") && err.contains("retry_count=1"),
            "unexpected err: {err}"
        );

        let mut t = NoFaultBaselineTracker::new(0, 2, &leader_dump_0.status).unwrap();
        t.record_registration(1, 0, &leader_dump_0.status).unwrap();
        let err = t
            .record_propose_outcome(
                1,
                0,
                &WireAnswer::Retained(make_reply(1, 1)),
                1,
                0,
                &leader_dump_1,
            )
            .unwrap_err();
        assert!(
            err.contains("unexpected dedup Retained") && err.contains("dedup_retained_count=1"),
            "unexpected err: {err}"
        );

        // 6. Transport faults or redirects at finalization rejected.
        let err = tracker.finalize(2, &final_dumps, 1, 0, 0).unwrap_err();
        assert!(err.contains("observed redirects"), "unexpected err: {err}");
        let err = tracker.finalize(2, &final_dumps, 0, 1, 0).unwrap_err();
        assert!(err.contains("transport faults"), "unexpected err: {err}");
    }

    #[test]
    fn inconsistent_post_barrier_evidence_is_rejected_not_classified_preserved_unapplied() {
        let (op1, op2, ledger) = base_ops_and_ledger();
        let pre_kill_b = PreKillCapture {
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
            reply_enqueued_to_client: false,
            routed_frames_for_k: Some(0),
            unrouted_peer_append_frames: 2,
            dumps: vec![
                make_dump(0, 2, true, vec![op1, op2]),
                make_dump(1, 2, false, vec![op1, op2]),
                make_dump(2, 2, false, vec![op1, op2]),
            ],
        };

        // Construct inconsistent post-barrier snapshot where op 3 is absent
        // from history, barrier no-op is at 6 (applied=6 < k=7), yet both
        // live nodes report received=7. Previously this returned
        // PreservedUnapplied; now it must fail closed as inconsistent.
        let mut leader_dump = make_dump(1, 3, true, vec![op1, op2]);
        let mut follower_dump = make_dump(2, 3, false, vec![op1, op2]);
        let noop_idx = leader_dump.status.applied.unwrap();
        assert_eq!(noop_idx, 6);
        leader_dump.status.received = Some(7);
        follower_dump.status.received = Some(7);
        let dumps = vec![leader_dump.clone(), follower_dump];
        let snap_pids = pids_from_dumps(&dumps);
        let snap = FrozenPreRetrySnapshot {
            leader: 1,
            leader_term: 3,
            barrier_noop_index: noop_idx,
            expected_pids: snap_pids,
            snapshot_hash: hash_frozen_snapshot(1, 3, noop_idx, &dumps),
            canonical_snapshot_hash: hash_canonical_frozen_snapshot(
                1, 3, noop_idx, &dumps, snap_pids,
            )
            .unwrap(),
            dumps,
        };
        let err = classify_frozen_snapshot(&snap, &pre_kill_b, &ledger, true).unwrap_err();
        assert!(
            err.contains("inconsistent post-barrier evidence"),
            "unexpected err: {err}"
        );

        // Passing PreservedUnapplied directly to verify_first_retry must also fail.
        let err = verify_first_retry(
            SnapshotClass::PreservedUnapplied,
            &pre_kill_b,
            1,
            3,
            2,
            &WireAnswer::Retained(make_reply(3, 3)),
            &leader_dump,
            3,
        )
        .unwrap_err();
        assert!(err.contains("PreservedUnapplied"), "unexpected err: {err}");

        // Pre-replication write reappearing while original leader is offline
        // is rejected (allow_preserved_for_b=false), but allowed after full
        // restart (allow_preserved_for_b=true).
        let reappeared_op3 = AppliedOp {
            ordinal: 3,
            client: u64::from(CLIENT),
            op_id: 3,
            tag: 33,
            term: 2,
            index: 7,
        };
        let full_restart_dumps = vec![
            make_dump(0, 3, true, vec![op1, op2, reappeared_op3]),
            make_dump(1, 3, false, vec![op1, op2, reappeared_op3]),
            make_dump(2, 3, false, vec![op1, op2, reappeared_op3]),
        ];
        let full_noop = full_restart_dumps[0].status.applied.unwrap();
        let full_pids = pids_from_dumps(&full_restart_dumps);
        let full_snap = FrozenPreRetrySnapshot {
            leader: 0,
            leader_term: 3,
            barrier_noop_index: full_noop,
            expected_pids: full_pids,
            snapshot_hash: hash_frozen_snapshot(0, 3, full_noop, &full_restart_dumps),
            canonical_snapshot_hash: hash_canonical_frozen_snapshot(
                0,
                3,
                full_noop,
                &full_restart_dumps,
                full_pids,
            )
            .unwrap(),
            dumps: full_restart_dumps,
        };
        let err = classify_frozen_snapshot(&full_snap, &pre_kill_b, &ledger, false).unwrap_err();
        assert!(
            err.contains("unexpectedly present"),
            "unexpected err: {err}"
        );
        assert_eq!(
            classify_frozen_snapshot(&full_snap, &pre_kill_b, &ledger, true).unwrap(),
            SnapshotClass::PreservedApplied
        );
    }

    #[test]
    fn frozen_snapshot_hash_covers_client_kinds_and_sessions() {
        let (op1, op2, _) = base_ops_and_ledger();
        let base_dumps = vec![
            make_dump(1, 3, true, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let noop_idx = base_dumps[0].status.applied.unwrap();
        let base_hash = hash_frozen_snapshot(1, 3, noop_idx, &base_dumps);

        let mut client_changed = base_dumps.clone();
        client_changed[0].history[0].client ^= 1;
        assert_ne!(
            base_hash,
            hash_frozen_snapshot(1, 3, noop_idx, &client_changed),
            "hash must change when op.client changes"
        );

        let mut kinds_changed = base_dumps.clone();
        kinds_changed[0].kinds[0].1 = EntryKind::Guard;
        assert_ne!(
            base_hash,
            hash_frozen_snapshot(1, 3, noop_idx, &kinds_changed),
            "hash must change when kinds change"
        );

        let mut sessions_changed = base_dumps;
        sessions_changed[0].sessions_encoded.push(0xFF);
        assert_ne!(
            base_hash,
            hash_frozen_snapshot(1, 3, noop_idx, &sessions_changed),
            "hash must change when sessions_encoded changes"
        );
    }

    #[test]
    fn canonical_digests_are_stable_across_pid_allocations_and_order_but_separate_domains() {
        let (op1, op2, _) = base_ops_and_ledger();
        let frozen_a = vec![
            make_dump(1, 3, true, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let noop_idx = frozen_a[0].status.applied.unwrap();
        let pids_a = pids_from_dumps(&frozen_a);
        let raw_a = hash_frozen_snapshot(1, 3, noop_idx, &frozen_a);
        let canon_a = hash_canonical_frozen_snapshot(1, 3, noop_idx, &frozen_a, pids_a).unwrap();

        // Simulate a second run on another host with different OS PIDs,
        // different disk_manifest_hash, and reversed input slice order.
        let mut frozen_b = vec![frozen_a[1].clone(), frozen_a[0].clone()];
        frozen_b[0].status.pid = 77_002;
        frozen_b[1].status.pid = 77_001;
        frozen_b[0].disk_manifest_hash = 9999;
        frozen_b[1].disk_manifest_hash = 8888;
        let pids_b = [None, Some(77_001), Some(77_002)];
        let raw_b = hash_frozen_snapshot(1, 3, noop_idx, &frozen_b);
        let canon_b = hash_canonical_frozen_snapshot(1, 3, noop_idx, &frozen_b, pids_b).unwrap();

        assert_ne!(raw_a, raw_b, "raw PID-bearing hash must vary across PIDs");
        assert_eq!(
            canon_a, canon_b,
            "canonical frozen snapshot hash must be stable across legitimate PID allocation changes and slice order"
        );
        assert_ne!(
            canon_a, raw_a,
            "canonical digest must be domain-separated from raw PID-bearing digest"
        );

        // Final caught-up 3-node history: stable across PID changes and
        // domain-separated from frozen snapshot domain.
        let final_a = vec![
            make_dump(0, 3, true, vec![op1, op2]),
            make_dump(1, 3, false, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let final_pids_a = pids_from_dumps(&final_a);
        let final_canon_a = hash_canonical_final_history(&final_a, final_pids_a).unwrap();

        let mut final_b = vec![final_a[2].clone(), final_a[0].clone(), final_a[1].clone()];
        final_b[0].status.pid = 91_002;
        final_b[1].status.pid = 91_000;
        final_b[2].status.pid = 91_001;
        let final_pids_b = [Some(91_000), Some(91_001), Some(91_002)];
        let final_canon_b = hash_canonical_final_history(&final_b, final_pids_b).unwrap();
        assert_eq!(
            final_canon_a, final_canon_b,
            "canonical final history hash must be stable across legitimate PID allocation changes"
        );

        let frozen_3node = hash_canonical_frozen_snapshot(
            0,
            3,
            final_a[0].status.applied.unwrap(),
            &final_a,
            final_pids_a,
        )
        .unwrap();
        assert_ne!(
            final_canon_a, frozen_3node,
            "final history domain must be separated from frozen snapshot domain"
        );
    }

    #[test]
    fn spawn_table_process_identity_rejects_foreign_duplicate_misassigned_and_wrong_subset_pids() {
        let (op1, op2, _) = base_ops_and_ledger();
        let dumps = vec![
            make_dump(0, 3, true, vec![op1, op2]),
            make_dump(1, 3, false, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let expected_pids = [Some(1000), Some(1001), Some(1002)];
        assert_eq!(
            validate_capture_process_identity(&dumps, expected_pids, 3),
            Ok(())
        );

        // Foreign PID rejected.
        let mut foreign = dumps.clone();
        foreign[1].status.pid = 9999;
        let err = hash_canonical_final_history(&foreign, expected_pids).unwrap_err();
        assert!(err.contains("foreign pid 9999"), "unexpected err: {err}");

        // Misassigned PID (swapped between node 0 and node 1) rejected.
        let mut misassigned = dumps.clone();
        misassigned[0].status.pid = 1001;
        misassigned[1].status.pid = 1000;
        let err = hash_canonical_final_history(&misassigned, expected_pids).unwrap_err();
        assert!(
            err.contains("misassigned pid 1001"),
            "unexpected err: {err}"
        );

        // Duplicate PID across captured dumps rejected.
        let mut duplicate = dumps.clone();
        duplicate[2].status.pid = 1001;
        let err = hash_canonical_final_history(&duplicate, expected_pids).unwrap_err();
        assert!(err.contains("duplicate pid 1001"), "unexpected err: {err}");

        // Zero PID rejected.
        let mut zero_pid = dumps.clone();
        zero_pid[0].status.pid = 0;
        let err = hash_canonical_final_history(&zero_pid, expected_pids).unwrap_err();
        assert!(err.contains("invalid zero pid"), "unexpected err: {err}");

        // Wrong subset: offline node present in capture rejected.
        let two_live_expected = [None, Some(1001), Some(1002)];
        let err = validate_capture_process_identity(&dumps[..2], two_live_expected, 2).unwrap_err();
        assert!(
            err.contains("unexpected dump for offline node 0"),
            "unexpected err: {err}"
        );

        // Wrong subset: missing live node rejected.
        let err = validate_capture_process_identity(&dumps[..2], expected_pids, 2).unwrap_err();
        assert!(
            err.contains("capture subset mismatch"),
            "unexpected err: {err}"
        );

        // Duplicate PID in expected spawn table itself rejected.
        let dup_table = [Some(1000), Some(1000), Some(1002)];
        let err = validate_capture_process_identity(&dumps, dup_table, 3).unwrap_err();
        assert!(
            err.contains("expected spawn table contains duplicate pid"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn canonical_digests_detect_mutations_with_unchanged_reply_and_counter() {
        let (op1, op2, _) = base_ops_and_ledger();
        let base_dumps = vec![
            make_dump(0, 3, true, vec![op1, op2]),
            make_dump(1, 3, false, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let pids = pids_from_dumps(&base_dumps);
        let noop_idx = base_dumps[0].status.applied.unwrap();
        let base_final = hash_canonical_final_history(&base_dumps, pids).unwrap();
        let base_frozen =
            hash_canonical_frozen_snapshot(0, 3, noop_idx, &base_dumps, pids).unwrap();

        // 1. Mutate operation tag (counter=2 and reply bytes (ordinal, op_id) unchanged).
        let mut op_mutated = base_dumps.clone();
        for d in &mut op_mutated {
            d.history[1].tag ^= 0x55;
        }
        assert_ne!(
            base_final,
            hash_canonical_final_history(&op_mutated, pids).unwrap(),
            "operation mutation must change final canonical digest"
        );
        assert_ne!(
            base_frozen,
            hash_canonical_frozen_snapshot(0, 3, noop_idx, &op_mutated, pids).unwrap(),
            "operation mutation must change frozen canonical digest"
        );

        // 2. Mutate entry identity payload digest (counter and reply unchanged).
        let mut id_mutated = base_dumps.clone();
        for d in &mut id_mutated {
            d.identities[1].2 ^= 0xAA;
        }
        assert_ne!(
            base_final,
            hash_canonical_final_history(&id_mutated, pids).unwrap(),
            "identity digest mutation must change final canonical digest"
        );
        assert_ne!(
            base_frozen,
            hash_canonical_frozen_snapshot(0, 3, noop_idx, &id_mutated, pids).unwrap(),
            "identity digest mutation must change frozen canonical digest"
        );

        // 3. Mutate term on node status and no-op entry (counter and reply unchanged).
        let mut term_mutated = base_dumps.clone();
        for d in &mut term_mutated {
            d.status.term = 4;
            d.identities[2].1 = 4;
        }
        assert_ne!(
            base_final,
            hash_canonical_final_history(&term_mutated, pids).unwrap(),
            "term mutation must change final canonical digest"
        );
        assert_ne!(
            base_frozen,
            hash_canonical_frozen_snapshot(0, 4, noop_idx, &term_mutated, pids).unwrap(),
            "term mutation must change frozen canonical digest"
        );

        // 4. Mutate dedup sessions (counter and reply unchanged).
        let mut sessions_mutated = base_dumps.clone();
        for d in &mut sessions_mutated {
            d.sessions_encoded.push(0x42);
        }
        assert_ne!(
            base_final,
            hash_canonical_final_history(&sessions_mutated, pids).unwrap(),
            "sessions mutation must change final canonical digest"
        );
        assert_ne!(
            base_frozen,
            hash_canonical_frozen_snapshot(0, 3, noop_idx, &sessions_mutated, pids).unwrap(),
            "sessions mutation must change frozen canonical digest"
        );

        // 5. Mutate entry kind (e.g. non-Request Core -> Guard; counter and reply unchanged).
        let mut kind_mutated = base_dumps;
        for d in &mut kind_mutated {
            d.kinds[2].1 = EntryKind::Guard;
        }
        assert_ne!(
            base_final,
            hash_canonical_final_history(&kind_mutated, pids).unwrap(),
            "kind mutation must change final canonical digest"
        );
        assert_ne!(
            base_frozen,
            hash_canonical_frozen_snapshot(0, 3, noop_idx, &kind_mutated, pids).unwrap(),
            "kind mutation must change frozen canonical digest"
        );
    }

    #[test]
    fn canonical_digests_reject_malformed_histories() {
        let (op1, op2, _) = base_ops_and_ledger();
        let base_dumps = vec![
            make_dump(0, 3, true, vec![op1, op2]),
            make_dump(1, 3, false, vec![op1, op2]),
            make_dump(2, 3, false, vec![op1, op2]),
        ];
        let pids = pids_from_dumps(&base_dumps);

        // apply_count mismatch with history.len() rejected.
        let mut bad_counter = base_dumps.clone();
        bad_counter[0].status.apply_count = 99;
        let err = hash_canonical_final_history(&bad_counter, pids).unwrap_err();
        assert!(err.contains("apply_count"), "unexpected err: {err}");

        // Non-sequential ordinal rejected.
        let mut bad_ordinal = base_dumps.clone();
        for d in &mut bad_ordinal {
            d.history[1].ordinal = 7;
        }
        let err = hash_canonical_final_history(&bad_ordinal, pids).unwrap_err();
        assert!(err.contains("ordinal"), "unexpected err: {err}");

        // Duplicate op_id rejected.
        let mut dup_op = base_dumps.clone();
        for d in &mut dup_op {
            d.history[1].op_id = op1.op_id;
        }
        let err = hash_canonical_final_history(&dup_op, pids).unwrap_err();
        assert!(err.contains("duplicate op_id"), "unexpected err: {err}");

        // Regressing term in history rejected.
        let mut reg_term = base_dumps.clone();
        for d in &mut reg_term {
            d.history[1].term = 1;
            d.identities[1].1 = 1;
        }
        let err = hash_canonical_final_history(&reg_term, pids).unwrap_err();
        assert!(err.contains("regressing op term"), "unexpected err: {err}");

        // Mismatched identities vs kinds length rejected.
        let mut bad_kinds_len = base_dumps.clone();
        for d in &mut bad_kinds_len {
            d.kinds.pop();
        }
        let err = hash_canonical_final_history(&bad_kinds_len, pids).unwrap_err();
        assert!(
            err.contains("identities len") && err.contains("kinds len"),
            "unexpected err: {err}"
        );

        // Non-Request kind for applied op rejected.
        let mut wrong_op_kind = base_dumps.clone();
        for d in &mut wrong_op_kind {
            d.kinds[1].1 = EntryKind::Core;
        }
        let err = hash_canonical_final_history(&wrong_op_kind, pids).unwrap_err();
        assert!(
            err.contains("missing Request kind"),
            "unexpected err: {err}"
        );

        // Oversized sessions_encoded rejected.
        let mut oversized_sessions = base_dumps.clone();
        oversized_sessions[0].sessions_encoded = vec![0u8; MAX_CANONICAL_SESSIONS_BYTES + 1];
        let err = hash_canonical_final_history(&oversized_sessions, pids).unwrap_err();
        assert!(err.contains("exceeds bound"), "unexpected err: {err}");

        // Applied index below last identity index rejected.
        let mut bad_applied = base_dumps.clone();
        for d in &mut bad_applied {
            d.status.applied = Some(4);
        }
        let err = hash_canonical_final_history(&bad_applied, pids).unwrap_err();
        assert!(err.contains("applied"), "unexpected err: {err}");

        // Cross-node mismatch in final history rejected.
        let mut mismatch_final = base_dumps;
        mismatch_final[2].sessions_encoded.push(0x99);
        let err = hash_canonical_final_history(&mismatch_final, pids).unwrap_err();
        assert!(
            err.contains("malformed final history"),
            "unexpected err: {err}"
        );
    }
}
