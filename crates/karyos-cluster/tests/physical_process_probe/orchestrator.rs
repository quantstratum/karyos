// SPDX-License-Identifier: Apache-2.0

//! Coordinator hub routing messages between three real child processes,
//! failpoint interception, `SIGKILL` orchestration, and disk reopen checks
//! (karyos#1487; `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::Message as CoreMessage;
use karyos_cluster::dedup::Request;
use karyos_cluster::driver::NodeId;
use karyos_cluster::peer_frame::{Admission, PeerGate};
use karyos_cluster::service::Envelope;

use super::process::ChildProcess;
use super::protocol::{
    IpcCommand, IpcResponse, NodeDump, NodeStatus, SpawnMode, WireAnswer, WireClientReply,
    WireOutboxItem, admit_and_decode_peer_frame,
};
use super::service::{
    CLIENT, EntryKind, FNV1A_EMPTY, OpIdentity, SERVERS, SplitMix64, TrialDirs, next_unique_nonce,
};
use super::verify::{FrozenPreRetrySnapshot, hash_canonical_frozen_snapshot, hash_frozen_snapshot};

pub(super) const ELECTION_DEADLINE_TICKS: u64 = 10_000;
/// Maximum seeded peer-frame fault drops per trial (never cross-trial).
pub(super) const FAULT_DROP_BUDGET_PER_TRIAL: u64 = 6;
const OP_DEADLINE_TICKS: u64 = 10_000;
const CATCHUP_DEADLINE_TICKS: u64 = 10_000;
const MAX_DELIVERIES_PER_STEP: usize = 10_000;
const MAX_RETRY_ATTEMPTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegisterReplyAction {
    Registered(u64),
    Redirect { hint: Option<NodeId> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RequestReplyAction {
    ReturnAnswer(WireAnswer),
    PreProposalRedirect { hint: Option<NodeId> },
}

fn has_tick_budget(now: u64, tick_deadline: u64) -> bool {
    now < tick_deadline
}

fn classify_register_reply(
    reply: WireClientReply,
    allow_redirect: bool,
    target: NodeId,
    attempts: usize,
    now: u64,
    stage: &str,
) -> Result<RegisterReplyAction, String> {
    match reply {
        WireClientReply::Registered { epoch } => Ok(RegisterReplyAction::Registered(epoch)),
        WireClientReply::NotLeader { leader } => {
            if allow_redirect {
                Ok(RegisterReplyAction::Redirect { hint: leader })
            } else {
                Err(format!(
                    "inconclusive ({stage}): RegisterClient on node {target} (attempt {attempts}, tick {now}) received NotLeader(hint={leader:?}); refusing redirect"
                ))
            }
        }
        other => Err(format!(
            "invalid answer ({stage}): unexpected RegisterClient reply on node {target} (attempt {attempts}, tick {now}): {other:?}"
        )),
    }
}

fn classify_propose_reply(
    expected_request: Request,
    reply: WireClientReply,
    allow_pre_proposal_redirect: bool,
    target: NodeId,
    attempts: usize,
    now: u64,
    stage: &str,
) -> Result<RequestReplyAction, String> {
    match reply {
        WireClientReply::Answer {
            request: ans_req,
            answer,
        } => {
            if ans_req != expected_request {
                return Err(format!(
                    "invalid answer ({stage}): Propose answer request correlation mismatch on node {target} (attempt {attempts}, tick {now}): got {ans_req:?}, expected {expected_request:?}"
                ));
            }
            if matches!(answer, WireAnswer::Unknown) {
                return Err(format!(
                    "inconclusive ({stage}): Propose seq={} on node {target} (attempt {attempts}, tick {now}) returned WireAnswer::Unknown; refusing silent retry because proposal outcome is ambiguous",
                    expected_request.sequence
                ));
            }
            Ok(RequestReplyAction::ReturnAnswer(answer))
        }
        WireClientReply::NotLeader { leader } => {
            if allow_pre_proposal_redirect {
                Ok(RequestReplyAction::PreProposalRedirect { hint: leader })
            } else {
                Err(format!(
                    "inconclusive ({stage}): Propose seq={} on node {target} (attempt {attempts}, tick {now}) received NotLeader(hint={leader:?}); leader stepped down or redirected without hidden retry",
                    expected_request.sequence
                ))
            }
        }
        other => Err(format!(
            "invalid answer ({stage}): unexpected reply for seq {} on node {target} (attempt {attempts}, tick {now}): {other:?}",
            expected_request.sequence
        )),
    }
}

fn verify_expected_leader_status(
    expected_leader: NodeId,
    expected_term: u64,
    status: &NodeStatus,
    stage: &str,
) -> Result<(), String> {
    if status.node_id != expected_leader {
        return Err(format!(
            "inconclusive ({stage}): leader identity mismatch: expected node {expected_leader}, got node {}",
            status.node_id
        ));
    }
    if !status.leads || status.term != expected_term {
        return Err(format!(
            "inconclusive ({stage}): leader {expected_leader} changed: expected leads=true term={expected_term}, got leads={} term={}",
            status.leads, status.term
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum QueuedRoute {
    Peer {
        from: NodeId,
        to: NodeId,
        frame: Vec<u8>,
    },
    ForwardRegister {
        from: NodeId,
        to: NodeId,
        client: NodeId,
    },
    ForwardRequest {
        from: NodeId,
        to: NodeId,
        client: NodeId,
        request: Request,
        command: Vec<u8>,
    },
    Relay {
        from: NodeId,
        to: NodeId,
        client: NodeId,
        reply: WireClientReply,
    },
}

impl QueuedRoute {
    fn endpoints(&self) -> (NodeId, NodeId) {
        match self {
            Self::Peer { from, to, .. }
            | Self::ForwardRegister { from, to, .. }
            | Self::ForwardRequest { from, to, .. }
            | Self::Relay { from, to, .. } => (*from, *to),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PreKillSnapshot {
    pub(super) pid: u32,
    pub(super) term: u64,
    pub(super) committed: Option<u64>,
    pub(super) manifest_hash: u64,
}

pub(super) fn pre_kill_snapshot_from_dump(dump: &NodeDump) -> PreKillSnapshot {
    PreKillSnapshot {
        pid: dump.status.pid,
        term: dump.status.term,
        committed: dump.status.committed,
        manifest_hash: dump.disk_manifest_hash,
    }
}

pub(super) struct ProcessClusterHost {
    pub(super) nodes: [Option<ChildProcess>; SERVERS as usize],
    queue: VecDeque<QueuedRoute>,
    client_inbox: VecDeque<(NodeId, WireClientReply)>,
    withhold_reply_for: Option<(NodeId, Request)>,
    withheld_reply: Option<(NodeId, WireClientReply)>,
    now: u64,
    tick_rotation: u32,
    cluster_id: ClusterId,
    pub(super) term_leaders: BTreeMap<u64, NodeId>,
    seen_pids: BTreeSet<u32>,
    rng: SplitMix64,
    global_deadline: Instant,
    pub(super) reorders_applied: u64,
    pub(super) fault_drops_applied: u64,
    reorders_enabled: bool,
    fault_drop_budget: u64,
    dropped_to_absent: u64,
    pub(super) redirects_observed: u64,
    kills_issued: u64,
}

impl ProcessClusterHost {
    pub(super) fn new_fresh(
        dirs: &TrialDirs,
        cluster_id: ClusterId,
        tick_rotation: u32,
        rng_seed: u64,
        global_deadline: Instant,
    ) -> Self {
        Self::new_with_faults(
            dirs,
            cluster_id,
            tick_rotation,
            rng_seed,
            true,
            FAULT_DROP_BUDGET_PER_TRIAL,
            global_deadline,
        )
    }

    pub(super) fn new_no_fault(
        dirs: &TrialDirs,
        cluster_id: ClusterId,
        tick_rotation: u32,
        rng_seed: u64,
        global_deadline: Instant,
    ) -> Self {
        Self::new_with_faults(
            dirs,
            cluster_id,
            tick_rotation,
            rng_seed,
            false,
            0,
            global_deadline,
        )
    }

    fn new_with_faults(
        dirs: &TrialDirs,
        cluster_id: ClusterId,
        tick_rotation: u32,
        rng_seed: u64,
        reorders_enabled: bool,
        fault_drop_budget: u64,
        global_deadline: Instant,
    ) -> Self {
        let mut rng = SplitMix64::new(rng_seed);
        let mut seen_pids = BTreeSet::new();
        let parent_pid = std::process::id();
        let mut nodes: [Option<ChildProcess>; SERVERS as usize] = [None, None, None];
        for id in 0..SERVERS {
            let nonce = next_unique_nonce(&mut rng);
            let proc = ChildProcess::spawn(
                id,
                dirs.node_dir(id),
                SpawnMode::Fresh,
                cluster_id,
                nonce,
                global_deadline,
            );
            assert_ne!(proc.pid, parent_pid, "child pid equals parent pid");
            assert!(
                seen_pids.insert(proc.pid),
                "duplicate child pid {} across fresh cluster",
                proc.pid
            );
            nodes[id as usize] = Some(proc);
        }
        Self {
            nodes,
            queue: VecDeque::with_capacity(512),
            client_inbox: VecDeque::with_capacity(64),
            withhold_reply_for: None,
            withheld_reply: None,
            now: 0,
            tick_rotation: tick_rotation % SERVERS,
            cluster_id,
            term_leaders: BTreeMap::new(),
            seen_pids,
            rng,
            global_deadline,
            reorders_applied: 0,
            fault_drops_applied: 0,
            reorders_enabled,
            fault_drop_budget,
            dropped_to_absent: 0,
            redirects_observed: 0,
            kills_issued: 0,
        }
    }

    pub(super) fn fault_drop_budget(&self) -> u64 {
        self.fault_drop_budget
    }

    pub(super) fn reorders_enabled(&self) -> bool {
        self.reorders_enabled
    }

    /// `SIGKILL`s this host has sent to its own children.
    pub(super) fn kills_issued(&self) -> u64 {
        self.kills_issued
    }

    /// Whether any reply has reached the client side of the hub.
    pub(super) fn client_reply_pending(&self) -> bool {
        !self.client_inbox.is_empty()
    }

    /// Frames accepted for routing and not delivered yet. A step drains the
    /// queue, so between steps every routed frame would still be counted here.
    pub(super) fn pending_routes(&self) -> usize {
        self.queue.len()
    }

    pub(super) fn pids(&self) -> [Option<u32>; SERVERS as usize] {
        [
            self.nodes[0].as_ref().map(|n| n.pid),
            self.nodes[1].as_ref().map(|n| n.pid),
            self.nodes[2].as_ref().map(|n| n.pid),
        ]
    }

    fn observe_status(&mut self, status: &NodeStatus) {
        assert!(
            status.is_up,
            "node {} not up at tick {}",
            status.node_id, self.now
        );
        assert!(
            !status.halted,
            "node {} halted at tick {}",
            status.node_id, self.now
        );
        assert_eq!(
            status.early_sends, 0,
            "node {} had early sends at tick {}",
            status.node_id, self.now
        );
        if status.leads {
            if let Some(&prev) = self.term_leaders.get(&status.term) {
                assert_eq!(
                    prev, status.node_id,
                    "same-term safety violation in term {} at tick {}: nodes {prev} and {} both led",
                    status.term, self.now, status.node_id
                );
            } else {
                self.term_leaders.insert(status.term, status.node_id);
            }
        }
    }

    fn enqueue_outbox(&mut self, from: NodeId, items: Vec<WireOutboxItem>) {
        for item in items {
            match item {
                WireOutboxItem::PeerFrame { to, frame } => {
                    if to < SERVERS && self.nodes[to as usize].is_some() {
                        self.queue.push_back(QueuedRoute::Peer { from, to, frame });
                    } else {
                        self.dropped_to_absent = self.dropped_to_absent.checked_add(1).unwrap();
                    }
                }
                WireOutboxItem::ClientReply { to, reply } => {
                    if to == CLIENT {
                        if let Some((expected_from, expected_req)) = self.withhold_reply_for
                            && from == expected_from
                            && let WireClientReply::Answer { request, .. } = &reply
                            && *request == expected_req
                        {
                            assert!(
                                self.withheld_reply.is_none(),
                                "duplicate withheld reply for seq {} from node {from}",
                                expected_req.sequence
                            );
                            // Intercepted before client_inbox: reply frame is never enqueued.
                            self.withheld_reply = Some((from, reply));
                        } else {
                            self.client_inbox.push_back((from, reply));
                        }
                    }
                }
                WireOutboxItem::ForwardRegister { to, client } => {
                    if to < SERVERS && self.nodes[to as usize].is_some() {
                        self.queue
                            .push_back(QueuedRoute::ForwardRegister { from, to, client });
                    } else {
                        self.dropped_to_absent = self.dropped_to_absent.checked_add(1).unwrap();
                    }
                }
                WireOutboxItem::ForwardRequest {
                    to,
                    client,
                    request,
                    command,
                } => {
                    if to < SERVERS && self.nodes[to as usize].is_some() {
                        self.queue.push_back(QueuedRoute::ForwardRequest {
                            from,
                            to,
                            client,
                            request,
                            command,
                        });
                    } else {
                        self.dropped_to_absent = self.dropped_to_absent.checked_add(1).unwrap();
                    }
                }
                WireOutboxItem::Relay { to, client, reply } => {
                    if to < SERVERS && self.nodes[to as usize].is_some() {
                        self.queue.push_back(QueuedRoute::Relay {
                            from,
                            to,
                            client,
                            reply,
                        });
                    } else {
                        self.dropped_to_absent = self.dropped_to_absent.checked_add(1).unwrap();
                    }
                }
            }
        }
    }

    pub(super) fn refresh_status(&mut self, id: NodeId) -> NodeStatus {
        let deadline = self.global_deadline;
        let node = self.nodes[id as usize]
            .as_mut()
            .unwrap_or_else(|| panic!("node {id} is not running"));
        let resp = node.call(&IpcCommand::Status, deadline);
        let IpcResponse::Status(status) = resp else {
            panic!("node {id} expected Status, got {resp:?}");
        };
        node.last_status = status.clone();
        self.observe_status(&status);
        status
    }

    pub(super) fn dump_node(&mut self, id: NodeId) -> NodeDump {
        let deadline = self.global_deadline;
        let node = self.nodes[id as usize]
            .as_mut()
            .unwrap_or_else(|| panic!("node {id} is not running"));
        let resp = node.call(&IpcCommand::Dump, deadline);
        let IpcResponse::Dump(dump) = resp else {
            panic!("node {id} expected Dump, got {resp:?}");
        };
        node.last_status = dump.status.clone();
        self.observe_status(&dump.status);
        dump
    }

    pub(super) fn dump_all(&mut self) -> Vec<NodeDump> {
        (0..SERVERS).map(|id| self.dump_node(id)).collect()
    }

    fn dump_live(&mut self) -> Vec<NodeDump> {
        let mut dumps = Vec::with_capacity(SERVERS as usize);
        for id in 0..SERVERS {
            if self.nodes[id as usize].is_some() {
                dumps.push(self.dump_node(id));
            }
        }
        dumps
    }

    fn check_wall_budget(&self, context: &str) {
        assert!(
            Instant::now() < self.global_deadline,
            "global wall budget exceeded during {context} at tick {}",
            self.now
        );
    }

    /// Waits for a unique leader in `term > min_term` whose term is
    /// acknowledged by a majority of live nodes AND whose current-term no-op
    /// (`consensus.rs::lead`) is committed and applied on the leader, then
    /// freezes a pre-retry snapshot with its FNV-1a integrity hash (which
    /// includes live child PIDs) BEFORE any retry frame exists.
    pub(super) fn wait_for_current_term_barrier_and_freeze(
        &mut self,
        min_term: u64,
        deadline_ticks: u64,
    ) -> FrozenPreRetrySnapshot {
        let tick_deadline = self.now.checked_add(deadline_ticks).unwrap();
        loop {
            self.check_wall_budget("wait_for_current_term_barrier_and_freeze");
            if let Some((leader, term)) = self.unique_leader()
                && term > min_term
            {
                let live_dumps = self.dump_live();
                let term_acks = live_dumps.iter().filter(|d| d.status.term == term).count();
                if term_acks >= 2
                    && let Some(leader_dump) =
                        live_dumps.iter().find(|d| d.status.node_id == leader)
                    && leader_dump.status.leads
                    && leader_dump.status.term == term
                    && let Some(noop_idx) = leader_dump
                        .identities
                        .iter()
                        .filter(|&&(idx, t, digest)| {
                            t == term
                                && digest == FNV1A_EMPTY
                                && leader_dump.kinds.contains(&(idx, EntryKind::Core))
                        })
                        .map(|&(idx, _, _)| idx)
                        .min()
                    && leader_dump.status.committed.unwrap_or(0) >= noop_idx
                    && leader_dump.status.applied.unwrap_or(0) >= noop_idx
                {
                    let expected_pids = self.pids();
                    let snapshot_hash = hash_frozen_snapshot(leader, term, noop_idx, &live_dumps);
                    let canonical_snapshot_hash = hash_canonical_frozen_snapshot(
                        leader,
                        term,
                        noop_idx,
                        &live_dumps,
                        expected_pids,
                    )
                    .unwrap_or_else(|e| {
                        panic!("canonical frozen pre-retry snapshot validation failed: {e}")
                    });
                    return FrozenPreRetrySnapshot {
                        leader,
                        leader_term: term,
                        barrier_noop_index: noop_idx,
                        expected_pids,
                        dumps: live_dumps,
                        snapshot_hash,
                        canonical_snapshot_hash,
                    };
                }
            }
            assert!(
                has_tick_budget(self.now, tick_deadline),
                "current-term committed-and-applied no-op barrier (> term {min_term}) not reached within {deadline_ticks} ticks (now={})",
                self.now
            );
            self.step();
        }
    }

    fn step(&mut self) {
        self.now = self.now.checked_add(1).unwrap();
        let deadline = self.global_deadline;
        for offset in 0..SERVERS {
            let id = (offset + self.tick_rotation) % SERVERS;
            if let Some(node) = self.nodes[id as usize].as_mut() {
                let resp = node.call(&IpcCommand::Tick { now: self.now }, deadline);
                let IpcResponse::Step { status, outbox } = resp else {
                    panic!("node {id} expected Step, got {resp:?}");
                };
                node.last_status = status.clone();
                self.observe_status(&status);
                self.enqueue_outbox(id, outbox);
            }
        }

        let mut delivered = 0usize;
        while let Some(route) = self.pop_next_route() {
            delivered += 1;
            assert!(
                delivered <= MAX_DELIVERIES_PER_STEP,
                "delivery budget exceeded at tick {}",
                self.now
            );
            let (_, to) = route.endpoints();
            let Some(node) = self.nodes[to as usize].as_mut() else {
                self.dropped_to_absent = self.dropped_to_absent.checked_add(1).unwrap();
                continue;
            };
            match route {
                QueuedRoute::Peer { from, frame, .. } => {
                    let resp = node.call(&IpcCommand::DeliverPeer { from, frame }, deadline);
                    let IpcResponse::DeliverPeer {
                        admitted,
                        status,
                        outbox,
                        ..
                    } = resp
                    else {
                        panic!("node {to} expected DeliverPeer, got {resp:?}");
                    };
                    assert!(
                        admitted,
                        "valid cluster peer frame from {from} to {to} was rejected by PeerGate"
                    );
                    node.last_status = status.clone();
                    self.observe_status(&status);
                    self.enqueue_outbox(to, outbox);
                }
                QueuedRoute::ForwardRegister { from, client, .. } => {
                    let resp = node.call(
                        &IpcCommand::DeliverForwardRegister { from, client },
                        deadline,
                    );
                    let IpcResponse::Step { status, outbox } = resp else {
                        panic!("node {to} expected Step, got {resp:?}");
                    };
                    node.last_status = status.clone();
                    self.observe_status(&status);
                    self.enqueue_outbox(to, outbox);
                }
                QueuedRoute::ForwardRequest {
                    from,
                    client,
                    request,
                    command,
                    ..
                } => {
                    let resp = node.call(
                        &IpcCommand::DeliverForwardRequest {
                            from,
                            client,
                            request,
                            command,
                        },
                        deadline,
                    );
                    let IpcResponse::Step { status, outbox } = resp else {
                        panic!("node {to} expected Step, got {resp:?}");
                    };
                    node.last_status = status.clone();
                    self.observe_status(&status);
                    self.enqueue_outbox(to, outbox);
                }
                QueuedRoute::Relay {
                    from,
                    client,
                    reply,
                    ..
                } => {
                    let resp = node.call(
                        &IpcCommand::DeliverRelay {
                            from,
                            client,
                            reply,
                        },
                        deadline,
                    );
                    let IpcResponse::Step { status, outbox } = resp else {
                        panic!("node {to} expected Step, got {resp:?}");
                    };
                    node.last_status = status.clone();
                    self.observe_status(&status);
                    self.enqueue_outbox(to, outbox);
                }
            }
        }
    }

    /// Seeded bounded reorder and rare bounded drop of queued peer frames.
    /// Explicitly NOT network emulation; breaks lockstep hub perfection only.
    /// Disabled completely in no-fault baseline mode (`reorders_enabled == false`,
    /// `fault_drop_budget == 0`).
    fn pop_next_route(&mut self) -> Option<QueuedRoute> {
        if self.reorders_enabled && self.queue.len() >= 2 && self.rng.chance(1, 5) {
            self.queue.swap(0, 1);
            self.reorders_applied = self.reorders_applied.checked_add(1).unwrap();
        }
        let route = self.queue.pop_front()?;
        if matches!(route, QueuedRoute::Peer { .. })
            && self.fault_drops_applied < self.fault_drop_budget
            && self.rng.chance(1, 32)
        {
            self.fault_drops_applied = self.fault_drops_applied.checked_add(1).unwrap();
            return self.queue.pop_front();
        }
        Some(route)
    }

    fn unique_leader(&mut self) -> Option<(NodeId, u64)> {
        let mut leading = Vec::new();
        for id in 0..SERVERS {
            if self.nodes[id as usize].is_some() {
                let status = self.refresh_status(id);
                if status.leads {
                    leading.push((id, status.term));
                }
            }
        }
        let top = leading.iter().map(|&(_, t)| t).max()?;
        let mut at_top = leading.into_iter().filter(|&(_, t)| t == top);
        let first = at_top.next()?;
        at_top.next().is_none().then_some(first)
    }

    fn wait_for_leader_until(&mut self, tick_deadline: u64, context: &str) -> (NodeId, u64) {
        loop {
            self.check_wall_budget(context);
            if let Some(leader) = self.unique_leader() {
                return leader;
            }
            assert!(
                has_tick_budget(self.now, tick_deadline),
                "no leader elected within tick budget during {context} (tick_deadline={tick_deadline}, now={})",
                self.now
            );
            self.step();
        }
    }

    pub(super) fn wait_for_leader(&mut self, deadline_ticks: u64) -> (NodeId, u64) {
        let tick_deadline = self.now.checked_add(deadline_ticks).unwrap();
        self.wait_for_leader_until(tick_deadline, "wait_for_leader")
    }

    pub(super) fn register_client(&mut self, initial_target: NodeId) -> u64 {
        let op_tick_deadline = self.now.checked_add(OP_DEADLINE_TICKS).unwrap();
        let mut target = initial_target;
        let mut attempts = 0usize;
        while self.now <= op_tick_deadline && attempts < MAX_RETRY_ATTEMPTS {
            self.check_wall_budget("register_client");
            attempts += 1;
            assert!(
                self.client_inbox.is_empty(),
                "stale client_inbox before RegisterClient attempt {attempts}: {:?}",
                self.client_inbox
            );
            let deadline = self.global_deadline;
            let resp = self.nodes[target as usize]
                .as_mut()
                .unwrap()
                .call(&IpcCommand::RegisterClient { client: CLIENT }, deadline);
            let IpcResponse::Step { status, outbox } = resp else {
                panic!("node {target} expected Step on RegisterClient, got {resp:?}");
            };
            self.nodes[target as usize].as_mut().unwrap().last_status = status.clone();
            self.observe_status(&status);
            self.enqueue_outbox(target, outbox);

            let (from, reply) = loop {
                self.check_wall_budget("register_client reply wait");
                if let Some(item) = self.client_inbox.pop_front() {
                    break item;
                }
                assert!(
                    has_tick_budget(self.now, op_tick_deadline),
                    "RegisterClient timed out (op_tick_deadline={op_tick_deadline}, now={})",
                    self.now
                );
                self.step();
            };
            assert!(
                self.client_inbox.is_empty(),
                "unexpected extra client_inbox entries after RegisterClient: {:?}",
                self.client_inbox
            );
            assert_eq!(
                from, target,
                "RegisterClient reply came from unexpected node {from}, expected {target}"
            );

            match classify_register_reply(
                reply,
                true,
                target,
                attempts,
                self.now,
                "register_client",
            )
            .unwrap_or_else(|e| panic!("{e}"))
            {
                RegisterReplyAction::Registered(epoch) => return epoch,
                RegisterReplyAction::Redirect { hint } => {
                    self.redirects_observed = self.redirects_observed.checked_add(1).unwrap();
                    if let Some(hint_node) = hint
                        && hint_node < SERVERS
                        && self.nodes[hint_node as usize].is_some()
                    {
                        target = hint_node;
                    } else {
                        target = self
                            .wait_for_leader_until(op_tick_deadline, "register_client redirect")
                            .0;
                    }
                    if has_tick_budget(self.now, op_tick_deadline) {
                        self.step();
                    }
                }
            }
        }
        panic!("client registration did not complete within bounds");
    }

    /// Registers the client directly on `(expected_leader, expected_term)` in a
    /// single attempt with no pre-proposal leader lookup and no redirects.
    /// Verifies exact leader identity, `leads == true`, and term before and
    /// after registration. Returns `(epoch, attempts, post_status)`.
    pub(super) fn register_client_strict(
        &mut self,
        expected_leader: NodeId,
        expected_term: u64,
    ) -> (u64, usize, NodeStatus) {
        let op_tick_deadline = self.now.checked_add(OP_DEADLINE_TICKS).unwrap();
        let redirects_before = self.redirects_observed;
        self.check_wall_budget("register_client_strict");
        assert!(
            self.client_inbox.is_empty(),
            "stale client_inbox before strict RegisterClient: {:?}",
            self.client_inbox
        );

        let pre_status = self.refresh_status(expected_leader);
        verify_expected_leader_status(
            expected_leader,
            expected_term,
            &pre_status,
            "pre-register no-fault baseline",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let unique_pre = self.unique_leader();
        assert_eq!(
            unique_pre,
            Some((expected_leader, expected_term)),
            "inconclusive (pre-register no-fault baseline): unique leader changed from ({expected_leader}, term {expected_term}) to {unique_pre:?}"
        );

        let deadline = self.global_deadline;
        let resp = self.nodes[expected_leader as usize]
            .as_mut()
            .unwrap()
            .call(&IpcCommand::RegisterClient { client: CLIENT }, deadline);
        let IpcResponse::Step { status, outbox } = resp else {
            panic!("node {expected_leader} expected Step on strict RegisterClient, got {resp:?}");
        };
        self.nodes[expected_leader as usize]
            .as_mut()
            .unwrap()
            .last_status = status.clone();
        self.observe_status(&status);
        self.enqueue_outbox(expected_leader, outbox);

        let (from, reply) = loop {
            self.check_wall_budget("register_client_strict reply wait");
            if let Some(item) = self.client_inbox.pop_front() {
                break item;
            }
            assert!(
                has_tick_budget(self.now, op_tick_deadline),
                "strict RegisterClient timed out (op_tick_deadline={op_tick_deadline}, now={})",
                self.now
            );
            self.step();
        };
        assert!(
            self.client_inbox.is_empty(),
            "unexpected extra client_inbox entries after strict RegisterClient: {:?}",
            self.client_inbox
        );
        assert_eq!(
            from, expected_leader,
            "strict RegisterClient reply came from unexpected node {from}, expected {expected_leader}"
        );

        let epoch = match classify_register_reply(
            reply,
            false,
            expected_leader,
            1,
            self.now,
            "no-fault baseline",
        )
        .unwrap_or_else(|e| panic!("{e}"))
        {
            RegisterReplyAction::Registered(epoch) => epoch,
            RegisterReplyAction::Redirect { .. } => {
                panic!("inconclusive (no-fault baseline): strict RegisterClient redirected")
            }
        };

        let post_status = self.refresh_status(expected_leader);
        verify_expected_leader_status(
            expected_leader,
            expected_term,
            &post_status,
            "post-register no-fault baseline",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let unique_post = self.unique_leader();
        assert_eq!(
            unique_post,
            Some((expected_leader, expected_term)),
            "inconclusive (post-register no-fault baseline): unique leader changed from ({expected_leader}, term {expected_term}) to {unique_post:?}"
        );
        assert_eq!(
            self.redirects_observed, redirects_before,
            "inconclusive (no-fault baseline): unexpected redirect observed during strict RegisterClient"
        );
        (epoch, 1, post_status)
    }

    /// Submits a proposal to a node claiming leadership, requiring strict
    /// request/attempt correlation and failing closed on any stale, ambiguous,
    /// or `WireAnswer::Unknown` reply. Only genuine pre-proposal `NotLeader`
    /// redirects are retried, all capped against the operation's original tick
    /// and wall budgets. Returns `(answering_leader, answer, attempts)`.
    pub(super) fn submit_request(
        &mut self,
        initial_target: NodeId,
        request: Request,
        payload: &[u8],
    ) -> (NodeId, WireAnswer, usize) {
        let op_tick_deadline = self.now.checked_add(OP_DEADLINE_TICKS).unwrap();
        let mut target = initial_target;
        let mut attempts = 0usize;
        while self.now <= op_tick_deadline && attempts < MAX_RETRY_ATTEMPTS {
            self.check_wall_budget("submit_request");
            attempts += 1;
            assert!(
                self.client_inbox.is_empty(),
                "stale client_inbox before Propose seq={} attempt {attempts}: {:?}",
                request.sequence,
                self.client_inbox
            );
            let status = self.refresh_status(target);
            if !status.leads {
                self.redirects_observed = self.redirects_observed.checked_add(1).unwrap();
                let (l, _) = self.wait_for_leader_until(
                    op_tick_deadline,
                    "submit_request pre-proposal leader lookup",
                );
                target = l;
            }
            let deadline = self.global_deadline;
            let resp = self.nodes[target as usize].as_mut().unwrap().call(
                &IpcCommand::Propose {
                    client: CLIENT,
                    request,
                    payload: payload.to_vec(),
                },
                deadline,
            );
            let IpcResponse::Step { status, outbox } = resp else {
                panic!("node {target} expected Step on Propose, got {resp:?}");
            };
            self.nodes[target as usize].as_mut().unwrap().last_status = status.clone();
            self.observe_status(&status);
            self.enqueue_outbox(target, outbox);

            let (from, reply) = loop {
                self.check_wall_budget("submit_request reply wait");
                if let Some(item) = self.client_inbox.pop_front() {
                    break item;
                }
                assert!(
                    has_tick_budget(self.now, op_tick_deadline),
                    "Propose seq={} timed out waiting for reply (op_tick_deadline={op_tick_deadline}, now={})",
                    request.sequence,
                    self.now
                );
                self.step();
            };
            assert!(
                self.client_inbox.is_empty(),
                "unexpected extra client_inbox entries after Propose seq={}: {:?}",
                request.sequence,
                self.client_inbox
            );
            assert_eq!(
                from, target,
                "Propose seq={} reply came from unexpected node {from}, expected {target}",
                request.sequence
            );

            match classify_propose_reply(
                request,
                reply,
                true,
                target,
                attempts,
                self.now,
                "submit_request",
            )
            .unwrap_or_else(|e| panic!("{e}"))
            {
                RequestReplyAction::ReturnAnswer(answer) => return (target, answer, attempts),
                RequestReplyAction::PreProposalRedirect { hint } => {
                    self.redirects_observed = self.redirects_observed.checked_add(1).unwrap();
                    if let Some(hint_node) = hint
                        && hint_node < SERVERS
                        && self.nodes[hint_node as usize].is_some()
                    {
                        target = hint_node;
                    } else {
                        target = self
                            .wait_for_leader_until(op_tick_deadline, "submit_request redirect")
                            .0;
                    }
                    if has_tick_budget(self.now, op_tick_deadline) {
                        self.step();
                    }
                }
            }
        }
        panic!(
            "request {} exceeded retry/tick budget (attempts={attempts}, op_tick_deadline={op_tick_deadline}, now={})",
            request.sequence, self.now
        );
    }

    /// Submits a single-attempt proposal directly to `(expected_leader, expected_term)`
    /// with no pre-proposal leader lookup and no in-flight redirect. Verifies
    /// exact leader identity, `leads == true`, and term before proposing and
    /// after receiving the answer, and fails closed as `inconclusive` on any
    /// leader/term change, `NotLeader` redirect, or `WireAnswer::Unknown`.
    fn submit_request_strict_same_leader(
        &mut self,
        expected_leader: NodeId,
        expected_term: u64,
        request: Request,
        payload: &[u8],
        stage: &str,
    ) -> (NodeId, WireAnswer, usize) {
        let op_tick_deadline = self.now.checked_add(OP_DEADLINE_TICKS).unwrap();
        let redirects_before = self.redirects_observed;
        self.check_wall_budget(stage);
        assert!(
            self.client_inbox.is_empty(),
            "stale client_inbox before {stage} seq={}: {:?}",
            request.sequence,
            self.client_inbox
        );

        let pre_status = self.refresh_status(expected_leader);
        verify_expected_leader_status(
            expected_leader,
            expected_term,
            &pre_status,
            &format!("pre-propose {stage}"),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let unique_pre = self.unique_leader();
        assert_eq!(
            unique_pre,
            Some((expected_leader, expected_term)),
            "inconclusive (pre-propose {stage}): unique leader changed from ({expected_leader}, term {expected_term}) to {unique_pre:?}"
        );

        let deadline = self.global_deadline;
        let resp = self.nodes[expected_leader as usize].as_mut().unwrap().call(
            &IpcCommand::Propose {
                client: CLIENT,
                request,
                payload: payload.to_vec(),
            },
            deadline,
        );
        let IpcResponse::Step { status, outbox } = resp else {
            panic!("node {expected_leader} expected Step on {stage}, got {resp:?}");
        };
        self.nodes[expected_leader as usize]
            .as_mut()
            .unwrap()
            .last_status = status.clone();
        self.observe_status(&status);
        self.enqueue_outbox(expected_leader, outbox);

        let (from, reply) = loop {
            self.check_wall_budget(&format!("{stage} reply wait"));
            if let Some(item) = self.client_inbox.pop_front() {
                break item;
            }
            assert!(
                has_tick_budget(self.now, op_tick_deadline),
                "{stage} seq={} timed out waiting for reply (op_tick_deadline={op_tick_deadline}, now={})",
                request.sequence,
                self.now
            );
            self.step();
        };
        assert!(
            self.client_inbox.is_empty(),
            "unexpected extra client_inbox entries after {stage} seq={}: {:?}",
            request.sequence,
            self.client_inbox
        );
        assert_eq!(
            from, expected_leader,
            "invalid answer ({stage}): seq={} reply came from unexpected node {from}, expected {expected_leader}",
            request.sequence
        );

        let answer = match classify_propose_reply(
            request,
            reply,
            false,
            expected_leader,
            1,
            self.now,
            stage,
        )
        .unwrap_or_else(|e| panic!("{e}"))
        {
            RequestReplyAction::ReturnAnswer(answer) => answer,
            RequestReplyAction::PreProposalRedirect { .. } => {
                panic!(
                    "inconclusive ({stage}): seq={} unexpectedly redirected",
                    request.sequence
                )
            }
        };

        let post_status = self.refresh_status(expected_leader);
        verify_expected_leader_status(
            expected_leader,
            expected_term,
            &post_status,
            &format!("post-reply {stage}"),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let unique_post = self.unique_leader();
        assert_eq!(
            unique_post,
            Some((expected_leader, expected_term)),
            "inconclusive (post-reply {stage}): unique leader changed from ({expected_leader}, term {expected_term}) to {unique_post:?}"
        );
        assert_eq!(
            self.redirects_observed, redirects_before,
            "inconclusive ({stage}): unexpected redirect observed during single-attempt propose"
        );

        (expected_leader, answer, 1)
    }

    /// Submits a single no-fault baseline proposal directly to
    /// `(expected_leader, expected_term)` with no pre-proposal leader lookup
    /// and no redirects. Returns `(expected_leader, answer, 1)`.
    pub(super) fn submit_no_fault_request(
        &mut self,
        expected_leader: NodeId,
        expected_term: u64,
        request: Request,
        payload: &[u8],
    ) -> (NodeId, WireAnswer, usize) {
        self.submit_request_strict_same_leader(
            expected_leader,
            expected_term,
            request,
            payload,
            "no-fault baseline",
        )
    }

    /// Submits a post-barrier assessed first retry directly to the frozen
    /// snapshot's exact leader and term. Verifies exact leader identity and
    /// term before proposing and after receiving the answer, and fails closed
    /// as inconclusive on any leader/term change, redirect, or
    /// `WireAnswer::Unknown`. Returns `(expected_leader, answer, 1)`.
    pub(super) fn submit_assessed_first_retry(
        &mut self,
        expected_leader: NodeId,
        expected_term: u64,
        request: Request,
        payload: &[u8],
    ) -> (NodeId, WireAnswer, usize) {
        self.submit_request_strict_same_leader(
            expected_leader,
            expected_term,
            request,
            payload,
            "assessed first retry",
        )
    }

    /// Submits the explicit second retry directly to the first retry's exact
    /// leader and term for a local no-overapplication comparison. Requires a
    /// single attempt with no pre-proposal leader lookup and no in-flight
    /// redirect, pre/post checked for the same valid leading node and term,
    /// and fails closed as `inconclusive` on leadership/term instability so a
    /// valid redirect is never misclassified as corruption.
    pub(super) fn submit_assessed_second_retry(
        &mut self,
        expected_leader: NodeId,
        expected_term: u64,
        request: Request,
        payload: &[u8],
    ) -> (NodeId, WireAnswer, usize) {
        self.submit_request_strict_same_leader(
            expected_leader,
            expected_term,
            request,
            payload,
            "assessed second retry",
        )
    }

    /// Submits a proposal for Failpoint A (`PostReplicationReplyHeld`) and
    /// intercepts the leader's `Answer::Applied` BEFORE it can ever be enqueued
    /// into `client_inbox`. Fails closed as inconclusive on `WireAnswer::Unknown`
    /// or leader step-down, and caps all inner loops against the operation's
    /// original tick and wall budgets. Returns `(leader_id, leader_term, withheld_reply_bytes)`.
    pub(super) fn submit_withholding_reply(
        &mut self,
        initial_target: NodeId,
        request: Request,
        payload: &[u8],
    ) -> (NodeId, u64, Vec<u8>) {
        let op_tick_deadline = self.now.checked_add(OP_DEADLINE_TICKS).unwrap();
        let mut target = initial_target;
        let mut attempts = 0usize;
        while self.now <= op_tick_deadline && attempts < MAX_RETRY_ATTEMPTS {
            self.check_wall_budget("submit_withholding_reply");
            attempts += 1;
            assert!(
                self.client_inbox.is_empty(),
                "stale client_inbox before Failpoint A Propose seq={}: {:?}",
                request.sequence,
                self.client_inbox
            );
            assert!(
                self.withheld_reply.is_none(),
                "stale withheld_reply before Failpoint A Propose seq={}",
                request.sequence
            );
            let status = self.refresh_status(target);
            if !status.leads {
                self.redirects_observed = self.redirects_observed.checked_add(1).unwrap();
                let (l, _) = self.wait_for_leader_until(
                    op_tick_deadline,
                    "submit_withholding_reply pre-proposal leader lookup",
                );
                target = l;
            }
            self.withhold_reply_for = Some((target, request));
            let deadline = self.global_deadline;
            let resp = self.nodes[target as usize].as_mut().unwrap().call(
                &IpcCommand::Propose {
                    client: CLIENT,
                    request,
                    payload: payload.to_vec(),
                },
                deadline,
            );
            let IpcResponse::Step { status, outbox } = resp else {
                self.withhold_reply_for = None;
                panic!("node {target} expected Step on Failpoint A Propose, got {resp:?}");
            };
            self.nodes[target as usize].as_mut().unwrap().last_status = status.clone();
            self.observe_status(&status);
            self.enqueue_outbox(target, outbox);

            enum Outcome {
                Withheld(NodeId, WireClientReply),
                Redirect(NodeId, WireClientReply),
            }
            let outcome = loop {
                self.check_wall_budget("submit_withholding_reply wait");
                if let Some((from, reply)) = self.withheld_reply.take() {
                    break Outcome::Withheld(from, reply);
                }
                if let Some((from, reply)) = self.client_inbox.pop_front() {
                    break Outcome::Redirect(from, reply);
                }
                assert!(
                    has_tick_budget(self.now, op_tick_deadline),
                    "Failpoint A Propose seq={} timed out waiting for withheld reply (op_tick_deadline={op_tick_deadline}, now={})",
                    request.sequence,
                    self.now
                );
                self.step();
            };
            self.withhold_reply_for = None;
            assert!(
                self.client_inbox.is_empty(),
                "Failpoint A violated: reply or stray frame remained in client_inbox: {:?}",
                self.client_inbox
            );

            match outcome {
                Outcome::Withheld(
                    from,
                    WireClientReply::Answer {
                        request: ans_req,
                        answer,
                    },
                ) => {
                    assert_eq!(from, target, "withheld reply sender mismatch");
                    assert_eq!(ans_req, request, "withheld reply request mismatch");
                    if matches!(answer, WireAnswer::Unknown) {
                        panic!(
                            "inconclusive: Failpoint A withheld Propose seq={} on node {target} (attempt {attempts}, tick {}) returned WireAnswer::Unknown; refusing silent retry because proposal outcome is ambiguous",
                            request.sequence, self.now
                        );
                    }
                    let WireAnswer::Applied(reply_bytes) = answer else {
                        panic!(
                            "Failpoint A seq={} expected Applied, got {answer:?}",
                            request.sequence
                        );
                    };
                    let post_status = self.refresh_status(target);
                    assert!(
                        post_status.leads,
                        "inconclusive: Failpoint A leader {target} stepped down before pre-kill capture (term={}, seq={})",
                        post_status.term, request.sequence
                    );
                    return (target, post_status.term, reply_bytes);
                }
                Outcome::Redirect(from, WireClientReply::NotLeader { leader }) => {
                    assert_eq!(from, target, "NotLeader sender mismatch");
                    self.redirects_observed = self.redirects_observed.checked_add(1).unwrap();
                    if let Some(hint) = leader
                        && hint < SERVERS
                        && self.nodes[hint as usize].is_some()
                    {
                        target = hint;
                    } else {
                        target = self
                            .wait_for_leader_until(
                                op_tick_deadline,
                                "submit_withholding_reply redirect",
                            )
                            .0;
                    }
                    if has_tick_budget(self.now, op_tick_deadline) {
                        self.step();
                    }
                }
                Outcome::Withheld(_, other) | Outcome::Redirect(_, other) => {
                    panic!(
                        "unexpected Failpoint A reply for seq {}: {other:?}",
                        request.sequence
                    );
                }
            }
        }
        panic!(
            "Failpoint A request {} exceeded retry/tick budget (attempts={attempts}, op_tick_deadline={op_tick_deadline}, now={})",
            request.sequence, self.now
        );
    }

    /// Sends `Propose` to `leader` and intercepts its outbox WITHOUT routing
    /// any outgoing replication frames (Failpoint B). Verifies no redirect was
    /// emitted, decodes the unrouted peer `CoreMessage::Append` frames to
    /// attest the exact `(term0, k, op_id)` entry, and verifies local `received`
    /// progress with `committed < k` and `applied < k`.
    pub(super) fn propose_without_routing(
        &mut self,
        leader: NodeId,
        request: Request,
        payload: &[u8],
    ) -> (OpIdentity, usize) {
        assert!(
            self.client_inbox.is_empty(),
            "stale client_inbox before Failpoint B propose_without_routing: {:?}",
            self.client_inbox
        );
        let before = self.refresh_status(leader);
        assert!(
            before.leads,
            "node {leader} must lead before propose_without_routing"
        );
        let received_before = before.received.unwrap_or(0);

        let deadline = self.global_deadline;
        let resp = self.nodes[leader as usize].as_mut().unwrap().call(
            &IpcCommand::Propose {
                client: CLIENT,
                request,
                payload: payload.to_vec(),
            },
            deadline,
        );
        let IpcResponse::Step { status, outbox } = resp else {
            panic!("leader {leader} expected Step on Propose, got {resp:?}");
        };
        self.nodes[leader as usize].as_mut().unwrap().last_status = status.clone();
        self.observe_status(&status);

        // Inspect every outbox item without routing any of them:
        // must have NO client redirect/reply and at least one peer Append frame
        // carrying our exact Envelope::Request at (term0, k).
        let mut inspect_gate = PeerGate::new(self.cluster_id);
        let mut matched_identity: Option<OpIdentity> = None;
        let mut unrouted_peer_append_frames = 0usize;

        for item in &outbox {
            match item {
                WireOutboxItem::PeerFrame { to, frame } => {
                    assert_ne!(
                        *to, leader,
                        "Failpoint B outbox PeerFrame targeted leader itself"
                    );
                    let (adm, decoded) = admit_and_decode_peer_frame(&mut inspect_gate, frame);
                    assert_eq!(
                        adm,
                        Admission::Admit,
                        "Failpoint B outbox PeerFrame failed PeerGate inspection"
                    );
                    let (sender, msg) = decoded
                        .unwrap_or_else(|| panic!("Failpoint B outbox PeerFrame decode failed"));
                    assert_eq!(sender, leader, "Failpoint B PeerFrame sender mismatch");
                    if matches!(msg.core, CoreMessage::Append { .. }) {
                        let mut frame_carries_op = false;
                        for entry in &msg.entries {
                            if let Ok(Envelope::Request {
                                request: env_req,
                                command: env_cmd,
                            }) = Envelope::decode(&entry.payload)
                                && env_req == request
                                && env_cmd == payload
                            {
                                let id = OpIdentity {
                                    term: entry.term,
                                    index: entry.index,
                                    op_id: request.sequence,
                                };
                                if let Some(prev) = matched_identity {
                                    assert_eq!(
                                        prev, id,
                                        "inconsistent entry identity across Failpoint B peer frames"
                                    );
                                } else {
                                    matched_identity = Some(id);
                                }
                                frame_carries_op = true;
                            }
                        }
                        if frame_carries_op {
                            unrouted_peer_append_frames += 1;
                        }
                    }
                }
                WireOutboxItem::ClientReply { reply, .. } => {
                    panic!(
                        "Failpoint B propose_without_routing received unexpected ClientReply (redirect/refusal): {reply:?}"
                    );
                }
                other => {
                    panic!(
                        "Failpoint B propose_without_routing received unexpected outbox item: {other:?}"
                    );
                }
            }
        }

        let op_identity = matched_identity.unwrap_or_else(|| {
            panic!("Failpoint B propose_without_routing produced no peer Append frame carrying the proposed request")
        });
        assert!(
            unrouted_peer_append_frames >= 1,
            "Failpoint B requires >= 1 unrouted peer Append frame"
        );
        assert_eq!(
            op_identity.term, status.term,
            "Failpoint B proposed entry term mismatch"
        );
        assert!(
            op_identity.index > received_before,
            "Failpoint B local progress not justified: index {} <= received_before {received_before}",
            op_identity.index
        );
        assert_eq!(
            status.received,
            Some(op_identity.index),
            "Failpoint B leader received {:?} != proposed index {}",
            status.received,
            op_identity.index
        );
        assert!(
            status.committed.unwrap_or(0) < op_identity.index
                && status.applied.unwrap_or(0) < op_identity.index,
            "Failpoint B entry {} unexpectedly committed/applied without routing",
            op_identity.index
        );
        // Intentionally drop all outgoing replication frames so 0 frames carrying k are routed.
        (op_identity, unrouted_peer_append_frames)
    }

    /// Terminates one owned child process via `SIGKILL` (`Child::kill` + bounded
    /// `try_wait`) and discards all queued messages to/from it.
    pub(super) fn sigkill_node(&mut self, id: NodeId) -> (u32, i32, usize) {
        let mut proc = self.nodes[id as usize]
            .take()
            .unwrap_or_else(|| panic!("node {id} already stopped"));
        proc.send_sigkill_only();
        self.kills_issued = self.kills_issued.checked_add(1).unwrap();
        let (pid, sig) = proc.wait_and_verify_sigkill();

        let before_q = self.queue.len();
        self.queue.retain(|r| {
            let (from, to) = r.endpoints();
            from != id && to != id
        });
        let before_c = self.client_inbox.len();
        self.client_inbox.retain(|(from, _)| *from != id);
        let discarded = (before_q - self.queue.len()) + (before_c - self.client_inbox.len());
        (pid, sig, discarded)
    }

    /// Terminates ALL THREE owned child processes without waiting between kills,
    /// then reaps all three and asserts `signal == 9` on each.
    pub(super) fn sigkill_all_three(&mut self) -> [(u32, i32); SERVERS as usize] {
        let mut procs: Vec<ChildProcess> = (0..SERVERS)
            .map(|id| {
                self.nodes[id as usize].take().unwrap_or_else(|| {
                    panic!("node {id} was not running before whole-cluster kill")
                })
            })
            .collect();

        // Issue SIGKILL to all three without waiting between kills.
        for proc in &mut procs {
            proc.send_sigkill_only();
            self.kills_issued = self.kills_issued.checked_add(1).unwrap();
        }
        // Reap and verify signal == 9 for all three.
        let mut results = [(0u32, 0i32); SERVERS as usize];
        for (idx, proc) in procs.iter_mut().enumerate() {
            results[idx] = proc.wait_and_verify_sigkill();
        }
        self.queue.clear();
        self.client_inbox.clear();
        results
    }

    /// Reopens `id` as a fresh owned test child process on the same private dir,
    /// verifying new PID, disk manifest continuity, and non-regression of term
    /// and commit index.
    pub(super) fn reopen_node(
        &mut self,
        dirs: &TrialDirs,
        id: NodeId,
        pre_kill: PreKillSnapshot,
    ) -> u32 {
        assert!(self.nodes[id as usize].is_none(), "node {id} still running");
        let nonce = next_unique_nonce(&mut self.rng);
        let proc = ChildProcess::spawn(
            id,
            dirs.node_dir(id),
            SpawnMode::Reopen,
            self.cluster_id,
            nonce,
            self.global_deadline,
        );
        assert_ne!(
            proc.pid, pre_kill.pid,
            "reopened node {id} must have a new pid"
        );
        assert!(
            self.seen_pids.insert(proc.pid),
            "reopened pid {} collided with an earlier pid",
            proc.pid
        );
        assert_eq!(
            proc.pre_open_manifest_hash, pre_kill.manifest_hash,
            "reopened node {id} disk manifest mismatch (stale or fresh dir suspected)"
        );
        assert!(
            proc.last_status.term >= pre_kill.term,
            "reopened node {id} term regressed: {} < {}",
            proc.last_status.term,
            pre_kill.term
        );
        assert!(
            proc.last_status.committed.unwrap_or(0) >= pre_kill.committed.unwrap_or(0),
            "reopened node {id} commit index regressed: {:?} < {:?}",
            proc.last_status.committed,
            pre_kill.committed
        );
        let new_pid = proc.pid;
        self.nodes[id as usize] = Some(proc);
        new_pid
    }

    /// Steps all 3 live nodes until every node has applied exactly
    /// `expected_ops` commands and all 3 share the exact same `applied` index.
    /// Immediately rejects any node whose `apply_count` overshoots `expected_ops`.
    pub(super) fn wait_for_all_catchup(&mut self, expected_ops: usize) -> u64 {
        let tick_deadline = self.now.checked_add(CATCHUP_DEADLINE_TICKS).unwrap();
        let expected_u64 = u64::try_from(expected_ops).unwrap();
        loop {
            self.check_wall_budget("wait_for_all_catchup");
            let mut statuses = Vec::with_capacity(SERVERS as usize);
            for id in 0..SERVERS {
                let s = self.refresh_status(id);
                assert!(
                    s.apply_count <= expected_u64,
                    "immediate overshoot rejected on node {id}: apply_count={} > expected={expected_u64}",
                    s.apply_count
                );
                statuses.push(s);
            }
            if statuses.iter().all(|s| s.apply_count == expected_u64)
                && let Some(first_idx) = statuses[0].applied
                && statuses.iter().all(|s| s.applied == Some(first_idx))
            {
                return first_idx;
            }
            assert!(
                has_tick_budget(self.now, tick_deadline),
                "cluster failed to catch up to {expected_ops} ops within {CATCHUP_DEADLINE_TICKS} ticks (now={})",
                self.now
            );
            self.step();
        }
    }

    pub(super) fn shutdown_all_cleanly(&mut self) {
        let deadline = self.global_deadline;
        for id in 0..SERVERS {
            if let Some(mut node) = self.nodes[id as usize].take() {
                node.shutdown_cleanly(deadline);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_for(node_id: NodeId, term: u64, leads: bool) -> NodeStatus {
        NodeStatus {
            pid: 1000 + node_id,
            node_id,
            is_up: true,
            halted: false,
            early_sends: 0,
            term,
            leads,
            received: Some(10),
            committed: Some(10),
            applied: Some(10),
            apply_count: 2,
            gate_dropped: 0,
        }
    }

    #[test]
    fn wire_answer_unknown_fails_closed_as_inconclusive_without_retry() {
        let req = Request::new(u64::from(CLIENT), 1, 5, 5);
        let reply = WireClientReply::Answer {
            request: req,
            answer: WireAnswer::Unknown,
        };
        let err = classify_propose_reply(req, reply.clone(), true, 1, 1, 42, "submit_request")
            .unwrap_err();
        assert!(err.contains("inconclusive"), "unexpected err: {err}");
        assert!(err.contains("WireAnswer::Unknown"), "unexpected err: {err}");

        let err_assessed =
            classify_propose_reply(req, reply, false, 1, 1, 42, "assessed second retry")
                .unwrap_err();
        assert!(
            err_assessed.contains("inconclusive"),
            "unexpected err: {err_assessed}"
        );
    }

    #[test]
    fn pre_proposal_not_leader_distinguished_between_normal_and_strict_modes() {
        let req = Request::new(u64::from(CLIENT), 1, 6, 6);
        let redirect = WireClientReply::NotLeader { leader: Some(2) };

        assert_eq!(
            classify_propose_reply(req, redirect.clone(), true, 1, 1, 50, "submit_request")
                .unwrap(),
            RequestReplyAction::PreProposalRedirect { hint: Some(2) }
        );

        let err = classify_propose_reply(
            req,
            redirect.clone(),
            false,
            1,
            1,
            50,
            "assessed second retry",
        )
        .unwrap_err();
        assert!(err.contains("inconclusive"), "unexpected err: {err}");
        assert!(err.contains("NotLeader"), "unexpected err: {err}");
        assert!(
            !err.contains("invalid answer"),
            "valid redirect must not be misclassified as invalid answer: {err}"
        );

        // Distinguish invalid answers (request correlation mismatch / wrong reply variant)
        // from inconclusive redirects.
        let wrong_req = Request::new(u64::from(CLIENT), 1, 99, 99);
        let mismatch = WireClientReply::Answer {
            request: wrong_req,
            answer: WireAnswer::Retained(vec![0u8; 16]),
        };
        let err_mismatch =
            classify_propose_reply(req, mismatch, false, 1, 1, 50, "assessed second retry")
                .unwrap_err();
        assert!(
            err_mismatch.contains("invalid answer"),
            "unexpected err: {err_mismatch}"
        );
        assert!(
            !err_mismatch.contains("inconclusive"),
            "correlation mismatch must not be classified inconclusive: {err_mismatch}"
        );

        let unexpected_variant = WireClientReply::RegisterRefused;
        let err_variant = classify_propose_reply(
            req,
            unexpected_variant,
            false,
            1,
            1,
            50,
            "assessed second retry",
        )
        .unwrap_err();
        assert!(
            err_variant.contains("invalid answer"),
            "unexpected err: {err_variant}"
        );
    }

    #[test]
    fn strict_registration_rejects_redirect_and_invalid_reply() {
        let redirect = WireClientReply::NotLeader { leader: Some(2) };
        assert_eq!(
            classify_register_reply(redirect.clone(), true, 0, 1, 10, "register_client").unwrap(),
            RegisterReplyAction::Redirect { hint: Some(2) }
        );

        let err_redirect =
            classify_register_reply(redirect, false, 0, 1, 10, "no-fault baseline").unwrap_err();
        assert!(
            err_redirect.contains("inconclusive") && err_redirect.contains("NotLeader"),
            "unexpected err: {err_redirect}"
        );

        let err_refused = classify_register_reply(
            WireClientReply::RegisterRefused,
            false,
            0,
            1,
            10,
            "no-fault baseline",
        )
        .unwrap_err();
        assert!(
            err_refused.contains("invalid answer") && err_refused.contains("RegisterRefused"),
            "unexpected err: {err_refused}"
        );
    }

    #[test]
    fn expected_leader_status_rejects_identity_term_and_stepdown_changes() {
        let ok = status_for(1, 3, true);
        assert!(verify_expected_leader_status(1, 3, &ok, "test").is_ok());

        let wrong_node = status_for(2, 3, true);
        let err = verify_expected_leader_status(1, 3, &wrong_node, "test").unwrap_err();
        assert!(
            err.contains("leader identity mismatch"),
            "unexpected err: {err}"
        );

        let wrong_term = status_for(1, 4, true);
        let err = verify_expected_leader_status(1, 3, &wrong_term, "test").unwrap_err();
        assert!(err.contains("inconclusive"), "unexpected err: {err}");

        let stepped_down = status_for(1, 3, false);
        let err = verify_expected_leader_status(1, 3, &stepped_down, "test").unwrap_err();
        assert!(err.contains("inconclusive"), "unexpected err: {err}");
    }

    #[test]
    fn tick_budget_stops_at_deadline() {
        assert!(has_tick_budget(99, 100));
        assert!(!has_tick_budget(100, 100));
        assert!(!has_tick_budget(101, 100));
    }
}
