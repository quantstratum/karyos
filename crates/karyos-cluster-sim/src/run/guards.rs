// SPDX-License-Identifier: Apache-2.0

//! Replicated guards in a run, and the guard kill (R-CORE-4's second
//! phase, karyos#748; owner decision D67; quantstratum-docs:
//! karyos/design/public-simulation-surface.md §3.6).
//!
//! With [`Guards`] in its scenario, a run hosts on every server what a
//! Cluster host runs beside the node: the shipped node with its replicated
//! guards ([`karyos_cluster::node::ClusterNode::with_guards`], karyos#683)
//! and the agent's delivery loop
//! ([`karyos_cluster::guard_delivery::GuardDelivery`]) over the consumer's
//! [`ManagedPort`], the control path of that server's driver. An agent's
//! recovery close goes to every server, as an agent's Cluster client would
//! try each. The run plays the operator: it defines each managed guard and
//! keeps it open, reopening it at the fence the leader's table shows,
//! until a [`Fault::GuardKill`](super::Fault::GuardKill) closes it for
//! good.
//!
//! **Where the published check ends.** The run has no driver: this crate
//! is published and `karyos-driver` is not, so it never depends on it. The
//! kill is followed through the replicated guards to every replica's
//! table, and from each server's loop to the consumer's port: the
//! commands the port was sent and the word it reported are in the history,
//! and [`check`](super::check) reads them. Whether a driver behind the
//! port stops sending is not checked here. That proof is the consumer's,
//! with its own driver behind its port; the core checks it for its own
//! driver in `crates/karyos-sim/tests/guard_kill.rs`.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::rc::Rc;

use karyos_cluster::custom::Custom;
use karyos_cluster::guard_delivery::{
    GuardDelivery, ManagedPort, Proposer, Response, check_operator_close,
};
use karyos_cluster::guard_follower::{CommandId, FollowerConfig, GuardFollower, ManagedCommand};
use karyos_cluster::guards::{Guard, GuardBounds, GuardEffect, GuardEntry, GuardTable, Lease};
use karyos_cluster::node::GuardChange;
use karyos_cluster::service::ClusteredService;

use super::LEADER_WAIT;
use crate::delivery::DeliveryServer;
use crate::net::NodeId;

#[cfg(test)]
mod tests;

/// The run's operator numbers its reopens from here: a
/// [`Fault::GuardKill`](super::Fault::GuardKill)'s operation is below it.
pub const REOPEN_OPERATIONS: u64 = 1 << 62;

/// The reason of the run's operator's reopens, for audit.
pub const REOPEN_REASON: u32 = 1;

/// The policy version the run's operator defines a guard with.
pub const DEFINE_POLICY: u32 = 1;

/// Steps the run's operator waits for an entry it proposed to apply
/// before it proposes it again.
pub const OPERATOR_RETRY: u64 = 400;

/// Server `s`'s agent proposes its recovery closes as requester
/// `AGENT_REQUESTERS + s`.
pub const AGENT_REQUESTERS: u64 = 1 << 32;

/// A server's simulated time, as its driver's host clock reads it: a
/// driver that keeps cutoffs behind a [`GuardPorts`] port reads this, so
/// the run stays a function of its seed.
#[derive(Debug, Clone, Default)]
pub struct HostClock(Rc<Cell<u64>>);

impl HostClock {
    /// The server's time now, in the run's ticks.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.0.get()
    }

    fn set(&self, now: u64) {
        self.0.set(now);
    }
}

/// The consumer's drivers, as the servers' agents reach them: one control
/// path per server. Cloned on every server; what the clones share (a
/// record, the drivers themselves) is the consumer's.
pub trait GuardPorts: Clone {
    /// A server's control path.
    type Port: ManagedPort;

    /// The control path of `server`'s driver, for an agent that starts:
    /// at the run's first step, and again after each restart of the
    /// server. A crash takes the server's node and agent down, not its
    /// driver, which is its own process: the port asked for after a
    /// restart reaches the same driver, whose state the consumer kept.
    /// `clock` reads `server`'s simulated time.
    fn port(&mut self, server: NodeId, clock: &HostClock) -> Self::Port;
}

/// No replicated guards in the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoGuards;

/// The port of [`NoGuards`]: no driver is behind it, and it refuses every
/// request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoPort;

/// [`NoPort`]'s refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no driver is behind this port")]
pub struct NoDriver;

impl ManagedPort for NoPort {
    type Error = NoDriver;

    fn attach(&mut self) -> Result<(), NoDriver> {
        Err(NoDriver)
    }

    fn send(
        &mut self,
        _guard: u64,
        _id: CommandId,
        _command: Option<ManagedCommand>,
    ) -> Result<u64, NoDriver> {
        Err(NoDriver)
    }

    fn poll(&mut self) -> Vec<Response> {
        Vec::new()
    }
}

impl GuardPorts for NoGuards {
    type Port = NoPort;

    fn port(&mut self, _server: NodeId, _clock: &HostClock) -> NoPort {
        NoPort
    }
}

/// The replicated guards of a run (see the module): the managed guards,
/// the consumer's ports and each agent's configuration. The guard table's
/// bounds are the scenario container's
/// ([`karyos_cluster::service::ContainerConfig::with_guards`]), and their
/// times are in the run's ticks.
#[derive(Debug, Clone)]
pub struct Guards<G> {
    /// The managed guards, each listed once: the run's operator defines
    /// each and keeps it open until its kill.
    pub guards: Vec<u64>,
    /// The consumer's ports, cloned on every server.
    pub ports: G,
    /// The operator's requester id, in the audit record of its entries.
    pub operator: u64,
    /// `δ`: the skew an agent allows between the Cluster's clock and its
    /// host's, in ticks.
    pub skew: u64,
    /// `θ`: how late a driver closes after its cutoff, in ticks.
    pub slack: u64,
    /// `σ`: the bound on the backend's handoff, in ticks.
    pub handoff: u64,
    /// Ticks after which an agent times out a managed command its port
    /// did not answer.
    pub timeout: u64,
}

impl<G> Guards<G> {
    /// `guards` behind `ports`: operator 1, a skew of 1 tick, a slack of
    /// 20, a handoff of 1 and a command timeout of 300.
    #[must_use]
    pub fn new(guards: Vec<u64>, ports: G) -> Self {
        Self {
            guards,
            ports,
            operator: 1,
            skew: 1,
            slack: 20,
            handoff: 1,
            timeout: 300,
        }
    }

    /// Whether the run can host these guards under `bounds`.
    ///
    /// # Errors
    ///
    /// What cannot run, in words: more guards than the table holds, a
    /// guard listed twice, a guard id or an operator id an entry cannot
    /// carry, or a lease that cannot pay the agents' margin.
    pub(super) fn validate(&self, bounds: GuardBounds) -> Result<(), String> {
        let fits = u32::try_from(self.guards.len()).is_ok_and(|count| count <= bounds.guards);
        if !fits {
            return Err(format!(
                "{} managed guards, and the table holds {}",
                self.guards.len(),
                bounds.guards
            ));
        }
        for (at, &guard) in self.guards.iter().enumerate() {
            // One operator entry per guard: a second one would keep the
            // guard open after the first's kill.
            if self.guards.iter().skip(at + 1).any(|&other| other == guard) {
                return Err(format!("guard {guard} is listed twice"));
            }
            // The operator's entries for this guard, as it will propose
            // them: its define, and a close under its requester id.
            let define = GuardEntry::Define {
                guard,
                policy: DEFINE_POLICY,
            };
            let close = GuardEntry::Close {
                guard,
                operation: 1,
                requester: self.operator,
                reason: REOPEN_REASON,
            };
            if let Err(error) = define.to_vec().and_then(|_| close.to_vec()) {
                return Err(format!(
                    "guard {guard} under operator {} does not encode: {error:?}",
                    self.operator
                ));
            }
        }
        FollowerConfig::new(AGENT_REQUESTERS, 1, self.skew, self.slack, self.handoff)
            .validate(bounds.lifetime, bounds.renew_every)
            .map_err(|error| error.to_string())
    }
}

/// The consumer's port, with what went through it kept for the history.
struct Recorded<P> {
    port: P,
    /// The commands it took: the guard and the command.
    sent: Vec<(u64, ManagedCommand)>,
    /// The answers it gave: the guard and its word.
    answered: Vec<(u64, u64)>,
}

impl<P: ManagedPort> ManagedPort for Recorded<P> {
    type Error = P::Error;

    fn attach(&mut self) -> Result<(), P::Error> {
        self.port.attach()
    }

    fn send(
        &mut self,
        guard: u64,
        id: CommandId,
        command: Option<ManagedCommand>,
    ) -> Result<u64, P::Error> {
        let correlation = self.port.send(guard, id, command)?;
        if let Some(command) = command {
            self.sent.push((guard, command));
        }
        Ok(correlation)
    }

    fn poll(&mut self) -> Vec<Response> {
        let answers = self.port.poll();
        self.answered.extend(
            answers
                .iter()
                .map(|answer| (answer.guard, answer.view.word)),
        );
        answers
    }
}

/// An agent's recovery closes, which its server sends to every server.
struct Proposals(Vec<GuardEntry>);

impl Proposer for Proposals {
    type Error = Infallible;

    fn propose(&mut self, entry: GuardEntry) -> Result<(), Infallible> {
        self.0.push(entry);
        Ok(())
    }
}

/// What a server's guards did in a step, for the history.
pub(super) enum Noted {
    /// Its table applied a guard's transition.
    Applied(Guard),
    /// Its agent sent its port a command.
    Sent {
        /// The guard.
        guard: u64,
        /// The command.
        command: ManagedCommand,
    },
    /// Its port reported a guard's word open or closed, a change.
    Word {
        /// The guard.
        guard: u64,
        /// Whether the word is open.
        open: bool,
    },
}

/// A server's side of the replicated guards: its agent's delivery loop
/// over the consumer's port.
pub(super) struct GuardHost<G: GuardPorts> {
    setup: Guards<G>,
    servers: u32,
    clock: HostClock,
    /// The agents started so far: each a new session.
    sessions: u64,
    agent: Option<GuardDelivery<Recorded<G::Port>, Proposals>>,
    attached: bool,
    /// Each guard's word as the port last reported it: open or closed.
    words: BTreeMap<u64, bool>,
    noted: Vec<Noted>,
}

impl<G: GuardPorts> GuardHost<G> {
    /// The guards' side of one of `servers` servers.
    pub(super) fn new(setup: Guards<G>, servers: u32) -> Self {
        Self {
            setup,
            servers,
            clock: HostClock::default(),
            sessions: 0,
            agent: None,
            attached: false,
            words: BTreeMap::new(),
            noted: Vec::new(),
        }
    }

    /// The server's time is `now`: its driver's host clock reads it.
    pub(super) fn at(&self, now: u64) {
        self.clock.set(now);
    }

    /// The server crashed: its agent goes down with it.
    pub(super) fn crash(&mut self) {
        self.agent = None;
        self.attached = false;
    }

    /// What it did since the last call.
    pub(super) fn take_noted(&mut self) -> Vec<Noted> {
        std::mem::take(&mut self.noted)
    }

    /// Starts an agent, a new session, over the port of `id`'s driver.
    fn start(&mut self, id: NodeId, bounds: GuardBounds) {
        // The session epoch: one per server and start, never reused.
        let Some(sessions) = self.sessions.checked_add(1) else {
            return;
        };
        let Some(epoch) = sessions
            .checked_mul(u64::from(self.servers))
            .and_then(|epoch| epoch.checked_add(u64::from(id)))
        else {
            return;
        };
        self.sessions = sessions;
        let config = FollowerConfig::new(
            AGENT_REQUESTERS.saturating_add(u64::from(id)),
            epoch,
            self.setup.skew,
            self.setup.slack,
            self.setup.handoff,
        );
        // An exhausted session epoch: no agent, and every guard of this
        // server stays as its driver has it.
        let Ok(follower) = GuardFollower::new(
            config,
            &self.setup.guards,
            bounds.lifetime,
            bounds.renew_every,
        ) else {
            return;
        };
        let port = Recorded {
            port: self.setup.ports.port(id, &self.clock),
            sent: Vec::new(),
            answered: Vec::new(),
        };
        self.agent = Some(GuardDelivery::new(
            follower,
            port,
            Proposals(Vec::new()),
            &self.setup.guards,
            self.setup.timeout,
        ));
        self.attached = false;
    }

    /// The host's duty after the node's, at the server's time `now`: the
    /// agent is started when there is none, takes what became of the
    /// guard table, and steps; its recovery closes are proposed here and
    /// left in `out` for the other servers.
    pub(super) fn step<S: ClusteredService + Clone>(
        &mut self,
        id: NodeId,
        now: u64,
        node: &mut DeliveryServer<Custom, S>,
        out: &mut Vec<GuardEntry>,
    ) {
        if !node.is_up() {
            return;
        }
        if self.agent.is_none() {
            self.start(id, node.container().guards().bounds());
        }
        let changes = node.take_guard_changes();
        for change in &changes {
            if let GuardChange::Applied { effects, .. } = change {
                for effect in effects {
                    if let GuardEffect::Guard { guard, .. } = effect {
                        self.noted.push(Noted::Applied(*guard));
                    }
                }
            }
        }
        let Some(agent) = self.agent.as_mut() else {
            return;
        };
        for change in changes {
            match change {
                GuardChange::Install { index, table } => agent.install(index, table),
                GuardChange::Applied { effects, .. } => {
                    for effect in effects {
                        agent.effect(effect);
                    }
                }
            }
        }
        // Nothing is decided until an attach succeeds: one that failed is
        // tried again on the next step.
        if !self.attached {
            self.attached = agent.attach().is_ok();
        }
        if !self.attached {
            return;
        }
        let _ = agent.step(now);
        let port = agent.port_mut();
        // The answers came before the commands of this step.
        for (guard, word) in port.answered.drain(..) {
            let open = word.is_multiple_of(2);
            if self.words.insert(guard, open) != Some(open) {
                self.noted.push(Noted::Word { guard, open });
            }
        }
        for (guard, command) in port.sent.drain(..) {
            self.noted.push(Noted::Sent { guard, command });
        }
        for entry in agent.proposer_mut().0.drain(..) {
            let _ = node.propose_guard(entry);
            out.push(entry);
        }
    }
}

/// What the leader's guard table shows the operator.
pub(super) struct Table {
    /// Whether the bounds applied.
    logged: bool,
    /// Whether the lease is active.
    active: bool,
    guards: Vec<Guard>,
}

impl Table {
    /// `table`, as the operator reads it.
    pub(super) fn of(table: &GuardTable) -> Self {
        Self {
            logged: table.bounds_logged(),
            active: matches!(table.lease(), Lease::Active { .. }),
            guards: table.guards().to_vec(),
        }
    }
}

/// What the operator last asked for a guard that is not open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Define,
    Reopen { fence: u64 },
}

/// A kill the operator took.
struct Kill {
    operation: u64,
    reason: u32,
    /// The step it was taken at.
    since: u64,
    /// The step its close was last proposed at.
    proposed: Option<u64>,
    /// Whether a server applied its close.
    applied: bool,
}

struct Operated {
    guard: u64,
    asked: Option<(Ask, u64)>,
    kill: Option<Kill>,
}

/// What became of a kill at a step.
pub(super) enum Acted {
    /// Its close was proposed on the leader for the first time.
    Killed {
        /// The guard.
        guard: u64,
        /// The kill's operation.
        operation: u64,
        /// Its reason.
        reason: u32,
    },
    /// No leader whose table has the guard took it in time.
    Skipped {
        /// The guard.
        guard: u64,
        /// The kill's operation.
        operation: u64,
        /// Its reason.
        reason: u32,
    },
}

/// The run's operator: it defines each managed guard and keeps it open
/// until its kill, then closes it for good.
pub(super) struct Operator {
    requester: u64,
    next_reopen: u64,
    guards: Vec<Operated>,
}

impl Operator {
    /// An operator of `guards`, with requester id `requester`.
    pub(super) fn new(requester: u64, guards: &[u64]) -> Self {
        Self {
            requester,
            next_reopen: REOPEN_OPERATIONS,
            guards: guards
                .iter()
                .map(|&guard| Operated {
                    guard,
                    asked: None,
                    kill: None,
                })
                .collect(),
        }
    }

    /// Takes a kill of `guard` at `step`: `false`, and nothing taken, for
    /// a guard that is not managed or was killed already, an operation at
    /// or past [`REOPEN_OPERATIONS`], or an operation or a reason an
    /// operator's close cannot carry.
    pub(super) fn kill(&mut self, step: u64, guard: u64, operation: u64, reason: u32) -> bool {
        let entry = GuardEntry::Close {
            guard,
            operation,
            requester: self.requester,
            reason,
        };
        if operation >= REOPEN_OPERATIONS
            || check_operator_close(&entry).is_err()
            || entry.to_vec().is_err()
        {
            return false;
        }
        match self.guards.iter_mut().find(|g| g.guard == guard) {
            Some(operated) if operated.kill.is_none() => {
                operated.kill = Some(Kill {
                    operation,
                    reason,
                    since: step,
                    proposed: None,
                    applied: false,
                });
                true
            }
            _ => false,
        }
    }

    /// A server applied this transition of a guard: a kill's close, once
    /// seen applied, is proposed no more.
    pub(super) fn applied(&mut self, guard: &Guard) {
        let requester = self.requester;
        if let Some(kill) = self
            .guards
            .iter_mut()
            .find(|g| g.guard == guard.guard)
            .and_then(|g| g.kill.as_mut())
            && guard.last.operation == kill.operation
            && guard.last.requester == requester
        {
            kill.applied = true;
        }
    }

    /// The operator's step: reading the leader's `table` (`None` without
    /// a leader), it proposes through `propose`, which says whether the
    /// leader took the entry.
    pub(super) fn step(
        &mut self,
        step: u64,
        table: Option<&Table>,
        mut propose: impl FnMut(GuardEntry) -> bool,
    ) -> Vec<Acted> {
        let Self {
            requester,
            next_reopen,
            guards,
        } = self;
        let mut acted = Vec::new();
        for operated in guards {
            let guard = operated.guard;
            let seen = table.and_then(|table| table.guards.iter().find(|g| g.guard == guard));
            if let Some(kill) = operated.kill.as_mut() {
                if kill.applied {
                    continue;
                }
                let (operation, reason) = (kill.operation, kill.reason);
                let due = kill
                    .proposed
                    .is_none_or(|at| step.saturating_sub(at) >= OPERATOR_RETRY);
                if seen.is_some()
                    && due
                    && propose(GuardEntry::Close {
                        guard,
                        operation,
                        requester: *requester,
                        reason,
                    })
                {
                    if kill.proposed.is_none() {
                        acted.push(Acted::Killed {
                            guard,
                            operation,
                            reason,
                        });
                    }
                    kill.proposed = Some(step);
                }
                if kill.proposed.is_none() && step.saturating_sub(kill.since) >= LEADER_WAIT {
                    acted.push(Acted::Skipped {
                        guard,
                        operation,
                        reason,
                    });
                    operated.kill = None;
                }
                continue;
            }
            let Some(table) = table.filter(|table| table.logged) else {
                continue;
            };
            let (ask, entry) = match seen {
                None => (
                    Ask::Define,
                    GuardEntry::Define {
                        guard,
                        policy: DEFINE_POLICY,
                    },
                ),
                // A reopen applies only under an active lease.
                Some(seen) if !seen.open() && table.active => (
                    Ask::Reopen { fence: seen.fence },
                    GuardEntry::Reopen {
                        guard,
                        fence: seen.fence,
                        operation: *next_reopen,
                        requester: *requester,
                        reason: REOPEN_REASON,
                    },
                ),
                Some(_) => continue,
            };
            // The same entry again only after a wait; another (a fence
            // that moved) at once.
            let due = operated.asked.is_none_or(|(asked, at)| {
                asked != ask || step.saturating_sub(at) >= OPERATOR_RETRY
            });
            if due && propose(entry) {
                operated.asked = Some((ask, step));
                if matches!(ask, Ask::Reopen { .. }) {
                    // Each reopen is a new operation: the table takes a
                    // repeated one as a retry and changes nothing. They
                    // count from 2^62, one per proposal, so a run never
                    // reaches the tokens' range at 2^63.
                    *next_reopen = next_reopen.saturating_add(1);
                }
            }
        }
        acted
    }
}
