// SPDX-License-Identifier: Apache-2.0

//! A run of the shipped Cluster under core faults (R-CORE-4, karyos#748;
//! quantstratum-docs: karyos/design/public-simulation-surface.md §3.2).
//!
//! A consumer describes a [`Scenario`]: the servers, the clients and the
//! commands each sends, the seed, the links, each server's clock drift and
//! a schedule of [`Fault`]s at steps. It plugs in its own
//! `ClusteredService`, which runs on every server inside the shipped node
//! ([`karyos_cluster::node::ClusterNode`]) behind the shipped core
//! ([`karyos_cluster::custom::Custom`], ADR-0105), and, through the same
//! service slot, an optional [`Sidecar`] on every node: product code with
//! its own messages over the simulated network, which is how a product
//! supplies what the core does not model (the Sequencer's ingress
//! publications and its sequenced stream, hooks 4 and 5 of the design;
//! owner decision D66). [`run`] returns the [`History`]: what the clients
//! submitted and were answered, with steps, the leader of each term, and
//! each fault as it fired, plus each server's service. [`check`] runs the
//! core's own checks over it.
//!
//! The faults are the core's only (no product fault hook): a crash and a
//! restart, partitions, a clock step, a crash of the leader at the point
//! between an entry's commit and its response's release (hook 1), a
//! delayed apply (hook 2), a leader clock step (hook 3), and the loss of
//! the next response to a client. Storage faults are not exposed (design
//! §4).
//!
//! With [`Guards`] in the scenario, every server also runs the replicated
//! guards (karyos#683) and an agent's delivery loop over the consumer's
//! [`GuardPorts`] port, and the schedule may carry the guard kill
//! ([`Fault::GuardKill`]; design §3.6, owner decision D67): the operator's
//! close through the replicated guards on the leader, delivered through
//! each server's port. The run has no driver, so the history and
//! [`check`] follow a kill up to its delivery to the port and no further:
//! that a driver behind the port stops sending is the consumer's to prove
//! with its own driver.
//!
//! A run is a function of its scenario and seed: the same ones give the
//! same history and digest ([`History::digest`]). The service, the
//! sidecar and the ports must not read wall time or spawn threads; one
//! that does is outside that guarantee.

use std::collections::BTreeMap;
use std::fmt::Debug;

use karyos_archive::segment::Geometry;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::ConsensusCore;
use karyos_cluster::guard_follower::ManagedCommand;
use karyos_cluster::guards::{Guard, GuardEntry};
use karyos_cluster::service::{ClusteredService, ContainerConfig};

use crate::Failure;
use crate::cluster::{ClusterSim, Node, Outbox};
use crate::delivery::{Answer, Delivery, DeliveryClient, DeliveryServer};
use crate::disk::{SimDisk, Survives};
use crate::net::{LinkConfig, NodeId};

mod guards;

pub use guards::{
    AGENT_REQUESTERS, DEFINE_POLICY, GuardPorts, Guards, HostClock, NoDriver, NoGuards, NoPort,
    OPERATOR_RETRY, REOPEN_OPERATIONS, REOPEN_REASON,
};
use guards::{Acted, GuardHost, Noted, Operator, Table};

/// The shipped core's messages.
pub type CoreMessage = <Custom as ConsensusCore>::Message;

/// Steps a leader-relative fault waits for a leader before it is skipped.
pub const LEADER_WAIT: u64 = 2_000;

/// A core fault, at a step of the schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// A server crashes: its memory is lost, its synced disk survives.
    Crash(NodeId),
    /// A crashed server restarts from its disk.
    Restart(NodeId),
    /// A server is cut from every other node, both ways.
    Isolate(NodeId),
    /// One direction between two nodes is cut.
    Cut {
        /// The sender.
        from: NodeId,
        /// The receiver.
        to: NodeId,
    },
    /// Every link between two groups is cut.
    Split {
        /// One side.
        left: Vec<NodeId>,
        /// The other.
        right: Vec<NodeId>,
    },
    /// Every link is restored.
    Heal,
    /// A server's clock moves ahead by `by` (hook 3 on a named server).
    ClockStep {
        /// The server.
        node: NodeId,
        /// How far ahead.
        by: u64,
    },
    /// A server holds its application from the committed entry `from` on,
    /// while its core keeps appending, replicating and committing and it
    /// keeps admitting requests (hook 2, a delayed apply).
    HoldApply {
        /// The server.
        node: NodeId,
        /// The first entry held.
        from: u64,
    },
    /// A held server applies what waited, in order.
    ReleaseApply(NodeId),
    /// The next response the cluster sends to client `client` is lost on
    /// its way (a one-shot client-link fault; owner decision D66): the
    /// client retries as it would after any lost reply.
    LoseNextResponse {
        /// The client.
        client: NodeId,
    },
    /// A fault on whichever server leads when it acts, waiting up to
    /// [`LEADER_WAIT`] steps for one.
    Leader(LeaderFault),
    /// The guard kill (design §3.6, owner decision D67): the operator
    /// closes the managed guard `guard` for good, with a
    /// [`GuardEntry::Close`] through the replicated guards on whichever
    /// server leads, and stops keeping it open. It waits up to
    /// [`LEADER_WAIT`] steps for a leader whose table has the guard, and
    /// proposes the close again every [`OPERATOR_RETRY`] steps until a
    /// server applies it. A repeated close can apply too: the table
    /// takes it as a retry that changes nothing, unless another close of
    /// the guard (a recovery close) landed between the copies, and then
    /// as a later close of the closed guard, one fence on. The kill
    /// holds from its first application. Skipped without [`Guards`] in
    /// the scenario, for
    /// a guard that is not managed or was killed already, for an
    /// operation that is 0 or at or past [`REOPEN_OPERATIONS`], and for a
    /// reason an operator's close cannot carry (0, or one reserved for a
    /// lapse or a recovery close).
    GuardKill {
        /// The managed guard.
        guard: u64,
        /// The close's operation id, in its audit record.
        operation: u64,
        /// The close's reason, in its audit record.
        reason: u32,
    },
}

/// What a [`Fault::Leader`] does to the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaderFault {
    /// It crashes.
    Crash,
    /// It is cut from every other node.
    Isolate,
    /// It crashes at the point between an entry's commit and the release
    /// of its response: the first time it would send a response to a
    /// client, it sends nothing and crashes (hook 1).
    CrashBeforeReply,
    /// Its clock moves ahead (hook 3).
    ClockStep(u64),
    /// It holds its application from entry `from` on (hook 2).
    HoldApply {
        /// The first entry held.
        from: u64,
    },
}

/// The product code a scenario runs beside the core on every node, with
/// its own messages over the simulated network (the service slot, design
/// §3.2; hooks 4 and 5). It sees its server's service as applied, and on
/// a client it may submit commands to the cluster after the client's own.
pub trait Sidecar<S>: Clone {
    /// Its messages.
    type Message: Clone + Debug;

    /// One step of its node at time `cx.now`.
    fn tick(&mut self, cx: &mut SidecarContext<'_, S, Self::Message>) {
        let _ = cx;
    }

    /// `message` from `from` arrives.
    fn deliver(
        &mut self,
        from: NodeId,
        message: Self::Message,
        cx: &mut SidecarContext<'_, S, Self::Message>,
    ) {
        let _ = (from, message, cx);
    }

    /// Its node crashes; what it keeps across the restart is its own.
    fn crash(&mut self) {}
}

/// No product code beside the core.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoSidecar;

impl<S> Sidecar<S> for NoSidecar {
    type Message = ();
}

/// Where a sidecar runs, and what it may see there.
#[derive(Debug)]
#[non_exhaustive]
pub enum Place<'a, S> {
    /// On a server.
    Server {
        /// Whether the server's core leads.
        leads: bool,
        /// The server's service, as applied.
        service: &'a S,
        /// The last index it applied.
        applied: Option<u64>,
    },
    /// On a client.
    Client,
}

/// A sidecar's view of its step.
#[derive(Debug)]
pub struct SidecarContext<'a, S, M> {
    /// Its node.
    pub node: NodeId,
    /// Its node's time.
    pub now: u64,
    /// Where it runs.
    pub place: Place<'a, S>,
    out: &'a mut Vec<(NodeId, M)>,
    submitted: &'a mut Vec<Vec<u8>>,
}

impl<S, M> SidecarContext<'_, S, M> {
    /// Sends `message` to `to` over the simulated network.
    pub fn send(&mut self, to: NodeId, message: M) {
        self.out.push((to, message));
    }

    /// On a client, queues `command` to send to the cluster after the
    /// client's own; on a server it does nothing.
    pub fn submit(&mut self, command: Vec<u8>) {
        if matches!(self.place, Place::Client) {
            self.submitted.push(command);
        }
    }
}

/// A run's description.
#[derive(Debug, Clone)]
pub struct Scenario<S, X = NoSidecar, G = NoGuards> {
    /// Its name, in a failure's report.
    pub name: &'static str,
    /// The servers, ids `0..servers`.
    pub servers: u32,
    /// The clients, ids from `servers` on, each with the commands it sends
    /// in order, one at a time, to the leader.
    pub clients: Vec<Vec<Vec<u8>>>,
    /// Every link's delay, loss, reorder and duplication.
    pub link: LinkConfig,
    /// Each server's clock drift, parts per million (missing: 0).
    pub drift_ppm: Vec<i64>,
    /// The steps the schedule spans; the run then goes on, with no fault,
    /// until every client is done or `quiet` more steps pass.
    pub steps: u64,
    /// The most steps after `steps`.
    pub quiet: u64,
    /// The faults, each at its step.
    pub schedule: Vec<(u64, Fault)>,
    /// The consumer's service, cloned on every server.
    pub service: S,
    /// Its container's configuration.
    pub config: ContainerConfig,
    /// The sidecar, cloned on every node.
    pub sidecar: X,
    /// The replicated guards: with them every server runs the guard
    /// table and an agent over the consumer's port, and the run's
    /// operator defines each managed guard and keeps it open until a
    /// [`Fault::GuardKill`]. `None`: no replicated guards.
    pub guards: Option<Guards<G>>,
}

impl<S: ClusteredService + Clone> Scenario<S> {
    /// `servers` servers and `clients`, healthy links, no fault, the
    /// default container: `steps` scheduled steps and as many quiet ones.
    #[must_use]
    pub fn new(name: &'static str, servers: u32, clients: Vec<Vec<Vec<u8>>>, service: S) -> Self {
        Self {
            name,
            servers,
            clients,
            link: LinkConfig::default(),
            drift_ppm: Vec::new(),
            steps: 2_000,
            quiet: 20_000,
            schedule: Vec::new(),
            service,
            config: ContainerConfig::default(),
            sidecar: NoSidecar,
            guards: None,
        }
    }
}

impl<S, X, G> Scenario<S, X, G> {
    /// The same scenario with `sidecar` on every node.
    #[must_use]
    pub fn with_sidecar<Y>(self, sidecar: Y) -> Scenario<S, Y, G> {
        Scenario {
            name: self.name,
            servers: self.servers,
            clients: self.clients,
            link: self.link,
            drift_ppm: self.drift_ppm,
            steps: self.steps,
            quiet: self.quiet,
            schedule: self.schedule,
            service: self.service,
            config: self.config,
            sidecar,
            guards: self.guards,
        }
    }

    /// The same scenario with the replicated guards `guards`.
    #[must_use]
    pub fn with_guards<H>(self, guards: Guards<H>) -> Scenario<S, X, H> {
        Scenario {
            name: self.name,
            servers: self.servers,
            clients: self.clients,
            link: self.link,
            drift_ppm: self.drift_ppm,
            steps: self.steps,
            quiet: self.quiet,
            schedule: self.schedule,
            service: self.service,
            config: self.config,
            sidecar: self.sidecar,
            guards: Some(guards),
        }
    }
}

/// One thing a run recorded, at its step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A fault acted, on `node` for a leader-relative one.
    Fault {
        /// The step.
        step: u64,
        /// The fault.
        fault: Fault,
        /// The server a leader-relative fault acted on.
        node: Option<NodeId>,
    },
    /// A fault was skipped: the server was already down, or up, or no
    /// leader appeared in time.
    Skipped {
        /// The step.
        step: u64,
        /// The fault.
        fault: Fault,
    },
    /// A server leads a term.
    Leading {
        /// The step.
        step: u64,
        /// The server.
        node: NodeId,
        /// The term.
        term: u64,
    },
    /// A server crashed at the point between a commit and its response
    /// (hook 1).
    CrashedBeforeReply {
        /// The step.
        step: u64,
        /// The server.
        node: NodeId,
    },
    /// A client sent a command for the first time.
    Submitted {
        /// The step.
        step: u64,
        /// The client.
        client: NodeId,
        /// Its sequence.
        sequence: u64,
        /// The command.
        command: Vec<u8>,
    },
    /// A response to a client was lost ([`Fault::LoseNextResponse`]).
    ResponseLost {
        /// The step.
        step: u64,
        /// The client.
        client: NodeId,
        /// The sequence it answered.
        sequence: u64,
    },
    /// A client took the outcome of a command.
    Answered {
        /// The step.
        step: u64,
        /// The client.
        client: NodeId,
        /// Its sequence.
        sequence: u64,
        /// The outcome.
        answer: Answer,
    },
    /// A server's guard table applied a transition of a guard: it was
    /// defined, closed (by the operator, a recovery close or a lapse) or
    /// reopened. `guard` is the guard after it, with its fence and the
    /// transition's audit record. A restart replays the log, so a
    /// restarted server records its transitions again.
    Guard {
        /// The step.
        step: u64,
        /// The server.
        node: NodeId,
        /// The guard as the transition left it.
        guard: Guard,
    },
    /// A server's agent sent its port a managed command: what the
    /// replicated guards delivered to that server's driver.
    GuardCommand {
        /// The step.
        step: u64,
        /// The server.
        node: NodeId,
        /// The guard.
        guard: u64,
        /// The command.
        command: ManagedCommand,
    },
    /// A server's port reported a guard's word open or closed, when that
    /// changed: what the driver behind the port says, not what it sends.
    GuardWord {
        /// The step.
        step: u64,
        /// The server.
        node: NodeId,
        /// The guard.
        guard: u64,
        /// Whether the word is open.
        open: bool,
    },
}

/// What a run recorded, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History<S> {
    /// The events.
    pub events: Vec<Event>,
    /// Each server's service at the end, if it was up.
    pub services: Vec<Option<S>>,
    /// Each server's guard table at the end, if it was up: its guards, in
    /// id order (empty without [`Guards`]).
    pub guards: Vec<Option<Vec<Guard>>>,
    /// Each server's applied entries since its last start.
    pub applied: Vec<Vec<Applied>>,
    /// Whether every client got an outcome for every command.
    pub done: bool,
    /// The scheduler's digest of the run: the same scenario and seed give
    /// the same digest.
    pub digest: u64,
}

/// An entry a server applied, as [`check`] compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// Its index.
    pub index: u64,
    /// Its term.
    pub term: u64,
    /// The 64-bit FNV-1a digest of the payload it applied.
    pub digest: u64,
    /// Its kind: `register`, `close`, `request`, `timer`,
    /// `configuration`, `bounds`, `guard` or `core`.
    pub kind: &'static str,
}

/// A violation of the core's checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Violation {
    /// Two servers led the same term.
    #[error("servers {first} and {second} both led term {term}")]
    TwoLeaders {
        /// The term.
        term: u64,
        /// The first leader.
        first: NodeId,
        /// The second.
        second: NodeId,
    },
    /// Two servers applied different entries at one index.
    #[error("servers {first} and {second} applied different entries at index {index}")]
    Diverged {
        /// The index.
        index: u64,
        /// One server.
        first: NodeId,
        /// The other.
        second: NodeId,
    },
    /// A client took two outcomes, or one for a command it never sent.
    #[error("client {client} took an unexpected outcome for sequence {sequence}")]
    Answer {
        /// The client.
        client: NodeId,
        /// The sequence.
        sequence: u64,
    },
    /// A guard kill that acted was applied by no server: the run ended
    /// with its close in no server's table.
    #[error("the kill of guard {guard} was applied by no server")]
    KillUnapplied {
        /// The guard.
        guard: u64,
    },
    /// Two servers applied a guard kill's close at one log index and at
    /// different fences.
    #[error("servers {first} and {second} applied the kill of guard {guard} at different fences")]
    KillDiverged {
        /// The guard.
        guard: u64,
        /// One server.
        first: NodeId,
        /// The other.
        second: NodeId,
    },
    /// A killed guard reopened: a server's table showed it open after
    /// the kill's close.
    #[error("guard {guard} reopened on server {node} after its kill")]
    Reopened {
        /// The guard.
        guard: u64,
        /// The server.
        node: NodeId,
    },
    /// A server that applied a kill's close and was up at the end did not
    /// deliver it: its port last reported the guard's word open, or
    /// never reported it.
    #[error("the kill of guard {guard} was not delivered to server {node}'s port")]
    KillUndelivered {
        /// The guard.
        guard: u64,
        /// The server.
        node: NodeId,
    },
}

/// The core's checks over a history: at most one leader per term, every
/// pair of servers applied the same entry (term and payload) at every
/// index both applied, each client took one outcome per command it
/// sent, after sending it, and each guard kill that acted
/// ([`Fault::GuardKill`]) held up to its delivery to the ports.
///
/// They are the core's safety checks, not a linearizability check, and
/// some are narrower than their names:
/// - leaderships are those the runner saw at the end of a step, so one
///   that began and ended within a step is not seen;
/// - an outcome is checked to be the only one for its command, not for
///   its value: what a command should have returned is the consumer's
///   (a linearizability checker over the history, as the Sequencer's);
/// - a guard kill is checked **up to its delivery to the port, and no
///   further** (owner decision D67): some server applied its close by
///   the end of the run; the servers that applied it at one log index
///   did so at one fence; no server's table showed the guard open after
///   its first application; and on each server that had applied it and
///   was up at the end, the port last reported the guard's word closed.
///   So a kill needs steps after it: one no server applied by the end
///   fails this check, and so does one a server applied whose port had
///   not yet reported the word closed. A server that had not applied it
///   by the end, cut off or only behind, is not judged: a run that
///   wants every server reached gives the kill the steps to get there
///   and reads [`History::guards`]. That a driver behind
///   the port stops sending once its word closed is **not** checked: the
///   run has no driver. It is the consumer's to prove with its own
///   driver behind its port (the core does so for its driver in
///   `crates/karyos-sim/tests/guard_kill.rs`).
///
/// # Errors
///
/// The first [`Violation`] found.
pub fn check<S>(history: &History<S>) -> Result<(), Violation> {
    let mut leaders = std::collections::BTreeMap::new();
    let mut sent = std::collections::BTreeSet::new();
    let mut answered = std::collections::BTreeSet::new();
    for event in &history.events {
        match event {
            Event::Leading { node, term, .. } => match leaders.insert(*term, *node) {
                Some(first) if first != *node => {
                    return Err(Violation::TwoLeaders {
                        term: *term,
                        first,
                        second: *node,
                    });
                }
                _ => {}
            },
            Event::Submitted {
                client, sequence, ..
            } => {
                let _ = sent.insert((*client, *sequence));
            }
            Event::Answered {
                client, sequence, ..
            } if !sent.contains(&(*client, *sequence))
                || !answered.insert((*client, *sequence)) =>
            {
                return Err(Violation::Answer {
                    client: *client,
                    sequence: *sequence,
                });
            }
            _ => {}
        }
    }
    let mut first_at = BTreeMap::new();
    for (server, applied) in history.applied.iter().enumerate() {
        let server = NodeId::try_from(server).unwrap_or(NodeId::MAX);
        for entry in applied {
            let identity = (entry.term, entry.digest, entry.kind);
            match first_at.get(&entry.index) {
                Some(&(other, seen)) if seen != identity => {
                    return Err(Violation::Diverged {
                        index: entry.index,
                        first: other,
                        second: server,
                    });
                }
                Some(_) => {}
                None => {
                    let _ = first_at.insert(entry.index, (server, identity));
                }
            }
        }
    }
    check_kills(history)
}

/// [`check`]'s guard kills: each one that acted, up to its delivery to
/// the ports.
fn check_kills<S>(history: &History<S>) -> Result<(), Violation> {
    for event in &history.events {
        let Event::Fault {
            fault: Fault::GuardKill {
                guard, operation, ..
            },
            ..
        } = event
        else {
            continue;
        };
        let (guard, operation) = (*guard, *operation);
        // The kill's close wherever a server recorded it: by log index,
        // the first server to show it there and the fence. Only the kill
        // carries its operation, so a guard that shows it is the guard it
        // closed. Its close can apply at more than one index (the
        // operator's repeated close, taken as a later one behind a
        // recovery close), so servers are compared index by index.
        let mut closes: BTreeMap<u64, (NodeId, u64)> = BTreeMap::new();
        for event in &history.events {
            let Event::Guard {
                node, guard: seen, ..
            } = event
            else {
                continue;
            };
            if seen.guard != guard || seen.last.operation != operation {
                continue;
            }
            if seen.open() {
                return Err(Violation::Reopened { guard, node: *node });
            }
            match closes.get(&seen.last.index) {
                Some(&(first, fence)) if fence != seen.fence => {
                    return Err(Violation::KillDiverged {
                        guard,
                        first,
                        second: *node,
                    });
                }
                Some(_) => {}
                None => {
                    let _ = closes.insert(seen.last.index, (*node, seen.fence));
                }
            }
        }
        // The kill holds from its first application: the lowest index.
        // It acted, so one no server applied did not happen by the end
        // of the run.
        let Some((&index, &(_, fence))) = closes.first_key_value() else {
            return Err(Violation::KillUnapplied { guard });
        };
        // Nothing reopens: no table shows the guard open past the kill.
        for event in &history.events {
            if let Event::Guard {
                node, guard: seen, ..
            } = event
                && seen.guard == guard
                && seen.open()
                && seen.last.index > index
            {
                return Err(Violation::Reopened { guard, node: *node });
            }
        }
        for (server, table) in history.guards.iter().enumerate() {
            let server = NodeId::try_from(server).unwrap_or(NodeId::MAX);
            // A fence at or past the kill's: this server applied it.
            let Some(seen) = table
                .iter()
                .flatten()
                .find(|seen| seen.guard == guard && seen.fence >= fence)
            else {
                continue;
            };
            if seen.open() {
                return Err(Violation::Reopened {
                    guard,
                    node: server,
                });
            }
            // Delivered: the port last reported the word closed.
            let word = history.events.iter().rev().find_map(|event| match event {
                Event::GuardWord {
                    node,
                    guard: reported,
                    open,
                    ..
                } if *node == server && *reported == guard => Some(*open),
                _ => None,
            });
            if word != Some(false) {
                return Err(Violation::KillUndelivered {
                    guard,
                    node: server,
                });
            }
        }
    }
    Ok(())
}

/// The run's messages: the node's, the sidecars', and the agents'.
#[derive(Debug, Clone, PartialEq)]
pub enum Wire<M> {
    /// Between cores, and between clients and servers.
    Node(Delivery<CoreMessage>),
    /// Between sidecars.
    Sidecar(M),
    /// An agent's recovery close, on its way to another server: an
    /// agent's Cluster client tries every server, and the leader takes it.
    Guard(GuardEntry),
}

/// A server: the shipped node, its sidecar, its agent of the replicated
/// guards, and its armed faults.
struct Server<S, X, G: GuardPorts> {
    node: DeliveryServer<Custom, S>,
    sidecar: X,
    /// Its side of the replicated guards, with [`Guards`] in the scenario.
    guards: Option<GuardHost<G>>,
    /// The servers, for its agent's recovery closes.
    servers: u32,
    crash_before_reply: bool,
    crash_due: bool,
    led: Option<u64>,
    /// Terms it took the lead of since the runner last looked.
    led_terms: Vec<u64>,
}

/// A client: its session and commands, its sidecar, a lost response armed.
struct Client<X> {
    client: DeliveryClient,
    sidecar: X,
    lose_next: bool,
    /// Sequences whose response was lost since the runner last looked.
    lost: Vec<u64>,
}

enum Member<S, X, G: GuardPorts> {
    Server(Box<Server<S, X, G>>),
    Client(Box<Client<X>>),
}

fn wrap<M>(inner: Outbox<Delivery<CoreMessage>>, out: &mut Outbox<Wire<M>>) {
    out.extend(inner.into_iter().map(|(to, m)| (to, Wire::Node(m))));
}

/// Whether `message` carries a response to a client.
fn is_response(message: &Delivery<CoreMessage>) -> bool {
    match message {
        Delivery::Answer { .. } => true,
        Delivery::Relay { message, .. } => is_response(message),
        _ => false,
    }
}

impl<S: ClusteredService + Clone, X: Sidecar<S>, G: GuardPorts> Server<S, X, G> {
    /// Its agent's step after the node's: what became of the guard table
    /// goes to the port, and its recovery closes to every server.
    fn guard_step(&mut self, id: NodeId, now: u64, out: &mut Outbox<Wire<X::Message>>) {
        let Some(host) = self.guards.as_mut() else {
            return;
        };
        let mut proposed = Vec::new();
        host.step(id, now, &mut self.node, &mut proposed);
        for entry in proposed {
            for to in (0..self.servers).filter(|&to| to != id) {
                out.push((to, Wire::Guard(entry)));
            }
        }
    }

    fn sidecar_step(
        &mut self,
        id: NodeId,
        now: u64,
        incoming: Option<(NodeId, X::Message)>,
        out: &mut Outbox<Wire<X::Message>>,
    ) {
        if !self.node.is_up() {
            return;
        }
        let mut sent = Vec::new();
        let mut ignored = Vec::new();
        let leads = self.node.core().is_some_and(ConsensusCore::leads);
        let mut cx = SidecarContext {
            node: id,
            now,
            place: Place::Server {
                leads,
                service: self.node.container().service(),
                applied: self.node.container().applied(),
            },
            out: &mut sent,
            submitted: &mut ignored,
        };
        match incoming {
            Some((from, message)) => self.sidecar.deliver(from, message, &mut cx),
            None => self.sidecar.tick(&mut cx),
        }
        out.extend(sent.into_iter().map(|(to, m)| (to, Wire::Sidecar(m))));
    }

    /// Hook 1: armed, the first time it would send a response to a client,
    /// it sends nothing at all and is due to crash.
    fn release(
        &mut self,
        inner: Outbox<Delivery<CoreMessage>>,
        out: &mut Outbox<Wire<X::Message>>,
    ) {
        if self.crash_before_reply && inner.iter().any(|(_, m)| is_response(m)) {
            self.crash_before_reply = false;
            self.crash_due = true;
            return;
        }
        wrap(inner, out);
    }

    fn observe(&mut self) {
        if let Some(core) = self.node.core()
            && core.leads()
            && self.led < Some(core.term())
        {
            self.led = Some(core.term());
            self.led_terms.push(core.term());
        }
    }
}

impl<X> Client<X> {
    fn sidecar_step<S>(
        &mut self,
        id: NodeId,
        now: u64,
        incoming: Option<(NodeId, X::Message)>,
        out: &mut Outbox<Wire<X::Message>>,
    ) where
        X: Sidecar<S>,
    {
        let mut sent = Vec::new();
        let mut submitted = Vec::new();
        let mut cx = SidecarContext {
            node: id,
            now,
            place: Place::Client,
            out: &mut sent,
            submitted: &mut submitted,
        };
        match incoming {
            Some((from, message)) => self.sidecar.deliver(from, message, &mut cx),
            None => self.sidecar.tick(&mut cx),
        }
        out.extend(sent.into_iter().map(|(to, m)| (to, Wire::Sidecar(m))));
        for command in submitted {
            self.client.push(command);
        }
    }
}

/// A member's id, which [`Node`] does not pass: kept beside it.
struct Slot<S, X, G: GuardPorts> {
    id: NodeId,
    member: Member<S, X, G>,
}

impl<S: ClusteredService + Clone, X: Sidecar<S>, G: GuardPorts> Node<Wire<X::Message>>
    for Slot<S, X, G>
{
    fn tick(&mut self, now: u64, out: &mut Outbox<Wire<X::Message>>) {
        let id = self.id;
        match &mut self.member {
            Member::Server(server) => {
                if let Some(host) = &server.guards {
                    host.at(now);
                }
                let mut inner = Vec::new();
                server.node.tick(now, &mut inner);
                server.release(inner, out);
                server.observe();
                if !server.crash_due {
                    server.guard_step(id, now, out);
                    server.sidecar_step(id, now, None, out);
                }
            }
            Member::Client(client) => {
                client.sidecar_step::<S>(id, now, None, out);
                let mut inner = Vec::new();
                client.client.tick(now, &mut inner);
                wrap(inner, out);
            }
        }
    }

    fn deliver(
        &mut self,
        from: NodeId,
        message: Wire<X::Message>,
        now: u64,
        out: &mut Outbox<Wire<X::Message>>,
    ) {
        let id = self.id;
        if let Member::Server(server) = &self.member
            && let Some(host) = &server.guards
        {
            host.at(now);
        }
        match (&mut self.member, message) {
            (Member::Server(server), Wire::Node(message)) => {
                let mut inner = Vec::new();
                server.node.deliver(from, message, now, &mut inner);
                server.release(inner, out);
                server.observe();
            }
            (Member::Server(server), Wire::Sidecar(message)) => {
                server.sidecar_step(id, now, Some((from, message)), out);
            }
            // Another server's agent's recovery close: the leader takes
            // it, any other server refuses it.
            (Member::Server(server), Wire::Guard(entry)) => {
                let _ = server.node.propose_guard(entry);
            }
            (Member::Client(_), Wire::Guard(_)) => {}
            (Member::Client(client), Wire::Node(message)) => {
                if client.lose_next && matches!(message, Delivery::Answer { .. }) {
                    client.lose_next = false;
                    let sequence = u64::try_from(client.client.answers().len()).unwrap_or(u64::MAX);
                    client.lost.push(sequence);
                    return;
                }
                let mut inner = Vec::new();
                client.client.deliver(from, message, now, &mut inner);
                wrap(inner, out);
            }
            (Member::Client(client), Wire::Sidecar(message)) => {
                client.sidecar_step::<S>(id, now, Some((from, message)), out);
            }
        }
    }

    fn crash(&mut self) {
        if let Member::Server(server) = &mut self.member {
            Node::<Delivery<CoreMessage>>::crash(&mut server.node);
            server.sidecar.crash();
            // The agent goes down with its node; the driver behind its
            // port does not.
            if let Some(host) = server.guards.as_mut() {
                host.crash();
            }
            server.crash_before_reply = false;
            server.crash_due = false;
            server.led = None;
        }
    }

    fn restart(&mut self, now: u64) {
        if let Member::Server(server) = &mut self.member {
            Node::<Delivery<CoreMessage>>::restart(&mut server.node, now);
        }
    }
}

/// The run's state between steps.
struct Runner<S, X: Sidecar<S>, G: GuardPorts> {
    sim: ClusterSim<Slot<S, X, G>, Wire<X::Message>>,
    servers: u32,
    clients: u32,
    up: Vec<bool>,
    events: Vec<Event>,
    /// Per client: sequences recorded as submitted, and outcomes taken.
    submitted: Vec<u64>,
    answered: Vec<usize>,
    /// A leader-relative fault waiting for a leader, and since when.
    waiting: Vec<(LeaderFault, u64)>,
    /// The operator of the replicated guards, with [`Guards`] in the
    /// scenario.
    operator: Option<Operator>,
}

impl<S: ClusteredService + Clone, X: Sidecar<S>, G: GuardPorts> Runner<S, X, G> {
    fn server(&self, id: NodeId) -> Option<&Server<S, X, G>> {
        match &self.sim.node(id)?.member {
            Member::Server(server) => Some(server),
            Member::Client(_) => None,
        }
    }

    fn server_mut(&mut self, id: NodeId) -> Option<&mut Server<S, X, G>> {
        match &mut self.sim.node_mut(id)?.member {
            Member::Server(server) => Some(server),
            Member::Client(_) => None,
        }
    }

    fn client_mut(&mut self, id: NodeId) -> Option<&mut Client<X>> {
        match &mut self.sim.node_mut(id)?.member {
            Member::Client(client) => Some(client),
            Member::Server(_) => None,
        }
    }

    fn set_up(&mut self, id: NodeId, up: bool) {
        if let Some(slot) = self.up.get_mut(id as usize) {
            *slot = up;
        }
    }

    fn up(&self, id: NodeId) -> bool {
        self.up.get(id as usize).copied().unwrap_or(false)
    }

    /// The server that leads the highest term, among those up.
    fn leader(&self) -> Option<NodeId> {
        (0..self.servers)
            .filter(|&id| self.up(id))
            .filter_map(|id| {
                let core = self.server(id)?.node.core()?;
                core.leads().then(|| (core.term(), id))
            })
            .max()
            .map(|(_, id)| id)
    }

    fn everyone(&self) -> Vec<NodeId> {
        (0..self.servers + self.clients).collect()
    }

    fn act(&mut self, step: u64, fault: &Fault) -> Result<(), Failure> {
        let skipped = |events: &mut Vec<Event>| {
            events.push(Event::Skipped {
                step,
                fault: fault.clone(),
            });
        };
        match fault {
            Fault::Crash(id) => {
                if self.up(*id) && *id < self.servers && self.sim.crash(*id).is_ok() {
                    self.set_up(*id, false);
                } else {
                    skipped(&mut self.events);
                    return Ok(());
                }
            }
            Fault::Restart(id) => {
                if !self.up(*id) && *id < self.servers && self.sim.restart(*id).is_ok() {
                    self.set_up(*id, true);
                } else {
                    skipped(&mut self.events);
                    return Ok(());
                }
            }
            Fault::Isolate(id) => {
                let everyone = self.everyone();
                self.sim.net_mut().isolate(*id, &everyone);
            }
            Fault::Cut { from, to } => self.sim.net_mut().cut(*from, *to),
            Fault::Split { left, right } => self.sim.net_mut().split(left, right),
            Fault::Heal => self.sim.net_mut().heal(),
            Fault::ClockStep { node, by } => {
                if self.sim.step_clock(*node, *by).is_err() {
                    skipped(&mut self.events);
                    return Ok(());
                }
            }
            Fault::HoldApply { node, from } => match self.server_mut(*node) {
                Some(server) => server.node.hold_apply(*from),
                None => {
                    skipped(&mut self.events);
                    return Ok(());
                }
            },
            Fault::ReleaseApply(node) => match self.server_mut(*node) {
                Some(server) => server.node.release_apply(),
                None => {
                    skipped(&mut self.events);
                    return Ok(());
                }
            },
            Fault::LoseNextResponse { client } => match self.client_mut(*client) {
                Some(client) => client.lose_next = true,
                None => {
                    skipped(&mut self.events);
                    return Ok(());
                }
            },
            Fault::Leader(leader_fault) => {
                self.waiting.push((leader_fault.clone(), step));
                return self.leader_faults(step);
            }
            Fault::GuardKill {
                guard,
                operation,
                reason,
            } => {
                // Taken by the operator, which records it when its close
                // is first proposed on a leader.
                let taken = self
                    .operator
                    .as_mut()
                    .is_some_and(|operator| operator.kill(step, *guard, *operation, *reason));
                if !taken {
                    skipped(&mut self.events);
                }
                return Ok(());
            }
        }
        self.events.push(Event::Fault {
            step,
            fault: fault.clone(),
            node: None,
        });
        Ok(())
    }

    /// Acts the leader-relative faults that wait, once a leader exists.
    fn leader_faults(&mut self, step: u64) -> Result<(), Failure> {
        let waiting = std::mem::take(&mut self.waiting);
        for (leader_fault, since) in waiting {
            let fault = Fault::Leader(leader_fault.clone());
            let Some(leader) = self.leader() else {
                if step.saturating_sub(since) >= LEADER_WAIT {
                    self.events.push(Event::Skipped { step, fault });
                } else {
                    self.waiting.push((leader_fault, since));
                }
                continue;
            };
            match leader_fault {
                LeaderFault::Crash => {
                    if self.sim.crash(leader).is_ok() {
                        self.set_up(leader, false);
                    }
                }
                LeaderFault::Isolate => {
                    let everyone = self.everyone();
                    self.sim.net_mut().isolate(leader, &everyone);
                }
                LeaderFault::CrashBeforeReply => {
                    if let Some(server) = self.server_mut(leader) {
                        server.crash_before_reply = true;
                    }
                }
                LeaderFault::ClockStep(by) => {
                    let _ = self.sim.step_clock(leader, by);
                }
                LeaderFault::HoldApply { from } => {
                    if let Some(server) = self.server_mut(leader) {
                        server.node.hold_apply(from);
                    }
                }
            }
            self.events.push(Event::Fault {
                step,
                fault,
                node: Some(leader),
            });
        }
        Ok(())
    }

    /// The operator of the replicated guards, before a step: reading the
    /// leader's table, it defines each managed guard, keeps it open, and
    /// proposes a kill's close, all on the leader.
    fn operate(&mut self, step: u64) {
        let Some(mut operator) = self.operator.take() else {
            return;
        };
        let leader = self.leader();
        let table = leader
            .and_then(|id| self.server(id))
            .map(|server| Table::of(server.node.container().guards()));
        let acted = operator.step(step, table.as_ref(), |entry| {
            leader
                .and_then(|id| self.server_mut(id))
                .is_some_and(|server| server.node.propose_guard(entry).is_ok())
        });
        for acted in acted {
            match acted {
                Acted::Killed {
                    guard,
                    operation,
                    reason,
                } => self.events.push(Event::Fault {
                    step,
                    fault: Fault::GuardKill {
                        guard,
                        operation,
                        reason,
                    },
                    node: leader,
                }),
                Acted::Skipped {
                    guard,
                    operation,
                    reason,
                } => self.events.push(Event::Skipped {
                    step,
                    fault: Fault::GuardKill {
                        guard,
                        operation,
                        reason,
                    },
                }),
            }
        }
        self.operator = Some(operator);
    }

    /// After a step: the servers due to crash crash, and what the nodes
    /// did is recorded.
    fn after(&mut self, step: u64) -> Result<(), Failure> {
        for id in 0..self.servers {
            let Some(server) = self.server_mut(id) else {
                continue;
            };
            let due = std::mem::take(&mut server.crash_due);
            let terms = std::mem::take(&mut server.led_terms);
            let noted = server
                .guards
                .as_mut()
                .map(GuardHost::take_noted)
                .unwrap_or_default();
            for term in terms {
                self.events.push(Event::Leading {
                    step,
                    node: id,
                    term,
                });
            }
            for noted in noted {
                self.events.push(match noted {
                    Noted::Applied(guard) => {
                        if let Some(operator) = self.operator.as_mut() {
                            operator.applied(&guard);
                        }
                        Event::Guard {
                            step,
                            node: id,
                            guard,
                        }
                    }
                    Noted::Sent { guard, command } => Event::GuardCommand {
                        step,
                        node: id,
                        guard,
                        command,
                    },
                    Noted::Word { guard, open } => Event::GuardWord {
                        step,
                        node: id,
                        guard,
                        open,
                    },
                });
            }
            if due && self.sim.crash(id).is_ok() {
                self.set_up(id, false);
                self.events
                    .push(Event::CrashedBeforeReply { step, node: id });
            }
        }
        for index in 0..self.clients {
            let id = self.servers + index;
            let i = index as usize;
            let Some(client) = self.client_mut(id) else {
                continue;
            };
            let lost = std::mem::take(&mut client.lost);
            let answers: Vec<(u64, Answer)> = client.client.answers().to_vec();
            let registered = client.client.epoch().is_some();
            let pending = client
                .client
                .pending()
                .map(|(sequence, command)| (sequence, command.to_vec()));
            for sequence in lost {
                self.events.push(Event::ResponseLost {
                    step,
                    client: id,
                    sequence,
                });
            }
            let (Some(submitted), Some(answered)) =
                (self.submitted.get_mut(i), self.answered.get_mut(i))
            else {
                continue;
            };
            if let (true, Some((sequence, command))) = (registered, pending)
                && *submitted <= sequence
            {
                *submitted = sequence + 1;
                self.events.push(Event::Submitted {
                    step,
                    client: id,
                    sequence,
                    command,
                });
            }
            for (sequence, answer) in answers.into_iter().skip(*answered) {
                *answered += 1;
                self.events.push(Event::Answered {
                    step,
                    client: id,
                    sequence,
                    answer,
                });
            }
        }
        Ok(())
    }

    fn done(&mut self) -> bool {
        (0..self.clients).all(|index| {
            let id = self.servers + index;
            self.client_mut(id)
                .is_none_or(|client| client.client.done())
        })
    }
}

/// Runs `scenario` under `seed`: the schedule's steps, then quiet steps
/// until every client is done or `quiet` pass.
///
/// # Errors
///
/// A [`Failure`] when the scenario cannot be built (a link configuration,
/// a server's log, replicated guards the container's bounds cannot host)
/// or a clock or the network overflows.
pub fn run<S, X, G>(scenario: &Scenario<S, X, G>, seed: u64) -> Result<History<S>, Failure>
where
    S: ClusteredService + Clone,
    X: Sidecar<S>,
    G: GuardPorts,
{
    let failure = |reason: String| Failure {
        scenario: scenario.name,
        seed,
        step: 0,
        reason,
        trace: Vec::new(),
    };
    if let Some(guards) = &scenario.guards {
        guards
            .validate(scenario.config.guards)
            .map_err(|reason| failure(format!("replicated guards: {reason}")))?;
    }
    let mut sim = ClusterSim::new(scenario.name, seed, scenario.link)
        .map_err(|error| failure(format!("link configuration: {error:?}")))?;
    let peers: Vec<NodeId> = (0..scenario.servers).collect();
    for id in 0..scenario.servers {
        let node = DeliveryServer::new(
            id,
            peers.clone(),
            SimDisk::new(),
            Survives::Synced,
            Geometry::new(4096, 4096).map_err(|error| failure(format!("geometry: {error:?}")))?,
            scenario.service.clone(),
            scenario.config,
        )
        .map_err(|error| failure(format!("server {id}'s log: {error}")))?;
        let node = if scenario.guards.is_some() {
            node.with_guards()
        } else {
            node
        };
        let drift = scenario.drift_ppm.get(id as usize).copied().unwrap_or(0);
        let slot = Slot {
            id,
            member: Member::Server(Box::new(Server {
                node,
                sidecar: scenario.sidecar.clone(),
                guards: scenario
                    .guards
                    .clone()
                    .map(|guards| GuardHost::new(guards, scenario.servers)),
                servers: scenario.servers,
                crash_before_reply: false,
                crash_due: false,
                led: None,
                led_terms: Vec::new(),
            })),
        };
        let _ = sim.add_node(slot, 0, drift)?;
    }
    let clients = u32::try_from(scenario.clients.len()).map_err(|_| failure("clients".into()))?;
    for (index, commands) in scenario.clients.iter().enumerate() {
        let id = scenario.servers + u32::try_from(index).map_err(|_| failure("clients".into()))?;
        let slot = Slot {
            id,
            member: Member::Client(Box::new(Client {
                client: DeliveryClient::new(id, 0, commands.clone())
                    .with_failover(scenario.servers),
                sidecar: scenario.sidecar.clone(),
                lose_next: false,
                lost: Vec::new(),
            })),
        };
        let _ = sim.add_node(slot, 0, 0)?;
    }
    let mut runner = Runner {
        sim,
        servers: scenario.servers,
        clients,
        up: vec![true; (scenario.servers + clients) as usize],
        events: Vec::new(),
        submitted: vec![0; clients as usize],
        answered: vec![0; clients as usize],
        waiting: Vec::new(),
        operator: scenario
            .guards
            .as_ref()
            .map(|guards| Operator::new(guards.operator, &guards.guards)),
    };
    let mut schedule = scenario.schedule.clone();
    schedule.sort_by_key(|(step, _)| *step);
    let mut schedule = schedule.into_iter().peekable();
    let mut step = 0;
    loop {
        step += 1;
        while let Some((_, fault)) = schedule.next_if(|(at, _)| *at <= step) {
            runner.act(step, &fault)?;
        }
        runner.leader_faults(step)?;
        runner.operate(step);
        runner.sim.step()?;
        runner.after(step)?;
        if step >= scenario.steps
            && (runner.done() || step >= scenario.steps.saturating_add(scenario.quiet))
        {
            break;
        }
    }
    let done = runner.done();
    let mut services = Vec::new();
    let mut guards = Vec::new();
    let mut applied = Vec::new();
    for id in 0..scenario.servers {
        let server = runner.server(id);
        services.push(
            server
                .filter(|server| server.node.is_up())
                .map(|server| server.node.container().service().clone()),
        );
        guards.push(
            server
                .filter(|server| server.node.is_up())
                .map(|server| server.node.container().guards().guards().to_vec()),
        );
        applied.push(
            server
                .map(|server| {
                    server
                        .node
                        .kinds()
                        .iter()
                        .zip(server.node.identities())
                        .map(|(&(index, kind), &(_, term, digest))| Applied {
                            index,
                            term,
                            digest,
                            kind,
                        })
                        .collect()
                })
                .unwrap_or_default(),
        );
    }
    Ok(History {
        events: runner.events,
        services,
        guards,
        applied,
        done,
        digest: runner.sim.digest(),
    })
}
