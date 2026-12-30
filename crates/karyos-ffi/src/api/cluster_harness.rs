// SPDX-License-Identifier: Apache-2.0

//! The test kit's harness cluster (feature `test-hooks`, karyos#698): real
//! Cluster nodes in the process for a Cluster client to run against, with
//! the caller carrying the client's requests and answers. Never in a
//! product build.
//!
//! - **The nodes.** Two clusters of three shipped nodes each
//!   ([`ClusterNode`] over the custom core, ADR-0105, C6), each node's
//!   log on the operating system's disk in a directory of its own under
//!   the system's temporary directory, removed at the close: the primary
//!   (servers 1 to 3) and its standby (servers 4 to 6), each with its own
//!   cluster identity. Their service echoes each command as its reply.
//! - **The network between nodes.** The harness carries the nodes'
//!   messages to one another itself, one tick of the custom core per step
//!   ([`ClusterNode::tick`], [`ClusterNode::deliver`]); a stopped node
//!   neither sends nor receives. Only a client's messages are the
//!   caller's to carry: [`deliver`] puts one request to the server the
//!   client named and runs the nodes until that server answers it.
//! - **Leader changes.** Leaders are elected by the cores. [`stop`] stops
//!   a server as a crash does ([`ClusterNode::crash`]): its cluster elects
//!   another among the rest, which [`stop`] waits for and announces.
//! - **Generation changes.** [`promote`] is a manual fenced promotion
//!   (owner item 44, ADR-0120, ADR-0123): the operator stops every member
//!   of the primary and confirms each stop, and the standby's promotion
//!   ([`Standby::promote`] with [`Fencing::OperatorStop`]) raises the
//!   generation; the standby's cluster then serves under its identity at
//!   that generation. The standby's log copy (ADR-0120's replication from
//!   the Archive) is not run here: the promoted cluster starts from its
//!   own log, so a session of the primary is not held there and a client
//!   registers again, as one does after any expiry.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::custom::Custom;
use karyos_cluster::dedup::{DedupConfig, Request};
use karyos_cluster::driver::{ConsensusCore, NodeId};
use karyos_cluster::node::{self, ClusterNode, Delivery, Outbox};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context};
use karyos_cluster::standby::{DigestCheck, Fencing, Standby, StandbyConfig, TailBound};

use crate::api::cluster::{Bounds, ReplyKind, Sent};
use crate::handles::{Handle, Kind, Table};
use crate::status::Status;

/// The most harness clusters open at once.
pub(crate) const MAX_HARNESS_CLUSTERS: u32 = 4;

/// The generation the primary serves in.
pub(crate) const FIRST_GENERATION: u64 = 1;

/// The primary's servers, then the standby's.
const PRIMARY: [NodeId; 3] = [1, 2, 3];
const STANDBY: [NodeId; 3] = [4, 5, 6];

/// The most steps a call runs the nodes for what it waits for: an
/// election takes 15 to 30 ticks of the custom core, an entry a few.
const PATIENCE: u64 = 4_000;

/// A service that echoes each command as its reply.
#[derive(Debug, Clone, Copy, Default)]
struct Echo;

impl ClusteredService for Echo {
    fn on_command(
        &mut self,
        _context: &mut Context<'_>,
        _client: u64,
        command: &[u8],
        reply: &mut [u8],
    ) -> Option<usize> {
        reply.get_mut(..command.len())?.copy_from_slice(command);
        Some(command.len())
    }

    fn on_timer(&mut self, _context: &mut Context<'_>, _timer: u64) {}

    fn on_configuration(&mut self, _context: &mut Context<'_>, _configuration: &[u8]) {}
}

type Node = ClusterNode<Custom, Echo, StdDisk>;
type Message = Delivery<<Custom as ConsensusCore>::Message>;

/// A server's cluster identity and generation.
pub(crate) type StampOf = ([u8; 32], u64);

/// A registration: the session's epoch, its bounds and the stamp of the
/// server that answered.
pub(crate) type Registration = (u64, Bounds, StampOf);

/// The leader a call announces, and its stamp.
pub(crate) type Announced = (Option<u64>, StampOf);

/// A harness cluster.
pub(crate) struct Harness {
    /// Every node, primary and standby, by id.
    nodes: Vec<(NodeId, Node)>,
    stopped: BTreeSet<NodeId>,
    /// The ids of the cluster that serves: the primary's, then the
    /// standby's once promoted.
    serving: [NodeId; 3],
    identities: ([u8; 32], [u8; 32]),
    generation: u64,
    standby: Standby<DigestCheck>,
    bounds: Bounds,
    now: u64,
    /// Messages sent and not yet delivered: from, to, message.
    pending: std::collections::VecDeque<(NodeId, NodeId, Message)>,
    /// What reached a client, not yet taken.
    inbox: Vec<(NodeId, Message)>,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.nodes.clear();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What a server answered a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delivered {
    /// The answer.
    pub(crate) reply: ReplyKind,
    /// The redirect's leader; 0 otherwise.
    pub(crate) value: u64,
    /// The reply's bytes, for an applied or retained request.
    pub(crate) bytes: Vec<u8>,
}

thread_local! {
    /// The harness clusters of this thread. A node holds state that is not
    /// `Send` (its Archive hold's source), so a harness lives on the thread
    /// that opened it: each thread's table starts at a base of its own
    /// ([`thread_base`]), and a handle used on another thread answers
    /// `KARYOS_E_CLOSED`.
    static HARNESSES: Table<Harness> =
        Table::with_base(Kind::TestCluster, MAX_HARNESS_CLUSTERS, thread_base());
}

/// This thread's table's base generation: the copy's, moved by a number no
/// other thread of the process draws, so a handle of another thread's
/// table names a slot at another generation and answers
/// `KARYOS_E_CLOSED`, never that thread's harness (the model of two copies
/// of the library, `handles`, between threads).
fn thread_base() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let thread = NEXT.fetch_add(1, Ordering::Relaxed);
    // A Weyl step (the golden ratio's 32-bit fraction, odd): consecutive
    // threads' bases are spread over the generation space; never 0.
    let base = crate::handles::copy_base().wrapping_add(thread.wrapping_mul(0x9e37_79b9));
    base.max(1)
}

/// Runs `f` on this thread's table of harness clusters.
fn with_table<R>(f: impl FnOnce(&Table<Harness>) -> R) -> R {
    HARNESSES.with(f)
}

/// A directory of its own for a harness's logs.
fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("karyos-test-cluster-{}-{next}", std::process::id()))
}

/// Opens the primary of `primary` and its standby of `standby`, three
/// nodes each, their sessions held to `bounds`, and runs them until each
/// has a leader.
///
/// # Errors
///
/// [`Status::InvalidArgument`] for bounds a node refuses,
/// [`Status::System`] when a log cannot be created,
/// [`Status::Timeout`] when a cluster elects no leader, and
/// [`Status::HandlesExhausted`].
pub(crate) fn open(bounds: Bounds, primary: [u8; 32], standby: [u8; 32]) -> Result<Handle, Status> {
    let config = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(bounds.sessions)
            .with_window(bounds.window)
            .with_response_bytes(bounds.response_bytes)
            .with_ttl(bounds.ttl_ns),
    );
    let geometry = Geometry::new(4096, 4096).map_err(|_| Status::Internal)?;
    let dir = directory();
    let mut nodes = Vec::new();
    for peers in [PRIMARY, STANDBY] {
        for id in peers {
            let path = dir.join(format!("node-{id}"));
            std::fs::create_dir_all(&path).map_err(|_| Status::System)?;
            let node = Node::new(id, peers.to_vec(), (StdDisk, &path), geometry, Echo, config)
                .map_err(|error| match error {
                    node::NodeError::Config(_) => Status::InvalidArgument,
                    _ => Status::System,
                });
            match node {
                Ok(node) => nodes.push((id, node)),
                Err(status) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(status);
                }
            }
        }
    }
    let mut harness = Harness {
        nodes,
        stopped: BTreeSet::new(),
        serving: PRIMARY,
        identities: (primary, standby),
        generation: FIRST_GENERATION,
        standby: Standby::new(
            StandbyConfig {
                primary_first_index: 1,
                status_interval: PATIENCE,
                tail_bound: TailBound::Interval(node::DEFAULT_SEAL_INTERVAL),
                generation: FIRST_GENERATION,
            },
            DigestCheck,
            None,
        ),
        bounds,
        now: 0,
        pending: std::collections::VecDeque::new(),
        inbox: Vec::new(),
        dir,
    };
    harness.run_until(|harness| {
        harness.leader_of(PRIMARY).is_some() && harness.leader_of(STANDBY).is_some()
    })?;
    with_table(|table| table.insert(harness))
}

/// Closes `harness`: its nodes stop and their logs are removed.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn close(harness: Handle) -> Result<(), Status> {
    let _ = with_table(|table| table.remove(harness))?;
    Ok(())
}

impl Harness {
    /// The stamp of the serving cluster.
    fn stamp(&self) -> StampOf {
        let identity = if self.serving == PRIMARY {
            self.identities.0
        } else {
            self.identities.1
        };
        (identity, self.generation)
    }

    /// The running node of `peers` whose core leads at the highest term.
    fn leader_of(&self, peers: [NodeId; 3]) -> Option<NodeId> {
        self.nodes
            .iter()
            .filter(|(id, _)| peers.contains(id) && !self.stopped.contains(id))
            .filter_map(|(id, node)| {
                let core = node.core()?;
                core.leads().then(|| (core.term(), *id))
            })
            .max()
            .map(|(_, id)| id)
    }

    fn is_server(id: NodeId) -> bool {
        PRIMARY.contains(&id) || STANDBY.contains(&id)
    }

    /// Delivers every pending message between nodes, each delivery's own
    /// messages after it; a client's is kept for it.
    fn flush(&mut self) {
        while let Some((from, to, message)) = self.pending.pop_front() {
            if !Self::is_server(to) {
                self.inbox.push((to, message));
                continue;
            }
            if self.stopped.contains(&from) || self.stopped.contains(&to) {
                continue;
            }
            if let Some((_, node)) = self.nodes.iter_mut().find(|(id, _)| *id == to) {
                let mut sent = Vec::new();
                node.deliver(from, message, &mut sent);
                self.pending
                    .extend(sent.into_iter().map(|(next, message)| (to, next, message)));
            }
        }
    }

    /// One step: every running node ticks, then every message is
    /// delivered.
    fn step(&mut self) {
        self.now = self.now.saturating_add(1);
        let now = self.now;
        for (id, node) in &mut self.nodes {
            if !self.stopped.contains(id) {
                let mut sent: Outbox<Message> = Vec::new();
                node.tick(now, &mut sent);
                self.pending
                    .extend(sent.into_iter().map(|(to, message)| (*id, to, message)));
            }
        }
        self.flush();
    }

    /// Runs steps until `done` holds.
    fn run_until(&mut self, done: impl Fn(&Self) -> bool) -> Result<(), Status> {
        for _ in 0..PATIENCE {
            if done(self) {
                return Ok(());
            }
            self.step();
        }
        if done(self) {
            Ok(())
        } else {
            Err(Status::Timeout)
        }
    }

    /// Hands `message` of `client` to server `to` and runs the nodes until
    /// `answer` takes a message to `client`.
    fn exchange<R>(
        &mut self,
        client: NodeId,
        to: NodeId,
        message: Message,
        mut answer: impl FnMut(&Message) -> Option<R>,
    ) -> Result<R, Status> {
        self.inbox.retain(|(id, _)| *id != client);
        if self.stopped.contains(&to) {
            return Err(Status::Timeout);
        }
        self.pending.push_back((client, to, message));
        self.flush();
        for _ in 0..PATIENCE {
            let found = self
                .inbox
                .iter()
                .filter(|(id, _)| *id == client)
                .find_map(|(_, message)| answer(message));
            if let Some(found) = found {
                self.inbox.retain(|(id, _)| *id != client);
                return Ok(found);
            }
            self.step();
        }
        Err(Status::Timeout)
    }
}

/// A client's node id: its identity, which must name no server.
fn client_node(client: u64) -> Result<NodeId, Status> {
    let id = NodeId::try_from(client).map_err(|_| Status::InvalidArgument)?;
    if id == 0 || Harness::is_server(id) {
        return Err(Status::InvalidArgument);
    }
    Ok(id)
}

/// Registers `client` with the serving cluster's leader: the session's
/// epoch, its bounds and the leader's stamp.
///
/// # Errors
///
/// [`Status::InvalidArgument`] for an identity that is no client's,
/// [`Status::NoLeader`] with no leader, [`Status::ResourcesUnavailable`]
/// when the cluster refuses the session, [`Status::Timeout`], and the
/// handle's failures.
pub(crate) fn register(harness: Handle, client: u64) -> Result<Registration, Status> {
    let id = client_node(client)?;
    with_table(|table| {
        table.with(harness, |cluster| {
            let leader = cluster.leader_of(cluster.serving).ok_or(Status::NoLeader)?;
            let epoch =
                cluster.exchange(id, leader, Delivery::Register, |message| match message {
                    Delivery::Registered { epoch } => Some(Ok(*epoch)),
                    Delivery::RegisterRefused => Some(Err(Status::ResourcesUnavailable)),
                    _ => None,
                })??;
            Ok((epoch, cluster.bounds, cluster.stamp()))
        })
    })?
}

/// Puts `sent` carrying `command` to its server and runs the nodes until
/// the server answers it: the stamp of the serving cluster and the answer.
///
/// # Errors
///
/// [`Status::InvalidArgument`] for a server the harness does not have or
/// a client identity that names none, [`Status::ForeignCluster`] for a
/// request of another identity than its server's cluster (refused
/// unjournalled), [`Status::Timeout`] when no answer comes (a stopped
/// server answers nothing), [`Status::Unknown`] for an answer this ABI
/// does not name, and the handle's failures.
pub(crate) fn deliver(
    harness: Handle,
    sent: Sent,
    command: &[u8],
) -> Result<(StampOf, Delivered), Status> {
    let id = client_node(sent.client)?;
    let to = NodeId::try_from(sent.to).map_err(|_| Status::InvalidArgument)?;
    if !Harness::is_server(to) {
        return Err(Status::InvalidArgument);
    }
    with_table(|table| {
        table.with(harness, |cluster| {
            let identity = if PRIMARY.contains(&to) {
                cluster.identities.0
            } else {
                cluster.identities.1
            };
            if sent.cluster != identity {
                return Err(Status::ForeignCluster);
            }
            let request = Request::new(
                sent.client,
                sent.epoch,
                sent.sequence,
                sent.lowest_unanswered,
            );
            let message = Delivery::Request {
                request,
                command: command.to_vec(),
            };
            let delivered = cluster.exchange(id, to, message, |message| match message {
                Delivery::Answer {
                    request: answered,
                    answer,
                } if answered.sequence == request.sequence && answered.epoch == request.epoch => {
                    Some(answered_with(answer))
                }
                Delivery::NotLeader { leader } => Some(Ok(match leader {
                    Some(leader) => Delivered {
                        reply: ReplyKind::Redirect,
                        value: u64::from(*leader),
                        bytes: Vec::new(),
                    },
                    None => Delivered {
                        reply: ReplyKind::RedirectNoLeader,
                        value: 0,
                        bytes: Vec::new(),
                    },
                })),
                _ => None,
            })??;
            Ok((cluster.stamp(), delivered))
        })
    })?
}

/// A node's answer as the C ABI names it.
fn answered_with(answer: &node::Answer) -> Result<Delivered, Status> {
    let (reply, bytes) = match answer {
        node::Answer::Applied(bytes) => (ReplyKind::Applied, bytes.clone()),
        node::Answer::Retained(bytes) => (ReplyKind::Retained, bytes.clone()),
        node::Answer::Duplicate => (ReplyKind::Duplicate, Vec::new()),
        node::Answer::ReplyTooLarge => (ReplyKind::ReplyTooLarge, Vec::new()),
        node::Answer::SessionExpired => (ReplyKind::SessionExpired, Vec::new()),
        node::Answer::WindowFull => (ReplyKind::WindowFull, Vec::new()),
        node::Answer::PayloadMismatch => (ReplyKind::PayloadMismatch, Vec::new()),
        // The C ABI has no code for a refused entry yet: the request stays
        // open, so it is fed as an unknown outcome (karyos#1722).
        node::Answer::Refused(_) | node::Answer::Unknown => (ReplyKind::Unknown, Vec::new()),
        node::Answer::OutOfOrder { .. } => return Err(Status::Unknown),
    };
    Ok(Delivered {
        reply,
        value: 0,
        bytes,
    })
}

/// The serving cluster's leader, as an announcement, and its stamp.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn leader(harness: Handle) -> Result<Announced, Status> {
    with_table(|table| {
        table.with(harness, |cluster| {
            let leader = cluster.leader_of(cluster.serving).map(u64::from);
            (leader, cluster.stamp())
        })
    })
}

/// Stops `server` as a crash does, and runs the nodes until its cluster
/// has a leader again (another, when the stopped one led): the new
/// leader's announcement.
///
/// # Errors
///
/// [`Status::InvalidArgument`] for a server the harness does not have,
/// [`Status::Timeout`] when no leader is elected (two of three stopped),
/// and the handle's failures.
pub(crate) fn stop(harness: Handle, server: u64) -> Result<Announced, Status> {
    let server = NodeId::try_from(server).map_err(|_| Status::InvalidArgument)?;
    if !Harness::is_server(server) {
        return Err(Status::InvalidArgument);
    }
    with_table(|table| {
        table.with(harness, |cluster| {
            if let Some((_, node)) = cluster.nodes.iter_mut().find(|(id, _)| *id == server) {
                node.crash();
            }
            cluster.stopped.insert(server);
            let serving = cluster.serving;
            cluster.run_until(|cluster| cluster.leader_of(serving).is_some())?;
            Ok((cluster.leader_of(serving).map(u64::from), cluster.stamp()))
        })
    })?
}

/// The manual fenced promotion of the standby: every member of the
/// primary is stopped and each stop confirmed, the standby's promotion
/// raises the generation, and the standby's cluster serves: its leader's
/// announcement under the standby's identity at the new generation.
///
/// # Errors
///
/// [`Status::Refused`] for a promotion the standby refuses (a second
/// one), [`Status::Timeout`] when the standby has no leader, and the
/// handle's failures.
pub(crate) fn promote(harness: Handle) -> Result<Announced, Status> {
    with_table(|table| {
        table.with(harness, |cluster| {
            if cluster.serving == STANDBY {
                return Err(Status::Refused);
            }
            for (id, node) in &mut cluster.nodes {
                if PRIMARY.contains(id) {
                    node.crash();
                    cluster.stopped.insert(*id);
                }
            }
            let members: Vec<u64> = PRIMARY.iter().map(|&id| u64::from(id)).collect();
            let fencing = Fencing::OperatorStop {
                confirmed: members.clone(),
                members,
            };
            let report = cluster
                .standby
                .promote(&fencing, Vec::new())
                .map_err(|_| Status::Refused)?;
            cluster.generation = report.generation;
            cluster.serving = STANDBY;
            cluster.run_until(|cluster| cluster.leader_of(STANDBY).is_some())?;
            Ok((cluster.leader_of(STANDBY).map(u64::from), cluster.stamp()))
        })
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refused entry has no code in the C ABI: it is fed as an unknown
    /// outcome, which leaves the request open (karyos#1722).
    #[test]
    fn a_refused_entry_is_fed_as_an_unknown_outcome() {
        let refused = node::Answer::Refused(karyos_cluster::service::CoreRefusal::PastStop);
        let delivered = answered_with(&refused).map(|fed| (fed.reply, fed.bytes));
        assert_eq!(delivered, Ok((ReplyKind::Unknown, Vec::new())));
    }
}
