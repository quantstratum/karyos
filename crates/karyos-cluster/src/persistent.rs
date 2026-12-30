// SPDX-License-Identifier: Apache-2.0

//! A node with a directory of its own and a membership that never changes
//! (ADR-0152 section 2, karyos#1717): the state under the node that the
//! facade will export. It is internal, as the whole crate is.
//!
//! The directory belongs to the node alone:
//!
//! | Name | What |
//! | --- | --- |
//! | `cluster-lock` | An empty file, locked while a node has the directory. It is no state |
//! | `cluster-members` | The voters ([`crate::cluster_members`]) |
//! | `cluster-identity` | The cluster's identity ([`crate::cluster_identity`]) |
//! | `snapshots` | The snapshot store, a directory |
//! | The others | The log ([`crate::log`]) |
//!
//! **Create** makes the voters durable, then the identity, then the log,
//! whose `first-index` file ends the bootstrap. Until then only
//! [`PersistentNode::create`] goes on, with the voters and the identity that
//! are durable already; after it only [`PersistentNode::open`] does. A name
//! that this order does not leave makes `create` refuse, so no directory of
//! another origin gets the record that `open` asks for.
//!
//! **The boundary.** The directory and everything under it is the node's
//! alone, and nobody else writes there. No file in it shares an inode with
//! a file outside, a copy included: the node writes `durable-mark` in place
//! and truncates segments, so a copy made of hard links (`cp -al`, or
//! `rsync` with the live directory as `--link-dest`) changes with the node
//! and can no longer be restored. A real copy of a stopped node is good. A
//! file system of its own at `snapshots` is allowed. Both calls refuse a
//! symbolic link or another special file that they find in the directory
//! or in `snapshots`. That helps against a mistake and is no protection:
//! hard links, mounts and a change made while the node runs are not
//! detected.
//!
//! **Open** reads the records and compares them before it repairs anything.
//! It then opens the snapshot store and the log, which may repair what a
//! crash left. The service sees nothing before every membership in the log
//! and in the snapshot is known to be the node's own.
//!
//! **The lock** is as strong as [`Disk::lock`]. [`StdDisk`] excludes every
//! other handle, in this process and in another, on Linux and macOS, the
//! platforms where it is tested, and the system releases it when a process
//! dies. A disk that keeps the trait's default excludes nobody, and is for
//! tests that see to it themselves. The lock is advisory: it stops another
//! node and no other program. The file is never removed or replaced.
//!
//! **Bytes in and bytes out.** What goes to the other servers is in frames,
//! and what goes to clients in messages of schema 7, both in an output that
//! the host brings to each call ([`crate::output`]). A frame from another
//! server goes to [`PersistentNode::receive`], the core's and what is a
//! client's alike. A client of this server comes in by
//! [`PersistentNode::register`] and [`PersistentNode::request`].
//!
//! **One outcome for each.** What the node took gets one outcome, whatever the
//! host leaves in the output: without room for it the node applies nothing
//! more, or keeps it, and says so in [`Left`]. Consensus goes on. A node that
//! went down hands out what it owes in later calls, and one that is closed in
//! [`Closing`].
//!
//! **The log stays whole.** The node purges nothing and neither sends nor
//! installs a snapshot, so a server that was away catches up by appends.
//!
//! **The disk** must have [`Disk::create_dir`], [`Disk::entries`] and
//! [`Disk::kind`], which refuse by default. What this module calls durable is as durable as the
//! disk's syncs: with [`StdDisk`], on Linux and macOS.
//!
//! [`StdDisk`]: karyos_archive::disk::StdDisk

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

use karyos_archive::disk::{Disk, EntryKind};
use karyos_archive::segment::Geometry;
use karyos_codec::CodecError;

use crate::backlog::reserved;
use crate::cluster_identity::{
    CLUSTER_IDENTITY_FILE, ClusterId, IdentityError, IdentityProblem, IdentityRecord,
};
use crate::cluster_members::{self, CLUSTER_MEMBERS_FILE, MembersError, MembersProblem};
use crate::consensus::Exhausted;
use crate::custom::{Custom, FrameRefused, Message, READY_MESSAGES, StartError, core_id};
use crate::driver::NodeId;
use crate::file;
use crate::log::{self, FIRST_INDEX_FILE, Found, ORIGIN_FILE};
use crate::mark::MARK_FILE;
use crate::membership::Membership;
use crate::node::{
    ClusterNode, NodeError, NodeFault, RepliesTooLong, SnapshotTooLarge, Storage, Tables,
    TimedConfig, TimedNode,
};
use crate::outcomes::{Destination, Kept, Route, Taker};
use crate::output::{Answers, Lost, NodeOutput, OutputSizes, Sender, Wire};
use crate::peer_codec::{
    FrameError, PeerMessage, RelayAnswer, RelayNotProposed, RelayRegisterRefused, RelayRegistered,
    ServerId, Token, decode_frame,
};
use crate::peer_frame::{LOGGED_PAIRS, PEER_HEADER_LEN};
use crate::service::{ClusteredService, DEFAULT_TIMERS, Envelope, ServiceSnapshot};
use crate::snapshot::SnapshotConfig;
use crate::timed::ClockSample;
use crate::{LogError, Request};

pub use crate::outcomes::NotTaken;

/// The lock's file.
pub const LOCK_FILE: &str = "cluster-lock";
/// The snapshot store's directory, inside the node's.
pub const SNAPSHOTS_DIR: &str = "snapshots";

/// What a node is made with, the same at `create` and at every `open`.
#[derive(Debug, Clone)]
pub struct PersistentConfig {
    /// This server, one of the voters.
    pub id: NodeId,
    /// The cluster's servers, 3 or 5, in any order.
    pub voters: Vec<NodeId>,
    /// The cluster's identity.
    pub identity: ClusterId,
    /// The log's and the snapshots' segments.
    pub geometry: Geometry,
    /// The clocks, the core's limits and the container.
    pub timed: TimedConfig,
    /// When a snapshot is taken and how many are kept.
    pub snapshots: SnapshotConfig,
    /// The bytes that the service's parts of a snapshot may take.
    pub part_bytes: usize,
    /// How many parts the service may write.
    pub parts: usize,
    /// The bytes of the largest snapshot that this server takes from
    /// another one: [`largest_stream`](crate::snapshot_stream::largest_stream)
    /// of the session bounds, `parts` and `part_bytes`, or more. The same in
    /// every server, or one with less may not catch up.
    pub largest_snapshot: u64,
    /// The bytes of the outputs that its calls get, this server's own:
    /// [`OutputSizes::least`] or more.
    pub output: OutputSizes,
}

/// One of the two records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// `cluster-members`.
    Voters,
    /// `cluster-identity`.
    Identity,
}

/// Why a directory gives no node. Each variant that needs something else of
/// the host is one of its own.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PersistentError {
    /// The configuration is refused: nothing was read or written.
    #[error("the configuration: {0}")]
    Config(NodeError),
    /// This server is not one of the voters.
    #[error("server {0} is not one of the voters")]
    NotAVoter(NodeId),
    /// A voter has the number 0, which no frame can name.
    #[error("no server can have the number 0")]
    VoterZero,
    /// Another capacity for timers than every other server has: a service
    /// sees it, so two capacities would make two replicas differ
    /// (ADR-0152 section 3).
    #[error("the service has room for {most} timers in every server, not {timers}")]
    Timers {
        /// The configured capacity.
        timers: u32,
        /// The only one.
        most: u32,
    },
    /// The outputs would be too small ([`OutputSizes::least`]).
    #[error(transparent)]
    Output(OutputTooSmall),
    /// A reply may be longer than this server can pass on to another, under
    /// the configuration or under the session bounds that the directory has.
    #[error(transparent)]
    Replies(RepliesTooLong),
    /// A snapshot may be above `largest_snapshot`, under the configuration
    /// or under the session bounds that the directory has.
    #[error(transparent)]
    LargestSnapshot(SnapshotTooLarge),
    /// The service may write no part, or more than a snapshot holds.
    #[error("a snapshot of the service holds 1 to {most} parts, not {parts}")]
    Parts {
        /// The configured number.
        parts: usize,
        /// The most.
        most: usize,
    },
    /// The memory for the service's parts cannot be reserved.
    #[error("the service's parts of a snapshot cannot have {bytes} bytes")]
    PartBytes {
        /// The configured bytes.
        bytes: usize,
    },
    /// Another node has the directory. Try again once it is gone.
    #[error("another node has the directory")]
    Busy,
    /// `create` of a directory whose bootstrap has ended: open it.
    #[error("the directory holds a node already")]
    Exists,
    /// `open` of a directory whose bootstrap has not ended: create it.
    #[error("the directory holds no node yet")]
    NotCreated,
    /// The directory holds state without this record.
    #[error("the directory has state and no record of its {0:?}")]
    Missing(Record),
    /// The record of the voters is damaged or not of this version.
    #[error("the record of the voters is refused: {0}")]
    Voters(MembersProblem),
    /// The record of the identity is damaged or not of this version.
    #[error("the record of the identity is refused: {0}")]
    Identity(IdentityProblem),
    /// The directory is of other voters. The ids are the core's: a
    /// server's id plus one.
    #[error("the directory is of the voters {found:?}, not {expected:?}")]
    OtherVoters {
        /// The configured ones.
        expected: Box<Membership>,
        /// The recorded ones.
        found: Box<Membership>,
    },
    /// The directory is of another cluster.
    #[error("the directory is of the cluster {found:?}, not {expected:?}")]
    OtherIdentity {
        /// The configured one.
        expected: ClusterId,
        /// The recorded one.
        found: ClusterId,
    },
    /// The directory is an isolated rebuild (ADR-0123 decision 5), which
    /// this node never runs.
    #[error("the directory is an isolated rebuild")]
    Isolated,
    /// The directory holds a symbolic link or another special file, which
    /// this node never follows; or `create` found something that a creation
    /// does not leave.
    #[error("the directory holds {0:?}, which no node leaves there")]
    Foreign(String),
    /// The disk failed.
    #[error("{during}: {error}")]
    Io {
        /// What the node was doing.
        during: &'static str,
        /// The disk's error.
        error: io::Error,
    },
    /// The log, the snapshots, a membership in them, the service or the
    /// core.
    #[error(transparent)]
    Node(NodeError),
}

/// The caller's output is smaller than the node needs. The call changed
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an output of {bytes} bytes for the {part:?}, and {least} is the least")]
pub struct OutputTooSmall {
    /// The part that is too small.
    pub part: OutputPart,
    /// Its bytes.
    pub bytes: usize,
    /// The least.
    pub least: usize,
}

/// A part of a [`NodeOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputPart {
    /// For the core's frames to the other servers.
    Peers,
    /// For the clients' messages to the other servers.
    Shared,
    /// For this server's own clients.
    Clients,
}

/// Why [`PersistentNode::register`] and [`PersistentNode::request`] take no
/// message. Nothing was proposed or forwarded, and no outcome follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The output is too small.
    #[error(transparent)]
    Output(#[from] OutputTooSmall),
    /// No client has this number: it is 0 or a voter's.
    #[error("no client can have the number {0}")]
    Client(u64),
    /// The server says why.
    #[error(transparent)]
    NotTaken(#[from] NotTaken),
}

/// What a node has left to do once a call returns, so that its host calls it
/// again before time has to pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Left {
    /// The committed entries that have not applied.
    pub entries: u64,
    /// The unknown outcomes without room.
    pub outcomes: usize,
    /// Whether an outcome waits until the host clears the other servers' part.
    pub peers_full: bool,
    /// Whether an outcome waits until the host clears the clients' part.
    pub clients_full: bool,
}

/// Why [`PersistentNode::receive`] does not take a frame. To the sender it is
/// a lost message, and its next frame is taken. Each is counted in
/// [`Refused`] but the first two and [`Self::Full`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReceiveError {
    /// The output is too small.
    #[error(transparent)]
    Output(#[from] OutputTooSmall),
    /// The node is down.
    #[error("the node is down")]
    Down,
    /// The transport saw it come from this server itself, or from one that is
    /// no voter.
    #[error("server {} is not another voter", _0.get())]
    Peer(ServerId),
    /// It is of another cluster (ADR-0123).
    #[error("a frame of another cluster, {received:?}, from server {}", seen.get())]
    Foreign {
        /// The identity in the frame.
        received: ClusterId,
        /// The server that the transport saw.
        seen: ServerId,
        /// Whether it is to be reported: the first of this server with this
        /// identity, of the first [`LOGGED_PAIRS`] such pairs.
        first: bool,
    },
    /// It breaks a rule of the frame or of its message, or its header or its
    /// schema is of a version that this build does not read.
    #[error(transparent)]
    Frame(FrameError),
    /// The reply accepts entries that this leader does not have.
    #[error("a reply that accepts entry {index}, and the last is {last}")]
    Beyond {
        /// The index that it accepts.
        index: u64,
        /// The leader's last one.
        last: u64,
    },
    /// It is of a client, or for one, whose number none can have: 0 or a
    /// voter's.
    #[error("no client can have the number {0}")]
    Client(u64),
    /// An answer for a client of this server that has no room, or one that
    /// lets an outcome of this server go first. The frame was **not** taken,
    /// while the node did the rest of its work: give it again right after the
    /// next [`NodeOutput::clear_clients`], before another call. Other frames
    /// of the same server can go on, and so can time.
    #[error("no room for the answer to a client")]
    Full,
    /// A message that this node does not serve: a part of a snapshot, or the
    /// status of one.
    #[error("a message that this node does not serve")]
    Unserved,
}

/// The frames that [`PersistentNode::receive`] refused since the node started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Refused {
    /// From this server itself or from no voter.
    pub peers: u64,
    /// Of another cluster.
    pub foreign: u64,
    /// With another magic or version in the header.
    pub headers: u64,
    /// With another schema, version or template of the message.
    pub schemas: u64,
    /// With any other fault.
    pub malformed: u64,
    /// Replies that accept entries that the leader does not have.
    pub beyond: u64,
    /// Of a client, or for one, whose number none can have.
    pub clients: u64,
    /// Messages that this node does not serve.
    pub unserved: u64,
}

/// For `map_err`: the disk's error while `during`.
fn io_error(during: &'static str) -> impl Fn(io::Error) -> PersistentError {
    move |error| PersistentError::Io { during, error }
}

/// What the node's log holds, from memory. Once the node is down these are
/// the values after the last call that it survived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogExtent {
    /// The index of the first entry, 1 while the log is whole.
    pub first_index: u64,
    /// The entries, those not committed included.
    pub entries: u64,
    /// The bytes of their frames with the padding. The snapshots, the
    /// journal and what the file system takes are not in it.
    pub bytes: u64,
}

/// The configuration, checked.
struct Checked {
    /// The voters' servers, ascending.
    peers: Vec<NodeId>,
    own: Membership,
    /// The memory of the service's parts, reserved.
    parts: ServiceSnapshot,
    /// The memory of the open requests, reserved.
    tables: Tables,
    peering: Peering,
}

impl Checked {
    fn of<S: ClusteredService + Clone, D: Disk + Clone>(
        config: &PersistentConfig,
        service: &S,
    ) -> Result<Self, PersistentError> {
        let mut peers = config.voters.clone();
        peers.sort_unstable();
        if !peers.contains(&config.id) {
            return Err(PersistentError::NotAVoter(config.id));
        }
        let own_id = ServerId::new(config.id);
        let (Some(own_id), false) = (own_id, peers.contains(&0)) else {
            return Err(PersistentError::VoterZero);
        };
        let timers = config.timed.container.timers;
        if timers != DEFAULT_TIMERS {
            return Err(PersistentError::Timers {
                timers,
                most: DEFAULT_TIMERS,
            });
        }
        let tables = TimedNode::<S, D>::validate(config.id, &peers, service.clone(), &config.timed)
            .map_err(PersistentError::Config)?;
        config
            .snapshots
            .check()
            .map_err(|error| PersistentError::Config(error.into()))?;
        let most = crate::service::MAX_SERVICE_PARTS;
        if config.parts == 0 || config.parts > most {
            return Err(PersistentError::Parts {
                parts: config.parts,
                most,
            });
        }
        SnapshotTooLarge::check(
            &config.timed.container.dedup,
            (config.parts, config.part_bytes),
            config.largest_snapshot,
        )
        .map_err(PersistentError::LargestSnapshot)?;
        let ids: Vec<u64> = peers.iter().map(|&peer| core_id(peer)).collect();
        // The core took these voters just above.
        let own = Membership::new(&ids, &[]).map_err(|_| PersistentError::NotAVoter(config.id))?;
        let parts = ServiceSnapshot::try_new(config.part_bytes, config.parts).map_err(|_| {
            PersistentError::PartBytes {
                bytes: config.part_bytes,
            }
        })?;
        let peering = Peering::try_new(own_id, &peers, config).map_err(PersistentError::Config)?;
        peering
            .check(config.output)
            .map_err(PersistentError::Output)?;
        RepliesTooLong::check(
            config.timed.container.dedup.response_bytes,
            config.timed.largest_frame,
        )
        .map_err(PersistentError::Replies)?;
        Ok(Self {
            peers,
            own,
            parts,
            tables,
            peering,
        })
    }
}

/// The node's side of the frames, its memory reserved.
struct Peering {
    cluster: ClusterId,
    own: ServerId,
    voters: Vec<NodeId>,
    /// The least output.
    least: OutputSizes,
    /// `None` once the node is down.
    wire: Option<Wire>,
    /// Where messages wait for persistence, until the node starts.
    released: Vec<(NodeId, Message)>,
    /// The other clusters that were seen, and from which server: at most
    /// [`LOGGED_PAIRS`].
    foreign: Vec<(ServerId, ClusterId)>,
    refused: Refused,
    /// What a node that went down had lost.
    lost: Vec<(ServerId, Lost)>,
}

impl Peering {
    fn try_new(
        own: ServerId,
        voters: &[NodeId],
        config: &PersistentConfig,
    ) -> Result<Self, NodeError> {
        fn room<T>(more: usize) -> Result<Vec<T>, NodeError> {
            reserved(more).map_err(|_| StartError::Memory.into())
        }
        let servers = voters.iter().filter_map(|&voter| ServerId::new(voter));
        let wire = Wire::try_new(config.identity, own, servers, config.timed.largest_frame)?;
        Ok(Self {
            cluster: config.identity,
            own,
            voters: voters.to_vec(),
            least: wire.least(),
            wire: Some(wire),
            released: room(READY_MESSAGES)?,
            foreign: room(LOGGED_PAIRS)?,
            refused: Refused::default(),
            lost: room(voters.len())?,
        })
    }

    const fn check(&self, sizes: OutputSizes) -> Result<(), OutputTooSmall> {
        let least = self.least;
        let (part, bytes, least) = if sizes.peers < least.peers {
            (OutputPart::Peers, sizes.peers, least.peers)
        } else if sizes.shared < least.shared {
            (OutputPart::Shared, sizes.shared, least.shared)
        } else if sizes.clients < least.clients {
            (OutputPart::Clients, sizes.clients, least.clients)
        } else {
            return Ok(());
        };
        Err(OutputTooSmall { part, bytes, least })
    }

    const fn check_output(&self, output: &NodeOutput) -> Result<(), OutputTooSmall> {
        self.check(output.sizes())
    }

    const fn sender(&self) -> Sender {
        Sender {
            cluster: self.cluster,
            own: self.own,
        }
    }

    /// Refuses the number of a client that none can have, counted.
    fn admit(&mut self, client: u64) -> Result<(), ReceiveError> {
        if self.is_client(client) {
            return Ok(());
        }
        count(&mut self.refused.clients);
        Err(ReceiveError::Client(client))
    }

    fn is_other(&self, server: ServerId) -> bool {
        server != self.own && self.voters.contains(&server.get())
    }

    /// Whether a client can have the number `client`.
    fn is_client(&self, client: u64) -> bool {
        client != 0 && !self.voters.iter().any(|&voter| u64::from(voter) == client)
    }

    /// The message of `frame`, once the transport's sender, the frame and the
    /// message are found good. Each frame is judged alone.
    fn decode<'a>(
        &mut self,
        seen: ServerId,
        frame: &'a [u8],
    ) -> Result<PeerMessage<'a>, ReceiveError> {
        if !self.is_other(seen) {
            count(&mut self.refused.peers);
            return Err(ReceiveError::Peer(seen));
        }
        decode_frame(self.cluster, seen, frame).map_err(|error| {
            let counter = match error {
                FrameError::Identity { received, .. } => {
                    count(&mut self.refused.foreign);
                    let pair = (seen, received);
                    let first = self.foreign.len() < LOGGED_PAIRS && !self.foreign.contains(&pair);
                    if first {
                        self.foreign.push(pair);
                    }
                    return ReceiveError::Foreign {
                        received,
                        seen,
                        first,
                    };
                }
                FrameError::Header => &mut self.refused.headers,
                FrameError::Message(CodecError::UnsupportedSchema { .. }) => {
                    &mut self.refused.schemas
                }
                _ => &mut self.refused.malformed,
            };
            count(counter);
            ReceiveError::Frame(error)
        })
    }
}

fn count(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// The directory as it is found, read only: both records, valid and equal
/// to the configuration where they exist, and every name.
struct Directory {
    voters: bool,
    identity: bool,
    names: Vec<OsString>,
}

/// The names in `dir`, none of them a link or another special file as it is
/// listed: a record written through one would reach files outside.
fn names<D: Disk>(disk: &mut D, dir: &Path) -> Result<Vec<OsString>, PersistentError> {
    let mut entries = disk
        .entries(dir)
        .map_err(io_error("listing the directory"))?;
    entries.sort_unstable_by(|(one, _), (other, _)| one.cmp(other));
    entries
        .into_iter()
        .map(|(name, kind)| match kind {
            EntryKind::File | EntryKind::Directory => Ok(name),
            EntryKind::Other => Err(PersistentError::Foreign(lossy(&name))),
        })
        .collect()
}

fn lossy(name: &OsStr) -> String {
    name.to_string_lossy().into_owned()
}

/// A record's temporary file, which a crash can leave.
fn is_temporary(name: &OsStr, record: &str) -> bool {
    name.to_str().and_then(|name| name.strip_suffix(".tmp")) == Some(record)
}

impl Directory {
    fn read<D: Disk>(
        disk: &mut D,
        dir: &Path,
        config: &PersistentConfig,
        own: Membership,
    ) -> Result<Self, PersistentError> {
        let names = names(disk, dir)?;
        let voters = cluster_members::load(disk, dir).map_err(|error| match error {
            MembersError::Io(error) => io_error("reading the voters")(error),
            MembersError::Refused(problem) => PersistentError::Voters(problem),
        })?;
        let identity = match IdentityRecord::load(disk, dir) {
            Ok(identity) => identity,
            Err(IdentityError::Refused(problem)) => return Err(PersistentError::Identity(problem)),
            Err(IdentityError::Io(error)) => return Err(io_error("reading the identity")(error)),
            // A load gives neither.
            Err(IdentityError::Missing | IdentityError::Exists) => None,
        };
        let directory = Self {
            voters: voters.is_some(),
            identity: identity.is_some(),
            names,
        };
        // An identity without voters is no state of a creation.
        if voters.is_none() && identity.is_some() {
            return Err(PersistentError::Missing(Record::Voters));
        }
        if let Some(found) = voters.filter(|found| *found != own) {
            return Err(PersistentError::OtherVoters {
                expected: Box::new(own),
                found: Box::new(found),
            });
        }
        if let Some(record) = identity {
            if record.isolated() {
                return Err(PersistentError::Isolated);
            }
            if record.identity != config.identity {
                return Err(PersistentError::OtherIdentity {
                    expected: config.identity,
                    found: record.identity,
                });
            }
        }
        Ok(directory)
    }

    fn has(&self, name: &str) -> bool {
        self.names.iter().any(|found| found == name)
    }

    /// The first record that is missing under what the directory holds
    /// besides the lock, the records and their temporary files.
    fn lacks(&self) -> Option<Record> {
        let state = self.names.iter().any(|name| {
            name != LOCK_FILE
                && name != CLUSTER_MEMBERS_FILE
                && name != CLUSTER_IDENTITY_FILE
                && !is_temporary(name, CLUSTER_MEMBERS_FILE)
                && !is_temporary(name, CLUSTER_IDENTITY_FILE)
        });
        match (self.voters, self.identity) {
            _ if !state => None,
            (false, _) => Some(Record::Voters),
            (true, false) => Some(Record::Identity),
            (true, true) => None,
        }
    }

    /// Whether a creation may go on from here: the order of the creation
    /// leaves nothing else.
    fn admits_create<D: Disk>(&self, disk: &mut D, dir: &Path) -> Result<(), PersistentError> {
        if let Some(record) = self.lacks() {
            return Err(PersistentError::Missing(record));
        }
        if self.has(FIRST_INDEX_FILE) {
            return Err(PersistentError::Exists);
        }
        let known = |name: &OsStr| {
            [
                LOCK_FILE,
                CLUSTER_MEMBERS_FILE,
                CLUSTER_IDENTITY_FILE,
                MARK_FILE,
                ORIGIN_FILE,
            ]
            .iter()
            .any(|known| name == *known)
                || [
                    CLUSTER_MEMBERS_FILE,
                    CLUSTER_IDENTITY_FILE,
                    ORIGIN_FILE,
                    FIRST_INDEX_FILE,
                ]
                .iter()
                .any(|record| is_temporary(name, record))
        };
        if let Some(name) = self.names.iter().find(|name| !known(name)) {
            return Err(PersistentError::Foreign(lossy(name)));
        }
        // A disk that keeps no directories lists none of them.
        match disk.list(&dir.join(SNAPSHOTS_DIR)) {
            Ok(names) if names.is_empty() => {}
            Ok(_) => return Err(PersistentError::Foreign(SNAPSHOTS_DIR.to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("listing the snapshots")(error)),
        }
        let mark = log::find_mark(disk, dir).map_err(io_error("reading the watermark"))?;
        let origin = log::find_origin(disk, dir).map_err(io_error("reading the origin"))?;
        if mark == Found::Other {
            return Err(PersistentError::Foreign(MARK_FILE.to_owned()));
        }
        // The origin comes after the watermark.
        if origin == Found::Other || (origin == Found::Created && mark == Found::Missing) {
            return Err(PersistentError::Foreign(ORIGIN_FILE.to_owned()));
        }
        Ok(())
    }

    /// Whether the directory holds a node whose log is whole, as far as its
    /// records say.
    fn admits_open<D: Disk>(&self, disk: &mut D, dir: &Path) -> Result<(), PersistentError> {
        if let Some(record) = self.lacks() {
            return Err(PersistentError::Missing(record));
        }
        if !self.has(FIRST_INDEX_FILE) {
            // Only what a creation leaves may be created again.
            return match self.admits_create(disk, dir) {
                Ok(()) => Err(PersistentError::NotCreated),
                Err(PersistentError::Foreign(_)) => {
                    Err(PersistentError::Node(LogError::FirstIndex.into()))
                }
                Err(error) => Err(error),
            };
        }
        // By the path that the store will use: a file system that ignores
        // case may list it under another name.
        let snapshots = dir.join(SNAPSHOTS_DIR);
        match disk.kind(&snapshots) {
            Ok(EntryKind::Directory) => {
                let _ = names(disk, &snapshots)?;
            }
            Ok(_) => return Err(PersistentError::Foreign(SNAPSHOTS_DIR.to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("looking at the snapshots")(error)),
        }
        log::check_whole(disk, dir)
            .and_then(|()| log::check_records(disk, dir))
            .map_err(|error| match error {
                LogError::Io(error) => io_error("reading the log's records")(error),
                LogError::NotWhole { first_index } => {
                    PersistentError::Node(NodeError::NotWhole { first_index })
                }
                error => PersistentError::Node(error.into()),
            })
    }
}

/// Takes the directory. Its file is opened or created, never truncated, and
/// only a regular file is opened: a link may lead to another node's lock.
fn lock<D: Disk>(disk: &mut D, dir: &Path) -> Result<D::File, PersistentError> {
    let failed = io_error("locking the directory");
    let path = dir.join(LOCK_FILE);
    let created = match disk.kind(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => match disk.create_new(&path) {
            Ok(file) => Some(file),
            // Another node created it in between.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
            Err(error) => return Err(failed(error)),
        },
        Err(error) => return Err(failed(error)),
        Ok(_) => None,
    };
    let file = match created {
        Some(file) => file,
        None => match disk.kind(&path).map_err(&failed)? {
            EntryKind::File => disk.open(&path).map_err(&failed)?,
            _ => return Err(PersistentError::Foreign(LOCK_FILE.to_owned())),
        },
    };
    match disk.lock(&file) {
        Ok(()) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(PersistentError::Busy),
        Err(error) => Err(failed(error)),
    }
}

/// Makes the record `name` durable: written when it is not there, and
/// otherwise synced as it stands, since the call that wrote it may have
/// failed before its name was durable.
fn settle<D: Disk>(
    disk: &mut D,
    dir: &Path,
    (name, there): (&str, bool),
    bytes: &[u8],
) -> io::Result<()> {
    if there {
        let file = disk.open(&dir.join(name))?;
        disk.sync(&file)?;
        return disk.sync_dir(dir);
    }
    file::replace(disk, dir, name, bytes)
}

/// The snapshot store's directory, there and durable.
fn snapshots_dir<D: Disk>(disk: &mut D, dir: &Path) -> Result<PathBuf, PersistentError> {
    let failed = io_error("creating the snapshots' directory");
    let snapshots = dir.join(SNAPSHOTS_DIR);
    disk.create_dir(&snapshots).map_err(&failed)?;
    disk.sync_dir(dir).map_err(&failed)?;
    Ok(snapshots)
}

/// A node over a directory of its own (see the module).
///
/// It goes down for good when its storage fails, when a snapshot cannot be
/// written, when another membership reaches it, and before an entry that it
/// cannot apply: one of the replicated guards, or session bounds that it cannot
/// hold ([`PersistentNode::stopped`]). It then takes no message and no time, and
/// only a new [`PersistentNode::open`] goes on. A service whose snapshot
/// does not fit does not stop it ([`ClusterNode::snapshot_refused`]).
pub struct PersistentNode<S, D: Disk + Clone> {
    node: TimedNode<S, D>,
    extent: LogExtent,
    peering: Peering,
    /// Held until everything above is gone.
    _lock: D::File,
}

impl<S: ClusteredService + Clone, D: Disk + Clone> PersistentNode<S, D> {
    /// A new node in `dir`, which exists and is the node's alone. One whose
    /// creation did not end goes on, with the same voters and identity.
    ///
    /// # Errors
    ///
    /// [`PersistentError`]. An error after the checks may leave a part of
    /// the creation, or all of it: then another `create` answers
    /// [`PersistentError::Exists`] and `open` goes on.
    pub fn create(
        (mut disk, dir): (D, &Path),
        service: S,
        config: &PersistentConfig,
    ) -> Result<Self, PersistentError> {
        let Checked {
            peers,
            own,
            parts,
            tables,
            peering,
        } = Checked::of::<S, D>(config, &service)?;
        let lock = lock(&mut disk, dir)?;
        let found = Directory::read(&mut disk, dir, config, own)?;
        found.admits_create(&mut disk, dir)?;
        settle(
            &mut disk,
            dir,
            (CLUSTER_MEMBERS_FILE, found.voters),
            &cluster_members::encode(own),
        )
        .map_err(io_error("writing the voters"))?;
        let identity = IdentityRecord {
            identity: config.identity,
            isolated_from: None,
        };
        settle(
            &mut disk,
            dir,
            (CLUSTER_IDENTITY_FILE, found.identity),
            &identity.encode(),
        )
        .map_err(io_error("writing the identity"))?;
        let node = TimedNode::create_fixed(
            (config.id, (peers, own)),
            (disk.clone(), dir),
            config.geometry,
            service,
            (&config.timed, tables),
        )
        .map_err(PersistentError::Node)?;
        let snapshots = snapshots_dir(&mut disk, dir)?;
        let node = node
            .with_snapshots(&snapshots, config.snapshots, parts)
            .map_err(PersistentError::Node)?;
        Self::up(node, peering, lock, config)
    }

    /// The node that `dir` holds, from its latest snapshot and the entries
    /// after it.
    ///
    /// # Errors
    ///
    /// [`PersistentError`]. One about the records, the directory or the
    /// configuration changed nothing but the lock's file. A later one may
    /// have repaired what a crash left, and never took another membership.
    pub fn open(
        (mut disk, dir): (D, &Path),
        service: S,
        config: &PersistentConfig,
    ) -> Result<Self, PersistentError> {
        let Checked {
            peers,
            own,
            parts,
            tables,
            peering,
        } = Checked::of::<S, D>(config, &service)?;
        let lock = lock(&mut disk, dir)?;
        Directory::read(&mut disk, dir, config, own)?.admits_open(&mut disk, dir)?;
        let snapshots = snapshots_dir(&mut disk, dir)?;
        let node = TimedNode::open_fixed(
            (config.id, (peers, own)),
            (disk, dir),
            config.geometry,
            service,
            (&config.timed, tables),
            Storage {
                snapshots: Some((&snapshots, config.snapshots, parts)),
                hold: None,
            },
        )
        .map_err(PersistentError::Node)?;
        // The bounds of its snapshot, which may be other than the
        // configuration's. Those in its log are checked as they apply.
        node.check_replies().map_err(PersistentError::Replies)?;
        Self::up(node, peering, lock, config)
    }

    fn up(
        mut node: TimedNode<S, D>,
        mut peering: Peering,
        lock: D::File,
        config: &PersistentConfig,
    ) -> Result<Self, PersistentError> {
        node.limit_snapshots(config.largest_snapshot, (config.parts, config.part_bytes))
            .map_err(PersistentError::LargestSnapshot)?;
        node.wire(std::mem::take(&mut peering.released));
        let mut up = Self {
            node,
            extent: LogExtent {
                first_index: 1,
                entries: 0,
                bytes: 0,
            },
            peering,
            _lock: lock,
        };
        up.observe();
        Ok(up)
    }

    fn observe(&mut self) {
        if let Some((first_index, entries, bytes)) = self.node.log_extent() {
            self.extent = LogExtent {
                first_index,
                entries,
                bytes,
            };
        }
    }

    /// The node, to read.
    #[must_use]
    pub const fn node(&self) -> &ClusterNode<Custom, S, D> {
        self.node.node()
    }

    /// Why it went down, if it did.
    #[must_use]
    pub fn stopped(&self) -> Option<&NodeFault> {
        self.node().stopped()
    }

    /// What its log holds.
    #[must_use]
    pub const fn log_extent(&self) -> LogExtent {
        self.extent
    }

    /// What it has left to do, as its last call returned it.
    #[must_use]
    pub fn left(&self) -> Left {
        let (outcomes, [clients_full, peers_full]) = self.node.kept();
        Left {
            entries: self.node().behind(),
            outcomes,
            peers_full,
            clients_full,
        }
    }

    /// The clients' messages of other servers that it refused and could not
    /// answer for want of room. To each client its message was lost, and
    /// nothing was proposed.
    #[must_use]
    pub const fn unanswered(&self) -> u64 {
        self.node.unanswered()
    }

    /// Runs `call` with the caller's output lent to the core. It comes back
    /// with what it had, also from a core that goes down in the call. A core
    /// that does not give it back stops the node ([`NodeFault::Output`]).
    fn lent<R>(
        &mut self,
        output: &mut NodeOutput,
        call: impl FnOnce(&mut TimedNode<S, D>, &mut Answers<'_>) -> R,
    ) -> R {
        let sender = self.peering.sender();
        let Some(mut wire) = self.peering.wire.take() else {
            return call(&mut self.node, &mut output.answers(sender));
        };
        std::mem::swap(&mut wire.out, &mut output.peers);
        let away = self.node.lend(wire);
        let result = call(&mut self.node, &mut output.answers(sender));
        let home = away.or_else(|| self.node.home());
        if let Some(mut wire) = home {
            std::mem::swap(&mut wire.out, &mut output.peers);
            if self.node().is_up() {
                self.peering.wire = Some(wire);
            } else {
                self.peering.lost.extend(wire.all_lost());
            }
        } else {
            self.node.keeps_output(&mut output.answers(sender));
        }
        self.observe();
        result
    }

    /// A call whose core keeps the output.
    #[cfg(test)]
    pub(crate) fn keep_output(&mut self, output: &mut NodeOutput) {
        self.lent(output, |node, _| drop(node.home()));
    }

    /// Hands out what a node that is down owes, as far as there is room.
    fn hand_out(&mut self, output: &mut NodeOutput) {
        self.node
            .hand_out(&mut output.answers(self.peering.sender()));
    }

    /// As [`TimedNode::tick`]. No time passes for a node that is down, which
    /// only hands out the outcomes that it owes.
    ///
    /// # Errors
    ///
    /// [`OutputTooSmall`], and nothing changed.
    pub fn tick(
        &mut self,
        sample: ClockSample,
        output: &mut NodeOutput,
    ) -> Result<Left, OutputTooSmall> {
        self.peering.check_output(output)?;
        if self.node().is_up() {
            self.lent(output, |node, out| node.tick_into(sample, out));
        } else {
            self.hand_out(output);
        }
        Ok(self.left())
    }

    /// Takes `frame`, which the transport received from `seen`. The product
    /// gives the node a transport that it trusts or authenticates: the
    /// number that a frame claims proves nothing. An append with another
    /// membership is taken and stops the node before its core has any of it.
    ///
    /// What a client of `seen` asked is taken as [`Self::register`] takes it:
    /// one outcome or refusal for it goes to `seen`. Only a refusal can be
    /// lost: without room among the clients' messages to other servers it is
    /// counted in [`Self::unanswered`], and nothing was proposed. An answer
    /// to a client of this server goes to [`NodeOutput::clients`] as it came.
    ///
    /// # Errors
    ///
    /// [`ReceiveError`]: the frame was not taken. **The output can still have
    /// new answers** in two cases. With [`ReceiveError::Full`] the frame stays
    /// with the host, which gives it again, while the node goes on: it can
    /// apply entries and hand out outcomes in this call. With
    /// [`ReceiveError::Down`] it hands out the outcomes that it owes. Any
    /// other error changes nothing but its count.
    pub fn receive(
        &mut self,
        seen: ServerId,
        frame: &[u8],
        output: &mut NodeOutput,
    ) -> Result<Left, ReceiveError> {
        self.peering.check_output(output)?;
        if !self.node().is_up() {
            self.hand_out(output);
            return Err(ReceiveError::Down);
        }
        let message = self.peering.decode(seen, frame)?;
        let (client, token, asked) = match message {
            PeerMessage::ForwardRegister(asked) => {
                let client = asked.client;
                (client, asked.token, Envelope::Register { client })
            }
            PeerMessage::ForwardRequest(asked) => {
                let request = Request::new(
                    asked.client,
                    asked.epoch,
                    asked.sequence,
                    asked.lowest_unanswered,
                );
                let command = asked.command;
                let envelope = Envelope::Request { request, command };
                (asked.client, asked.token, envelope)
            }
            PeerMessage::RelayRegistered(RelayRegistered { client, .. })
            | PeerMessage::RelayRegisterRefused(RelayRegisterRefused { client, .. })
            | PeerMessage::RelayAnswer(RelayAnswer { client, .. })
            | PeerMessage::RelayNotProposed(RelayNotProposed { client, .. }) => {
                self.peering.admit(client)?;
                let answer = frame.get(PEER_HEADER_LEN..).unwrap_or(&[]);
                if !self.lent(output, |node, out| node.relay(answer, out)) {
                    return Err(ReceiveError::Full);
                }
                return Ok(self.left());
            }
            _ => return self.step(seen, &message, output),
        };
        self.peering.admit(client)?;
        let taker = Taker {
            route: Route::Through(seen.get()),
            client,
            token,
        };
        // A refusal is an answer in the output.
        let _ = self.lent(output, |node, out| node.ask(taker, &asked, out));
        Ok(self.left())
    }

    /// Gives `message`, one of the core's, to it.
    fn step(
        &mut self,
        seen: ServerId,
        message: &PeerMessage<'_>,
        output: &mut NodeOutput,
    ) -> Result<Left, ReceiveError> {
        self.lent(output, |node, out| node.receive(seen.get(), message, out))
            .map_err(|refused| match refused {
                FrameRefused::Beyond { index, last } => {
                    count(&mut self.peering.refused.beyond);
                    ReceiveError::Beyond { index, last }
                }
                FrameRefused::Unserved => {
                    count(&mut self.peering.refused.unserved);
                    ReceiveError::Unserved
                }
            })?;
        Ok(self.left())
    }

    /// Takes the registration of this server's client `client`: one outcome
    /// for it follows in [`NodeOutput::clients`], in this call or a later
    /// one, with `token`. A server that does not lead forwards it to the
    /// leader that it knows of, keeps nothing of it and promises no answer.
    ///
    /// # Errors
    ///
    /// [`ClientError`]: it was not taken. The node did the rest of its work,
    /// but for an output that is too small and a number that no client has.
    pub fn register(
        &mut self,
        client: u64,
        token: Token,
        output: &mut NodeOutput,
    ) -> Result<Left, ClientError> {
        self.ask(client, token, &Envelope::Register { client }, output)
    }

    /// Takes `command` as `request` of its client, which is this server's
    /// own, as [`Self::register`] does.
    ///
    /// # Errors
    ///
    /// As [`Self::register`].
    pub fn request(
        &mut self,
        request: Request,
        token: Token,
        command: &[u8],
        output: &mut NodeOutput,
    ) -> Result<Left, ClientError> {
        let envelope = Envelope::Request { request, command };
        self.ask(request.client, token, &envelope, output)
    }

    fn ask(
        &mut self,
        client: u64,
        token: Token,
        envelope: &Envelope<'_>,
        output: &mut NodeOutput,
    ) -> Result<Left, ClientError> {
        self.peering.check_output(output)?;
        if !self.peering.is_client(client) {
            return Err(ClientError::Client(client));
        }
        if !self.node().is_up() {
            self.hand_out(output);
            return Err(NotTaken::Down.into());
        }
        let taker = Taker {
            route: Route::Direct,
            client,
            token,
        };
        self.lent(output, |node, out| node.ask(taker, envelope, out))?;
        Ok(self.left())
    }

    /// The frames that it refused.
    #[must_use]
    pub const fn refused(&self) -> Refused {
        self.peering.refused
    }

    /// What it could not send to `server` for want of room; `None` when that
    /// is no other voter.
    #[must_use]
    pub fn lost(&self, server: ServerId) -> Option<Lost> {
        match &self.peering.wire {
            Some(wire) => wire.lost(server),
            None => self
                .peering
                .lost
                .iter()
                .find_map(|&(lost, count)| (lost == server).then_some(count)),
        }
    }

    /// The messages that waited for persistence and had no place to wait. No
    /// call makes as many as there are places.
    #[must_use]
    pub const fn unreleased(&self) -> u64 {
        self.node.unreleased()
    }

    /// What it has no number left for, while it is up (ADR-0152 section 2).
    ///
    /// With [`Exhausted::Index`] on the leader, every request of a client is
    /// refused as backpressure ([`Pressure::Core`] with the queue's limit),
    /// the answer that a full queue gets too. This backpressure does not end
    /// by waiting, so a host that sees it last asks here, on the leader.
    ///
    /// [`Pressure::Core`]: crate::backlog::Pressure::Core
    #[must_use]
    pub fn exhausted(&self) -> Option<Exhausted> {
        self.node().core().and_then(Custom::exhausted)
    }

    /// Closes the log and leaves the directory, which is free once this
    /// returns. Each request and registration that it took and has not
    /// answered has an unknown outcome in the [`Closing`]. A node that is
    /// dropped leaves the directory as a crash does, and answers nobody.
    #[must_use = "it has the outcomes that the node owes, and the log's close error"]
    pub fn close(self) -> Closing {
        let Self {
            node,
            peering,
            _lock: lock,
            ..
        } = self;
        let (closed, kept) = node.close();
        drop(lock);
        Closing {
            closed,
            kept,
            sender: peering.sender(),
        }
    }
}

/// What a closed node still owes. The directory is free already. To drop it
/// answers nobody else, as a crash does.
#[derive(Debug)]
pub struct Closing {
    closed: Result<(), LogError>,
    kept: Kept,
    sender: Sender,
}

impl Closing {
    /// Hands out the unknown outcomes that have room in `output`, each once,
    /// and says what is left: once the host has cleared the parts that are
    /// full, another call goes on.
    pub fn drain(&mut self, output: &mut NodeOutput) -> Left {
        self.kept.hand_out(&mut output.answers(self.sender));
        Left {
            entries: 0,
            outcomes: self.kept.len(),
            peers_full: self.kept.waits(Destination::Servers),
            clients_full: self.kept.waits(Destination::Clients),
        }
    }

    /// The log's close, whatever is left to hand out.
    ///
    /// # Errors
    ///
    /// The log's close error.
    pub fn finish(self) -> Result<(), LogError> {
        self.closed
    }
}
