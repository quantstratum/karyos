// SPDX-License-Identifier: Apache-2.0

//! A candidate core in a real process (plan issue 060, karyos#678: the
//! adapter "runs unchanged under `karyos-sim` and in real processes"; C5
//! v2, "Processes", karyos#691).
//!
//! [`run_server`] drives the same [`ConsensusCore`] the simulator drives,
//! through the same [`drive_into`], over C4's log on real files
//! ([`StdDisk`]), with its messages in UDP datagrams between processes and
//! its ticks from the process's monotonic clock ([`TICK_MS`] a tick).
//! Nothing of the core changes: only its surroundings do.
//!
//! **The service is the harness's own.** A server serves
//! `harness::node`'s test service ([`TestService`]: the append-only
//! register, its per-client session table and deduplication, and its
//! state digest) over the real log, as `harness::node::ServerNode` serves
//! it over the simulated disk: a client's [`Command`] is proposed through
//! [`ConsensusCore::propose_slice`]; a refusal that names another leader
//! redirects the client there, any other `NotLeader` refuses it, and a
//! backpressure says busy; each committed entry is applied once, and the
//! server that took the request answers it, from the deduplication table
//! for a retry. It records what `ServerNode` records, the same
//! [`Observation`]s, each stamped from the host's monotonic clock
//! ([`crate::record`]), so the run is checked by the harness's own checks
//! and pass conditions.
//!
//! **The wire.** Between servers, a core's message is one or more UDP
//! datagrams ([`MAX_DATAGRAM`] at most each; a larger message is cut into
//! fragments and put back together on arrival, and a lost fragment loses
//! the message, which the core's protocol resends). Between a client and
//! a server, each harness message (`harness::node::Wire`: a request, a
//! response, a refusal, a busy or a redirect) is one length-prefixed
//! frame on a TCP connection on the server's address ([`frame`],
//! [`unframe`]): a response to a read carries every value of the register,
//! up to a mebibyte in W1, more than a datagram holds. The test's stop is
//! one datagram ([`STOP`]).
//!
//! **Time.** One core tick is [`TICK_MS`] milliseconds of the process's
//! monotonic clock: version 1's frozen tick, so a case's ticks (its
//! `retry_after`, its `steps`, its `quiet`) are that many 10 ms of process
//! time, and so are the cores' heartbeat and election timeouts, which
//! each adapter counts in ticks.
//!
//! **A deposed leader's requests** (karyos#1359). A server answers a
//! request it took when the entry is applied. When it stops leading the
//! term in which it took one, that entry may be truncated by the next
//! leader and never applied, so it refuses the request instead (the
//! harness's `Refused`): the client sends it again at its next tick and
//! follows the redirect, and the service's deduplication answers a
//! request whose first entry survived. The simulator's `ServerNode` keeps such a
//! request pending until the client's retry delay (version 1's 400 ticks,
//! which W5's lost-reply case measures); on a process that delay is 4 s of
//! a run's 6 s, so one election at the wrong moment ended the run with
//! clients unfinished. A server that a drive error stops refuses what it
//! took for the same reason, as it refuses every request from then on.
//! These two refusals are where the runner's server departs from
//! `ServerNode`.
//!
//! **What a run leaves to diagnose it** (karyos#1359), besides its
//! observations: the requests a server refused once deposed or stopped,
//! or never answered, those whose proposal its core accepted and left in
//! no log entry, and when it stopped leading ([`Mark`]); its traffic
//! in windows of [`WINDOW_TICKS`] ticks and per peer, with the largest
//! datagram it sent ([`Window`], [`Peer`]), read from the messages
//! themselves ([`Wire::kind`]); its longest loop gap and disk sync
//! ([`Stalls`]); and, from a client, each request it sent, each it sent
//! again having heard nothing since, and each refusal, busy and redirect
//! it got ([`Leg`]). None of it is on the
//! declared path: the counters are fixed, and the marks are pushed outside
//! every probe window.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use karyos_archive::disk::{Disk, StdDisk};
use karyos_cluster::{LogError, RaftLog};
use karyos_sim::harness::core::{
    ConsensusCore, DriveError, Limits, LogView, NotLeader, ReadBudget, ReadyBuf, Refused,
    drive_into,
};
use karyos_sim::harness::node::{
    Breach, Command, HARNESS_CLUSTER, Observation, Positions, SEAL_TICKS, ServiceBounds,
    TestService, Wire as Harness,
};
/// The pending requests and their room, the simulator's own: a process
/// and the simulator answer through the same implementation (C5 v3).
pub use karyos_sim::harness::node::{Pending, pending_room};
use karyos_sim::harness::probe::{self, Probed};
use karyos_sim::harness::standby::FIRST_GENERATION;
use karyos_sim::harness::workloads::{self, Action, Case};
use karyos_sim::net::NodeId;

use crate::record::{self, Item};

/// A core whose messages cross a process boundary.
pub trait Wire: ConsensusCore {
    /// The message's bytes into `out`, cleared first: the runner keeps
    /// `out`, so an encoding that writes in place allocates nothing once it
    /// has grown (C5 v3); `false` when it cannot be encoded.
    fn encode_into(message: &Self::Message, out: &mut Vec<u8>) -> bool;

    /// The message in `bytes`; `None` when they are not one.
    fn decode(bytes: &[u8]) -> Option<Self::Message>;

    /// The runner's own pool of decoded messages (C5 v3): what a message is
    /// decoded into, lent to the core's `step`
    /// ([`ConsensusCore::step_lent`]) and taken back.
    type Decoder;

    /// A pool, prefilled: at the node's initialisation.
    fn decoder() -> Self::Decoder;

    /// The message in `bytes`, decoded into `decoder`; `None` when they are
    /// not one.
    fn decode_lent<'a>(
        decoder: &'a mut Self::Decoder,
        bytes: &[u8],
    ) -> Option<&'a mut Self::Message>;

    /// An append's leader term and its entries as (index, payload bytes),
    /// read from the message itself, never from the adapter's counters
    /// (the W2 byte case's oracle, C5 v2); `None` for any other message.
    fn appended(message: &Self::Message) -> Option<(u64, Vec<(u64, u64)>)>;

    /// The term and index an accepted append reply acknowledges; `None`
    /// for any other message.
    fn acknowledged(message: &Self::Message) -> Option<(u64, u64)>;

    /// What `message` is to a diagnosis of the traffic (karyos#1359): an
    /// append, its answer or anything else, read from the message itself
    /// without allocating. A core that does not say counts as
    /// [`Kind::Other`].
    fn kind(message: &Self::Message) -> Kind {
        let _ = message;
        Kind::Other
    }

    /// Whether the node gives each message back to the core once it has
    /// sent it, through the Ready buffer ([`ReadyBuf::give_sent`]), for an
    /// adapter that pools its messages' buffers (C5 v3). Otherwise the node
    /// frees it, counted as its encoding.
    const RECLAIMS_SENT: bool = false;
}

/// A probed core's messages are its inner core's. [`run_server`] counts
/// their encoding and decoding itself, so this delegates only.
impl<C: Wire> Wire for Probed<C> {
    fn encode_into(message: &Self::Message, out: &mut Vec<u8>) -> bool {
        C::encode_into(message, out)
    }

    fn decode(bytes: &[u8]) -> Option<Self::Message> {
        C::decode(bytes)
    }

    type Decoder = C::Decoder;

    fn decoder() -> Self::Decoder {
        C::decoder()
    }

    fn decode_lent<'a>(
        decoder: &'a mut Self::Decoder,
        bytes: &[u8],
    ) -> Option<&'a mut Self::Message> {
        C::decode_lent(decoder, bytes)
    }

    fn appended(message: &Self::Message) -> Option<(u64, Vec<(u64, u64)>)> {
        C::appended(message)
    }

    fn acknowledged(message: &Self::Message) -> Option<(u64, u64)> {
        C::acknowledged(message)
    }

    fn kind(message: &Self::Message) -> Kind {
        C::kind(message)
    }

    const RECLAIMS_SENT: bool = C::RECLAIMS_SENT;
}

/// The largest datagram a node sends or reads.
pub const MAX_DATAGRAM: usize = 65_000;

/// A core datagram's header: its kind, the sender, the message's number
/// from that sender, the fragment's position and the fragment count.
const HEADER: usize = 1 + 4 + 4 + 2 + 2;

/// A core message's bytes per datagram at most.
const FRAGMENT: usize = MAX_DATAGRAM - HEADER;

/// Fragments one message is cut into at most: 4 MB, past any W1 append.
const MAX_FRAGMENTS: u16 = 64;

/// Messages a node keeps half put together at most; the oldest goes first.
const MAX_PARTIAL: usize = 64;

/// The datagram kind of a core's message.
const CORE: u8 = 0;

/// The test's stop: one datagram of this byte. A server that gets it
/// serves its case's `quiet` ticks more, then reports.
pub const STOP: u8 = 1;

/// The largest client frame read: a response holds the register at most.
pub const MAX_FRAME: usize = 64 << 20;

/// Milliseconds of the process clock per core tick: version 1's frozen
/// tick (quantstratum-docs: karyos/evaluations/c5-raft-comparison-v1.md,
/// Timing), in the simulator one step of virtual time. Every count of
/// ticks, the cores' heartbeat and election timeouts and the case's retry,
/// steps and quiet period, is that many of these on a real process. A
/// durable write is a real `fsync` here, several milliseconds, so a tick
/// much shorter would let elections time out before a vote is durable.
pub const TICK_MS: u64 = 10;

/// Datagrams a node reads at most per loop: a flood never starves its
/// ticks.
pub const MAX_READS_PER_LOOP: usize = 256;

/// Messages the outbox holds between two sends without growing, reserved
/// at the node's initialisation.
const OUTBOX_ROOM: usize = 4096;

/// Sent messages a node gives back to its core between two drives, at
/// most without growing the Ready buffer's room for them.
const SENT_ROOM: usize = 4096;

/// The W1 cases a real-process run takes: the harness's frozen W1
/// (`W1::skeleton().cases()`, every process count, payload and client
/// count of ADR-0043), so every value of a run is its [`Case`]'s.
#[must_use]
pub fn w1_cases() -> Vec<Case> {
    workloads::W1::skeleton().cases()
}

/// The W2 cases a real-process run takes: the manifest's frozen W2
/// (`W2::manifest().cases()`: the nominal load, the bursts at 4x the
/// queue and the in-flight entries, the paused follower and the log-read
/// burst), then C5 v2's in-flight byte case ([`crate::v2::byte_case`]).
#[must_use]
pub fn w2_cases() -> Vec<Case> {
    let mut cases = workloads::W2::manifest().cases().unwrap_or_default();
    cases.push(crate::v2::byte_case());
    cases
}

/// Every case a node or client process takes, by index: [`w1_cases`],
/// then [`w2_cases`].
#[must_use]
pub fn cases() -> Vec<Case> {
    let mut cases = w1_cases();
    cases.extend(w2_cases());
    cases
}

/// When a server is cut from every other server (`Action::Isolate`) and
/// healed again (`Action::Heal`), from `case`'s schedule: `(server, from,
/// until)` in ticks of each server's own clock, `until` `None` when no
/// heal follows. These are the only actions a process run takes (W2's).
///
/// # Errors
///
/// The name of the first other action: a process run refuses it rather
/// than run the case without it.
pub fn isolations(case: &Case) -> Result<Vec<(NodeId, u64, Option<u64>)>, String> {
    let mut schedule = case.schedule.clone();
    schedule.sort_by_key(|(step, _)| *step);
    let mut cuts: Vec<(NodeId, u64, Option<u64>)> = Vec::new();
    for (step, action) in schedule {
        match action {
            Action::Isolate(server) => cuts.push((server, step, None)),
            Action::Heal => {
                for cut in &mut cuts {
                    if cut.2.is_none() {
                        cut.2 = Some(step);
                    }
                }
            }
            other => return Err(format!("{other:?}")),
        }
    }
    Ok(cuts)
}

/// The steps at which `case` heals, in order.
fn heals(case: &Case) -> Vec<u64> {
    let mut heals: Vec<u64> = case
        .schedule
        .iter()
        .filter(|(_, action)| *action == Action::Heal)
        .map(|(step, _)| *step)
        .collect();
    heals.sort_unstable();
    heals
}

/// Whether the link between servers `a` and `b` is cut at tick `now`.
fn cut(cuts: &[(NodeId, u64, Option<u64>)], now: u64, a: NodeId, b: NodeId) -> bool {
    a != b
        && cuts.iter().any(|(server, from, until)| {
            (*server == a || *server == b) && now >= *from && until.is_none_or(|until| now < until)
        })
}

/// The id of client session `session` of `case`: after the servers, the
/// spares and the standby, as `harness::workloads::run` numbers them.
#[must_use]
pub fn client_id(case: &Case, session: usize) -> Option<NodeId> {
    case.servers
        .checked_add(case.spares)?
        .checked_add(case.standby)?
        .checked_add(session)
        .and_then(|id| NodeId::try_from(id).ok())
}

/// One server of a real-process run.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Its id.
    pub id: NodeId,
    /// Every server's id and address, itself included: UDP between
    /// servers, TCP from clients, on the same address.
    pub peers: Vec<(NodeId, SocketAddr)>,
    /// The directory of its C4 log, created if missing; it must hold no
    /// log yet.
    pub dir: PathBuf,
    /// The case it serves.
    pub case: Case,
    /// How long it may serve without the test's stop.
    pub deadline: Duration,
    /// A fault for the tests (karyos#1359), in ticks: the first server of
    /// the run to take a client's request stops, once, before it writes
    /// or sends anything of it: a leader that pauses past an election with
    /// requests taken. It stays stopped until another server of the run
    /// records that it leads a later term (a file `led-<term>-<id>` beside
    /// the servers' log directories), and for this long at most
    /// (karyos#1383): the stop is as long as an election
    /// takes on the host the run is on, not a constant a loaded host
    /// outlasts. `None` in every measured run.
    pub hold: Option<u64>,
    /// A fault for the tests (karyos#1383): a stall of the host, emulated
    /// in the server's own loop, which measures it as it measures the
    /// host's ([`Pause`]). `None` in every measured run.
    pub stall: Option<Stall>,
    /// A fault for the tests (karyos#1383): a cluster that cannot elect,
    /// on a host that does not stall. `None` in every measured run.
    pub sever: Option<Sever>,
}

/// The tests' emulated host stall ([`NodeConfig::stall`]): the server
/// sleeps `ms` in its loop, as a host that does not run it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stall {
    /// How long each stop lasts, in milliseconds.
    pub ms: u64,
    /// One stop in every this many milliseconds, the first after the
    /// server's share of one period (by its id, so the servers do not stop
    /// together); 0 for one stop only.
    pub every: u64,
    /// From the server's start, or only once a server of the run holds
    /// ([`NodeConfig::hold`]); the server that holds never stops for it.
    pub once_held: bool,
}

impl Stall {
    /// Reads `<ms>:<every>:<start|held>`, the node's `RAFT_EVAL_STALL`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split(':');
        let ms = fields.next()?.parse().ok()?;
        let every = fields.next()?.parse().ok()?;
        let once_held = match fields.next()? {
            "start" => false,
            "held" => true,
            _ => return None,
        };
        fields.next().is_none().then_some(Self {
            ms,
            every,
            once_held,
        })
    }

    /// What [`Stall::parse`] reads.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "{}:{}:{}",
            self.ms,
            self.every,
            if self.once_held { "held" } else { "start" }
        )
    }
}

/// The tests' cluster that cannot elect ([`NodeConfig::sever`]): the
/// server drops every core datagram, read or to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sever {
    /// From its start: no server is ever elected.
    Always,
    /// Once a server of the run holds ([`NodeConfig::hold`]): the leader
    /// that stopped is never deposed.
    OnceHeld,
}

impl Sever {
    /// Reads `always` or `held`, the node's `RAFT_EVAL_SEVER`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "always" => Some(Self::Always),
            "held" => Some(Self::OnceHeld),
            _ => None,
        }
    }

    /// What [`Sever::parse`] reads.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnceHeld => "held",
        }
    }
}

/// A server's state when it stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerState {
    /// The service's last applied index.
    pub applied: Option<u64>,
    /// The service's state digest ([`TestService::digest`]).
    pub digest: u64,
    /// Retries it answered from its deduplication table.
    pub deduplicated: u64,
    /// Whether its core led.
    pub leads: bool,
    /// Whether it was still serving: a drive error stops a server, as in
    /// the simulator, until a restart this run never makes.
    pub up: bool,
}

/// What a server reports: its stamped observations and its final state.
#[derive(Debug, Clone)]
pub struct Served {
    /// Every observation, stamped ([`record::now`]), in order.
    pub items: Vec<(u64, Item)>,
    /// Its state at the end.
    pub state: ServerState,
    /// Its longest pauses, for a failed run's diagnosis.
    pub stalls: Stalls,
    /// The requests it refused once deposed or never answered, and when
    /// it stopped leading, each stamped ([`record::now`]), in order.
    pub marks: Vec<(u64, Mark)>,
    /// Its traffic, per window and per peer.
    pub traffic: Traffic,
    /// The passes of its loop that took [`PAUSE_FLOOR_MS`] or longer, in
    /// order: the first [`PAUSES_ROOM`] of them.
    pub pauses: Vec<Pause>,
    /// How many there were.
    pub paused: u64,
}

/// A pass of a server's loop this long or longer is kept as a [`Pause`]:
/// one heartbeat interval of every core, 5 ticks.
pub const PAUSE_FLOOR_MS: u64 = 5 * TICK_MS;

/// Pauses a server keeps without growing; the rest are counted. Each
/// kept pause took [`PAUSE_FLOOR_MS`] or longer, so the room holds 12.8 s
/// of them: more than a run the verdicts judge lasts (a W1 case, its 600
/// steps and its quiet period of 100, about 7 s), so no pass of such a
/// run goes uncounted by the stall check.
pub const PAUSES_ROOM: usize = 256;

/// One pass of a server's loop that took [`PAUSE_FLOOR_MS`] or longer
/// (karyos#1383): what a run measures of a stalled host in its own
/// processes. The host did not run the process, or one call of the pass
/// blocked; `synced` says how much of it the log's disk syncs took, and
/// `held` how much was the tests' own stop ([`NodeConfig::hold`]), which is
/// no stall of the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pause {
    /// When the pass ended ([`record::now`]).
    pub stamp: u64,
    /// From the pass's start to the next one's, in nanoseconds.
    pub nanos: u64,
    /// Nanoseconds of it in disk syncs.
    pub synced: u64,
    /// Nanoseconds of it stopped by the tests' hold.
    pub held: u64,
}

impl Pause {
    /// The pause without the tests' hold: what the host, or the pass's
    /// own work, took.
    #[must_use]
    pub const fn stalled(&self) -> u64 {
        self.nanos.saturating_sub(self.held)
    }

    /// The line a node prints: `pause <id> <stamp> <ns> <synced ns> <held
    /// ns>`.
    #[must_use]
    pub fn line(&self, id: NodeId) -> String {
        format!(
            "pause {id} {} {} {} {}",
            self.stamp, self.nanos, self.synced, self.held
        )
    }

    /// Reads [`Pause::line`] back: the node's id and the pause.
    #[must_use]
    pub fn parse(line: &str) -> Option<(NodeId, Self)> {
        let [id, stamp, nanos, synced, held] = numbers::<5>(line, "pause")?;
        let pause = Self {
            stamp,
            nanos,
            synced,
            held,
        };
        Some((NodeId::try_from(id).ok()?, pause))
    }
}

/// The line a node prints after its pauses: `pauses <id> <how many>`,
/// those past [`PAUSES_ROOM`] included.
#[must_use]
pub fn pauses_line(id: NodeId, paused: u64) -> String {
    format!("pauses {id} {paused}")
}

/// Reads [`pauses_line`] back: the node's id and the count.
#[must_use]
pub fn pauses_of(line: &str) -> Option<(NodeId, u64)> {
    let [id, paused] = numbers::<2>(line, "pauses")?;
    Some((NodeId::try_from(id).ok()?, paused))
}

/// Why a server turned a client's request away (karyos#1383): each
/// request counted in [`Window::turned`] has exactly one cause, so a run's
/// record says which path refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// It did not lead and named the leader: a follower's redirect.
    Redirected,
    /// It did not lead and knew no leader.
    Leaderless,
    /// Its core read as leading and refused the write itself, which its
    /// adapter turned into `NotLeader`: OpenRaft's error for a write (a
    /// leader whose quorum lease is not valid, karyos#1363), raft-rs's
    /// dropped proposal.
    Core,
    /// The OpenRaft adapter's guard: its core was saving a vote.
    Guard,
    /// The OpenRaft adapter's call ended with neither OpenRaft's refusal
    /// nor the write's own entry (`OpenRaftCore::undecided`).
    Undecided,
    /// Its core read as leading and answered `NotLeader`, and its adapter
    /// noted no cause.
    Unexplained,
    /// Its core refused the proposal for a limit: told busy.
    Busy,
    /// A request it had taken, refused once it no longer led the term it
    /// took it in, or once a drive error stopped it ([`Mark::Orphaned`],
    /// [`Mark::Stopped`]).
    Left,
    /// A drive error had stopped it before the request came.
    Down,
}

impl Cause {
    /// Every cause, in the order of a window's line.
    pub const ALL: [Self; 9] = [
        Self::Redirected,
        Self::Leaderless,
        Self::Core,
        Self::Guard,
        Self::Undecided,
        Self::Unexplained,
        Self::Busy,
        Self::Left,
        Self::Down,
    ];

    /// Its place in [`Cause::ALL`].
    const fn at(self) -> usize {
        match self {
            Self::Redirected => 0,
            Self::Leaderless => 1,
            Self::Core => 2,
            Self::Guard => 3,
            Self::Undecided => 4,
            Self::Unexplained => 5,
            Self::Busy => 6,
            Self::Left => 7,
            Self::Down => 8,
        }
    }

    /// What a window's line of a diagnosis calls it.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Redirected => "redirected",
            Self::Leaderless => "no leader known",
            Self::Core => "core's refusal",
            Self::Guard => "vote guard",
            Self::Undecided => "undecided",
            Self::Unexplained => "unexplained",
            Self::Busy => "busy",
            Self::Left => "left",
            Self::Down => "down",
        }
    }

    /// What a diagnosis calls it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Redirected => "redirected by a follower",
            Self::Leaderless => "refused by a server that knew no leader",
            Self::Core => "refused by a leading core's own refusal of the write",
            Self::Guard => "refused by the adapter's vote guard",
            Self::Undecided => "refused undecided by the adapter",
            Self::Unexplained => "refused by a leading core with no cause noted",
            Self::Busy => "told busy",
            Self::Left => "taken and refused once the server stopped leading",
            Self::Down => "refused by a server a drive error had stopped",
        }
    }
}

/// Requests turned away, by [`Cause`], in the order of [`Cause::ALL`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Causes(pub [u64; 9]);

impl Causes {
    /// How many requests `cause` turned away.
    #[must_use]
    pub fn of(&self, cause: Cause) -> u64 {
        self.0.get(cause.at()).copied().unwrap_or(0)
    }

    /// One more for `cause`.
    pub fn count(&mut self, cause: Cause) {
        if let Some(slot) = self.0.get_mut(cause.at()) {
            *slot = slot.saturating_add(1);
        }
    }

    /// All of them: what [`Window::turned`] counts.
    #[must_use]
    pub fn sum(&self) -> u64 {
        self.0
            .iter()
            .fold(0u64, |sum, count| sum.saturating_add(*count))
    }
}

/// What an adapter notes for the process runner's diagnosis (karyos#1383),
/// where [`ConsensusCore`]'s answer does not say it: why it refused a
/// proposal as `NotLeader` while its core read as leading, and each call
/// its work budget cut short. Kept per thread, since a node process runs
/// one core on one thread and [`run_server`] reads it there; the simulator
/// runs several cores on a thread and reads none of it. A note is a
/// number in a cell: noting allocates nothing.
pub mod noted {
    use std::cell::Cell;

    use super::Cause;

    thread_local! {
        static REFUSAL: Cell<Option<Cause>> = const { Cell::new(None) };
        static OVERRUNS: Cell<u64> = const { Cell::new(0) };
    }

    /// The adapter refuses the proposal of the call it is in for `cause`.
    pub fn refusal(cause: Cause) {
        REFUSAL.with(|noted| noted.set(Some(cause)));
    }

    /// The cause noted since the last call, taken: the runner asks after
    /// every proposal, so a note never outlives its call.
    #[must_use]
    pub fn take_refusal() -> Option<Cause> {
        REFUSAL.with(Cell::take)
    }

    /// A call of the adapter ended with work left by its budget.
    pub fn overrun() {
        OVERRUNS.with(|noted| noted.set(noted.get().saturating_add(1)));
    }

    /// Calls noted by [`overrun`] on this thread so far.
    #[must_use]
    pub fn overruns() -> u64 {
        OVERRUNS.with(Cell::get)
    }
}

/// A server's longest pauses in one run, so a run whose commits stopped
/// names where the time went: the longest gap between two passes of its
/// loop (the process was not running, or one pass blocked) and the
/// longest single disk sync. Each is `(nanoseconds, stamp)`, the stamp
/// ([`record::now`]) taken when the pause ended; `(0, 0)` when there was
/// none. `gap_syncs` is the time the pass of the longest gap spent in disk
/// syncs, so a long pass says whether the disk held it or the process was
/// not running (karyos#1359).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stalls {
    /// The longest gap between the starts of two loop passes.
    pub loop_gap: (u64, u64),
    /// The longest `sync` or `sync_dir` of the server's log.
    pub sync: (u64, u64),
    /// Nanoseconds of disk syncs inside the pass of `loop_gap`.
    pub gap_syncs: u64,
}

impl Stalls {
    /// The line a node prints: `stalls <id> <loop ns> <loop stamp> <sync
    /// ns> <sync stamp> <gap syncs ns>`.
    #[must_use]
    pub fn line(&self, id: NodeId) -> String {
        format!(
            "stalls {id} {} {} {} {} {}",
            self.loop_gap.0, self.loop_gap.1, self.sync.0, self.sync.1, self.gap_syncs
        )
    }

    /// Reads [`Stalls::line`] back: the node's id and its stalls. A line
    /// without the last field (a node before karyos#1359) reads it as 0.
    #[must_use]
    pub fn parse(line: &str) -> Option<(NodeId, Self)> {
        let mut fields = line.strip_prefix("stalls ")?.split(' ');
        let mut next = || fields.next()?.parse::<u64>().ok();
        let id = NodeId::try_from(next()?).ok()?;
        let stalls = Self {
            loop_gap: (next()?, next()?),
            sync: (next()?, next()?),
            gap_syncs: next().unwrap_or(0),
        };
        Some((id, stalls))
    }
}

/// What a core's message is to a failed run's diagnosis (karyos#1359),
/// read from the message itself ([`Wire::kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An append, or a heartbeat when `entries` is 0.
    Append {
        /// The entries it carries.
        entries: u64,
        /// The last index it brings its follower to: its last entry's, or
        /// its previous index when it is empty; 0 when the message does
        /// not say (raft-rs's heartbeat).
        last: u64,
    },
    /// An append's answer that accepts it up to `index`.
    Accepted {
        /// The index it acknowledges.
        index: u64,
    },
    /// An append's answer that rejects it.
    Rejected,
    /// Anything else: a vote, a pre-vote, their answers.
    Other,
}

/// The numbers of a diagnosis line after its `tag`: exactly `N`.
fn numbers<const N: usize>(line: &str, tag: &str) -> Option<[u64; N]> {
    let mut fields = line.strip_prefix(tag)?.strip_prefix(' ')?.split(' ');
    let mut out = [0u64; N];
    for slot in &mut out {
        *slot = fields.next()?.parse().ok()?;
    }
    fields.next().is_none().then_some(out)
}

/// One thing a server notes for a failed run's diagnosis (karyos#1359),
/// stamped ([`record::now`]) when it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// It refused a request it had taken in `term` (its core accepted the
    /// proposal while leading it), having stopped leading that term before
    /// the request's entry was applied.
    Orphaned {
        /// The client.
        client: NodeId,
        /// The request's sequence.
        sequence: u64,
        /// The term it was taken in.
        term: u64,
        /// When it was taken ([`record::now`]).
        taken: u64,
    },
    /// A request it took in `term` was still unanswered when the run ended.
    Unanswered {
        /// The client.
        client: NodeId,
        /// The request's sequence.
        sequence: u64,
        /// The term it was taken in.
        term: u64,
        /// When it was taken ([`record::now`]).
        taken: u64,
    },
    /// The proposal of a request it took in `term` is in no log entry:
    /// it still leads `term`, its log holds nothing past its commit,
    /// everything committed is applied, and the request, taken
    /// [`LOST_TICKS`] of its ticks ago or more, is unanswered. The core
    /// accepted the proposal and did not keep it. The request stays
    /// pending: the runner reports what a core did and does not answer for
    /// it.
    Lost {
        /// The client.
        client: NodeId,
        /// The request's sequence.
        sequence: u64,
        /// The term it was taken in.
        term: u64,
        /// When it was taken ([`record::now`]).
        taken: u64,
    },
    /// A drive error stopped it with this request taken in `term` and not
    /// applied: it refused it, as it refuses every request from then on.
    Stopped {
        /// The client.
        client: NodeId,
        /// The request's sequence.
        sequence: u64,
        /// The term it was taken in.
        term: u64,
        /// When it was taken ([`record::now`]).
        taken: u64,
    },
    /// It stopped leading `term`.
    Deposed {
        /// The term it led.
        term: u64,
    },
    /// The tests' fault ([`NodeConfig::hold`]): it stopped for `ticks`,
    /// stamped when it stopped.
    Held {
        /// How long, in ticks, rounded up.
        ticks: u64,
        /// Whether another server's leadership of a later term ended the
        /// stop; `false` when the stop's bound did (karyos#1383).
        elected: bool,
    },
}

impl Mark {
    /// The line a node prints: `mark <stamp> <what> <numbers>`.
    #[must_use]
    pub fn line(&self, stamp: u64) -> String {
        match *self {
            Self::Orphaned {
                client,
                sequence,
                term,
                taken,
            } => format!("mark {stamp} orphaned {client} {sequence} {term} {taken}"),
            Self::Unanswered {
                client,
                sequence,
                term,
                taken,
            } => format!("mark {stamp} unanswered {client} {sequence} {term} {taken}"),
            Self::Stopped {
                client,
                sequence,
                term,
                taken,
            } => format!("mark {stamp} stopped {client} {sequence} {term} {taken}"),
            Self::Lost {
                client,
                sequence,
                term,
                taken,
            } => format!("mark {stamp} lost {client} {sequence} {term} {taken}"),
            Self::Deposed { term } => format!("mark {stamp} deposed {term}"),
            Self::Held { ticks, elected } => {
                format!("mark {stamp} held {ticks} {}", u8::from(elected))
            }
        }
    }

    /// Reads [`Mark::line`] back: the stamp and the mark.
    #[must_use]
    pub fn parse(line: &str) -> Option<(u64, Self)> {
        let rest = line.strip_prefix("mark ")?;
        let (stamp, rest) = rest.split_once(' ')?;
        let stamp = stamp.parse().ok()?;
        let request = |tag: &str| {
            let [client, sequence, term, taken] = numbers::<4>(rest, tag)?;
            Some((NodeId::try_from(client).ok()?, sequence, term, taken))
        };
        let mark = if let Some((client, sequence, term, taken)) = request("orphaned") {
            Self::Orphaned {
                client,
                sequence,
                term,
                taken,
            }
        } else if let Some((client, sequence, term, taken)) = request("unanswered") {
            Self::Unanswered {
                client,
                sequence,
                term,
                taken,
            }
        } else if let Some((client, sequence, term, taken)) = request("stopped") {
            Self::Stopped {
                client,
                sequence,
                term,
                taken,
            }
        } else if let Some((client, sequence, term, taken)) = request("lost") {
            Self::Lost {
                client,
                sequence,
                term,
                taken,
            }
        } else if let Some([term]) = numbers::<1>(rest, "deposed") {
            Self::Deposed { term }
        } else {
            let [ticks, elected] = numbers::<2>(rest, "held")?;
            Self::Held {
                ticks,
                elected: match elected {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            }
        };
        Some((stamp, mark))
    }
}

/// Ticks one [`Window`] of a server's traffic covers: 200 ms.
pub const WINDOW_TICKS: u64 = 20;

/// One server's traffic in one window of [`WINDOW_TICKS`] ticks of its own
/// clock, and where it stood when the window closed (karyos#1359): a run
/// whose commits stopped shows, window by window, whether the leader sent
/// appends, whether they arrived and were answered, and whether any
/// client's request came in at all. A window in which the server's loop
/// never ran is missing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Window {
    /// The window's first tick.
    pub tick: u64,
    /// Datagrams handed to the socket.
    pub sent: u64,
    /// Datagrams the socket refused.
    pub failed: u64,
    /// Datagrams read from the socket.
    pub received: u64,
    /// Appends with entries the core sent.
    pub appends: u64,
    /// Heartbeats (empty appends) the core sent.
    pub heartbeats: u64,
    /// Appends and heartbeats stepped.
    pub appended: u64,
    /// Accepting append answers stepped.
    pub accepted: u64,
    /// Rejecting append answers stepped.
    pub rejected: u64,
    /// Client requests taken.
    pub taken: u64,
    /// Client requests answered.
    pub answered: u64,
    /// Client requests refused, redirected or told busy: the sum of
    /// `causes`.
    pub turned: u64,
    /// Whether it led when the window closed.
    pub leads: bool,
    /// Its term then.
    pub term: u64,
    /// Its log's last index then.
    pub written: u64,
    /// Its commit index then.
    pub committed: u64,
    /// The requests of `turned`, by cause (karyos#1383).
    pub causes: Causes,
    /// Leaderships of its own that began in the window: with `ended`, a
    /// change of role inside a window, which `leads` alone hides.
    pub began: u64,
    /// Leaderships of its own that ended in the window.
    pub ended: u64,
    /// Calls its adapter's work budget cut short in the window
    /// ([`noted::overrun`]).
    pub overruns: u64,
}

impl Window {
    /// The line a node prints: `window <id>` and the fields in order.
    #[must_use]
    pub fn line(&self, id: NodeId) -> String {
        let causes: Vec<String> = Cause::ALL
            .iter()
            .map(|cause| self.causes.of(*cause).to_string())
            .collect();
        format!(
            "window {id} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.tick,
            self.sent,
            self.failed,
            self.received,
            self.appends,
            self.heartbeats,
            self.appended,
            self.accepted,
            self.rejected,
            self.taken,
            self.answered,
            self.turned,
            u8::from(self.leads),
            self.term,
            self.written,
            self.committed,
            causes.join(" "),
            self.began,
            self.ended,
            self.overruns,
        )
    }

    /// Reads [`Window::line`] back: the node's id and the window.
    #[must_use]
    pub fn parse(line: &str) -> Option<(NodeId, Self)> {
        let all = numbers::<29>(line, "window")?;
        let (head, rest) = all.split_first_chunk::<17>()?;
        let (counts, tail) = rest.split_first_chunk::<9>()?;
        let [
            id,
            tick,
            sent,
            failed,
            received,
            appends,
            heartbeats,
            appended,
            accepted,
            rejected,
            taken,
            answered,
            turned,
            leads,
            term,
            written,
            committed,
        ] = *head;
        let [began, ended, overruns] = *tail else {
            return None;
        };
        let window = Self {
            tick,
            sent,
            failed,
            received,
            appends,
            heartbeats,
            appended,
            accepted,
            rejected,
            taken,
            answered,
            turned,
            leads: match leads {
                0 => false,
                1 => true,
                _ => return None,
            },
            term,
            written,
            committed,
            causes: Causes(*counts),
            began,
            ended,
            overruns,
        };
        Some((NodeId::try_from(id).ok()?, window))
    }
}

/// One server's traffic with one other server over the whole run
/// (karyos#1359).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Peer {
    /// The other server.
    pub id: NodeId,
    /// Datagrams handed to the socket for it.
    pub sent: u64,
    /// Datagrams to it the socket refused.
    pub failed: u64,
    /// Datagrams read from it.
    pub received: u64,
    /// The last index of the latest append with entries sent to it: the
    /// leader's next index for it, less one.
    pub sent_to: u64,
    /// The highest index it acknowledged: the leader's match index for it,
    /// as its answers gave it.
    pub acknowledged: u64,
    /// The longest time between two appends from it with no append from
    /// another server in between, as `(nanoseconds, stamp)`: how long the
    /// leader this server followed went unheard.
    pub silence: (u64, u64),
    /// The largest datagram handed to the socket for it, in bytes: a host
    /// refuses one over its limit (macOS: `net.inet.udp.maxdgram`, 9,216
    /// bytes unless raised), and a refused datagram is a lost message.
    pub largest: u64,
}

impl Peer {
    /// The line a node prints: `peer <id> <peer>` and the fields in order.
    #[must_use]
    pub fn line(&self, id: NodeId) -> String {
        format!(
            "peer {id} {} {} {} {} {} {} {} {} {}",
            self.id,
            self.sent,
            self.failed,
            self.received,
            self.sent_to,
            self.acknowledged,
            self.silence.0,
            self.silence.1,
            self.largest,
        )
    }

    /// Reads [`Peer::line`] back: the node's id and the peer.
    #[must_use]
    pub fn parse(line: &str) -> Option<(NodeId, Self)> {
        let [
            id,
            peer,
            sent,
            failed,
            received,
            sent_to,
            acknowledged,
            silence,
            stamp,
            largest,
        ] = numbers::<10>(line, "peer")?;
        let peer = Self {
            id: NodeId::try_from(peer).ok()?,
            sent,
            failed,
            received,
            sent_to,
            acknowledged,
            silence: (silence, stamp),
            largest,
        };
        Some((NodeId::try_from(id).ok()?, peer))
    }
}

/// A server's traffic over a run (karyos#1359): per window and per peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    /// The windows its loop ran in, in order.
    pub windows: Vec<Window>,
    /// One per other server, in the order of the run's peers.
    pub peers: Vec<Peer>,
}

/// Client requests since the traffic's last window: taken, answered, and
/// refused, redirected or told busy.
#[derive(Debug, Clone, Copy, Default)]
struct Requests {
    taken: u64,
    answered: u64,
    turned: u64,
    /// Those turned away, by cause.
    causes: Causes,
    /// The server's leaderships that began and that ended.
    began: u64,
    ended: u64,
}

impl Requests {
    /// One request turned away for `cause`.
    fn turn(&mut self, cause: Cause) {
        self.turned = self.turned.saturating_add(1);
        self.causes.count(cause);
    }
}

/// A server's traffic as it runs: every counter is fixed at its start, so
/// counting allocates nothing.
#[derive(Debug)]
struct Meter {
    traffic: Traffic,
    /// The window being counted.
    open: Window,
    /// The server whose append was the last stepped, and when.
    heard: Option<(NodeId, Instant)>,
    /// The adapter's overruns ([`noted::overruns`]) when the open window
    /// opened.
    overruns: u64,
}

impl Meter {
    /// A meter for a server among `ids`, itself (`own`) left out, with
    /// room for `windows` windows.
    fn new(ids: &[NodeId], own: NodeId, windows: usize) -> Self {
        Self {
            traffic: Traffic {
                windows: Vec::with_capacity(windows),
                peers: ids
                    .iter()
                    .filter(|id| **id != own)
                    .map(|id| Peer {
                        id: *id,
                        ..Peer::default()
                    })
                    .collect(),
            },
            open: Window::default(),
            heard: None,
            overruns: noted::overruns(),
        }
    }

    fn peer(&mut self, id: NodeId) -> Option<&mut Peer> {
        self.traffic.peers.iter_mut().find(|peer| peer.id == id)
    }

    /// A pass of the loop at tick `now`: past the open window's end, the
    /// window closes with `requests` and the server's `state` (whether it
    /// leads, its term, its log's last index and its commit index), and
    /// the next opens.
    fn pass(
        &mut self,
        now: u64,
        requests: &mut Requests,
        state: impl FnOnce() -> (bool, u64, u64, u64),
    ) {
        if now / WINDOW_TICKS == self.open.tick / WINDOW_TICKS {
            return;
        }
        self.close(requests, state());
        self.open = Window {
            tick: (now / WINDOW_TICKS).saturating_mul(WINDOW_TICKS),
            ..Window::default()
        };
    }

    /// Closes the open window.
    fn close(&mut self, requests: &mut Requests, state: (bool, u64, u64, u64)) {
        let taken = std::mem::take(requests);
        self.open.taken = taken.taken;
        self.open.answered = taken.answered;
        self.open.turned = taken.turned;
        self.open.causes = taken.causes;
        self.open.began = taken.began;
        self.open.ended = taken.ended;
        let overruns = noted::overruns();
        self.open.overruns = overruns.saturating_sub(self.overruns);
        self.overruns = overruns;
        (
            self.open.leads,
            self.open.term,
            self.open.written,
            self.open.committed,
        ) = state;
        self.traffic.windows.push(self.open);
    }

    /// A datagram read, from `from` when its header names a server.
    fn datagram(&mut self, from: Option<NodeId>) {
        self.open.received = self.open.received.saturating_add(1);
        if let Some(peer) = from.and_then(|from| self.peer(from)) {
            peer.received = peer.received.saturating_add(1);
        }
    }

    /// A message of `kind` from `from`, stepped at `at`, which is read
    /// only for an append; `stamp` only for a new longest silence.
    fn stepped(
        &mut self,
        from: NodeId,
        kind: Kind,
        at: impl FnOnce() -> Instant,
        stamp: impl FnOnce() -> u64,
    ) {
        match kind {
            Kind::Append { .. } => {
                let at = at();
                self.open.appended = self.open.appended.saturating_add(1);
                let before = self.heard.replace((from, at));
                if let Some((leader, last)) = before
                    && leader == from
                {
                    let gap = u64::try_from(at.duration_since(last).as_nanos()).unwrap_or(u64::MAX);
                    if let Some(peer) = self.peer(from)
                        && gap > peer.silence.0
                    {
                        peer.silence = (gap, stamp());
                    }
                }
            }
            Kind::Accepted { index } => {
                self.open.accepted = self.open.accepted.saturating_add(1);
                if let Some(peer) = self.peer(from) {
                    peer.acknowledged = peer.acknowledged.max(index);
                }
            }
            Kind::Rejected => self.open.rejected = self.open.rejected.saturating_add(1),
            Kind::Other => {}
        }
    }

    /// The core sends a message of `kind` to `to`.
    fn sending(&mut self, to: NodeId, kind: Kind) {
        let Kind::Append { entries, last } = kind else {
            return;
        };
        if entries == 0 {
            self.open.heartbeats = self.open.heartbeats.saturating_add(1);
            return;
        }
        self.open.appends = self.open.appends.saturating_add(1);
        if let Some(peer) = self.peer(to) {
            peer.sent_to = last;
        }
    }

    /// `sent` datagrams handed to the socket for `to`, `failed` of them
    /// refused, the largest of `largest` bytes.
    fn handed(&mut self, to: NodeId, (sent, failed, largest): Handed) {
        self.open.sent = self.open.sent.saturating_add(sent);
        self.open.failed = self.open.failed.saturating_add(failed);
        if let Some(peer) = self.peer(to) {
            peer.sent = peer.sent.saturating_add(sent);
            peer.failed = peer.failed.saturating_add(failed);
            peer.largest = peer.largest.max(largest);
        }
    }
}

/// What a client session did on the wire (karyos#1359).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// It sent request `sequence` to `server`.
    Sent {
        /// The server.
        server: NodeId,
        /// The request's sequence.
        sequence: u64,
    },
    /// It sent request `sequence` to `server` again, no server having said
    /// anything to the session since it last sent it: the client's retry
    /// after its whole delay, which a request a server took and never
    /// answered leaves.
    Retried {
        /// The server.
        server: NodeId,
        /// The request's sequence.
        sequence: u64,
    },
    /// `server` refused its request.
    Refused {
        /// The server.
        server: NodeId,
    },
    /// `server` told it busy.
    Busy {
        /// The server.
        server: NodeId,
    },
    /// `server` redirected it to `to`.
    Redirected {
        /// The server.
        server: NodeId,
        /// Where to.
        to: NodeId,
    },
}

/// The same [`Step`] of one client session `count` times, from stamp
/// `first` to stamp `last` ([`record::now`]), with at most one other step
/// of the session between two of them: a session refused at every tick
/// alternates a send and a refusal, and is two legs, not hundreds of
/// lines (karyos#1359).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leg {
    /// The session's id.
    pub session: NodeId,
    /// What it did.
    pub step: Step,
    /// When first.
    pub first: u64,
    /// When last.
    pub last: u64,
    /// How many times.
    pub count: u64,
}

impl Leg {
    /// Adds `step` of `session` at `stamp` to `trail`: onto whichever of
    /// the session's two latest legs is the same step, else as a new leg.
    pub fn push(trail: &mut Vec<Self>, session: NodeId, step: Step, stamp: u64) {
        if let Some(leg) = trail
            .iter_mut()
            .rev()
            .filter(|leg| leg.session == session)
            .take(2)
            .find(|leg| leg.step == step)
        {
            leg.last = stamp;
            leg.count = leg.count.saturating_add(1);
            return;
        }
        trail.push(Self {
            session,
            step,
            first: stamp,
            last: stamp,
            count: 1,
        });
    }

    /// The line a client prints: `leg <session> <first> <last> <count>
    /// <what> <numbers>`.
    #[must_use]
    pub fn line(&self) -> String {
        let head = format!(
            "leg {} {} {} {}",
            self.session, self.first, self.last, self.count
        );
        match self.step {
            Step::Sent { server, sequence } => format!("{head} sent {server} {sequence}"),
            Step::Retried { server, sequence } => format!("{head} retried {server} {sequence}"),
            Step::Refused { server } => format!("{head} refused {server}"),
            Step::Busy { server } => format!("{head} busy {server}"),
            Step::Redirected { server, to } => format!("{head} redirected {server} {to}"),
        }
    }

    /// Reads [`Leg::line`] back.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let mut fields = line.strip_prefix("leg ")?.splitn(5, ' ');
        let session = fields.next()?.parse().ok()?;
        let first = fields.next()?.parse().ok()?;
        let last = fields.next()?.parse().ok()?;
        let count = fields.next()?.parse().ok()?;
        let rest = fields.next()?;
        let server = |number: u64| NodeId::try_from(number).ok();
        let step = if let Some([to, sequence]) = numbers::<2>(rest, "sent") {
            Step::Sent {
                server: server(to)?,
                sequence,
            }
        } else if let Some([to, sequence]) = numbers::<2>(rest, "retried") {
            Step::Retried {
                server: server(to)?,
                sequence,
            }
        } else if let Some([from]) = numbers::<1>(rest, "refused") {
            Step::Refused {
                server: server(from)?,
            }
        } else if let Some([from]) = numbers::<1>(rest, "busy") {
            Step::Busy {
                server: server(from)?,
            }
        } else {
            let [from, to] = numbers::<2>(rest, "redirected")?;
            Step::Redirected {
                server: server(from)?,
                to: server(to)?,
            }
        };
        Some(Self {
            session,
            step,
            first,
            last,
            count,
        })
    }
}

/// Keeps the longest of `longest` and a pause of `nanos` that ended at
/// `stamp`.
fn longer(longest: &Cell<(u64, u64)>, nanos: u64, stamp: u64) {
    if nanos > longest.get().0 {
        longest.set((nanos, stamp));
    }
}

/// The starts of a server loop's passes, for [`Stalls::loop_gap`]: the
/// longest gap between two starts, with the stamp taken when it ended.
#[derive(Debug, Default)]
struct Passes {
    /// The start of the last pass: none before the first, which has no gap.
    last: Option<Instant>,
    /// The longest gap so far, `(nanoseconds, stamp)`.
    longest: (u64, u64),
    /// Nanoseconds of disk syncs in the pass of the longest gap.
    synced: u64,
    /// The gaps of [`PAUSE_FLOOR_MS`] or longer, in the room it started
    /// with.
    pauses: Vec<Pause>,
    /// How many there were.
    paused: u64,
}

impl Passes {
    /// With room for [`PAUSES_ROOM`] pauses, taken at the server's start:
    /// keeping one allocates nothing.
    fn new() -> Self {
        Self {
            pauses: Vec::with_capacity(PAUSES_ROOM),
            ..Self::default()
        }
    }

    /// A pass starts at `started`, the pass before it having spent `synced`
    /// nanoseconds in disk syncs and `held` stopped by the tests' hold;
    /// `stamp` is read only for a new longest gap or a pause.
    fn pass(&mut self, started: Instant, synced: u64, held: u64, stamp: impl Fn() -> u64) {
        if let Some(previous) = self.last.replace(started) {
            let gap =
                u64::try_from(started.duration_since(previous).as_nanos()).unwrap_or(u64::MAX);
            if gap > self.longest.0 {
                self.longest = (gap, stamp());
                self.synced = synced;
            }
            if gap >= PAUSE_FLOOR_MS.saturating_mul(1_000_000) {
                self.paused = self.paused.saturating_add(1);
                if self.pauses.len() < self.pauses.capacity() {
                    self.pauses.push(Pause {
                        stamp: stamp(),
                        nanos: gap,
                        synced,
                        held,
                    });
                }
            }
        }
    }
}

/// The server's log disk: [`StdDisk`], with the longest sync it made kept
/// for [`Stalls::sync`], and the time its syncs took since the server
/// last read it, for [`Stalls::gap_syncs`]. Timing a sync costs two clock
/// reads beside the sync itself.
#[derive(Debug, Default, Clone)]
pub struct TimedDisk {
    longest: std::rc::Rc<Cell<(u64, u64)>>,
    /// Nanoseconds of syncs since the server's loop last took it.
    in_pass: std::rc::Rc<Cell<u64>>,
}

impl TimedDisk {
    /// Times `sync`, a sync of the log, into the longest.
    fn timed(&self, sync: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let started = Instant::now();
        let synced = sync();
        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        longer(&self.longest, nanos, record::now());
        self.in_pass.set(self.in_pass.get().saturating_add(nanos));
        synced
    }
}

impl Disk for TimedDisk {
    type File = <StdDisk as Disk>::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.create(path)
    }

    fn create_new(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.create_new(path)
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        StdDisk.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        StdDisk.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        self.timed(|| StdDisk.sync(file))
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        self.timed(|| StdDisk.sync_dir(dir))
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        StdDisk.remove(path)
    }

    fn modified(&mut self, path: &Path) -> io::Result<u64> {
        StdDisk.modified(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &Self::File) -> io::Result<()> {
        StdDisk.lock(file)
    }
}

/// Why a real-process run stopped.
#[derive(Debug)]
pub enum ProcessError {
    /// The socket or the directory failed.
    Io(io::Error),
    /// The log refused to open or create.
    Log(LogError),
    /// The log geometry.
    Geometry,
    /// The case's service bounds pass a count's type.
    Bounds,
    /// The deadline passed without the test's stop.
    Deadline,
    /// The case schedules an action a process run does not take.
    Schedule(String),
    /// The configuration does not name this node.
    NotAPeer,
    /// A peer's address is not on the loopback: the runner speaks
    /// unauthenticated UDP and TCP, so it refuses to bind or send off the
    /// host (karyos#956 review).
    NotLoopback(SocketAddr),
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "i/o: {error}"),
            Self::Log(error) => write!(f, "log: {error:?}"),
            Self::Geometry => f.write_str("the log geometry is refused"),
            Self::Bounds => f.write_str("the case's service bounds do not fit"),
            Self::Deadline => f.write_str("the deadline passed without a stop"),
            Self::Schedule(action) => write!(f, "a process run does not take {action}"),
            Self::NotAPeer => f.write_str("the node is not among its peers"),
            Self::NotLoopback(address) => {
                write!(f, "{address} is not a loopback address")
            }
        }
    }
}

impl From<io::Error> for ProcessError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Whether `error` only says that nothing is there yet.
fn idle(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// The ticks of the clock since `start`.
#[must_use]
pub fn ticks_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .checked_div(TICK_MS)
        .unwrap_or(0)
}

/// `message`'s client frame, for or from client session `client`: its
/// length, the session's id, a kind, then its fields, little endian; `None`
/// for a message no client or server sends the other. The id routes a
/// server's answer to its session: one client process runs every session
/// of its window over one connection. A process run has one cluster, the
/// harness's ([`HARNESS_CLUSTER`]; ADR-0123): the frame does not carry
/// it, and a decoded message names it.
#[must_use]
pub fn frame<M>(client: NodeId, message: &Harness<M>) -> Option<Vec<u8>> {
    let mut framed = Vec::new();
    frame_into(client, message, &mut framed).then_some(framed)
}

/// [`frame`] into `out`, cleared first: a server keeps `out`, prefilled
/// for its largest answer, so framing a reply within the case's bounds
/// allocates nothing (C5 v3). `false`, `out` unspecified, for a message
/// [`frame`] refuses.
pub fn frame_into<M>(client: NodeId, message: &Harness<M>, out: &mut Vec<u8>) -> bool {
    out.clear();
    // The body's length, set once the body is written.
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&client.to_le_bytes());
    let body = out;
    match message {
        Harness::Request(_, command) => {
            body.push(1);
            body.extend_from_slice(&command.encode());
        }
        Harness::Response {
            sequence,
            bytes,
            index,
            generation,
            ..
        } => {
            body.push(2);
            body.extend_from_slice(&sequence.to_le_bytes());
            body.extend_from_slice(&index.to_le_bytes());
            body.extend_from_slice(&generation.to_le_bytes());
            body.extend_from_slice(bytes);
        }
        Harness::Refused { sequence, .. } => {
            body.push(3);
            body.extend_from_slice(&sequence.to_le_bytes());
        }
        Harness::Busy { sequence, .. } => {
            body.push(4);
            body.extend_from_slice(&sequence.to_le_bytes());
        }
        Harness::Redirect { server, .. } => {
            body.push(5);
            body.extend_from_slice(&server.to_le_bytes());
        }
        _ => return false,
    }
    let Ok(length) = u32::try_from(body.len().saturating_sub(4)) else {
        return false;
    };
    if let Some(prefix) = body.get_mut(..4) {
        prefix.copy_from_slice(&length.to_le_bytes());
    }
    true
}

/// Replies a server queues between two sends at most within the case's
/// bounds: an answer for each pending request and a refusal, a busy or a
/// redirect for each client.
#[must_use]
pub fn reply_room(bounds: &ServiceBounds) -> usize {
    pending_room(bounds).saturating_add(bounds.clients.len())
}

/// A reply frame's header: its length, the session, the kind, the
/// sequence, the index and the generation.
const FRAME_HEADER: usize = 4 + 8 + 1 + 8 + 8 + 8;

/// Bytes a connection queues between two flushes without growing.
const OUTPUT_ROOM: usize = 1 << 16;

/// A client frame's session and message.
pub type Framed<M> = (NodeId, Harness<M>);

/// The next whole frame's session and message in `buffer`, which loses its
/// bytes:
/// `Some(None)` for a frame that is no message, `None` while no whole
/// frame is there. A length past [`MAX_FRAME`] is an error: the stream
/// is not this protocol.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidData`].
pub fn unframe<M>(buffer: &mut Vec<u8>) -> io::Result<Option<Option<Framed<M>>>> {
    let Some(length) = buffer.first_chunk::<4>().copied() else {
        return Ok(None);
    };
    let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
    if length > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let Some(end) = length.checked_add(4).filter(|end| *end <= buffer.len()) else {
        return Ok(None);
    };
    let message = buffer.get(4..end).and_then(|body| {
        let (client, body) = body.split_first_chunk::<4>()?;
        Some((NodeId::from_le_bytes(*client), message_of(body)?))
    });
    let _ = buffer.drain(..end);
    Ok(Some(message))
}

fn message_of<M>(body: &[u8]) -> Option<Harness<M>> {
    let (kind, rest) = body.split_first()?;
    let u64_at = |at: usize| -> Option<u64> {
        rest.get(at..)?
            .first_chunk::<8>()
            .map(|bytes| u64::from_le_bytes(*bytes))
    };
    Some(match kind {
        1 => Harness::Request(HARNESS_CLUSTER, Command::decode(rest)?),
        2 => Harness::Response {
            cluster: HARNESS_CLUSTER,
            sequence: u64_at(0)?,
            index: u64_at(8)?,
            generation: u64_at(16)?,
            bytes: rest.get(24..)?.to_vec(),
        },
        3 if rest.len() == 8 => Harness::Refused {
            cluster: HARNESS_CLUSTER,
            sequence: u64_at(0)?,
        },
        4 if rest.len() == 8 => Harness::Busy {
            cluster: HARNESS_CLUSTER,
            sequence: u64_at(0)?,
        },
        5 if rest.len() == 4 => Harness::Redirect {
            cluster: HARNESS_CLUSTER,
            server: NodeId::from_le_bytes(*rest.first_chunk::<4>()?),
        },
        _ => return None,
    })
}

/// A TCP connection carrying client frames, read and written without
/// blocking.
#[derive(Debug)]
pub struct Connection {
    stream: TcpStream,
    input: Vec<u8>,
    output: Vec<u8>,
    closed: bool,
}

impl Connection {
    /// `stream`, set not to block.
    ///
    /// # Errors
    ///
    /// The socket's.
    pub fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            input: Vec::new(),
            // Room for its queued frames between two flushes (C5 v3).
            output: Vec::with_capacity(OUTPUT_ROOM),
            closed: false,
        })
    }

    /// Whether the peer closed it or it failed.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Queues `frame` for sending.
    pub fn queue(&mut self, frame: &[u8]) {
        self.output.extend_from_slice(frame);
    }

    /// Writes what it can of the queue, without reading: what arrived
    /// waits for the next [`Connection::poll`].
    pub fn flush(&mut self) {
        while !self.closed && !self.output.is_empty() {
            match self.stream.write(&self.output) {
                Ok(0) => self.closed = true,
                Ok(written) => {
                    let _ = self.output.drain(..written.min(self.output.len()));
                }
                Err(error) if idle(&error) => break,
                Err(_) => self.closed = true,
            }
        }
    }

    /// Writes what it can of the queue and reads what arrived; then every
    /// whole message that arrived, in order.
    pub fn poll<M>(&mut self, scratch: &mut [u8]) -> Vec<Framed<M>> {
        self.flush();
        while !self.closed {
            match self.stream.read(scratch) {
                Ok(0) => self.closed = true,
                Ok(read) => self
                    .input
                    .extend_from_slice(scratch.get(..read).unwrap_or_default()),
                Err(error) if idle(&error) => break,
                Err(_) => self.closed = true,
            }
        }
        let mut messages = Vec::new();
        loop {
            match unframe(&mut self.input) {
                Ok(Some(Some(message))) => messages.push(message),
                Ok(Some(None)) => {}
                Ok(None) => break,
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
        messages
    }
}

/// The messages a node puts back together from their fragments, in
/// buffers it keeps (C5 v3): [`MAX_PARTIAL`] slots, each with room for
/// [`MAX_FRAGMENTS`] fragments, fragment buffers drawn from a free list
/// and returned to it, and one buffer the whole message is joined in.
/// Only a message larger than a datagram is cut into fragments.
#[derive(Debug, Default)]
struct Reassembly {
    slots: Vec<Slot>,
    free: Vec<Vec<u8>>,
    whole: Vec<u8>,
}

/// One message being put back together: its sender and number, and its
/// fragments so far.
#[derive(Debug, Default)]
struct Slot {
    key: Option<(NodeId, u32)>,
    fragments: Vec<Option<Vec<u8>>>,
    /// When it was last added to: the oldest is reused first.
    touched: u64,
}

/// Fragment buffers a node keeps, prefilled.
const FRAGMENT_BUFFERS: usize = 64;

impl Reassembly {
    /// Prefilled at the node's initialisation.
    fn new() -> Self {
        Self {
            slots: (0..MAX_PARTIAL)
                .map(|_| Slot {
                    key: None,
                    fragments: Vec::with_capacity(usize::from(MAX_FRAGMENTS)),
                    touched: 0,
                })
                .collect(),
            free: (0..FRAGMENT_BUFFERS)
                .map(|_| Vec::with_capacity(MAX_DATAGRAM))
                .collect(),
            whole: Vec::with_capacity(usize::from(MAX_FRAGMENTS).saturating_mul(FRAGMENT)),
        }
    }

    /// Empties `slot`, its buffers back to the free list.
    fn clear(free: &mut Vec<Vec<u8>>, slot: &mut Slot) {
        for fragment in slot.fragments.drain(..).flatten() {
            free.push(fragment);
        }
        slot.key = None;
    }

    /// Adds fragment `position` of `count` of message `key`; the whole
    /// message's bytes once every fragment arrived.
    fn add(
        &mut self,
        key: (NodeId, u32),
        (position, count): (u16, u16),
        chunk: &[u8],
        clock: u64,
    ) -> Option<&[u8]> {
        let Self { slots, free, whole } = self;
        let at = match slots.iter().position(|slot| slot.key == Some(key)) {
            Some(at) => at,
            None => {
                // A free slot, or the one touched longest ago.
                let at = slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, slot)| (slot.key.is_some(), slot.touched))
                    .map(|(at, _)| at)?;
                let slot = slots.get_mut(at)?;
                Self::clear(free, slot);
                slot.key = Some(key);
                slot.fragments.resize_with(usize::from(count), || None);
                at
            }
        };
        let slot = slots.get_mut(at)?;
        if slot.fragments.len() != usize::from(count) {
            return None;
        }
        slot.touched = clock;
        let mut buffer = free.pop().unwrap_or_default();
        buffer.clear();
        buffer.extend_from_slice(chunk);
        if let Some(previous) = slot
            .fragments
            .get_mut(usize::from(position))
            .and_then(|fragment| fragment.replace(buffer))
        {
            free.push(previous);
        }
        if slot.fragments.iter().any(Option::is_none) {
            return None;
        }
        whole.clear();
        for fragment in slot.fragments.iter().flatten() {
            whole.extend_from_slice(fragment);
        }
        Self::clear(free, slot);
        Some(whole.as_slice())
    }
}

/// A server's state around its core and log: what `ServerNode` keeps.
struct Serving<M> {
    id: NodeId,
    service: TestService,
    /// The service's answer to the entry it applies, kept (C5 v3).
    response: Vec<u8>,
    /// Requests it took, by client and sequence: it answers them.
    pending: Pending,
    commit: Option<u64>,
    /// The highest term its core was seen to lead, as `ServerNode` keeps
    /// it ([`Observation::Leading`]).
    led: Option<u64>,
    configuration: Option<karyos_sim::harness::core::Configuration>,
    /// The core's configuration stamp when it was last asked, as
    /// `ServerNode` keeps it (karyos#711).
    configuration_stamp: Option<u64>,
    positions: Option<Positions>,
    items: Vec<(u64, Item)>,
    /// Messages to clients.
    replies: Vec<(NodeId, Harness<M>)>,
    /// Buffers for the response bytes of replies (C5 v3): a reply's bytes
    /// are copied into one inside the application window and it comes
    /// back once the reply is framed, so answering allocates nothing.
    reply_bytes: ReplyBytes,
    /// The frame a reply is written into before it is queued, kept and
    /// prefilled for the largest answer and its header (C5 v3).
    framed: Vec<u8>,
    ready: ReadyBuf<M>,
    command: Vec<u8>,
    /// Its clock, in ticks.
    now: u64,
    /// A drive error stopped it.
    stopped: bool,
    /// The limits its core was declared (W2), if any.
    limits: Option<Limits>,
    /// Its duty's log-read budget, refilled at each tick and delivery, as
    /// `ServerNode`'s.
    budget: ReadBudget,
    /// Whether it records the appends it sends and the acknowledgements
    /// it steps (W2: the byte oracle's trace).
    traces: bool,
    /// The term it leads, while it does: when that ends, a mark says so.
    leading: Option<u64>,
    /// The requests it took and has not answered, each with the term it
    /// led when it took it and when (karyos#1359): those it refuses once
    /// it no longer leads that term. One per request of `pending`, in the
    /// same room.
    taken: Vec<Taken>,
    /// The ticks its core was given: its own count, which a stalled loop
    /// does not advance.
    beats: u64,
    /// What it notes for a failed run's diagnosis.
    marks: Vec<(u64, Mark)>,
    /// Requests since its traffic's last window.
    requests: Requests,
    /// Where it records each term it starts to lead, in a run with the
    /// tests' hold ([`announce`]); `None` in every measured run.
    announce: Option<PathBuf>,
}

/// A request a server took.
#[derive(Debug, Clone, Copy)]
struct Taken {
    client: NodeId,
    sequence: u64,
    /// The term the server led when it took it.
    term: u64,
    /// When it took it ([`record::now`]).
    stamp: u64,
    /// The server's [`Serving::beats`] when it took it.
    beat: u64,
    /// Marked [`Mark::Lost`] already.
    lost: bool,
}

/// Ticks of its own a server gives a proposal its core accepted to reach
/// its log before it marks the request [`Mark::Lost`]: the longest
/// election timeout, many times the passes an adapter takes to hand an
/// accepted proposal to its log.
pub const LOST_TICKS: u64 = 30;

/// Marks a server holds without growing: one for each leadership that
/// ended and each request refused for it, which a run has few of.
const MARKS_ROOM: usize = 1024;

/// A server's pool of reply buffers (C5 v3), prefilled at initialisation
/// from the case's bounds: one buffer of [`REPLY_SMALL`] bytes per client
/// for an append's answer, and one of the service's largest answer
/// ([`ServiceBounds::response_bytes`]) for a read. Taken and given back
/// inside [`probe::application`], so a miss, a buffer grown or the pool
/// grown, is counted as `apply`.
struct ReplyBytes(Vec<Vec<u8>>);

/// Bytes of a small reply buffer: an append's answer is 9.
const REPLY_SMALL: usize = 16;

impl ReplyBytes {
    fn prefilled(bounds: &ServiceBounds) -> Self {
        let mut pool = Vec::with_capacity(bounds.clients.len().saturating_add(1));
        pool.push(Vec::with_capacity(bounds.response_bytes()));
        pool.extend((0..bounds.clients.len()).map(|_| Vec::with_capacity(REPLY_SMALL)));
        Self(pool)
    }

    /// A copy of `bytes` in a pooled buffer: the smallest one it fits.
    fn copy(&mut self, bytes: &[u8]) -> Vec<u8> {
        let fits = self
            .0
            .iter()
            .enumerate()
            .filter(|(_, buffer)| buffer.capacity() >= bytes.len())
            .min_by_key(|(_, buffer)| buffer.capacity())
            .map(|(at, _)| at);
        let mut buffer = match fits {
            Some(at) => self.0.swap_remove(at),
            None => self.0.pop().unwrap_or_default(),
        };
        buffer.clear();
        buffer.extend_from_slice(bytes);
        buffer
    }

    /// A reply's buffer, back once the reply is framed.
    fn give_back(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();
        self.0.push(buffer);
    }
}

fn observe(items: &mut Vec<(u64, Item)>, observation: Observation) {
    items.push((record::now(), Item::Observation(observation)));
}

impl<M> Serving<M> {
    /// Server `id` at its start: the service and every buffer prefilled to
    /// the case's `bounds`, the same policy for every variant (C5 v3),
    /// under the case's `limits`, with the `commit` its core recovered.
    fn new(
        id: NodeId,
        bounds: &ServiceBounds,
        limits: Option<Limits>,
        commit: Option<u64>,
    ) -> Self {
        Self {
            id,
            service: TestService::prefilled(bounds),
            response: Vec::with_capacity(bounds.response_bytes()),
            pending: Pending::prefilled(pending_room(bounds)),
            commit,
            led: None,
            configuration: None,
            configuration_stamp: None,
            positions: None,
            items: Vec::new(),
            replies: Vec::with_capacity(reply_room(bounds)),
            reply_bytes: ReplyBytes::prefilled(bounds),
            framed: Vec::with_capacity(bounds.response_bytes().saturating_add(FRAME_HEADER)),
            ready: ReadyBuf::default(),
            command: Vec::with_capacity(command_room(bounds)),
            now: 0,
            stopped: false,
            limits,
            budget: ReadBudget::new(),
            traces: limits.is_some(),
            leading: None,
            taken: Vec::with_capacity(pending_room(bounds)),
            beats: 0,
            marks: Vec::with_capacity(MARKS_ROOM),
            requests: Requests::default(),
            announce: None,
        }
    }

    fn observe(&mut self, observation: Observation) {
        observe(&mut self.items, observation);
    }

    /// A new duty: its read budget refilled, when it has limits, as
    /// `ServerNode::refill`. A loop of [`run_server`] is one duty: its
    /// deliveries, its tick and its drive share one budget.
    fn refill(&self) {
        if let Some(limits) = self.limits {
            self.budget.refill(limits.log_read_bytes);
        }
    }

    /// The duty's budget, when it has limits.
    fn metered(&self) -> Option<ReadBudget> {
        self.limits.map(|_| self.budget.clone())
    }

    /// `ServerNode`'s handling of a client's request.
    fn request<C: ConsensusCore<Message = M>>(
        &mut self,
        core: &mut C,
        log: &mut RaftLog<TimedDisk>,
        command: &Command,
    ) {
        let sequence = command.sequence;
        if self.stopped {
            self.requests.turn(Cause::Down);
            self.replies.push((
                command.client,
                Harness::Refused {
                    cluster: HARNESS_CLUSTER,
                    sequence,
                },
            ));
            return;
        }
        command.encode_into(&mut self.command);
        let budget = self.metered();
        let proposed =
            core.propose_slice(&self.command, &mut LogView::metered(log, budget.as_ref()));
        // Asked after every proposal, so a note never outlives its call.
        let noted = noted::take_refusal();
        match proposed {
            Ok(()) => {
                self.pending.insert((command.client, sequence));
                self.took(command.client, sequence, core.term());
            }
            Err(Refused::Backpressure(limit)) => {
                self.observe(Observation::Backpressure {
                    node: self.id,
                    client: command.client,
                    sequence,
                    limit,
                });
                self.requests.turn(Cause::Busy);
                self.replies.push((
                    command.client,
                    Harness::Busy {
                        cluster: HARNESS_CLUSTER,
                        sequence,
                    },
                ));
            }
            Err(Refused::NotLeader(NotLeader {
                leader: Some(leader),
            })) if leader != self.id => {
                self.observe(Observation::Redirected {
                    node: self.id,
                    client: command.client,
                    sequence,
                    to: leader,
                });
                self.requests
                    .turn(noted.unwrap_or_else(|| Self::unsaid(core, true)));
                self.replies.push((
                    command.client,
                    Harness::Redirect {
                        cluster: HARNESS_CLUSTER,
                        server: leader,
                    },
                ));
            }
            Err(Refused::NotLeader(_) | Refused::TooLarge) => {
                self.requests
                    .turn(noted.unwrap_or_else(|| Self::unsaid(core, false)));
                self.replies.push((
                    command.client,
                    Harness::Refused {
                        cluster: HARNESS_CLUSTER,
                        sequence,
                    },
                ));
            }
        }
    }

    /// The cause of a `NotLeader` whose adapter noted none: a core that
    /// reads as leading gave no reason; one that does not is a follower,
    /// which `names` the leader or knows none.
    fn unsaid<C: ConsensusCore<Message = M>>(core: &C, names: bool) -> Cause {
        if core.leads() {
            Cause::Unexplained
        } else if names {
            Cause::Redirected
        } else {
            Cause::Leaderless
        }
    }

    /// The request was taken while leading `term`: a retry taken again
    /// keeps its one place, as a new proposal under the later term and
    /// stamp.
    fn took(&mut self, client: NodeId, sequence: u64, term: u64) {
        let taken = Taken {
            client,
            sequence,
            term,
            stamp: record::now(),
            beat: self.beats,
            lost: false,
        };
        match self
            .taken
            .iter_mut()
            .find(|known| (known.client, known.sequence) == (client, sequence))
        {
            Some(known) => *known = taken,
            None => self.taken.push(taken),
        }
        self.requests.taken = self.requests.taken.saturating_add(1);
    }

    /// Marks each request it took whose proposal is in no log entry
    /// ([`Mark::Lost`], karyos#1359), once, after its duty: an entry of
    /// that request would be past the commit, or applied and answered.
    fn lost<C: ConsensusCore<Message = M>>(&mut self, core: &C, log: &RaftLog<TimedDisk>) {
        if self.taken.is_empty() || !core.leads() {
            return;
        }
        let committed = core.committed();
        if log.last_index() != committed || self.service.applied() != committed {
            return;
        }
        let (term, beats) = (core.term(), self.beats);
        let Self { taken, marks, .. } = self;
        for taken in taken.iter_mut() {
            if taken.lost || taken.term != term || beats.saturating_sub(taken.beat) < LOST_TICKS {
                continue;
            }
            taken.lost = true;
            marks.push((
                record::now(),
                Mark::Lost {
                    client: taken.client,
                    sequence: taken.sequence,
                    term,
                    taken: taken.stamp,
                },
            ));
        }
    }

    /// Refuses every request taken in a term the core no longer leads
    /// (karyos#1359): its entry may be truncated by the next leader, and
    /// then nothing would ever answer it. The client sends it again at its
    /// next tick and follows the redirect; a request whose entry survived
    /// is answered from the deduplication table, as any retry.
    fn orphans<C: ConsensusCore<Message = M>>(&mut self, core: &C) {
        if self.taken.is_empty() {
            return;
        }
        self.refuse(core.leads().then(|| core.term()));
    }

    /// Refuses every request it took but those of the term `leading`, with
    /// a mark for each: [`Mark::Stopped`] once a drive error stopped it,
    /// else [`Mark::Orphaned`].
    fn refuse(&mut self, leading: Option<u64>) {
        let mut at = 0;
        while let Some(&Taken {
            client,
            sequence,
            term,
            stamp: taken,
            ..
        }) = self.taken.get(at)
        {
            if leading == Some(term) {
                at = at.saturating_add(1);
                continue;
            }
            let _ = self.taken.swap_remove(at);
            if !self.pending.remove((client, sequence)) {
                continue;
            }
            let mark = if self.stopped {
                Mark::Stopped {
                    client,
                    sequence,
                    term,
                    taken,
                }
            } else {
                Mark::Orphaned {
                    client,
                    sequence,
                    term,
                    taken,
                }
            };
            self.marks.push((record::now(), mark));
            self.requests.turn(Cause::Left);
            self.replies.push((
                client,
                Harness::Refused {
                    cluster: HARNESS_CLUSTER,
                    sequence,
                },
            ));
        }
    }

    /// `ServerNode`'s duty: drive the core, apply what committed and
    /// answer it, and record its configuration, commit and positions.
    fn duty<C: Wire<Message = M>>(
        &mut self,
        core: &mut C,
        log: &mut RaftLog<TimedDisk>,
        out: &mut Vec<(NodeId, M)>,
        meter: &mut Meter,
    ) {
        if self.stopped {
            return;
        }
        let node = self.id;
        let now = self.now;
        let traces = self.traces;
        let items = RefCell::new(std::mem::take(&mut self.items));
        let Self {
            service,
            response,
            pending,
            replies,
            reply_bytes,
            ready,
            limits,
            budget,
            taken,
            requests,
            ..
        } = self;
        let budget = limits.is_some().then_some(&*budget);
        let driven = drive_into(
            core,
            log,
            ready,
            (budget, None),
            &mut |to, message, release| {
                meter.sending(to, C::kind(&message));
                if traces && let Some((term, entries)) = C::appended(&message) {
                    items.borrow_mut().push((
                        record::now(),
                        Item::Sent {
                            leader: node,
                            to,
                            term,
                            entries,
                        },
                    ));
                }
                if let Some(release) = release {
                    observe(
                        &mut items.borrow_mut(),
                        Observation::Released { node, to, release },
                    );
                }
                outbox_push(out, to, message);
            },
            &mut |entry, applying| {
                // The application is the declared path's apply stage once
                // a probed core is past its warm-up (version 1's
                // allocation gate counts "application"): the harness's
                // test service, prefilled to the case's bounds and
                // answering into the node's kept response buffer, so it
                // allocates nothing (C5 v3).
                // A reply's bytes are the application's output: copied into
                // a pooled buffer inside the same window (C5 v3).
                // Its client's request leaves the pending set in the same
                // window: the set is prefilled and frees nothing (C5 v3).
                let answered = probe::application(|| {
                    let applied = service.apply_into(entry, response)?;
                    let bytes = pending
                        .remove((applied.client, applied.sequence))
                        .then(|| reply_bytes.copy(response));
                    Some((applied, bytes))
                });
                // Answered: no longer a request it would refuse if deposed
                // (karyos#1359). Outside the window: it is the runner's.
                if let Some((applied, Some(_))) = &answered {
                    let request = (applied.client, applied.sequence);
                    if let Some(at) = taken
                        .iter()
                        .position(|taken| (taken.client, taken.sequence) == request)
                    {
                        let _ = taken.swap_remove(at);
                    }
                    requests.answered = requests.answered.saturating_add(1);
                }
                // The judge's record of the answer: instrumentation, off the
                // declared path, so outside the window (C5 v3 run record).
                let response = answered.is_some().then(|| response.clone());
                let mut items = items.borrow_mut();
                if let Some((applied, Some(bytes))) = answered {
                    if applied.replayed {
                        observe(
                            &mut items,
                            Observation::Deduplicated {
                                node,
                                client: applied.client,
                                sequence: applied.sequence,
                            },
                        );
                    }
                    observe(
                        &mut items,
                        Observation::Reply {
                            node,
                            client: applied.client,
                            index: entry.index,
                            term: entry.term,
                            generation: FIRST_GENERATION,
                            at: now,
                        },
                    );
                    // The reply is the application's output: queued in the
                    // window, on the prefilled queue (C5 v3).
                    probe::application(|| {
                        replies.push((
                            applied.client,
                            Harness::Response {
                                cluster: HARNESS_CLUSTER,
                                sequence: applied.sequence,
                                bytes,
                                index: entry.index,
                                generation: FIRST_GENERATION,
                            },
                        ));
                    });
                }
                observe(
                    &mut items,
                    Observation::Applied {
                        node,
                        entry: entry.clone(),
                        applying,
                        response,
                    },
                );
            },
            &mut |step| observe(&mut items.borrow_mut(), Observation::Drive { node, step }),
        );
        self.items = items.into_inner();
        if let Err(error) = driven {
            // The server stops, as `ServerNode` does until a restart.
            let observation = match &error {
                DriveError::Log(error) => match Breach::of(error) {
                    Some(breach) => Observation::Contract {
                        node,
                        breach,
                        error: error.to_string(),
                    },
                    None => Observation::OpenFailed {
                        node,
                        error: error.to_string(),
                    },
                },
                DriveError::WorkBudget { readies } => Observation::Contract {
                    node,
                    breach: Breach::WorkBudget,
                    error: format!("still ready after {readies} Readys"),
                },
            };
            self.observe(observation);
            self.stopped = true;
            // What it took is refused and marked, not dropped: nothing
            // would answer it, its client would wait its whole retry
            // delay, and the diagnosis would count no such request (PR
            // #1361 review).
            self.refuse(None);
            self.pending.clear();
            self.taken.clear();
            return;
        }
        self.record_state(core, log);
    }

    /// The configuration, commit and positions, each when it changed.
    fn record_state<C: ConsensusCore<Message = M>>(&mut self, core: &C, log: &RaftLog<TimedDisk>) {
        let node = self.id;
        // Asked only when the core says it may have moved, as `ServerNode`
        // asks it: building it allocates, and the replication path must
        // not (ADR-0105).
        let stamp = core.configuration_stamp();
        let moved = stamp.is_none() || stamp != self.configuration_stamp;
        self.configuration_stamp = stamp;
        if moved
            && let Some(configuration) = core.configuration()
            && self.configuration.as_ref() != Some(&configuration)
        {
            let entry_term = configuration.index.and_then(|index| log.term(index));
            self.observe(Observation::Configuration {
                node,
                configuration: configuration.clone(),
                entry_term,
            });
            self.configuration = Some(configuration);
        }
        // The end of a leadership, for a failed run's diagnosis
        // (karyos#1359): the observations say only when one began.
        let leading = core.leads().then(|| core.term());
        if let Some(term) = self.leading.filter(|term| leading != Some(*term)) {
            self.marks.push((record::now(), Mark::Deposed { term }));
            self.requests.ended = self.requests.ended.saturating_add(1);
        }
        if leading.is_some() && leading != self.leading {
            self.requests.began = self.requests.began.saturating_add(1);
        }
        self.leading = leading;
        // Each term it leads, the first time, as `ServerNode` records it:
        // `check::one_leader_per_term` reads these.
        if core.leads() && self.led < Some(core.term()) {
            self.led = Some(core.term());
            if let Some(root) = &self.announce {
                announce(root, node, core.term());
            }
            self.observe(Observation::Leading {
                node,
                term: core.term(),
            });
        }
        let committed = core.committed();
        if committed > self.commit
            && let Some(index) = committed
        {
            self.observe(Observation::Commit {
                node,
                term: core.term(),
                leader: core.leads(),
                index,
                entry_term: log.term(index).unwrap_or(0),
            });
            self.commit = committed;
        }
        let positions = Positions {
            received: core.received(),
            written: log.last_index(),
            durable: log.durable_index(),
            committed: core.committed(),
            applied: self.service.applied(),
        };
        if self.positions != Some(positions) {
            self.observe(Observation::Positions { node, positions });
            self.positions = Some(positions);
        }
    }
}

/// The core message in a datagram's fragment, once every fragment of it
/// arrived, decoded into the node's own pool (`decoder`) to be lent to the
/// core: the reassembly and the decoding are the declared path's encoding
/// stage once a probed core is past its warm-up (C5 v2, "Processes"; C5
/// v3); outside a measurement it counts nothing.
fn arrived<'d, C: Wire>(
    datagram: &[u8],
    reassembly: &mut Reassembly,
    decoder: &'d mut C::Decoder,
    clock: u64,
) -> Option<(NodeId, &'d mut C::Message)> {
    let (header, chunk) = datagram.split_at_checked(HEADER)?;
    let (kind, header) = header.split_first()?;
    if *kind != CORE {
        return None;
    }
    let (from, header) = header.split_first_chunk::<4>()?;
    let (number, header) = header.split_first_chunk::<4>()?;
    let (position, header) = header.split_first_chunk::<2>()?;
    let count = u16::from_le_bytes(*header.first_chunk::<2>()?);
    let position = u16::from_le_bytes(*position);
    let from = NodeId::from_le_bytes(*from);
    if count == 0 || count > MAX_FRAGMENTS || position >= count {
        return None;
    }
    let key = (from, u32::from_le_bytes(*number));
    probe::encoding(move || {
        let bytes = if count == 1 {
            chunk
        } else {
            reassembly.add(key, (position, count), chunk, clock)?
        };
        C::decode_lent(decoder, bytes)
    })
    .map(|message| (from, message))
}

/// Sends `message` to `address` as one or more datagrams, numbered
/// `number`: its encoding, its datagrams and their frees, after the send,
/// are one encoding step of the declared path once a probed core is past
/// its warm-up (C5 v2, "Processes"; version 1's allocation gate counts
/// "adapters and encoding included"); outside a measurement it counts
/// nothing. The message itself is freed here too, as the outbox hands it
/// over, unless the core takes its messages back ([`Wire::RECLAIMS_SENT`]):
/// then it is returned, for the node to give back through its Ready
/// buffer. With it, the datagrams handed to the socket, how many of
/// them it refused and the largest's bytes (karyos#1359).
fn send<C: Wire>(
    socket: &UdpSocket,
    (id, number): (NodeId, u32),
    message: C::Message,
    address: SocketAddr,
    buffers: &mut Buffers,
) -> (Option<C::Message>, Handed) {
    probe::encoding(|| {
        let handed = transmit::<C>(socket, (id, number), &message, address, buffers);
        // Given back for the node to return through its Ready buffer, or
        // freed here.
        (C::RECLAIMS_SENT.then_some(message), handed)
    })
}

/// The buffers a node encodes and sends in, kept and prefilled at its
/// initialisation (C5 v3): the message's bytes and one datagram.
#[derive(Debug)]
struct Buffers {
    body: Vec<u8>,
    datagram: Vec<u8>,
}

impl Buffers {
    fn new() -> Self {
        Self {
            body: Vec::with_capacity(usize::from(MAX_FRAGMENTS).saturating_mul(FRAGMENT)),
            datagram: Vec::with_capacity(MAX_DATAGRAM),
        }
    }
}

/// What a send handed to the socket: datagrams, how many of them the
/// socket refused, and the largest's bytes.
type Handed = (u64, u64, u64);

/// `message`'s datagrams, sent to `address`, encoded in `buffers`: how
/// many were handed to the socket, how many of them it refused (a
/// datagram larger than the host sends, a full buffer) and the largest's
/// bytes. A refused datagram is lost like any other, and counted so a run
/// can say so (karyos#1359).
fn transmit<C: Wire>(
    socket: &UdpSocket,
    (id, number): (NodeId, u32),
    message: &C::Message,
    address: SocketAddr,
    buffers: &mut Buffers,
) -> Handed {
    let Buffers { body, datagram } = buffers;
    if !C::encode_into(message, body) {
        return (0, 0, 0);
    }
    let Ok(count) = u16::try_from(body.len().div_ceil(FRAGMENT).max(1)) else {
        return (0, 0, 0);
    };
    if count > MAX_FRAGMENTS {
        return (0, 0, 0);
    }
    let mut failed = 0u64;
    let mut largest = 0u64;
    for position in 0..count {
        let start = usize::from(position).saturating_mul(FRAGMENT);
        let chunk = body
            .get(start..start.saturating_add(FRAGMENT).min(body.len()))
            .unwrap_or_default();
        datagram.clear();
        datagram.push(CORE);
        datagram.extend_from_slice(&id.to_le_bytes());
        datagram.extend_from_slice(&number.to_le_bytes());
        datagram.extend_from_slice(&position.to_le_bytes());
        datagram.extend_from_slice(&count.to_le_bytes());
        datagram.extend_from_slice(chunk);
        largest = largest.max(u64::try_from(datagram.len()).unwrap_or(u64::MAX));
        // A lost datagram is the network's to lose.
        if socket.send_to(datagram, address).is_err() {
            failed = failed.saturating_add(1);
        }
    }
    (u64::from(count), failed, largest)
}

/// The server a core datagram's header names as its sender.
fn sender(datagram: &[u8]) -> Option<NodeId> {
    let (kind, rest) = datagram.split_first()?;
    (*kind == CORE).then_some(())?;
    rest.first_chunk::<4>().map(|id| NodeId::from_le_bytes(*id))
}

/// Whether this server is the run's first to stop for the tests' fault
/// ([`NodeConfig::hold`]): the one that creates `held` beside the servers'
/// log directories.
fn first_to_hold(dir: &Path) -> bool {
    dir.parent().is_some_and(|root| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join("held"))
            .is_ok()
    })
}

/// Whether a server of the run holds or held: `held` is there.
fn held_by_one(dir: &Path) -> bool {
    dir.parent().is_some_and(|root| root.join("held").exists())
}

/// Records beside the servers' log directories (`root`) that server `id`
/// leads `term`, in a run with the tests' hold: the file `led-<term>-<id>`,
/// which the held server waits for ([`elected_past`]). Best effort: a
/// record that cannot be written leaves the hold to its bound.
fn announce(root: &Path, id: NodeId, term: u64) {
    let _ = std::fs::File::create(root.join(format!("led-{term}-{id}")));
}

/// Whether a server of the run recorded that it leads a term later than
/// `term` ([`announce`]).
fn elected_past(dir: &Path, term: u64) -> bool {
    let Some(entries) = dir.parent().and_then(|root| std::fs::read_dir(root).ok()) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix("led-"))
            .and_then(|rest| rest.split_once('-'))
            .and_then(|(led, _)| led.parse::<u64>().ok())
            .is_some_and(|led| led > term)
    })
}

/// Queues `message` to `to` on the runner's send outbox, counted as the
/// encoding: what grows the outbox is the send path's (C5 v3 coverage).
pub fn outbox_push<M>(out: &mut Vec<(NodeId, M)>, to: NodeId, message: M) {
    probe::encoding(|| out.push((to, message)));
}

/// Runs server `config.id` of core `C`, serving `config.case`'s clients,
/// until the test's stop and the case's quiet period after it.
///
/// # Errors
///
/// [`ProcessError`].
pub fn run_server<C: Wire>(config: &NodeConfig) -> Result<Served, ProcessError> {
    if let Some((_, address)) = config
        .peers
        .iter()
        .find(|(_, address)| !address.ip().is_loopback())
    {
        return Err(ProcessError::NotLoopback(*address));
    }
    let own = config
        .peers
        .iter()
        .find(|(id, _)| *id == config.id)
        .map(|(_, address)| *address)
        .ok_or(ProcessError::NotAPeer)?;
    let ids: Vec<NodeId> = config.peers.iter().map(|(id, _)| *id).collect();
    let socket = UdpSocket::bind(own)?;
    socket.set_read_timeout(Some(Duration::from_millis(1)))?;
    let listener = TcpListener::bind(own)?;
    listener.set_nonblocking(true)?;
    std::fs::create_dir_all(&config.dir)?;
    let geometry = workloads::geometry().map_err(|_| ProcessError::Geometry)?;
    // A fresh log: the run starts every node from nothing (W1 has no
    // crash; recovery is the simulator's to check).
    let disk = TimedDisk::default();
    let synced = std::rc::Rc::clone(&disk.longest);
    let in_pass = std::rc::Rc::clone(&disk.in_pass);
    let mut log = RaftLog::create(disk, &config.dir, geometry, 1).map_err(ProcessError::Log)?;
    log.set_seal_interval(SEAL_TICKS);
    let cuts = isolations(&config.case).map_err(ProcessError::Schedule)?;
    let mut heals = heals(&config.case).into_iter().peekable();
    // A core under declared limits (W2) takes them at its start, as the
    // simulator's servers do; one that refuses them reports it, and the
    // case is not demonstrated for it, never skipped.
    let core = match config.case.limits {
        None => Ok(C::recover(config.id, &ids, &mut LogView::new(&mut log))),
        Some(limits) => C::recover_with(config.id, &ids, &limits, &mut LogView::new(&mut log)),
    };
    let Ok(mut core) = core else {
        return Ok(Served {
            items: vec![(
                record::now(),
                Item::Observation(Observation::Unsupported {
                    node: config.id,
                    what: "limits",
                }),
            )],
            state: ServerState {
                applied: None,
                digest: TestService::default().digest(),
                deduplicated: 0,
                leads: false,
                up: false,
            },
            stalls: Stalls::default(),
            marks: Vec::new(),
            traffic: Traffic::default(),
            pauses: Vec::new(),
            paused: 0,
        });
    };
    // The service prefilled to the case's bounds, the same policy for every
    // variant (C5 v3), and room for its largest answer.
    let bounds = workloads::service_bounds(&config.case).ok_or(ProcessError::Bounds)?;
    let mut serving: Serving<C::Message> =
        Serving::new(config.id, &bounds, config.case.limits, core.committed());
    // A run with the tests' hold records its leaderships beside the logs:
    // what the held server waits for.
    serving.announce = config
        .hold
        .and_then(|_| config.dir.parent().map(Path::to_path_buf));
    serving.record_state(&core, &log);
    // A window per WINDOW_TICKS of the case's steps and quiet period, and
    // as many again for a run the test stops late.
    let windows = config
        .case
        .steps
        .saturating_add(config.case.quiet)
        .saturating_mul(2)
        / WINDOW_TICKS;
    let mut meter = Meter::new(&ids, config.id, usize::try_from(windows).unwrap_or(0));
    let mut hold = config.hold;
    // Room for the messages given back between two drives, at
    // initialisation.
    serving.ready.reserve_sent(SENT_ROOM);
    let start = Instant::now();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut scratch = vec![0u8; 1 << 16];
    // Room for the messages of the Readys between two sends, at
    // initialisation; what still grows it is counted as the encoding
    // ([`outbox_push`]).
    let mut outbox: Vec<(NodeId, C::Message)> = Vec::with_capacity(OUTBOX_ROOM);
    let mut reassembly = Reassembly::new();
    let mut decoder = C::decoder();
    let mut buffers = Buffers::new();
    let mut connections: Vec<Connection> = Vec::new();
    let mut clients: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut number = 0u32;
    let mut ticked: Option<u64> = None;
    let mut stop_at: Option<u64> = None;
    let mut passes = Passes::new();
    // Nanoseconds of the last pass stopped by the tests' hold.
    let mut held = 0u64;
    // The tests' emulated stall: when the next stop is due, and whether
    // this server is the one that held (it never stops for a stall that
    // starts with the hold).
    let peers = u64::try_from(ids.len()).unwrap_or(1).max(1);
    let share = |every: u64| every.saturating_mul(u64::from(config.id) % peers) / peers;
    let mut stall_due: Option<Duration> = config
        .stall
        .filter(|stall| !stall.once_held)
        .map(|stall| Duration::from_millis(stall.every.saturating_add(share(stall.every))));
    let mut stalled_once = false;
    let mut holder = false;
    let mut severed = config.sever == Some(Sever::Always);
    loop {
        passes.pass(
            Instant::now(),
            in_pass.replace(0),
            std::mem::take(&mut held),
            record::now,
        );
        // The tests' faults (karyos#1383), none in a measured run.
        if config.sever == Some(Sever::OnceHeld) && !severed {
            severed = held_by_one(&config.dir);
        }
        if let Some(stall) = config.stall
            && !holder
        {
            if stall.once_held && stall_due.is_none() && !stalled_once && held_by_one(&config.dir) {
                stall_due = Some(start.elapsed());
            }
            if stall_due.is_some_and(|due| start.elapsed() >= due) {
                stalled_once = true;
                stall_due =
                    (stall.every > 0).then(|| start.elapsed() + Duration::from_millis(stall.every));
                std::thread::sleep(Duration::from_millis(stall.ms));
            }
        }
        let now = ticks_since(start);
        serving.now = now;
        meter.pass(now, &mut serving.requests, || {
            (
                core.leads(),
                core.term(),
                log.last_index().unwrap_or(0),
                core.committed().unwrap_or(0),
            )
        });
        if stop_at.is_some_and(|at| now >= at.saturating_add(config.case.quiet)) {
            break;
        }
        if start.elapsed() >= config.deadline {
            return Err(ProcessError::Deadline);
        }
        // The first server marks each heal in the order of observations,
        // as the simulator's run does ([`Observation::Healed`]).
        while heals.next_if(|at| now >= *at).is_some() {
            if config.id == 0 {
                serving.observe(Observation::Healed);
            }
        }
        serving.refill();
        let budget = serving.metered();
        // New clients.
        loop {
            match listener.accept() {
                Ok((stream, _)) => connections.push(Connection::new(stream)?),
                Err(error) if idle(&error) => break,
                Err(error) => return Err(error.into()),
            }
        }
        // Messages first, at most a loop's worth.
        for _ in 0..MAX_READS_PER_LOOP {
            match socket.recv_from(&mut buffer) {
                Ok((length, _)) => {
                    let datagram = buffer.get(..length).unwrap_or_default();
                    if datagram == [STOP] {
                        stop_at = stop_at.or(Some(now));
                        continue;
                    }
                    if serving.stopped || severed {
                        continue;
                    }
                    meter.datagram(sender(datagram));
                    if let Some((from, message)) =
                        arrived::<C>(datagram, &mut reassembly, &mut decoder, now)
                    {
                        // An isolated server's link is cut both ways.
                        if cut(&cuts, now, config.id, from) {
                            continue;
                        }
                        meter.stepped(from, C::kind(message), Instant::now, record::now);
                        if serving.traces
                            && let Some((term, index)) = C::acknowledged(message)
                        {
                            serving.items.push((
                                record::now(),
                                Item::Acked {
                                    leader: config.id,
                                    from,
                                    term,
                                    index,
                                },
                            ));
                        }
                        // Lent: the node keeps the message and its buffers
                        // (C5 v3).
                        core.step_lent(
                            from,
                            message,
                            &mut LogView::metered(&mut log, budget.as_ref()),
                        );
                    }
                }
                Err(error) if idle(&error) => break,
                Err(error) => return Err(error.into()),
            }
        }
        // Clients' requests, each on the connection that sent it.
        for (at, connection) in connections.iter_mut().enumerate() {
            for (_, message) in connection.poll::<C::Message>(&mut scratch) {
                if let Harness::Request(_, command) = message {
                    let _ = clients.insert(command.client, at);
                    serving.request(&mut core, &mut log, &command);
                }
            }
        }
        // The tests' fault (karyos#1359): the first server of the run to
        // take a request stops here, once, with nothing of it written or
        // sent, until another server records that it leads a later term,
        // and for `ticks` at most (karyos#1383).
        if let Some(ticks) = hold.filter(|_| !serving.taken.is_empty()) {
            hold = None;
            if first_to_hold(&config.dir) {
                holder = true;
                let (stamp, stopped, term) = (record::now(), Instant::now(), core.term());
                let bound = Duration::from_millis(ticks.saturating_mul(TICK_MS));
                let mut elected = false;
                while !elected && stopped.elapsed() < bound {
                    std::thread::sleep(Duration::from_millis(TICK_MS));
                    elected = elected_past(&config.dir, term);
                }
                let nanos = u64::try_from(stopped.elapsed().as_nanos()).unwrap_or(u64::MAX);
                held = nanos;
                serving.marks.push((
                    stamp,
                    Mark::Held {
                        ticks: nanos.div_ceil(TICK_MS.saturating_mul(1_000_000)),
                        elected,
                    },
                ));
            }
        }
        if ticked != Some(now) && !serving.stopped {
            ticked = Some(now);
            serving.beats = serving.beats.saturating_add(1);
            core.tick(now, &mut LogView::metered(&mut log, budget.as_ref()));
            // The log's seal duty on the harness clock, as the simulator's
            // servers run it (karyos#1050): a failed seal poisons the log,
            // and the next drive stops the server.
            let _ = log.tick(now);
        }
        serving.duty(&mut core, &mut log, &mut outbox, &mut meter);
        serving.orphans(&core);
        serving.lost(&core, &log);
        for (to, message) in outbox.drain(..) {
            let address = config
                .peers
                .iter()
                .find(|(id, _)| *id == to)
                .map(|(_, address)| *address)
                .filter(|_| !severed && !cut(&cuts, now, config.id, to));
            // A message not sent (a cut link, an unknown peer) is done with
            // all the same.
            let done = match address {
                Some(address) => {
                    number = number.wrapping_add(1);
                    let (done, handed) =
                        send::<C>(&socket, (config.id, number), message, address, &mut buffers);
                    meter.handed(to, handed);
                    done
                }
                None => probe::encoding(|| C::RECLAIMS_SENT.then_some(message)),
            };
            // Back to the core through the node's Ready buffer, counted
            // with the encoding that finished with it (C5 v3).
            if let Some(message) = done {
                probe::encoding(|| serving.ready.give_sent(message));
            }
        }
        // Framing and queueing a reply is the application's, counted with
        // it, into the server's kept frame and the connection's prefilled
        // queue; the reply's buffer goes back to the pool in the same
        // window (C5 v3).
        let (replies, framed, reply_bytes) = (
            &mut serving.replies,
            &mut serving.framed,
            &mut serving.reply_bytes,
        );
        probe::application(|| {
            for (client, message) in replies.drain(..) {
                if let Some(connection) =
                    clients.get(&client).and_then(|at| connections.get_mut(*at))
                    && frame_into(client, &message, framed)
                {
                    connection.queue(framed);
                }
                if let Harness::Response { bytes, .. } = message {
                    reply_bytes.give_back(bytes);
                }
            }
        });
        for connection in &mut connections {
            connection.flush();
        }
    }
    let state = ServerState {
        applied: serving.service.applied(),
        digest: serving.service.digest(),
        deduplicated: serving.service.deduplicated(),
        leads: !serving.stopped && core.leads(),
        up: !serving.stopped,
    };
    // The decoder's last message, freed as a decoding is (C5 v3 coverage).
    drop_decoder::<C>(decoder);
    meter.close(
        &mut serving.requests,
        (
            state.leads,
            core.term(),
            log.last_index().unwrap_or(0),
            core.committed().unwrap_or(0),
        ),
    );
    let stamp = record::now();
    let mut marks = serving.marks;
    marks.extend(serving.taken.iter().map(|taken| {
        (
            stamp,
            Mark::Unanswered {
                client: taken.client,
                sequence: taken.sequence,
                term: taken.term,
                taken: taken.stamp,
            },
        )
    }));
    Ok(Served {
        items: serving.items,
        state,
        stalls: Stalls {
            loop_gap: passes.longest,
            sync: synced.get(),
            gap_syncs: passes.synced,
        },
        marks,
        traffic: meter.traffic,
        pauses: passes.pauses,
        paused: passes.paused,
    })
}

/// Bytes of the largest command a client of the case proposes: its magic,
/// client, sequence and tag, and a value of the case's payload; the node
/// encodes each request into a buffer prefilled to it (C5 v3).
#[must_use]
pub fn command_room(bounds: &ServiceBounds) -> usize {
    karyos_sim::harness::node::COMMAND_MAGIC
        .len()
        .saturating_add(std::mem::size_of::<NodeId>() + 8 + 1)
        .saturating_add(bounds.payload)
}

/// Drops `decoder`, the node's decode slot, counted as the encoding: what
/// it still holds is a decoded message's (C5 v3 coverage).
pub fn drop_decoder<C: Wire>(decoder: C::Decoder) {
    probe::encoding(|| drop(decoder));
}

#[cfg(test)]
mod tests {
    use karyos_sim::harness::core::{Persisted, Ready};

    use super::*;

    /// The first pass of a server loop records no gap: only the time
    /// between the starts of two passes counts, and the longest wins
    /// (PR #1311 review).
    #[test]
    fn the_first_loop_pass_has_no_gap_and_the_longest_gap_wins() {
        let start = Instant::now();
        let mut passes = Passes::new();
        passes.pass(start, 9, 0, || 1);
        assert_eq!(passes.longest, (0, 0));
        passes.pass(start + Duration::from_millis(5), 3_000_000, 0, || 2);
        assert_eq!(passes.longest, (5_000_000, 2));
        // The syncs kept are those of the longest gap's pass (karyos#1359).
        assert_eq!(passes.synced, 3_000_000);
        passes.pass(start + Duration::from_millis(6), 900_000, 0, || 3);
        assert_eq!(passes.longest, (5_000_000, 2));
        assert_eq!(passes.synced, 3_000_000);
        passes.pass(start + Duration::from_millis(16), 0, 0, || 4);
        assert_eq!(passes.longest, (10_000_000, 4));
        assert_eq!(passes.synced, 0);
        // None of these is a pause: each is under the floor.
        assert!(passes.pauses.is_empty());
        assert_eq!(passes.paused, 0);
    }

    /// A pass of the floor or longer is kept as a pause with what its
    /// syncs and the tests' hold took of it, in the room the server began
    /// with; past the room it is only counted (karyos#1383).
    #[test]
    fn a_long_pass_is_kept_as_a_pause_within_its_room() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut passes = Passes::new();
        let room = passes.pauses.capacity();
        assert_eq!(room, PAUSES_ROOM);
        passes.pass(at(0), 0, 0, || 1);
        passes.pass(at(PAUSE_FLOOR_MS - 1), 0, 0, || 2);
        assert!(passes.pauses.is_empty());
        passes.pass(at(2 * PAUSE_FLOOR_MS - 1), 7, 0, || 3);
        // The pass with the hold: 400 ms of which the hold was 380.
        passes.pass(at(2 * PAUSE_FLOOR_MS + 399), 0, 380_000_000, || 4);
        assert_eq!(
            passes.pauses,
            vec![
                Pause {
                    stamp: 3,
                    nanos: PAUSE_FLOOR_MS * 1_000_000,
                    synced: 7,
                    held: 0,
                },
                Pause {
                    stamp: 4,
                    nanos: 400_000_000,
                    synced: 0,
                    held: 380_000_000,
                },
            ]
        );
        assert_eq!(passes.pauses[1].stalled(), 20_000_000);
        let mut now = 2 * PAUSE_FLOOR_MS + 399;
        for _ in 0..PAUSES_ROOM {
            now += PAUSE_FLOOR_MS;
            passes.pass(at(now), 0, 0, || 5);
        }
        assert_eq!(passes.pauses.len(), PAUSES_ROOM);
        assert_eq!(passes.pauses.capacity(), room);
        assert_eq!(passes.paused, 2 + u64::try_from(PAUSES_ROOM).unwrap());
    }

    /// The tests' faults read back from the node's environment, and a
    /// malformed one is none (karyos#1383).
    #[test]
    fn the_tests_faults_round_trip() {
        for stall in [
            Stall {
                ms: 560,
                every: 700,
                once_held: false,
            },
            Stall {
                ms: 1_300,
                every: 0,
                once_held: true,
            },
        ] {
            assert_eq!(Stall::parse(&stall.text()), Some(stall));
        }
        for text in [
            "560",
            "560:700",
            "560:700:soon",
            "560:700:start:1",
            "a:1:held",
        ] {
            assert_eq!(Stall::parse(text), None, "{text}");
        }
        for sever in [Sever::Always, Sever::OnceHeld] {
            assert_eq!(Sever::parse(sever.text()), Some(sever));
        }
        assert_eq!(Sever::parse("never"), None);
    }

    /// A held server waits for a leadership of a later term recorded
    /// beside the logs, by any server: its own term's, an earlier one's
    /// and a file that is no record do not end its stop (karyos#1383).
    #[test]
    fn a_hold_ends_on_a_later_terms_leadership_only() {
        let root =
            std::env::temp_dir().join(format!("karyos-raft-eval-announce-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("node-0");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!held_by_one(&dir));
        assert!(first_to_hold(&dir));
        assert!(held_by_one(&dir));
        assert!(!elected_past(&dir, 3));
        announce(&root, 0, 3);
        announce(&root, 4, 2);
        std::fs::write(root.join("led-x-1"), b"").unwrap();
        std::fs::write(root.join("led-9"), b"").unwrap();
        assert!(!elected_past(&dir, 3));
        announce(&root, 2, 5);
        assert!(elected_past(&dir, 3));
        assert!(elected_past(&dir, 4));
        assert!(!elected_past(&dir, 5));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An adapter's note of why it refused is taken once, and its
    /// overruns add up (karyos#1383).
    #[test]
    fn an_adapters_note_is_taken_once() {
        assert_eq!(noted::take_refusal(), None);
        noted::refusal(Cause::Guard);
        noted::refusal(Cause::Undecided);
        assert_eq!(noted::take_refusal(), Some(Cause::Undecided));
        assert_eq!(noted::take_refusal(), None);
        let before = noted::overruns();
        noted::overrun();
        noted::overrun();
        assert_eq!(noted::overruns(), before + 2);
    }

    /// Every diagnosis line a node or a client prints reads back as what
    /// was written, and a line cut short or with a field too many is not
    /// one (karyos#1359).
    #[test]
    fn every_diagnosis_line_round_trips() {
        let marks = [
            Mark::Orphaned {
                client: 7,
                sequence: 2,
                term: 3,
                taken: 40,
            },
            Mark::Unanswered {
                client: 8,
                sequence: 1,
                term: 4,
                taken: 41,
            },
            Mark::Stopped {
                client: 9,
                sequence: 5,
                term: 4,
                taken: 39,
            },
            Mark::Lost {
                client: 6,
                sequence: 3,
                term: 4,
                taken: 38,
            },
            Mark::Deposed { term: 3 },
            Mark::Held {
                ticks: 100,
                elected: true,
            },
            Mark::Held {
                ticks: 300,
                elected: false,
            },
        ];
        for mark in marks {
            let line = mark.line(42);
            assert_eq!(Mark::parse(&line), Some((42, mark)), "{line}");
            assert_eq!(Mark::parse(&format!("{line} 1")), None, "{line}");
        }
        assert_eq!(Mark::parse("mark 42 orphaned 7 2 3"), None);
        assert_eq!(Mark::parse("mark 42 stopped 7"), None);
        let window = Window {
            tick: 40,
            sent: 1,
            failed: 2,
            received: 3,
            appends: 4,
            heartbeats: 5,
            appended: 6,
            accepted: 7,
            rejected: 8,
            taken: 9,
            answered: 10,
            turned: 11,
            leads: true,
            term: 12,
            written: 13,
            committed: 14,
            causes: Causes([15, 16, 17, 18, 19, 20, 21, 22, 23]),
            began: 24,
            ended: 25,
            overruns: 26,
        };
        let line = window.line(2);
        assert_eq!(Window::parse(&line), Some((2, window)), "{line}");
        assert_eq!(Window::parse(&format!("{line} 1")), None);
        assert_eq!(Window::parse("window 2 40 1 2"), None);
        // Each cause has its own place, in the order of `Cause::ALL`.
        for (at, cause) in Cause::ALL.iter().enumerate() {
            assert_eq!(window.causes.of(*cause), 15 + u64::try_from(at).unwrap());
        }
        assert_eq!(window.causes.sum(), (15..=23).sum::<u64>());
        // The held mark says 0 or 1 for what ended it.
        assert_eq!(Mark::parse("mark 42 held 100 2"), None);
        assert_eq!(Mark::parse("mark 42 held 100"), None);
        let pause = Pause {
            stamp: 9,
            nanos: 8,
            synced: 7,
            held: 6,
        };
        assert_eq!(Pause::parse(&pause.line(3)), Some((3, pause)));
        assert_eq!(Pause::parse(&format!("{} 1", pause.line(3))), None);
        assert_eq!(Pause::parse("pause 3 9 8 7"), None);
        assert_eq!(pauses_of(&pauses_line(3, 300)), Some((3, 300)));
        assert_eq!(pauses_of("pauses 3"), None);
        // Whether it led is 0 or 1.
        assert_eq!(
            Window::parse("window 2 40 1 2 3 4 5 6 7 8 9 10 11 2 12 13 14 0 0 0 0 0 0 0 0 0 0 0 0"),
            None
        );
        let peer = Peer {
            id: 3,
            sent: 1,
            failed: 2,
            received: 3,
            sent_to: 4,
            acknowledged: 5,
            silence: (6, 7),
            largest: 8,
        };
        let line = peer.line(2);
        assert_eq!(Peer::parse(&line), Some((2, peer)), "{line}");
        assert_eq!(Peer::parse("peer 2 3 1 2"), None);
        assert_eq!(Peer::parse(&format!("{line} 1")), None);
        let steps = [
            Step::Sent {
                server: 1,
                sequence: 9,
            },
            Step::Retried {
                server: 1,
                sequence: 9,
            },
            Step::Refused { server: 1 },
            Step::Busy { server: 2 },
            Step::Redirected { server: 0, to: 4 },
        ];
        for step in steps {
            let leg = Leg {
                session: 12,
                step,
                first: 5,
                last: 8,
                count: 3,
            };
            let line = leg.line();
            assert_eq!(Leg::parse(&line), Some(leg), "{line}");
            assert_eq!(Leg::parse(&format!("{line} 1")), None, "{line}");
        }
        assert_eq!(Leg::parse("leg 12 5 8 3 sent 1"), None);
        // A stalls line of a node before karyos#1359 has no gap syncs.
        assert_eq!(
            Stalls::parse("stalls 1 2 3 4 5"),
            Some((
                1,
                Stalls {
                    loop_gap: (2, 3),
                    sync: (4, 5),
                    gap_syncs: 0,
                }
            ))
        );
    }

    /// A session's same step is one leg with its count and its first and
    /// last stamps, across one other step of the session (a send and its
    /// refusal, tick after tick) and across other sessions' steps; a step
    /// that is neither of the session's two latest legs starts a new one
    /// (karyos#1359).
    #[test]
    fn a_trail_joins_a_sessions_repeated_steps() {
        let refused = Step::Refused { server: 0 };
        let busy = Step::Busy { server: 0 };
        let sent = Step::Sent {
            server: 0,
            sequence: 1,
        };
        let mut trail = Vec::new();
        Leg::push(&mut trail, 5, sent, 10);
        Leg::push(&mut trail, 5, refused, 11);
        Leg::push(&mut trail, 6, sent, 12);
        Leg::push(&mut trail, 5, sent, 13);
        Leg::push(&mut trail, 5, refused, 14);
        Leg::push(&mut trail, 5, busy, 15);
        // Its two latest legs are the busy and the refusal: a new leg.
        Leg::push(&mut trail, 5, sent, 16);
        Leg::push(&mut trail, 5, busy, 17);
        let leg = |session, step, first, last, count| Leg {
            session,
            step,
            first,
            last,
            count,
        };
        assert_eq!(
            trail,
            vec![
                leg(5, sent, 10, 13, 2),
                leg(5, refused, 11, 14, 2),
                leg(6, sent, 12, 12, 1),
                leg(5, busy, 15, 17, 2),
                leg(5, sent, 16, 16, 1),
            ]
        );
    }

    /// The meter counts a window's traffic and closes it with the
    /// requests and the server's state; per peer it keeps what was sent
    /// and acknowledged and the longest silence of a leader it followed,
    /// which a leader change does not count (karyos#1359).
    #[test]
    fn the_meter_counts_windows_and_peers() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut meter = Meter::new(&[0, 1, 2], 1, 4);
        let mut requests = Requests::default();
        let append = Kind::Append {
            entries: 2,
            last: 9,
        };
        let heartbeat = Kind::Append {
            entries: 0,
            last: 9,
        };
        meter.pass(0, &mut requests, || (false, 0, 0, 0));
        meter.sending(0, append);
        meter.sending(2, heartbeat);
        meter.handed(0, (2, 1, 1_400));
        meter.datagram(Some(2));
        meter.datagram(None);
        meter.stepped(2, Kind::Accepted { index: 7 }, || at(1), || 1);
        meter.stepped(2, Kind::Accepted { index: 5 }, || at(2), || 2);
        meter.stepped(0, Kind::Rejected, || at(3), || 3);
        // Server 0 leads: 40 ms unheard, then server 2 takes over, whose
        // first append ends no silence of its own.
        meter.stepped(0, heartbeat, || at(10), || 10);
        meter.stepped(0, heartbeat, || at(50), || 50);
        meter.stepped(2, heartbeat, || at(500), || 500);
        meter.stepped(2, heartbeat, || at(530), || 530);
        meter.stepped(0, Kind::Other, || at(531), || 531);
        requests.taken = 3;
        requests.answered = 2;
        requests.turn(Cause::Guard);
        requests.began = 1;
        noted::overrun();
        // Still the first window.
        meter.pass(WINDOW_TICKS - 1, &mut requests, || (false, 0, 0, 0));
        assert!(meter.traffic.windows.is_empty());
        meter.pass(WINDOW_TICKS * 3 + 1, &mut requests, || (true, 4, 9, 7));
        assert_eq!(
            meter.traffic.windows,
            vec![Window {
                tick: 0,
                sent: 2,
                failed: 1,
                received: 2,
                appends: 1,
                heartbeats: 1,
                appended: 4,
                accepted: 2,
                rejected: 1,
                taken: 3,
                answered: 2,
                turned: 1,
                leads: true,
                term: 4,
                written: 9,
                committed: 7,
                causes: Causes([0, 0, 0, 1, 0, 0, 0, 0, 0]),
                began: 1,
                ended: 0,
                overruns: 1,
            }]
        );
        // The requests were taken with the window.
        assert_eq!(requests.taken, 0);
        meter.close(&mut requests, (false, 5, 9, 9));
        assert_eq!(meter.traffic.windows.len(), 2);
        assert_eq!(meter.traffic.windows[1].tick, WINDOW_TICKS * 3);
        assert_eq!(
            meter.traffic.peers,
            vec![
                Peer {
                    id: 0,
                    sent: 2,
                    failed: 1,
                    received: 0,
                    sent_to: 9,
                    acknowledged: 0,
                    silence: (40_000_000, 50),
                    largest: 1_400,
                },
                Peer {
                    id: 2,
                    sent: 0,
                    failed: 0,
                    received: 1,
                    sent_to: 0,
                    acknowledged: 7,
                    silence: (30_000_000, 530),
                    largest: 0,
                },
            ]
        );
    }

    /// A core that leads term 3 and takes every proposal without ever
    /// writing one. `RESTLESS` is never done: every `ready` hands over an
    /// empty Ready, so a drive ends at its work budget. Otherwise it has
    /// nothing ready, as a core that dropped what it accepted.
    #[derive(Debug)]
    struct Forgetful<const RESTLESS: bool>;

    /// The core that is never done.
    type Restless = Forgetful<true>;

    impl<const RESTLESS: bool> ConsensusCore for Forgetful<RESTLESS> {
        type Message = ();

        fn recover(_id: NodeId, _peers: &[NodeId], _log: &mut LogView<'_>) -> Self {
            Self
        }

        fn propose(&mut self, _command: Vec<u8>, _log: &mut LogView<'_>) -> Result<(), Refused> {
            Ok(())
        }

        fn step(&mut self, _from: NodeId, _message: (), _log: &mut LogView<'_>) {}

        fn tick(&mut self, _now: u64, _log: &mut LogView<'_>) {}

        fn ready(&mut self, _log: &mut LogView<'_>) -> Option<Ready<()>> {
            RESTLESS.then(Ready::default)
        }

        fn advance(&mut self, _persisted: Persisted, _log: &mut LogView<'_>) {}

        fn term(&self) -> u64 {
            3
        }

        fn leads(&self) -> bool {
            true
        }

        fn received(&self) -> Option<u64> {
            None
        }

        fn committed(&self) -> Option<u64> {
            None
        }
    }

    impl<const RESTLESS: bool> Wire for Forgetful<RESTLESS> {
        fn encode_into(_message: &(), _out: &mut Vec<u8>) -> bool {
            false
        }

        fn decode(_bytes: &[u8]) -> Option<()> {
            None
        }

        type Decoder = ();

        fn decoder() {}

        fn decode_lent<'a>(_decoder: &'a mut (), _bytes: &[u8]) -> Option<&'a mut ()> {
            None
        }

        fn appended(_message: &()) -> Option<(u64, Vec<(u64, u64)>)> {
            None
        }

        fn acknowledged(_message: &()) -> Option<(u64, u64)> {
            None
        }
    }

    /// A server over an empty log in a directory of its own, and a
    /// request of client 7.
    fn served(what: &str) -> (PathBuf, RaftLog<TimedDisk>, Serving<()>, Command) {
        let dir = std::env::temp_dir().join(format!(
            "karyos-raft-eval-{what}-{}-{}",
            std::process::id(),
            record::now()
        ));
        std::fs::create_dir(&dir).unwrap();
        let geometry = workloads::geometry().unwrap();
        let log = RaftLog::create(TimedDisk::default(), &dir, geometry, 1).unwrap();
        let bounds = ServiceBounds {
            clients: vec![7],
            values: 8,
            payload: 32,
            answers: 4,
        };
        let command = Command {
            client: 7,
            sequence: 1,
            op: karyos_sim::harness::node::Op::Append(vec![1, 2, 3]),
        };
        (dir, log, Serving::new(0, &bounds, None, None), command)
    }

    /// karyos#1359: a request whose proposal the core accepted and wrote
    /// nowhere is marked lost once the server has given it
    /// [`LOST_TICKS`] of its ticks, once, and stays pending; a retry of it
    /// is a new proposal, marked again when it is lost again. Nothing is
    /// marked for a server that does not lead the term it took it in.
    #[test]
    fn a_proposal_accepted_and_in_no_log_entry_is_marked_lost() {
        let (dir, mut log, mut serving, command) = served("lost");
        let mut core: Forgetful<false> = Forgetful;
        let mut meter = Meter::new(&[0, 1, 2], 0, 4);
        let mut outbox = Vec::new();
        let lost = |serving: &Serving<()>| {
            serving
                .marks
                .iter()
                .filter(|(_, mark)| matches!(mark, Mark::Lost { .. }))
                .count()
        };
        serving.request(&mut core, &mut log, &command);
        for beat in 1..=LOST_TICKS + 5 {
            serving.beats = beat;
            serving.duty(&mut core, &mut log, &mut outbox, &mut meter);
            serving.orphans(&core);
            serving.lost(&core, &log);
            assert_eq!(lost(&serving), usize::from(beat >= LOST_TICKS), "{beat}");
        }
        assert!(
            matches!(
                serving.marks.as_slice(),
                [(
                    _,
                    Mark::Lost {
                        client: 7,
                        sequence: 1,
                        term: 3,
                        ..
                    }
                )]
            ),
            "{:?}",
            serving.marks
        );
        assert!(serving.replies.is_empty() && serving.taken.len() == 1);
        // The client's retry: a new proposal, lost as the first.
        serving.request(&mut core, &mut log, &command);
        serving.lost(&core, &log);
        assert_eq!(lost(&serving), 1);
        serving.beats += LOST_TICKS;
        serving.lost(&core, &log);
        assert_eq!(lost(&serving), 2);
        // Taken in another term than the one it leads: not this mark's.
        serving.taken[0].term = 2;
        serving.taken[0].lost = false;
        serving.lost(&core, &log);
        assert_eq!(lost(&serving), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// PR #1361 review: a server that a drive error stops with a request
    /// taken refuses it and marks it, so its client is not left waiting
    /// its retry delay and the diagnosis counts the request; from then on
    /// it refuses at once and marks nothing.
    #[test]
    fn a_server_stopped_by_a_drive_error_refuses_the_requests_it_took() {
        let (dir, mut log, mut serving, command) = served("stop");
        let mut core: Restless = Forgetful;
        serving.request(&mut core, &mut log, &command);
        assert_eq!(serving.taken.len(), 1);
        assert!(serving.replies.is_empty() && serving.marks.is_empty());

        let mut meter = Meter::new(&[0, 1, 2], 0, 4);
        let mut outbox = Vec::new();
        serving.duty(&mut core, &mut log, &mut outbox, &mut meter);
        assert!(serving.stopped && serving.taken.is_empty());
        assert!(
            serving.items.iter().any(|(_, item)| matches!(
                item,
                Item::Observation(Observation::Contract {
                    breach: Breach::WorkBudget,
                    ..
                })
            )),
            "{:?}",
            serving.items
        );
        assert!(
            matches!(
                serving.replies.as_slice(),
                [(7, Harness::Refused { sequence: 1, .. })]
            ),
            "{:?}",
            serving.replies
        );
        assert!(
            matches!(
                serving.marks.as_slice(),
                [(
                    _,
                    Mark::Stopped {
                        client: 7,
                        sequence: 1,
                        term: 3,
                        ..
                    }
                )]
            ),
            "{:?}",
            serving.marks
        );
        // A deposed server's refusal has nothing left to refuse.
        serving.orphans(&core);
        serving.request(&mut core, &mut log, &command);
        assert_eq!(serving.replies.len(), 2);
        assert_eq!(serving.marks.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A datagram's sender is read from a core datagram's header only.
    #[test]
    fn a_core_datagram_names_its_sender() {
        let mut datagram = vec![CORE];
        datagram.extend_from_slice(&3u32.to_le_bytes());
        datagram.extend_from_slice(&[0; 8]);
        assert_eq!(sender(&datagram), Some(3));
        assert_eq!(sender(&[STOP]), None);
        assert_eq!(sender(&[CORE, 1, 0]), None);
        assert_eq!(sender(&[]), None);
    }

    /// The tests' fault is taken by one server of a run: the first to
    /// create the marker beside the servers' directories.
    #[test]
    fn only_the_first_server_of_a_run_holds() {
        let root = std::env::temp_dir().join(format!(
            "karyos-raft-eval-hold-{}-{}",
            std::process::id(),
            record::now()
        ));
        std::fs::create_dir(&root).unwrap();
        assert!(first_to_hold(&root.join("node-0")));
        assert!(!first_to_hold(&root.join("node-1")));
        assert!(!first_to_hold(&root.join("node-0")));
        // A directory with no parent holds nothing.
        assert!(!first_to_hold(Path::new("/")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The reply pool hands out a prefilled buffer that fits and takes it
    /// back, so answering within the bounds grows nothing (C5 v3).
    #[test]
    fn a_reply_takes_a_prefilled_buffer_that_fits_and_gives_it_back() {
        let bounds = ServiceBounds {
            clients: vec![4, 5],
            values: 8,
            payload: 32,
            answers: 4,
        };
        let mut pool = ReplyBytes::prefilled(&bounds);
        let room = pool.0.capacity();
        let large = bounds.response_bytes();
        assert_eq!(pool.0.len(), 3);

        let appended = pool.copy(&[0; 9]);
        assert_eq!(appended, [0; 9]);
        assert_eq!(appended.capacity(), REPLY_SMALL);
        let read = pool.copy(&vec![1; large]);
        assert_eq!(read.len(), large);
        assert!(read.capacity() >= large);
        // The small buffers left fit an append; the large one was taken.
        assert!(pool.0.iter().all(|buffer| buffer.capacity() == REPLY_SMALL));

        pool.give_back(appended);
        pool.give_back(read);
        assert_eq!(pool.0.len(), 3);
        assert_eq!(pool.0.capacity(), room);
        assert!(pool.0.iter().all(Vec::is_empty));
        assert_eq!(
            pool.0
                .iter()
                .filter(|buffer| buffer.capacity() >= large)
                .count(),
            1
        );
    }

    #[test]
    fn every_client_message_round_trips_through_its_frame() {
        let command = Command {
            client: 3,
            sequence: 2,
            op: karyos_sim::harness::node::Op::Append(vec![1, 2, 3]),
        };
        for message in [
            Harness::<()>::Request(HARNESS_CLUSTER, command),
            Harness::Response {
                cluster: HARNESS_CLUSTER,
                sequence: 2,
                bytes: vec![0, 1],
                index: 9,
                generation: 1,
            },
            Harness::Refused {
                cluster: HARNESS_CLUSTER,
                sequence: 2,
            },
            Harness::Busy {
                cluster: HARNESS_CLUSTER,
                sequence: 2,
            },
            Harness::Redirect {
                cluster: HARNESS_CLUSTER,
                server: 1,
            },
        ] {
            let mut buffer = frame(7, &message).unwrap_or_default();
            // Split across two reads: nothing until the frame is whole.
            let tail = buffer.split_off(3);
            assert!(matches!(unframe::<()>(&mut buffer), Ok(None)));
            buffer.extend_from_slice(&tail);
            assert!(matches!(
                unframe::<()>(&mut buffer),
                Ok(Some(Some((7, ref got)))) if *got == message
            ));
            assert!(buffer.is_empty());
        }
    }

    #[test]
    fn a_frame_too_long_is_refused() {
        let mut buffer = u32::MAX.to_le_bytes().to_vec();
        assert!(unframe::<()>(&mut buffer).is_err());
    }
}
