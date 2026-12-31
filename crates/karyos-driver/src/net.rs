// SPDX-License-Identifier: Apache-2.0

//! The conductor's side of the network agents (`quantstratum-docs:
//! karyos/design/driver-network-agents.md`; wiring note W-b, W-c and W-g,
//! coordinator ACS 15874).
//!
//! - **Ownership (W-b).** `Network` holds the agents' links, the
//!   endpoint table, the image table and the agents themselves: driven by
//!   the conductor's duty cycle in [`ThreadingMode::Shared`], or on their
//!   own threads in the other modes ([`AgentRunner`]).
//! - **Duty (W-c).** Each conductor cycle runs the agents when they share
//!   its thread, then drains their events into the endpoint and image
//!   tables. The network's time base is `host_monotonic_ns` in every
//!   mode: a shared cycle passes it to the agents and the endpoint table,
//!   as runner threads do. The agents also read it directly (their role
//!   clocks: an RTTM REQUEST's or a NAK's start, a reply's `seen`) and
//!   compare those with their cycles' `now`, so one base is required. The
//!   driver's injectable clock times claim deadlines only.
//! - **Failure (W-g, DN-9).** An agent that fails or panics is fatal for
//!   the driver: the duty cycle returns [`DriverError::NetworkAgent`] from
//!   then on, and the failed agents never run again. In `Shared` mode each
//!   agent's cycle is guarded as on a runner thread, so a panic becomes
//!   that error instead of unwinding through the conductor. A reset or a
//!   retirement in progress then stands still until the close finishes it.
//! - **Backend (ADR-0145 rule 9).** The duty cycle ends with
//!   `Backend::poll`, also after an agent has failed. `false` becomes
//!   [`DriverError::BackendEnded`] once, and the driver's terminal state.
//! - **The backend's own counters (ADR-0148).** The conductor reads them when
//!   the positions are due, also after an agent has failed or the backend has
//!   ended, and at the close after the endpoints are reclaimed.
//! - **Shutdown (W-g).** `Network::close` stops the agents (their stop
//!   cannot be refused), reclaims every endpoint half and drains the image
//!   table. A thread that does not stop in time is kept, never detached,
//!   and reported. The driver's close stops admitting client commands and
//!   removes its streams around it once streams are wired (W2, W3).
//!
//! - **Publications (W-d, W2).** A network publication's data path goes to
//!   the sender agent with `AddPublication`, after the receiver learns its
//!   alias (`AddPublishedAlias`, the DN-4 pre-filter). Publications share
//!   one send endpoint per local bind, opened on first use and retired
//!   when its last publication is removed. Removing a publication takes
//!   its data path back (`RemovePublication`), so its lane readers drop on
//!   the control path.
//! - **Subscriptions and images (W-e, W3).** A network subscription binds
//!   its endpoint at the channel's receive address (or the group's port,
//!   joined) and posts `AddSubscription`; removing it posts
//!   `RemoveSubscription`, which retires its images. The image table's
//!   events go to the conductor, which exposes an installed image as the
//!   lane streams of one aggregate (per-source images, D2) and seals
//!   and retires them with the image. An image it cannot expose is still
//!   fed: its lane conductors are driven here until it retires.
//! - **A failed endpoint (karyos#1567).** An endpoint that fails for good
//!   leaves the endpoint table and the shared send endpoints in the same
//!   cycle, so the next publication or subscription on its address opens a
//!   new one. Those that used it are not moved: a publication with no path
//!   left reads [`NetworkPublicationState::EndpointFailed`], a subscription
//!   receives nothing more and its images end by their liveness, and each
//!   must be removed and added again. The driver's error log has the
//!   endpoint and its reason
//!   ([`EndpointFailed`](crate::diagnostics::ErrorCode::EndpointFailed)).

use karyos_sys::frame::Lane;
use std::net::{IpAddr, SocketAddr};

use karyos_io::backend::driver::{Backend, EndpointRequest, GroupTx};
use karyos_io::sockets::OsSocket;
use karyos_io::sockets::backend::Sockets;
use karyos_io::sockets::endpoint::{CapabilitySet, InterfaceSel, MulticastConfig};

pub use control_group::{ControlGroup, ControlGroups, MAX_CONTROL_GROUPS};
use karyos_protocol::network::Alias;

use crate::agents::data::{Outbound, TxDemand};
use crate::agents::{AgentCommand, AgentEvent, EndpointId};
use crate::sessions::send::Publication;

use crate::agents::endpoints::Endpoints;
use crate::agents::endpoints::paths::{Finding, MAX_PATHS, PathWatch, names_address};
use crate::agents::images::{ImageEvent, ImageTable, ImageTemplate, LaneSource};
use crate::backend_counters::BackendCells;
use karyos_sys::counters::Counter;

use path_table::PathStage;

use crate::agents::{
    AgentCells, AgentConfig, AgentError, AgentKind, AgentLinks, AgentRunner, LateAgent,
    NetworkAgents, ThreadingMode, YieldThenSleep, guarded, network_agents_over,
};
use crate::embedded::StreamTerms;
use crate::error::{DriverError, EndpointLimit};
use crate::sessions::receive::SlotRef;
use karyos_sys::log_buffer::{Conductor, LogBuffer};
use karyos_sys::term_bytes::HeapTerms;
use std::sync::Arc;

/// The network configuration of a driver (wiring note W-a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConfig {
    /// The agents, their rings and their session limits.
    pub agents: AgentConfig,
    /// Where the agents run (SPEC.md §3).
    pub threading: ThreadingMode,
    /// The image log buffers. Its `spare_slots` (default 5) bound the
    /// optional and observer readers of each image lane: the receive
    /// owner holds three of the lane's credits, so the default admits one
    /// such reader, and another is refused with `ResourcesUnavailable`
    /// ([`ImageTemplate::spare_slots`]).
    pub images: ImageTemplate,
    /// The log of a network publication a client creates by channel URI
    /// (W5b): the URI's `term-length`, `mtu` and `lanes` override these.
    /// Validated at start.
    pub stream_defaults: NetworkStreamDefaults,
    /// The NAK control group of each multicast data group (RC-15; an
    /// interim driver-side table until a URI key, ACS 16103). Empty by
    /// default: multicast images then have no peer suppression input.
    pub nak_control_groups: ControlGroups,
    /// Network publications and subscriptions one client may create by
    /// channel URI at once, 1 to 4096;
    /// another is refused with `ResourcesUnavailable` and counted
    /// (`EmbeddedDriver::network_owned_refusals`).
    pub max_owned_per_client: usize,
    /// The tables of each endpoint the driver opens (karyos#859): its TX
    /// slots, queues and routes ([`EndpointTables`]). A publication its
    /// endpoint cannot hold is refused at the add
    /// (`DriverError::EndpointCapacity`).
    pub endpoint_tables: EndpointTables,
    /// The capabilities every endpoint the driver opens must have active
    /// (`[io] require`, R-CORE-43): an endpoint missing one fails to open
    /// (`DriverError::NetworkEndpoint`). Empty by default.
    pub require: CapabilitySet,
    /// Whether an eligible multicast key sends its CHALLENGEs and
    /// SOLICITs from the driver's unicast control endpoint (ADR-0096,
    /// ADR-0097), and its images their SMs, their NAKs to the publisher and
    /// their RTTM REQUESTs (ADR-0154). Default `true`.
    ///
    /// - A key is eligible if its receive endpoint is bound to the unspecified
    ///   address, as every multicast one is, also of a channel that names its
    ///   interface. Each path of a channel with two or more entries in `paths` has
    ///   a socket of its own instead, on its address and bound to its interface
    ///   (ADR-0158): one endpoint more for each different pair of these. If there is
    ///   none it uses the receive endpoint (`EmbeddedDriver::network_path_states`).
    /// - The control endpoint has an ephemeral UDP port of its own, on the
    ///   unspecified address. The publisher's replies come to it, so a firewall
    ///   has to let them through: one that keeps state does, as answers, while its
    ///   state lives. Behind one that lets in only the port of the group an image
    ///   lives, but has no round trip samples and no answers to its NAKs, so it does
    ///   not close after a loss that can no longer be repaired.
    /// - What leaves from it needs a route to the publisher. On a host that routes by
    ///   source port, and has one only for the port of the group, there is no image.
    /// - The images need it for as long as they live. If it fails for good, the
    ///   driver opens it again at its address for half of
    ///   `image_liveness_timeout`. Then it gives up, and an image without another
    ///   path ends (`EmbeddedDriver::network_control_recoveries`).
    /// - `false` sends all of them from the key's arrival socket, for a network
    ///   whose multipath routing must keep the flow's own source port. Drivers
    ///   of one host with groups on one port then share the group port's
    ///   `setup_answer_rate` bucket at the publisher, and on Linux only one of
    ///   them gets the replies to NAKs and RTTM REQUESTs.
    pub control_endpoint: bool,
    /// Whether what this driver sends to multicast groups can also reach
    /// receivers on its own host (karyos#1709). Default `true`.
    ///
    /// With `false`, subscriptions on this host, also those of this driver, get
    /// nothing of its multicast publications: no SETUP, no data, no repair.
    /// Receivers on this host no longer see each other's NAKs on a NAK control
    /// group, so each asks for a loss that all of them have; their NAKs still
    /// reach the publisher, and no loss stays open. Receivers on other hosts are
    /// not affected. The loopback interface is an exception: what is sent over it
    /// comes back to this host as from a network, whatever this says. It is for a backend whose device cannot give a sender its own
    /// multicast back: such a backend refuses `true`
    /// ([`DriverError::GroupTxUnsupported`]).
    pub multicast_loopback: bool,
}

/// The tables of a network endpoint (karyos#859): what its publications
/// and the sender's control routes share. By default 1024 TX slots, 256
/// queues and 128 routes: about 110 reliable single-lane publications per
/// endpoint, about 1.4 MiB of TX pool (1408-byte datagrams). A reliable
/// single-lane publication takes 9 slots, 2 queues and a route; each
/// endpoint keeps `AgentConfig::control_routes` routes and queues of 4
/// slots for the control routes. Decided 2026-10-29 by QS-COORDINATOR
/// under owner delegation (plan 168's sizing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointTables {
    /// TX slots, 1 to 4096.
    pub tx_slots: std::num::NonZeroU16,
    /// TX queues, 1 to 1024.
    pub max_queues: std::num::NonZeroU16,
    /// Routes, 1 to 1024.
    pub max_routes: std::num::NonZeroU16,
}

impl Default for EndpointTables {
    fn default() -> Self {
        Self {
            tx_slots: std::num::NonZeroU16::new(1024).unwrap_or(std::num::NonZeroU16::MIN),
            max_queues: std::num::NonZeroU16::new(256).unwrap_or(std::num::NonZeroU16::MIN),
            max_routes: std::num::NonZeroU16::new(128).unwrap_or(std::num::NonZeroU16::MIN),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            agents: AgentConfig::default(),
            threading: ThreadingMode::Dedicated,
            images: ImageTemplate::default(),
            stream_defaults: NetworkStreamDefaults::default(),
            nak_control_groups: [None; MAX_CONTROL_GROUPS],
            max_owned_per_client: 16,
            endpoint_tables: EndpointTables::default(),
            require: CapabilitySet::EMPTY,
            control_endpoint: true,
            multicast_loopback: true,
        }
    }
}

/// The log of a network publication a client creates by URI (W5b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkStreamDefaults {
    /// Term length in bytes, a power of two the log accepts, unless the
    /// URI names one.
    pub term_length: u32,
    /// Frame bytes per datagram, unless the URI names them.
    pub mtu: u32,
    /// Lanes, unless the URI names them.
    pub lanes: u8,
    /// Spare term slots.
    pub spare_slots: u8,
    /// Subscribers of each lane, the sender's reader included.
    pub max_subscribers: u8,
    /// How long a claim may stay open, in the driver clock's unit.
    pub claim_deadline: u64,
    /// `publication_linger` in ns (default 5 s; driver-level, for every
    /// network publication of the driver): how long a removed publication
    /// keeps its incarnation after each lane's EOS at its seal, repeating
    /// the EOS and serving repair (driver-network-agents.md §7). With an
    /// established receiver the linger always runs in full; a removal with
    /// none ends at once (`removals_unestablished`), since nobody would
    /// read its EOS. It also bounds the drain, as one timer from the
    /// removal's start, `max(linger, interval)` with the interval
    /// `AgentConfig::path_heartbeat_interval`: a lane not drained to its
    /// seal by then (a seal never positioned, a faulted reader, a closed
    /// flow-control window, a blocked socket or a detached route) sends no
    /// EOS, the removal is counted (`removals_undrained`,
    /// `removals_eos_unsent` for a drained lane whose EOS did not leave to a
    /// destination or path, or `removals_guard_closed` for a lane its guard
    /// closed) and the session is reported drained anyway. The removal ends
    /// at the later of `start + linger` and the latest first EOS plus
    /// `linger`, so at worst at `start + max(linger, interval) + linger`. A
    /// linger of 0 still lets a tail drain within one interval: it sends one
    /// EOS on each lane drained by then, then frees; a lost EOS then falls back to the
    /// receivers' liveness timeout. While a removal lingers, its stream key
    /// stays in use: re-adding it is refused with `DuplicateStream` until
    /// the removal ends, at worst `max(linger, interval) + linger` after it
    /// starts (about 10 s at the defaults). At most 60 s
    /// ([`MAX_PUBLICATION_LINGER`]); a longer one is refused as
    /// `InvalidConfig`.
    pub publication_linger: u64,
    /// Tests only: the `initial_term_id` of every network publication, in
    /// place of the draw. `None`, the default, draws a random one on the
    /// control path for each publication (SPEC §4, initial state; §5).
    #[doc(hidden)]
    pub initial_term_id: Option<u32>,
    /// The streams whose network publications a client creates by URI are
    /// timed: each lane gets a schedule ring of that many entries, which
    /// the sender releases as it sends (karyosd `--timed-network`; owner
    /// item 65). A driver stream never is: [`EmbeddedDriver::add_stream`]
    /// refuses a schedule ring, which nothing would release. At most
    /// [`MAX_TIMED_NETWORK_STREAMS`]; a capacity of 0 or a stream given
    /// twice is refused at start as `InvalidConfig`.
    ///
    /// [`EmbeddedDriver::add_stream`]: crate::EmbeddedDriver::add_stream
    pub timed: [Option<TimedNetworkStream>; MAX_TIMED_NETWORK_STREAMS],
}

/// A stream whose network publications are timed
/// ([`NetworkStreamDefaults::timed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedNetworkStream {
    /// The wire stream id.
    pub stream_id: i32,
    /// Schedule ring entries of each lane, at least 1.
    pub schedule_capacity: u32,
}

/// The most timed network streams a driver configures.
pub const MAX_TIMED_NETWORK_STREAMS: usize = 8;

impl NetworkStreamDefaults {
    /// The schedule capacity of `stream_id`'s network publications, `None`
    /// for an untimed stream.
    #[must_use]
    pub fn timed_capacity(&self, stream_id: i32) -> Option<u32> {
        self.timed
            .iter()
            .flatten()
            .find(|timed| timed.stream_id == stream_id)
            .map(|timed| timed.schedule_capacity)
    }

    /// Whether the timed streams are valid: every capacity at least 1 and
    /// no stream twice.
    fn timed_valid(&self) -> bool {
        let timed: Vec<&TimedNetworkStream> = self.timed.iter().flatten().collect();
        timed.iter().enumerate().all(|(index, one)| {
            one.schedule_capacity > 0
                && timed
                    .iter()
                    .take(index)
                    .all(|other| other.stream_id != one.stream_id)
        })
    }
}

/// The longest `publication_linger` a network accepts (ns): 60 s. A
/// removal holds its stream key for up to about twice its linger.
pub const MAX_PUBLICATION_LINGER: u64 = 60_000_000_000;

impl Default for NetworkStreamDefaults {
    fn default() -> Self {
        Self {
            term_length: 1 << 20,
            mtu: karyos_sys::sizing::DEFAULT_MTU,
            lanes: 1,
            spare_slots: 3,
            max_subscribers: 8,
            claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
            publication_linger: 5_000_000_000,
            initial_term_id: None,
            timed: [None; MAX_TIMED_NETWORK_STREAMS],
        }
    }
}

/// The backend of a driver that names none (ADR-0145 rule 1): the operating
/// system's sockets.
pub type DefaultBackend = Sockets<OsSocket>;

/// Where the agents are.
enum Agents<T: StreamTerms, B: Backend> {
    /// On the conductor's thread.
    Shared(Box<NetworkAgents<B, T>>),
    /// On their own threads.
    Threads(AgentRunner<B, T>),
    /// Stopped and reclaimed.
    Closed,
}

/// What closing the network left behind. `B` is the backend of the network.
#[non_exhaustive]
pub struct NetworkShutdown<T: StreamTerms = HeapTerms, B: Backend = DefaultBackend> {
    /// Endpoints retired cleanly.
    pub endpoints_retired: usize,
    /// The other endpoints open at the close: one that lacked a half that an
    /// agent opened and gave back, one that was being reset, one whose
    /// retirement failed, for example past the bound of the backend, and
    /// all of them after an agent that stopped late. With
    /// `endpoints_retired` it makes every endpoint that was open.
    pub endpoints_dropped: usize,
    /// The agents' failures, as their threads reported them.
    pub failures: Vec<AgentError>,
    /// Threads that did not stop within `stop_timeout`; they still own
    /// their agents and can be joined.
    pub late: Vec<LateAgent<B, T>>,
    /// Whether every agent that was handed back saw its stop flag.
    pub agents_stopped: bool,
    /// Guard senders of network publications that ended with the close. A guard
    /// close waits only for those whose endpoints were not retired whole.
    pub guard_senders_released: usize,
}

impl<T: StreamTerms, B: Backend> std::fmt::Debug for NetworkShutdown<T, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkShutdown")
            .field("endpoints_retired", &self.endpoints_retired)
            .field("endpoints_dropped", &self.endpoints_dropped)
            .field("failures", &self.failures)
            .field("late", &self.late)
            .field("agents_stopped", &self.agents_stopped)
            .field("guard_senders_released", &self.guard_senders_released)
            .finish_non_exhaustive()
    }
}

impl<T: StreamTerms, B: Backend> Default for NetworkShutdown<T, B> {
    fn default() -> Self {
        Self {
            endpoints_retired: 0,
            endpoints_dropped: 0,
            failures: Vec::new(),
            late: Vec::new(),
            agents_stopped: false,
            guard_senders_released: 0,
        }
    }
}

/// Where a network publication stands with the sender agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkPublicationState {
    /// Posted, not answered yet.
    Adding,
    /// The sender announces it.
    Active,
    /// The sender refused it (a full table or a duplicate alias); its
    /// endpoint was released.
    Refused,
    /// Being removed: its data path has not come back yet.
    Removing,
    /// Accepted, but its sender cannot open its routes or queues on its
    /// endpoint: the endpoint limit that refused it (karyos#859). It sends
    /// nothing until it opens; it is retried every `setup_interval`.
    Limited(crate::error::EndpointLimit),
    /// Between incarnations after a guard reopen
    /// ([`EmbeddedDriver::publication`](crate::EmbeddedDriver::publication)):
    /// the old incarnation's session is being removed, or its alias waits
    /// out the quarantine before the next one is added. On an authenticated
    /// channel it reads so from the end of the old session, soon after the
    /// close of its guard, for as long as the guard stays closed.
    Reincarnating,
    /// The endpoint of every path it has failed for good (karyos#1567): it
    /// sends nothing more, and its offers answer `BackPressured` once its
    /// window is full. It stays so until it is removed and added again,
    /// which opens a new endpoint; a guarded one also gets a new endpoint
    /// when its guard closes and opens again. A publication that lost only
    /// some of its paths still reads [`Active`](Self::Active): the driver's
    /// error log names each lost endpoint
    /// ([`EndpointFailed`](crate::diagnostics::ErrorCode::EndpointFailed)).
    EndpointFailed,
}

/// A network publication of this driver.
#[derive(Debug)]
struct NetPublication {
    /// The aggregate's registration.
    registration: u64,
    endpoint: EndpointId,
    /// The endpoints of its later paths (redundant-paths.md): each holds a
    /// send endpoint and the receiver's published alias, as `endpoint` does.
    later: [Option<EndpointId>; LATER_PATHS],
    /// What the last comparison of its paths found (karyos#1711).
    watch: PathWatch,
    alias: Alias,
    state: NetworkPublicationState,
    /// Whether `RemovePublication` is posted; retried while the ring is
    /// full.
    remove_posted: bool,
    /// Whether the sender reported the removal's linger over
    /// (`SenderSessionDrained`), or held no such publication.
    drained: bool,
    /// Whether `RemoveSenderSession` is posted; retried while the ring is
    /// full.
    session_posted: bool,
    /// A guarded publication's sender gate, registered with the guard's
    /// owner; released once the sender refused or returned it.
    guard_sender: Option<crate::guard_ack::GuardSenderId>,
    /// Its gate's submission frontier: superseded when the guard sender is
    /// released, so the walker ends lanes no gate will decide again.
    frontier: Option<SharedFrontier>,
    /// The identity its trace journals name (trace-network.md §5).
    traced: karyos_protocol::trace_hook::PublicationIdentity,
    /// Its lane count.
    lanes: u8,
    /// On the `etf` route, the drop reports its sender received after
    /// their entries were retired as sent (ADR-0109 point 7).
    etf_late_drop_reports: u64,
    /// What it takes of each endpoint it sends on (karyos#859), held until
    /// its entry goes, when its removal has ended.
    demand: Vec<(EndpointId, TxDemand)>,
    /// What one destination added at run time takes of its endpoint, for
    /// a multi-destination publication (karyos#859).
    per_destination: Option<TxDemand>,
    /// The run-time destination additions posted and not answered yet:
    /// each holds `per_destination` in `demand` until its answer.
    adds_pending: Vec<std::net::SocketAddr>,
    /// The endpoint limit its sender reported, until it opened.
    limited: Option<EndpointLimit>,
    /// Its open sender journals to close before `RemovePublication`, in the
    /// same ring (P2.12 step 3): `(lane, journal number)`.
    trace_closes: Vec<(Lane, u64)>,
    /// What its sender was added with, for the next incarnation; taken
    /// when a reincarnation starts.
    channel: Option<SenderChannel>,
    /// Removed for its next incarnation: no linger, and its removal ends
    /// in a [`Reincarnation`].
    /// The channel's `linger` in ns; `None` for the network's.
    linger: Option<u64>,
    reincarnating: bool,
    /// What the host reads of its destination changes and removals.
    history: DestinationHistory,
    /// The slot its sender stores its admission state's code in each cycle
    /// (karyos#637; 0 before the first).
    admission: std::sync::Arc<std::sync::atomic::AtomicU8>,
    /// Set once the endpoint of every path failed for good, for its sender,
    /// which shows it in the `network admission` cell (karyos#1761).
    endpoints_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What the host reads of the run-time destination changes of a publication
/// and of the destinations that its sender removed. It goes on over a reopen of
/// its guard (karyos#1753).
#[derive(Debug)]
struct DestinationHistory {
    /// `max_destinations`: the most answers and the most removals kept.
    max: usize,
    /// The guard sender of the current incarnation, named in its removals.
    sender: Option<crate::guard_ack::GuardSenderId>,
    /// The destinations its senders removed, with why, the newest `max`,
    /// oldest first (karyos#630), and how many older ones were overwritten: a
    /// destination can be removed again after it is added back.
    removed: std::collections::VecDeque<crate::agents::data::DestinationRemoval>,
    overwritten: u64,
    /// The answers to its run-time destination changes, oldest first, at
    /// most `max` (karyos#630), and how many older ones were overwritten
    /// before the host took them.
    changes:
        std::collections::VecDeque<(std::net::SocketAddr, crate::agents::data::DestinationChange)>,
    changes_overwritten: u64,
}

impl DestinationHistory {
    fn new(max: usize, sender: Option<crate::guard_ack::GuardSenderId>) -> Self {
        Self {
            max,
            sender,
            removed: std::collections::VecDeque::with_capacity(max),
            overwritten: 0,
            changes: std::collections::VecDeque::with_capacity(max),
            changes_overwritten: 0,
        }
    }

    /// Keeps the answer to a change, the newest `max`; an older one is
    /// overwritten and counted.
    fn answered(
        &mut self,
        destination: std::net::SocketAddr,
        outcome: crate::agents::data::DestinationChange,
    ) {
        if self.changes.len() >= self.max {
            let _ = self.changes.pop_front();
            self.changes_overwritten = self.changes_overwritten.saturating_add(1);
        }
        self.changes.push_back((destination, outcome));
    }

    /// Keeps a removal of the current incarnation, the newest `max`; an older
    /// one is overwritten and counted.
    fn removed(&mut self, removal: crate::agents::data::DestinationRemoval) {
        if self.removed.len() >= self.max {
            let _ = self.removed.pop_front();
            self.overwritten = self.overwritten.saturating_add(1);
        }
        self.removed
            .push_back(crate::agents::data::DestinationRemoval {
                sender: self.sender,
                ..removal
            });
    }
}

/// What a network publication's sender is added with, kept for the next
/// incarnation (control path).
#[derive(Debug, Clone)]
pub(crate) struct SenderChannel {
    /// Where it sends.
    pub(crate) destination: SocketAddr,
    /// The destinations of a manual list, `None` for another channel: at
    /// first the channel's, then what the sender of each incarnation served
    /// last (ADR-0151). It can be empty.
    pub(crate) destinations: Option<crate::agents::data::DestinationTable>,
    /// The local address of each path's endpoint and where that path
    /// sends, the founding path first: every path of a multicast channel
    /// sends to its group, path `i` of a paired unicast paths channel to
    /// its own endpoint (karyos#1043).
    pub(crate) binds: Vec<publish::Path>,
    /// The TTL of what it sends to its group, for a multicast channel: the
    /// channel's `ttl`, else 1 (karyos#1709). `None` for a unicast one.
    pub(crate) group_ttl: Option<u8>,
    /// Whether it is a paired unicast paths channel, whose interface
    /// addresses this host must have (karyos#1043).
    pub(crate) paired: bool,
    /// Whether it is reliable.
    pub(crate) reliable: bool,
    /// Its lanes' quanta.
    pub(crate) quanta: karyos_protocol::network::Lanes<u64>,
    /// Its guard.
    pub(crate) guard: Option<publish::NetworkGuard>,
    /// Its receivers' roles.
    pub(crate) roles: Option<Box<crate::membership::PublicationRoles>>,
    /// The channel's `retransmit-window`, checked against its term;
    /// `None` keeps the driver's repair setting.
    pub(crate) retransmit_window: Option<u32>,
    /// The channel's `linger` in ns, at most [`MAX_PUBLICATION_LINGER`];
    /// `None` keeps the network's `publication_linger` (karyos#652).
    pub(crate) linger: Option<u64>,
    /// The channel's `path-skew` in ns; `None` keeps the sender's
    /// `path_policy.skew_window` (karyos#1056).
    pub(crate) path_skew: Option<u64>,
    /// A `control-mode=dynamic` publication's registration policy
    /// (karyos#644); `None` otherwise.
    pub(crate) registration: Option<crate::sessions::register::RegistrationPolicy>,
    /// An authenticated or encrypted channel's key ids, receiver and
    /// authority, bound again for each incarnation (karyos#648, ADR-0114);
    /// `None` for a trusted one.
    pub(crate) auth: Option<wire::Protected>,
    /// The etf queue of a timed publication on the `etf` route (ADR-0109);
    /// `None` otherwise.
    pub(crate) etf: Option<karyos_io::backend::EtfQueue>,
}

/// A network publication between incarnations (guards-and-abort.md, On
/// the network): its old session is removed, then its alias waits out
/// `alias_quarantine` from that removal before the next incarnation is
/// added under the same alias. Remote receivers are assumed to quarantine
/// a retired identity for the same `alias_quarantine` as this driver's.
#[derive(Debug)]
struct Reincarnation {
    registration: u64,
    /// Its alias: its key on each held path stays reserved until the next
    /// incarnation is added, so no other publication takes it meanwhile.
    alias: Alias,
    /// One extra hold on each path's send endpoint, taken when the
    /// reincarnation starts, so the endpoints stay open for the next
    /// incarnation; released once its sender is posted.
    held: Vec<EndpointId>,
    old: OldSender,
    /// Whether the conductor already swapped in the next incarnation's
    /// lanes, so a later call only posts its sender.
    swapped: bool,
    channel: SenderChannel,
    /// The history of its destinations, once the entry of the old incarnation
    /// is gone and until there is one of the next.
    history: Option<DestinationHistory>,
}

impl Reincarnation {
    /// The sender of the old incarnation ended at `now` and gave `table` back.
    fn ended(&mut self, now: u64, table: Option<crate::agents::data::DestinationTable>) {
        self.old = if self.channel.destinations.is_some() && table.is_none() {
            OldSender::EndedWithoutTable
        } else {
            OldSender::Ended(now)
        };
        if table.is_some() {
            self.channel.destinations = table;
        }
    }
}

/// The sender of the incarnation before.
#[derive(Debug, Clone, Copy)]
enum OldSender {
    /// It is being removed.
    Leaving,
    /// Its session ended at this time of the network clock. If it served a
    /// list, the channel has the table that it gave back.
    Ended(u64),
    /// It ended and gave back no table of the list that it served: what it
    /// served last is not known, so there is no next incarnation (ADR-0151,
    /// 5.5).
    EndedWithoutTable,
}

/// Where a reincarnating network publication stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReincarnationPhase {
    /// Its old alias is quarantined until `until_ns` on the network clock:
    /// an estimate while the old session is still being removed.
    Waiting { until_ns: u64 },
    /// The next incarnation can be added; `swapped` once its lanes are.
    Ready { swapped: bool },
    /// None can be added: the old sender did not give its destinations back.
    DestinationsLost,
}

/// An endpoint shared by the publications and subscriptions bound to one
/// address (and multicast group).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendEndpoint {
    bind: SocketAddr,
    /// The address the OS actually bound (may differ from `bind` when `bind`
    /// uses port 0): stored at open so the error log can show it after the
    /// endpoint fails and leaves the table (karyos#1571).
    local: SocketAddr,
    groups: Groups,
    /// What it is for: a data endpoint and the SOLICIT endpoint of one
    /// address are never shared (plan 169), so a publication with no
    /// interface, bound to the unspecified address on port 0, does not
    /// send the driver's SOLICITs or share their resets and tables.
    purpose: EndpointPurpose,
    endpoint: EndpointId,
    /// Publications and subscriptions that hold it.
    users: usize,
    /// Its routes, queues and TX slots, fixed at open (karyos#859).
    capacity: TxDemand,
}

/// What a [`SendEndpoint`] has to do with multicast groups, part of its key: a
/// socket has one TTL and one loopback for all that it sends to groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Groups {
    /// Nothing: unicast only.
    None,
    /// It joins this one.
    Joins(MulticastConfig),
    /// It sends to groups and joins none (ADR-0150).
    Sends(GroupTx),
}

impl Groups {
    /// The group that it joins, if any.
    const fn joined(self) -> Option<MulticastConfig> {
        match self {
            Self::Joins(multicast) => Some(multicast),
            Self::None | Self::Sends(_) => None,
        }
    }
}

impl From<Option<MulticastConfig>> for Groups {
    fn from(multicast: Option<MulticastConfig>) -> Self {
        multicast.map_or(Self::None, Self::Joins)
    }
}

/// What a [`SendEndpoint`] is for, part of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointPurpose {
    /// Publications' and subscriptions' traffic.
    Data,
    /// The NAKs of a control group: the receiver reads nothing else from it, so
    /// a subscription to the data of the same group has its own endpoint
    /// (karyos#1695).
    ControlGroup,
    /// The driver's unicast control endpoint for SOLICITs (plan 169).
    Solicit,
    /// The control endpoint of declared paths on one address, bound to the interface
    /// `device` if that is known (ADR-0158).
    PathSocket {
        /// The interface, by index.
        device: Option<std::num::NonZeroU32>,
    },
    /// One publication's endpoint on the `etf` route of timed sends
    /// (ADR-0109 point 5), never shared: its socket sets `SO_REUSEPORT`
    /// so the publication's etf socket can join its port, and its etf
    /// leaf is the one `priority` maps to on its interface.
    Etf {
        /// The index of the interface holding its etf leaf.
        interface: u32,
        /// The `SO_PRIORITY` of its etf queue.
        priority: u32,
    },
}

/// What every handle of one subscription key shares, as
/// [`Network::add_subscription`] takes it: the receiver identity, the
/// conflated lane and view configuration, the dynamic `control` address,
/// the channel's `path-skew` in ns and the TTL of its NAKs to a control
/// group.
pub(crate) type KeyOptions = (
    Option<crate::membership::ReceiverIdentity>,
    Option<(Lane, karyos_sys::conflation::ConflationConfig)>,
    Option<SocketAddr>,
    Option<u64>,
    u8,
);

/// What a multicast subscription does after the endpoint of a NAK control group
/// failed for good (karyos#1695).
#[derive(Debug, Clone, Copy, Default)]
struct Reopen {
    /// Pending until the receiver was told of a new endpoint.
    retry: Option<ReopenRetry>,
    /// The pause and when the receiver was told of the endpoint that ended it
    /// (network clock, ns): one that fails less than `REOPEN_RETRY_MAX_NS` after
    /// that goes on from it.
    backoff: Option<(u64, u64)>,
}

/// A new endpoint that is still to open, or that the receiver does not know yet.
#[derive(Debug, Clone, Copy)]
struct ReopenRetry {
    /// Whether the receiver still has to be told once that there is none.
    clear_pending: bool,
    /// When the endpoint failed, or the last try did (network clock, ns).
    last_try_at: u64,
    /// Pause (ns) before the next attempt, doubling from 10 ms to 1 s.
    pause_ns: u64,
}

const REOPEN_RETRY_INITIAL_NS: u64 = 10_000_000;
const REOPEN_RETRY_MAX_NS: u64 = 1_000_000_000;

/// The pause after `pause_ns`.
fn next_reopen_pause(pause_ns: u64) -> u64 {
    pause_ns
        .checked_mul(2)
        .map_or(REOPEN_RETRY_MAX_NS, |next| next.min(REOPEN_RETRY_MAX_NS))
}

impl Reopen {
    /// The endpoint failed for good at `now`: the first try waits, and longer
    /// if the one before it was replaced a moment ago.
    fn failed(&mut self, now: u64) {
        let recent = self.backoff.take().and_then(|(pause_ns, since)| {
            (karyos_sys::host_clock::age_ns(now, since) < REOPEN_RETRY_MAX_NS).then_some(pause_ns)
        });
        let before = recent.or(self.retry.map(|retry| retry.pause_ns));
        self.retry = Some(ReopenRetry {
            clear_pending: true,
            last_try_at: now,
            pause_ns: before.map_or(REOPEN_RETRY_INITIAL_NS, next_reopen_pause),
        });
    }

    /// Whether a new endpoint is to be opened at `now`. Not while there is one,
    /// `held`, that the receiver does not know yet.
    fn due(&self, now: u64, held: Option<EndpointId>) -> bool {
        held.is_none()
            && self.retry.is_some_and(|retry| {
                karyos_sys::host_clock::age_ns(now, retry.last_try_at) >= retry.pause_ns
            })
    }

    /// The try at `now` opened nothing: the next one waits twice as long.
    fn refused(&mut self, now: u64) {
        if let Some(retry) = &mut self.retry {
            retry.last_try_at = now;
            retry.pause_ns = next_reopen_pause(retry.pause_ns);
        }
    }

    /// What the receiver has to be told, if anything: the new endpoint `held`,
    /// or once that there is none.
    fn news(&self, held: Option<EndpointId>) -> Option<Option<EndpointId>> {
        self.retry
            .filter(|retry| held.is_some() || retry.clear_pending)
            .map(|_| held)
    }

    /// The receiver was told of `news` at `now`. A command that found no room is
    /// posted again in the next cycle instead.
    fn told(&mut self, now: u64, news: Option<EndpointId>) {
        match &mut self.retry {
            Some(retry) if news.is_some() => {
                self.backoff = Some((retry.pause_ns, now));
                self.retry = None;
            }
            Some(retry) => retry.clear_pending = false,
            None => {}
        }
    }
}

/// The replacement of the NAK control group endpoint of one path.
#[derive(Debug, Clone, Copy, Default)]
struct ControlReopen {
    /// Where the failed endpoint was bound, and the group it had joined.
    route: Option<(SocketAddr, MulticastConfig)>,
    reopen: Reopen,
}

/// Interval between retries of a later subscription path or NAK control
/// group refused with `DriverError::NetworkBusy` (karyos#1606).
const LATER_RETRY_INTERVAL_NS: u64 = 10_000_000;
/// Maximum duty-cycle retries for a passing `NetworkBusy` refusal on a
/// later path or NAK control group before giving up and counting a failure.
const LATER_RETRY_MAX_ATTEMPTS: u16 = 500;

fn retry_deadline(now: u64) -> u64 {
    let Some(deadline) = now.checked_add(LATER_RETRY_INTERVAL_NS) else {
        return u64::MAX;
    };
    deadline
}

fn advance_retry(attempts: &mut u16, next_try_ns: &mut u64, now: u64) -> bool {
    let Some(next) = attempts.checked_add(1) else {
        return true;
    };
    *attempts = next;
    if next >= LATER_RETRY_MAX_ATTEMPTS {
        return true;
    }
    *next_try_ns = retry_deadline(now);
    false
}

/// A later subscription path waiting to be retried after `NetworkBusy`.
#[derive(Debug, Clone, Copy)]
struct PendingLaterPath {
    slot: usize,
    bind: SocketAddr,
    config: Option<MulticastConfig>,
    /// The NAK control group that the table named for it at the add, with the
    /// slot of its entry, which the subscription holds while the path waits: it
    /// joins this one, whatever the table names by then.
    control: Option<(usize, SocketAddr)>,
    opened: OpenedPath,
    attempts: u16,
    next_try_ns: u64,
}

impl PendingLaterPath {
    /// The NAK control group that it still can join.
    fn group(&self) -> Option<SocketAddr> {
        self.control
            .filter(|_| !matches!(self.opened.control, PathControl::Refused))
            .map(|(_, group)| group)
    }
}

/// What the tries of a later path have reached. The path holds these endpoints
/// until its receiver entry is posted, so a try that finds the command ring full
/// loses nothing and the next one goes on from there.
#[derive(Debug, Clone, Copy, Default)]
struct OpenedPath {
    data: Option<EndpointId>,
    control: PathControl,
    /// Its control endpoint, held from the first try that had the data endpoint.
    socket: Option<path_socket::PathSocket>,
    /// The tries that found the address of the control group busy. They count on
    /// once the path is there: [`LATER_RETRY_MAX_ATTEMPTS`] in all.
    control_attempts: u16,
}

/// The NAK control group of a later path whose receiver entry is not posted yet.
#[derive(Debug, Clone, Copy, Default)]
enum PathControl {
    /// Not joined, and it can be tried: no try reached it, or its address was busy.
    #[default]
    Open,
    Joined(EndpointId),
    /// Refused for good, and counted: not tried again.
    Refused,
}

/// A NAK control group join waiting to be retried after `NetworkBusy`.
#[derive(Debug, Clone, Copy)]
struct PendingControl {
    path_index: usize,
    bind: SocketAddr,
    config: MulticastConfig,
    /// The group that the table named at the add. The subscription holds its
    /// entry.
    group: SocketAddr,
    /// Its endpoint, once open, until the receiver is told.
    opened: Option<EndpointId>,
    attempts: u16,
    next_try_ns: u64,
}

/// Outcome of trying to join a NAK control group endpoint.
enum ControlGroupTry {
    /// Joined with this endpoint.
    Joined(EndpointId),
    /// Passing refusal (`NetworkBusy`, e.g. retiring endpoint): retry in duty.
    Busy,
    /// Non-passing refusal (e.g. `NetworkEndpoint` held by another program):
    /// counted once and never retried.
    Failed,
}

/// Outcome of opening, pinning, and posting a later subscription path.
struct AdmittedLaterPath {
    path: EndpointId,
    socket: path_socket::PathSocket,
    control: Option<(EndpointId, SocketAddr)>,
    control_busy: bool,
}

/// Failure when opening or posting a later subscription path.
enum LaterPathError {
    /// Passing refusal (`NetworkBusy` from a retiring endpoint or full command
    /// ring): kept, with what it has opened, and retried from the duty cycle.
    Busy,
    /// Non-passing refusal (e.g. an address held by another program, an endpoint
    /// already serving the stream, or a receiver that is gone): counted once and
    /// never retried. What it has opened is to be released.
    Failed(MissingPath),
}

/// The paths that a subscription holds, each with whether its channel gives the
/// address, for `Endpoints::path_apart` to compare each new path with. On the
/// stack: a retry runs in the duty cycle.
struct ApartStack {
    paths: [Option<(EndpointId, bool)>; MAX_PATHS],
}

impl ApartStack {
    fn new() -> Self {
        Self {
            paths: [None; MAX_PATHS],
        }
    }

    /// Adds a path. A channel has at most `MAX_PATHS`.
    fn push(&mut self, path: (EndpointId, bool)) {
        if let Some(free) = self.paths.iter_mut().find(|held| held.is_none()) {
            *free = Some(path);
        }
    }

    fn iter(&self) -> impl Iterator<Item = (EndpointId, bool)> + '_ {
        self.paths.iter().flatten().copied()
    }
}

/// Shared subscription parameters used when opening a later path at add
/// or on a duty-cycle retry.
#[derive(Clone)]
struct LaterPathSpec {
    endpoint: EndpointId,
    stream_id: i32,
    max_term_length: u32,
    reliable: bool,
    identity: Option<crate::membership::ReceiverIdentity>,
    conflated: Option<(Lane, karyos_sys::conflation::ConflationConfig)>,
    path_skew: Option<u64>,
    ttl: u8,
    /// The places in the endpoint table that the receive endpoints of the paths after
    /// this one still need.
    awaited: usize,
    /// The places that their NAK control groups still need.
    awaited_groups: usize,
    /// Where the receiver tells of the replies on each path, the first one included.
    cells: path_state::Cells,
}

/// A network subscription of this driver (W3): the receiver holds one
/// entry per endpoint and stream, so the handles of one key are counted
/// (#283 P2).
#[derive(Debug, Clone)]
struct NetSubscription {
    endpoint: EndpointId,
    stream_id: i32,
    max_term_length: u32,
    /// The channel's reliability, which every handle of this key shares.
    reliable: bool,
    /// The endpoint joined to the data group's NAK control group, if the
    /// table names one and its join succeeded (RC-15).
    control: Option<EndpointId>,
    /// The driver's unicast control endpoint of the key's family, held by
    /// a multicast key: its SOLICITs leave from there (plan 164). One that
    /// failed for good stays here until another replaces it
    /// ([`control_recovery`]).
    solicit: Option<EndpointId>,
    /// The control endpoint of each of its paths, the first path first, if its channel
    /// declares two or more (ADR-0158). It has no `solicit` then.
    sockets: [path_socket::PathSocket; MAX_PATHS],
    /// What the operator reads of these paths.
    states: path_state::PathStates,
    /// The group of the first path.
    first_multicast: Option<MulticastConfig>,
    /// Whether the first path's multicast config names a specific address:
    /// used in `path_apart` when a pending later path retries (karyos#1606).
    first_names_address: bool,
    /// Replaces each path's control group endpoint after it failed for good,
    /// first path first (karyos#1695).
    control_reopens: [ControlReopen; LATER_PATHS + 1],
    /// The receiver identity every handle of this key shares (MC-1).
    identity: Option<crate::membership::ReceiverIdentity>,
    /// The conflated lane and the view's table configuration every handle
    /// of this key shares (conflated-network-images.md (a)).
    conflated: Option<(Lane, karyos_sys::conflation::ConflationConfig)>,
    /// The `control` address of a `control-mode=dynamic` key, which every
    /// handle of it shares (design 3.2; karyos#644).
    register_at: Option<SocketAddr>,
    /// The channel's `path-skew` in ns, which every handle of the key
    /// shares (karyos#1056).
    path_skew: Option<u64>,
    /// The TTL of its NAKs to a control group, which every handle of the key
    /// shares if it has one (karyos#1709).
    ttl: u8,
    /// The key's registration state, which its receiver writes
    /// (karyos#941 item 3); with `register_at` only.
    registration: Option<std::sync::Arc<crate::sessions::register::RegistrationStatus>>,
    /// The endpoints of the channel's later redundant paths, each with its
    /// own receiver entry (redundant-paths.md; the first path is
    /// `endpoint`).
    later: [Option<EndpointId>; LATER_PATHS],
    /// What the last comparison of its paths found (karyos#1711).
    watch: PathWatch,
    /// Each later path's NAK control group endpoint, joined from the
    /// driver's table for that path's interface (RC-15; karyos#1064).
    later_controls: [Option<EndpointId>; LATER_PATHS],
    /// The routes the channel asked for its later paths: a second handle
    /// of the key must ask for the same ones. A paired unicast path joins
    /// no group (karyos#1043).
    later_routes: [Option<LaterRoute>; LATER_PATHS],
    /// The control group entries of the driver's table its paths joined,
    /// whether its own channel's `nak-control` added them or not, released
    /// with the key (karyos#1086).
    control_held: control_group::Held,
    /// The control group each admitted path's receiver entry runs with,
    /// first path first: `Some(None)` for an admitted path with none (no
    /// entry, a failed join, an unreliable key), `None` for a path not
    /// admitted. A second handle naming `nak-control` must ask for the same
    /// ones (karyos#1086 review). It stays while the endpoint is replaced
    /// (karyos#1695).
    control_admitted: ControlAdmitted,
    /// The authenticated or encrypted channel every handle of the key
    /// shares (karyos#648, ADR-0114); `None` for a trusted one.
    auth: Option<wire::Protected>,
    /// Its binding's installation id, which its removal names (H8 R3-5).
    auth_installation: u64,
    /// Handles of this key; the receiver's entry goes with the last.
    users: usize,
    /// Later paths refused with `NetworkBusy` at add, retried in duty.
    pending_later: [Option<PendingLaterPath>; LATER_PATHS],
    /// NAK control groups refused with `NetworkBusy`, retried in duty.
    pending_controls: [Option<PendingControl>; LATER_PATHS + 1],
    /// Its removal has begun: a later path has left the receiver, and
    /// `Network::duty` removes the rest as the ring has room. Nobody has a
    /// handle of it any more, and it takes no new one.
    removing: bool,
}

impl NetSubscription {
    /// Whether this subscription's receiver entry for `stream_id` is on
    /// `endpoint`, as its first path or a later one.
    fn serves(&self, endpoint: EndpointId, stream_id: i32) -> bool {
        self.stream_id == stream_id
            && (self.endpoint == endpoint || self.later.contains(&Some(endpoint)))
    }

    /// Whether a control group endpoint of it is being replaced.
    fn reopens(&self) -> bool {
        self.control_reopens
            .iter()
            .any(|control| control.reopen.retry.is_some())
    }

    /// Whether a later path or a control group of it, refused at the add with
    /// `NetworkBusy`, waits for its next try (karyos#1606).
    fn waits(&self) -> bool {
        self.pending_later.iter().any(Option::is_some)
            || self.pending_controls.iter().any(Option::is_some)
    }

    /// The receiver entries it holds: its first path's, each later one's,
    /// and each pending later path waiting to retry after `NetworkBusy`.
    fn entries(&self) -> Option<usize> {
        self.later
            .iter()
            .zip(self.pending_later.iter())
            .filter(|(held, pending)| held.is_some() || pending.is_some())
            .count()
            .checked_add(1)
    }
}

/// What the conflated views of network images did
/// (conflated-network-images.md). Increments are checked: one that would
/// overflow keeps its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkViewCounters {
    /// Views built over an exposed image lane.
    pub built: u64,
    /// Installed images with a conflated lane that got no view because the
    /// image was not exposed: its alias is a local stream's key, the stream
    /// table was full or its aggregate could not be built
    /// (`quantstratum-docs: karyos/design/per-source-images.md`, D2-6).
    /// Images of one alias from several sources each get a view.
    pub unbuilt_unexposed: u64,
    /// Views that could not be built over an exposed lane (the lane, the
    /// configuration, the table or the feeder's subscription failed); the
    /// cause of the last is kept in `last_build_failure`.
    pub unbuilt_failed: u64,
    /// The cause of the last view that could not be built.
    pub last_build_failure: Option<ViewBuildFailure>,
    /// Seal requests acknowledged after the loss was recorded.
    pub acked: u64,
    /// Seal requests whose acknowledgement was withheld while the barrier
    /// was full.
    pub withheld: u64,
    /// Ranges met in the log and recorded there as losses: a gap sealed
    /// before the attach, or any other range the poll skipped (every
    /// skip reason counts as a loss, conservatively).
    pub caught_up: u64,
    /// Views closed because their terminal cell was published (a timeout,
    /// exhaustion, a loss below the frontier or a lost feeder).
    pub closed_terminal: u64,
    /// Views closed because their image retired.
    pub closed_retired: u64,
    /// Feeders that could not read on: their view closed, the image stayed.
    pub feeders_lost: u64,
    /// Views recreated after their terminal cell closed them (karyos#658).
    pub recreated: u64,
    /// Slots of a closed view that read unstable when its recreation was
    /// seeded, so came back absent instead of `Stale`; never expected,
    /// the closed table having one closed writer.
    pub recreate_unstable: u64,
    /// Refresh and snapshot cycles completed by views that opt in
    /// (ADR-0080, karyos#634).
    pub cycles_completed: u64,
    /// Snapshot cycles among the completed ones.
    pub snapshots_completed: u64,
    /// Cycles aborted: cut by a loss, replaced by a new begin, ended with
    /// another begin position, count or scope, or meeting a refresh value
    /// or marker the view could not take. They restore nothing.
    pub cycles_aborted: u64,
    /// Keys restored by completed cycles.
    pub keys_restored: u64,
    /// Cycle markers whose payload did not decode; each aborts the open
    /// cycle.
    pub markers_malformed: u64,
}

/// Why a conflated view of a network image could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewBuildFailure {
    /// The image has no stream for the conflated lane.
    NoLane,
    /// The subscription's view configuration is gone.
    NoConfiguration,
    /// The table could not be created.
    Table(karyos_sys::conflation::ConflationError),
    /// The feeder's subscription of the lane could not be made.
    Subscription,
}

impl NetworkViewCounters {
    /// Adds `delta` to the counter `field` picks.
    pub(crate) fn add(&mut self, field: fn(&mut Self) -> &mut u64, delta: u64) {
        let value = field(self);
        if let Some(next) = value.checked_add(delta) {
            *value = next;
        }
    }
}

/// The later paths a network subscription holds beside its first: the
/// channel URI allows four paths (karyos-protocol `channel.rs`).
pub(crate) const LATER_PATHS: usize = MAX_PATHS - 1;

/// A later path's local bind and the multicast group it joins there; none
/// for a paired unicast path, which receives at its own endpoint
/// (karyos#1043).
pub(crate) type LaterRoute = (SocketAddr, Option<MulticastConfig>);

/// The control group the table names for each path of a key, first path
/// first (karyos#1086 review).
pub(crate) type ControlAsked = [Option<SocketAddr>; LATER_PATHS + 1];

/// The control group each admitted path of a key runs with
/// (`NetSubscription::control_admitted`).
pub(crate) type ControlAdmitted = [Option<Option<SocketAddr>>; LATER_PATHS + 1];

/// A timed lane whose publisher breached its schedule ring's protocol, as
/// its sender reported it (`AgentEvent::ScheduleViolated`) for the live
/// publication, for the conductor to seal (`quantstratum-docs:
/// karyos/design/timed-tx.md`, section 11, TT-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScheduleViolation {
    /// The aggregate's registration.
    pub(crate) registration: u64,
    /// The incarnation the sender served.
    pub(crate) incarnation: u64,
    /// The lane.
    pub(crate) lane: u8,
    /// A missed deadline under cancel-on-deadline (`DeadlineMissed`,
    /// ADR-0109 point 8), sealed with `SealReason::DeadlineMissed`, not a
    /// breach of the publisher.
    pub(crate) deadline: bool,
}

/// Schedule violations for the conductor to apply, drained every serve:
/// at most one per lane of each tracked publication (allocated at start).
/// One past that, or a report that names no live publication, is dropped
/// and counted.
#[derive(Debug)]
struct ScheduleViolations {
    pending: Vec<ScheduleViolation>,
    dropped: u64,
    /// Late etf drop reports (ADR-0109 point 7) for the conductor's error
    /// log, bounded like `pending`; one past the bound is counted in the
    /// publication's counter only.
    etf_late: Vec<EtfLateReport>,
    /// Late reports counted in their publication but not logged yet:
    /// carried by the next record.
    etf_unlogged: u64,
}

/// A late etf drop report of a live publication, for the conductor's
/// error log (ADR-0109 point 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EtfLateReport {
    /// The aggregate's registration.
    pub(crate) registration: u64,
    /// The lane.
    pub(crate) lane: u8,
    /// The report's time, in `CLOCK_TAI` nanoseconds.
    pub(crate) txtime: u64,
    /// Late reports before it that were counted but not logged.
    pub(crate) unlogged: u64,
}

/// An endpoint that failed for good, for the conductor's error log
/// (karyos#1567).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailedEndpoint {
    /// The endpoint.
    pub(crate) endpoint: EndpointId,
    /// Why it failed.
    pub(crate) error: crate::agents::endpoints::EndpointError,
    /// The address the OS bound it to, and how many holds publications and
    /// subscriptions had on it; `None` when it failed while retiring with
    /// none left, or at the close.
    pub(crate) held: Option<(SocketAddr, usize)>,
    /// The group it had joined, with the address it was asked for, which on
    /// Linux is not the one the OS bound it to.
    joined: Option<(SocketAddr, MulticastConfig)>,
    /// What it was held under.
    key: Option<(SocketAddr, EndpointPurpose)>,
    /// Every hold was one as a control endpoint, which the driver replaces by
    /// itself (karyos#1569, karyos#1695).
    pub(crate) replaced: bool,
}

/// A half of an endpoint that stopped on a failure, for the conductor's error
/// log (karyos#1572).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FailedHalf {
    /// The endpoint.
    pub(crate) endpoint: EndpointId,
    /// The agent that held the half.
    pub(crate) agent: AgentKind,
    /// The address the endpoint was bound to.
    pub(crate) local: SocketAddr,
    /// Why it stopped.
    pub(crate) failure: karyos_io::backend::BackendFailure,
    /// Whether the endpoint table resets the endpoint: no longer once an
    /// agent has failed, or at the close (karyos#1585).
    pub(crate) resets: bool,
}

impl FailedHalf {
    /// The failed half that `event` reports, if it does.
    fn of(event: &crate::agents::endpoints::EndpointEvent, resets: bool) -> Option<Self> {
        let crate::agents::endpoints::EndpointEvent::HalfFailed {
            endpoint,
            agent,
            local,
            failure,
        } = *event
        else {
            return None;
        };
        Some(Self {
            endpoint,
            agent,
            local,
            failure,
            resets,
        })
    }
}

/// A half of an endpoint that was failing already and did not come back within
/// the bound of the backend, for the conductor's error log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverdueHalf {
    /// The endpoint.
    pub(crate) endpoint: EndpointId,
    /// The agent that has the half.
    pub(crate) agent: AgentKind,
    /// The bound.
    pub(crate) bound: std::time::Duration,
}

/// A publisher's endpoint that moved to a new port at a reset, for the
/// conductor's error log (karyos#1636).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MovedEndpoint {
    /// The endpoint.
    pub(crate) endpoint: EndpointId,
    /// The address it was bound to.
    pub(crate) from: SocketAddr,
    /// The address it is bound to now.
    pub(crate) to: SocketAddr,
}

/// A channel with several paths, as the conductor's error log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathChannel {
    /// A publication.
    Publication {
        /// Its aggregate's registration.
        registration: u64,
        /// Its session and stream.
        alias: Alias,
    },
    /// The subscriptions to one stream on one first path.
    Subscription {
        /// The endpoint of the first path.
        endpoint: EndpointId,
        /// The stream.
        stream_id: i32,
    },
}

/// A new finding on the paths of a channel, for the conductor's error log
/// (karyos#1711).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathReport {
    /// The channel.
    pub(crate) channel: PathChannel,
    /// What was found.
    pub(crate) finding: Finding,
    /// The address of the path, or of the first of the two.
    pub(crate) address: IpAddr,
    /// The address of the other path on the same interface.
    pub(crate) other: Option<IpAddr>,
    /// The interface; `None` if it is not known.
    pub(crate) interface: Option<u32>,
}

impl PathReport {
    /// The key of its record: the channel, then its kind (1 a publication, 2 a
    /// subscription) in the low byte, the number of the finding above it, and the
    /// interface in the upper half. So a record names the interface it is about.
    pub(crate) fn key(&self) -> [u64; 2] {
        let (channel, kind) = match self.channel {
            PathChannel::Publication { registration, .. } => (registration, 1),
            PathChannel::Subscription {
                endpoint,
                stream_id,
            } => (
                u64::from(endpoint.0) << 32 | u64::from(stream_id.cast_unsigned()),
                2,
            ),
        };
        // Below 10: it fits.
        let finding = u64::try_from(self.finding.number()).unwrap_or(0);
        let interface = u64::from(self.interface.unwrap_or(0));
        [channel, interface << 32 | finding << 8 | kind]
    }
}

impl std::fmt::Display for PathReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.channel {
            PathChannel::Publication { alias, .. } => write!(
                f,
                "publication of stream {}, session {}: ",
                alias.stream_id, alias.session_id
            )?,
            PathChannel::Subscription { stream_id, .. } => {
                write!(f, "subscription to stream {stream_id}: ")?;
            }
        }
        let address = self.address;
        match (self.other, self.interface) {
            (Some(other), Some(interface)) => write!(
                f,
                "paths {address} and {other} share interface {interface}: both work, but are not \
                 redundant"
            ),
            _ => write!(
                f,
                "the interface of path {address} is not known: it cannot be told apart from the \
                 others"
            ),
        }
    }
}

impl ScheduleViolations {
    fn push(&mut self, violation: ScheduleViolation) {
        if self.pending.len() < self.pending.capacity() {
            self.pending.push(violation);
        } else {
            self.drop_one();
        }
    }

    fn drop_one(&mut self) {
        if let Some(count) = self.dropped.checked_add(1) {
            self.dropped = count;
        }
    }
}

/// Guard senders released for the conductor to end: at most one
/// per tracked publication (allocated at start). One past that is dropped
/// and counted, which the allocation makes unreachable.
#[derive(Debug)]
struct ReleasedGuards {
    /// Each with whether its gate ever ran.
    ids: Vec<(crate::guard_ack::GuardSenderId, bool)>,
    dropped: u64,
}

impl ReleasedGuards {
    fn push(&mut self, id: crate::guard_ack::GuardSenderId, ran: bool) {
        if self.ids.len() < self.ids.capacity() {
            self.ids.push((id, ran));
        } else {
            if let Some(count) = self.dropped.checked_add(1) {
                self.dropped = count;
            }
        }
    }
}

/// Names a network subscription of one driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkSubscription {
    endpoint: EndpointId,
    stream_id: i32,
}

impl NetworkSubscription {
    /// The endpoint it receives on.
    pub(crate) fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    /// The stream it subscribes.
    pub(crate) fn stream_id(&self) -> i32 {
        self.stream_id
    }
}

/// Where an image comes from (`quantstratum-docs:
/// karyos/design/per-source-images.md`, D2-1): the endpoint it arrived
/// on, the datagram source its binding names, and the publication
/// incarnation. A later path's image keeps its founding source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImageSource {
    /// The endpoint it arrived on.
    pub(crate) endpoint: EndpointId,
    /// The datagram source its founding binding names.
    pub(crate) source: std::net::SocketAddr,
    /// The publication incarnation.
    pub(crate) identity: karyos_protocol::network::Identity,
    /// On authenticated multicast, the publisher its `group` key names
    /// (ADR-0129 decision 2); `None` elsewhere.
    pub(crate) sender: Option<u64>,
}

/// An installed image and the aggregate that exposes it, if any.
#[derive(Debug)]
struct NetImage<T: StreamTerms> {
    slot: SlotRef,
    /// The endpoint it arrived on, which its subscription names.
    endpoint: EndpointId,
    /// The datagram source its binding names (per-source-images.md, D2-1).
    source: SocketAddr,
    /// The publication it receives, as its trace journals name it.
    traced: karyos_protocol::trace_hook::PublicationIdentity,
    /// Its lane count.
    lanes: usize,
    exposed: Option<crate::embedded::AggregateHandle>,
    /// An unexposed image's lane conductors, driven here so its terms are
    /// still prepared and it keeps being fed (ACS 15937); dropped when it
    /// retires.
    conductors: Vec<Conductor<Arc<LogBuffer<T>>>>,
}

/// The conductor's network state.
pub(crate) struct Network<T: StreamTerms = HeapTerms, B: Backend = DefaultBackend> {
    // The halves and the agents stand before the endpoints, whose table has
    // the backend, so a network dropped without a close drops them first.
    /// Thread-local endpoint halves for [`Agents::Shared`] on the
    /// conductor's thread (ADR-0145 rule 4).
    shared_halves: crate::agents::NetworkHalves<B>,
    /// The halves that the agents of this thread gave back at a failure, for
    /// the close to reclaim their endpoints (ADR-0145 rule 4).
    returned_halves: Vec<(EndpointId, crate::agents::HalfBack<B>)>,
    agents: Agents<T, B>,
    links: AgentLinks<B, T>,
    endpoints: Endpoints<B>,
    images: ImageTable<T>,
    /// The first agent that failed (DN-9), latched.
    failed: Option<AgentKind>,
    /// It is not in the error log yet ([`Self::take_agent_failure`]).
    failure_unlogged: bool,
    /// The gates stopped and the guard sender of every publication was released. One
    /// that is added clears it: the rings of a shared runner still take an add after a
    /// failure.
    guards_released: bool,
    /// The backend said that nothing is left to serve, reported once.
    ended: bool,
    /// `max_destinations` (MD-6; karyos#889), from the agents' settings.
    max_destinations: usize,
    /// `receiver_bindings`, from the agents' settings: the most
    /// destinations the driver's dynamic publications take together
    /// (karyos#941 item 2).
    receiver_bindings: usize,
    publications: Vec<NetPublication>,
    send_endpoints: Vec<SendEndpoint>,
    /// The endpoints that failed for good in the last cycle, for the
    /// conductor's error log: at most the table's size, reserved at start.
    failed_endpoints: Vec<FailedEndpoint>,
    /// The halves that stopped on a failure in the last cycle, for the
    /// conductor's error log: at most two per endpoint, reserved at start.
    failed_halves: Vec<FailedHalf>,
    /// The halves past the bound of the backend in the last cycle, for the
    /// conductor's error log: at most one per endpoint, reserved at start.
    overdue_halves: Vec<OverdueHalf>,
    /// The endpoints that moved to a new port in the last cycle, for the
    /// conductor's error log: at most the table's size, reserved at start.
    moved_endpoints: Vec<MovedEndpoint>,
    /// A channel was added or went: the paths are compared after the next poll of
    /// the endpoint table, as when an endpoint became active or stopped being so.
    compare_paths: bool,
    /// A path is still to follow its receive endpoint to another interface
    /// ([`path_socket`]).
    follow_devices: bool,
    /// Where the looks at the interfaces of the declared paths are ([`interface_watch`]).
    interface_watch: interface_watch::InterfaceWatch,
    /// When the states of the declared paths were last looked at, and whether to look at
    /// once ([`path_state`]).
    path_states_seen: u64,
    path_states_due: bool,
    /// The last comparison found something, and its new findings are not taken yet
    /// ([`Self::take_path_reports`]).
    path_reports: bool,
    /// The channels whose paths are not all on interfaces of their own.
    channels_not_apart: u64,
    subscriptions: Vec<NetSubscription>,
    /// Subscriptions whose removal found the receiver's ring full: retried
    /// each cycle.
    pending_unsubscribe: Vec<NetworkSubscription>,
    /// The receiver's subscription table size (`AgentConfig::subscriptions`):
    /// the conductor, its only producer of `AddSubscription`, keeps no more
    /// distinct keys, so a full table is refused here, synchronously
    /// (ACS 16077).
    subscription_capacity: usize,
    /// `AddSubscription` answers the receiver refused anyway: a drift
    /// between the two tables, never expected.
    subscription_refusals: u64,
    /// Installed images, at most `max_images`.
    net_images: Vec<NetImage<T>>,
    /// The image table's events of the last cycle, for the conductor.
    image_events: Vec<ImageEvent>,
    /// The agents' network trace answers of the last cycle, and the
    /// publications that became active, for the conductor (P2.12 step 3).
    trace_events: Vec<trace::TraceEvent>,
    /// Endpoint resets completed (`EndpointEvent::Reopened`), for tests.
    #[cfg(test)]
    reopened: u64,
    /// Images installed but not exposed: their alias is a local stream's
    /// key, the stream table is full or their aggregate could not be built
    /// (`quantstratum-docs: karyos/design/per-source-images.md`, D2-1).
    images_unexposed: u64,
    /// Aliases the receiver still admits for a publication that is gone
    /// or was refused: `RemovePublishedAlias` is posted as the ring
    /// allows. Bounded by construction: an alias is queued only from a
    /// tracked publication, at most once, and a publication is admitted
    /// only while tracked publications and queued aliases together hold
    /// fewer than `capacity` distinct keys, the capacity reserved at start.
    stale_aliases: Vec<(EndpointId, Alias)>,
    /// Network publications and stale aliases held at once.
    capacity: usize,
    /// The tables of each endpoint it opens.
    endpoint_tables: EndpointTables,
    /// The capabilities each endpoint it opens must have active.
    require: CapabilitySet,
    /// What each send endpoint keeps for the sender's control routes
    /// (karyos#859): `control_routes` routes and queues of
    /// `CONTROL_QUEUE_DEPTH` slots each.
    control_reserve: TxDemand,
    /// `publication_linger` (ns), handed to the sender at each removal.
    publication_linger: u64,
    /// The receiver's `alias_quarantine` (ns): how long a reincarnating
    /// publication's alias waits after its old session's removal.
    alias_quarantine: u64,
    /// Whether the receiver's challenge table is within the authenticated
    /// profile's ceilings: a protected channel is refused otherwise
    /// ([`crate::error::AuthRefusal::ChallengeCeiling`]; H8 R5-04).
    auth_challenge_ceilings: bool,
    /// Publications between incarnations, at most one per tracked
    /// publication (allocated at start).
    reincarnations: Vec<Reincarnation>,
    /// The publications whose incarnation ended by the close of a guard of this
    /// driver since the last cycle: the conductor starts their reincarnation
    /// (`EmbeddedDriver::keep_closed_publications`).
    closed_sessions: Vec<u64>,
    /// Stale aliases that found the queue full: never, by construction;
    /// counted if it happens.
    stale_overflows: u64,
    /// The network's time base, the agents' role clock: `host_monotonic_ns`
    /// (module documentation, Duty).
    clock: fn() -> u64,
    /// Guard senders of publications the sender refused or returned, for
    /// the conductor to deregister (at most one per tracked publication,
    /// allocated at start).
    released_guards: ReleasedGuards,
    /// Schedule violations the senders reported, for the conductor.
    schedule_violations: ScheduleViolations,
    /// Guard senders the conductor failed to deregister (an unknown id):
    /// counted, never retried.
    guard_deregister_failures: u64,
    /// The NAK control groups of multicast data groups (RC-15).
    control_groups: ControlGroups,
    /// The users of each entry a channel's `nak-control` added
    /// (karyos#1086).
    control_group_uses: control_group::Uses,
    /// Control group joins that failed, at an add or when a failed endpoint is
    /// replaced (karyos#1695): those keys run without peer suppression input
    /// (RC-15), in the second case until a later try succeeds. An add counts
    /// every failure but one that was refused as busy, which counts once its
    /// retries end without a success (karyos#1606). A replacement does not count
    /// a try that was refused as busy.
    control_join_failures: u64,
    /// Unicast control endpoints that could not open (plan 164).
    solicit_endpoint_failures: u64,
    /// The unicast control endpoints that failed for good (ADR-0154).
    control_recovery: control_recovery::ControlRecovery,
    /// [`NetworkConfig::control_endpoint`].
    control_endpoint: bool,
    /// [`NetworkConfig::multicast_loopback`].
    multicast_loopback: bool,
    /// Tests: every control endpoint creation fails (ADR-0097
    /// validation).
    #[cfg(test)]
    fail_control_endpoint: bool,
    /// Tests: IPv4 loopback data endpoints on port 0 bind a port outside
    /// the ephemeral range instead ([`Self::pin_data_ports`]).
    #[cfg(test)]
    pin_data_ports: bool,
    /// Tests: the last endpoint that could not open, its address and why
    /// ([`Self::last_open_failure`]), so a test's failure names the bind.
    #[cfg(test)]
    last_open_failure: Option<(SocketAddr, crate::agents::endpoints::EndpointError)>,
    /// [`Backend::isolates_paths`], read once at the start.
    paths_isolated: bool,
    /// Whether a publication may name a managed guard
    /// (`Endpoints::supports_managed_guards`), read once at the start.
    managed_guards: bool,
    /// Channels with `paths` refused because they cannot be isolated.
    paths_refused: u64,
    /// Later paths of subscriptions that could not be held, those whose
    /// retries ended included (karyos#1606).
    path_failures: u64,
    /// What the conflated views of network images did
    /// (conflated-network-images.md).
    views: NetworkViewCounters,
    /// The agents' CnC cells, taken back at the close for the conductor to
    /// free (M2).
    cells: Vec<Counter>,
    /// The cells of the backend's own counters (R-CORE-5).
    backend_cells: BackendCells,
    /// Whether `barrier_ack_timeout` fits an unreliable image's skip
    /// deadlines ([`crate::agents::BarrierAckBound::FarWindow`]), checked
    /// at start for the conflated subscriptions of unreliable channels.
    unreliable_view_bound: Result<(), crate::agents::BarrierAckBound>,
    /// `barrier_ack_timeout` and the receiver's path settings, for the
    /// far-window check of a channel with its own `path-skew`
    /// (karyos#1056).
    view_bound_inputs: (u64, crate::paths::PathConfig),
    /// Conflated views built from now on are not attached (tests).
    #[cfg(test)]
    defer_view_attach: bool,
    /// The driver's one wire key store, once started (karyos#648): its
    /// reload and expiry tick run in [`Network::duty`], and each new view
    /// goes to both agents in the same duty.
    wire: Option<wire::WireKeys>,
}

impl<T: StreamTerms, B: Backend> std::fmt::Debug for Network<T, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Network")
            .field("endpoints", &self.endpoints)
            .field("publications", &self.publications.len())
            .field("images", &self.net_images.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<T: StreamTerms> Network<T> {
    pub(crate) fn shared_tx_commitment(
        &self,
        endpoint: EndpointId,
    ) -> Option<karyos_io::sockets::endpoint::TxCommitment> {
        crate::agents::SenderAgent::<DefaultBackend, T>::tx_commitment(
            &self.shared_halves.sender,
            endpoint,
        )
    }
}

impl<T: StreamTerms, B: Backend> Network<T, B> {
    /// The agents of `config`, started in its threading mode (control
    /// path, at driver start). The driver keeps at most `guard_senders` senders of
    /// its guards, live or ended.
    ///
    /// # Errors
    ///
    /// [`DriverError::InvalidConfig`] for an agent configuration the agents
    /// refuse ([`DriverError::BarrierAckTimeout`] for a `barrier_ack_timeout`
    /// below a bound), a `publication_linger` above [`MAX_PUBLICATION_LINGER`] or
    /// invalid timed streams ([`NetworkStreamDefaults::timed`]);
    /// [`DriverError::NetworkStart`] when a thread cannot start.
    pub(crate) fn start(
        (config, guard_senders): (&NetworkConfig, usize),
        cells: (AgentCells, AgentCells),
        backend: B,
        backend_cells: BackendCells,
    ) -> Result<Self, DriverError>
    where
        T: 'static,
    {
        if config.stream_defaults.publication_linger > MAX_PUBLICATION_LINGER
            || !config.stream_defaults.timed_valid()
        {
            return Err(DriverError::InvalidConfig);
        }
        control_group::validate(&config.nak_control_groups)?;
        // MD-6, 3.5: one publication's destinations fit an endpoint's
        // route table (the sum over an endpoint's publications is
        // karyos#915).
        if config.agents.max_destinations > usize::from(config.endpoint_tables.max_routes.get()) {
            return Err(DriverError::MaxDestinations {
                value: config.agents.max_destinations,
            });
        }
        let (mut agents, links) =
            network_agents_over::<B, T>(config.agents).map_err(|error| match error {
                AgentError::BarrierAckTimeout(bound) => DriverError::BarrierAckTimeout(bound),
                AgentError::MaxDestinations { value } => DriverError::MaxDestinations { value },
                _ => DriverError::InvalidConfig,
            })?;
        agents
            .reserve_ends(guard_senders)
            .map_err(|_| DriverError::InvalidConfig)?;
        // Each agent writes its own cells from its first cycle (M2).
        agents.attach_cells(cells.0, cells.1);
        let shared_halves = crate::agents::NetworkHalves::for_agents(&agents);
        let agents = match config.threading {
            ThreadingMode::Shared => Agents::Shared(Box::new(agents)),
            mode => Agents::Threads(
                AgentRunner::start(mode, agents, config.agents, YieldThenSleep::default)
                    .map_err(|_| DriverError::NetworkStart)?,
            ),
        };
        let endpoints = Endpoints::new(&config.agents, backend);
        Ok(Self {
            links,
            paths_isolated: endpoints.isolates_paths(),
            managed_guards: endpoints.supports_managed_guards(),
            endpoints,
            images: ImageTable::new(config.agents.sessions.max_images, config.images),
            agents,
            failed: None,
            failure_unlogged: false,
            guards_released: false,
            ended: false,
            max_destinations: config.agents.max_destinations,
            receiver_bindings: config.agents.receiver_bindings,
            publications: Vec::with_capacity(config.agents.publications),
            send_endpoints: Vec::with_capacity(config.agents.max_endpoints),
            failed_endpoints: Vec::with_capacity(config.agents.max_endpoints),
            failed_halves: Vec::with_capacity(config.agents.max_endpoints.saturating_mul(2)),
            overdue_halves: Vec::with_capacity(config.agents.max_endpoints),
            moved_endpoints: Vec::with_capacity(config.agents.max_endpoints),
            compare_paths: false,
            follow_devices: false,
            interface_watch: interface_watch::InterfaceWatch::default(),
            path_states_seen: 0,
            path_states_due: false,
            path_reports: false,
            channels_not_apart: 0,
            subscriptions: Vec::with_capacity(config.agents.subscriptions),
            subscription_capacity: config.agents.subscriptions,
            pending_unsubscribe: Vec::with_capacity(config.agents.subscriptions),
            subscription_refusals: 0,
            net_images: Vec::with_capacity(config.agents.sessions.max_images),
            image_events: Vec::with_capacity(config.agents.sessions.max_images),
            // An answer per lane of every publication and image at once.
            trace_events: Vec::with_capacity(
                config
                    .agents
                    .publications
                    .checked_add(config.agents.sessions.max_images)
                    .and_then(|count| count.checked_mul(usize::from(Lane::COUNT)))
                    .unwrap_or(config.agents.publications),
            ),
            images_unexposed: 0,
            #[cfg(test)]
            reopened: 0,
            stale_aliases: Vec::with_capacity(config.agents.publications),
            capacity: config.agents.publications,
            endpoint_tables: config.endpoint_tables,
            require: config.require,
            control_reserve: {
                let routes = u32::try_from(config.agents.control_routes).unwrap_or(u32::MAX);
                TxDemand {
                    routes,
                    queues: routes,
                    slots: routes
                        .saturating_mul(u32::from(crate::agents::control::CONTROL_QUEUE_DEPTH)),
                }
            },
            publication_linger: config.stream_defaults.publication_linger,
            alias_quarantine: config.agents.sessions.alias_quarantine,
            auth_challenge_ceilings: config.agents.sessions.within_auth_ceilings(),
            reincarnations: Vec::with_capacity(config.agents.publications),
            closed_sessions: Vec::with_capacity(config.agents.publications),
            stale_overflows: 0,
            clock: karyos_sys::host_clock::host_monotonic_ns,
            released_guards: ReleasedGuards {
                ids: Vec::with_capacity(config.agents.publications),
                dropped: 0,
            },
            schedule_violations: ScheduleViolations {
                pending: Vec::with_capacity(
                    config
                        .agents
                        .publications
                        .checked_mul(karyos_protocol::network::MAX_LANES)
                        .unwrap_or(config.agents.publications),
                ),
                dropped: 0,
                etf_late: Vec::with_capacity(
                    config
                        .agents
                        .publications
                        .checked_mul(karyos_protocol::network::MAX_LANES)
                        .unwrap_or(config.agents.publications),
                ),
                etf_unlogged: 0,
            },
            guard_deregister_failures: 0,
            control_groups: config.nak_control_groups,
            control_group_uses: [None; MAX_CONTROL_GROUPS],
            control_join_failures: 0,
            solicit_endpoint_failures: 0,
            control_recovery: control_recovery::ControlRecovery::new(
                config.agents.image_liveness_timeout,
                config.agents.subscriptions,
            ),
            control_endpoint: config.control_endpoint,
            multicast_loopback: config.multicast_loopback,
            #[cfg(test)]
            fail_control_endpoint: false,
            #[cfg(test)]
            pin_data_ports: false,
            #[cfg(test)]
            last_open_failure: None,
            paths_refused: 0,
            path_failures: 0,
            views: NetworkViewCounters::default(),
            cells: Vec::new(),
            backend_cells,
            view_bound_inputs: (
                config.agents.barrier_ack_timeout,
                crate::agents::roles::receiver_path_config(&config.agents),
            ),
            unreliable_view_bound: crate::agents::conflated_gate::check_far_window(
                config.agents.barrier_ack_timeout,
                &crate::agents::roles::image_skip_config(
                    &crate::agents::roles::receiver_path_config(&config.agents),
                    false,
                ),
            ),
            #[cfg(test)]
            defer_view_attach: false,
            wire: None,
            shared_halves,
            returned_halves: Vec::new(),
        })
    }

    /// Starts the driver's one wire key store over the key directory
    /// `keys` and the state directory `state` at the wall `clock` (the
    /// host's when `None`), and posts its first view to both agents.
    ///
    /// # Errors
    ///
    /// [`DriverError::KeyStoreStart`] when the store cannot start, and
    /// [`DriverError::InvalidConfig`] when one is started already.
    pub(crate) fn start_wire_keys(
        &mut self,
        keys: wire::Dir,
        state: wire::Dir,
        clock: Option<fn() -> i64>,
    ) -> Result<crate::wire_keys::store::Report, DriverError> {
        if self.wire.is_some() {
            return Err(DriverError::InvalidConfig);
        }
        let (keys, report) =
            wire::WireKeys::start(keys, state, clock).map_err(DriverError::KeyStoreStart)?;
        self.wire = Some(keys);
        Ok(report)
    }

    /// The authenticated state of both roles of a shared runner
    /// (tests): the sender's bound publications and installed sealers, the
    /// receiver's bound subscriptions, authenticated images and withdrawn
    /// image sealers.
    #[cfg(test)]
    pub(crate) fn auth_state(&self) -> Option<crate::agents::AuthState> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.auth_state()),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// The remote guards the Shared receiver follows (tests).
    #[cfg(test)]
    pub(crate) fn followed_guards(&self) -> Option<usize> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.followed_guards()),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// Fills the receiver's command ring with pings (tests); returns how
    /// many it took.
    #[cfg(test)]
    pub(crate) fn fill_receiver_ring(&self) -> usize {
        let mut posted = 0;
        while self
            .links
            .receiver
            .post(|reply| AgentCommand::Ping { reply, token: 0 })
            .is_ok()
        {
            posted += 1;
        }
        posted
    }

    /// A cycle of the Shared agents alone, as they have on their own threads
    /// between two steps of the conductor (tests; karyos#1787).
    #[cfg(test)]
    pub(crate) fn agents_cycle(&mut self) {
        let now = self.now();
        if let Agents::Shared(agents) = &mut self.agents {
            let _ = agents.do_work(&mut self.shared_halves, now).unwrap();
        }
    }

    /// The control endpoint that the Shared receiver has for each path of
    /// `stream_id` (tests; karyos#1787).
    #[cfg(test)]
    pub(crate) fn solicit_from(&self, stream_id: i32) -> Vec<(EndpointId, EndpointId)> {
        let Agents::Shared(agents) = &self.agents else {
            return Vec::new();
        };
        let held = agents.solicit_from().iter();
        held.filter(|(_, stream, _)| *stream == stream_id)
            .map(|(path, _, from)| (*path, *from))
            .collect()
    }

    /// The local authenticated publication aliases the Shared receiver
    /// holds bound (tests).
    #[cfg(test)]
    pub(crate) fn published_bound(&self) -> Option<usize> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.published_bound()),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// The Shared sender's registered SETUP sessions and those deferred
    /// while admission-pending (tests).
    #[cfg(test)]
    pub(crate) fn registered_sessions(&self) -> Option<(usize, usize)> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.registered_sessions()),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// The Shared receiver's first authenticated image: its binding, its
    /// incarnation and whether it was aborted (tests).
    #[cfg(test)]
    pub(crate) fn auth_image(
        &self,
    ) -> Option<(
        crate::sessions::receive::BindingKey,
        karyos_protocol::network::Identity,
        bool,
    )> {
        match &self.agents {
            Agents::Shared(agents) => agents.auth_image(),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// Hands the Shared receiver `bytes` as a datagram from `key`'s source
    /// on its endpoint, now, through the receiver's own intake (tests):
    /// what a socket delivers from that source.
    #[cfg(test)]
    pub(crate) fn inject_received(
        &mut self,
        key: crate::sessions::receive::BindingKey,
        bytes: &[u8],
    ) {
        let now = (self.clock)();
        if let Agents::Shared(agents) = &mut self.agents {
            agents.inject_received(key, bytes, now);
        }
    }

    /// Fills the sender's command ring with pings (tests); returns how
    /// many it took.
    #[cfg(test)]
    pub(crate) fn fill_sender_ring(&self) -> usize {
        let mut posted = 0;
        while self
            .links
            .sender
            .post(|reply| AgentCommand::Ping { reply, token: 0 })
            .is_ok()
        {
            posted += 1;
        }
        posted
    }

    /// Posts `count` pings to the receiver (tests).
    #[cfg(test)]
    pub(crate) fn ping_receiver(&self, count: usize) {
        for _ in 0..count {
            let _ = self
                .links
                .receiver
                .post(|reply| AgentCommand::Ping { reply, token: 0 });
        }
    }

    /// Posts `binding` to the receiver directly, as a cleanup a full ring
    /// held back would arrive late (tests).
    #[cfg(test)]
    pub(crate) fn post_binding(&self, binding: crate::agents::roles::Binding) -> bool {
        let binding = Box::new(crate::agents::roles::AuthBinding(binding));
        self.links
            .receiver
            .post(|reply| AgentCommand::Authenticate { reply, binding })
            .is_ok()
    }

    /// The installation id of the authenticated key of `stream_id`
    /// (tests).
    #[cfg(test)]
    pub(crate) fn auth_installation(&self, stream_id: i32) -> Option<(EndpointId, u64)> {
        self.subscriptions
            .iter()
            .find(|entry| entry.stream_id == stream_id && entry.auth.is_some())
            .map(|entry| (entry.endpoint, entry.auth_installation))
    }

    /// The driver's wire key store, once started.
    pub(crate) fn wire_keys(&self) -> Option<&wire::WireKeys> {
        self.wire.as_ref()
    }

    /// Posts `binding` to the receiver, or, when its ring is full, keeps it
    /// for the next duty, counted: an unbind or unfollow is never lost.
    fn post_receiver_binding(&mut self, binding: Box<crate::agents::roles::AuthBinding>) {
        match self.links.receiver.prepare() {
            Ok(prepared) => {
                // Past the reservation only a gone agent fails, which
                // fails the network.
                let _ = self
                    .links
                    .receiver
                    .commit(prepared, |reply| AgentCommand::Authenticate {
                        reply,
                        binding,
                    });
            }
            Err(_) => {
                if let Some(wire) = self.wire.as_mut() {
                    wire.defer(binding);
                }
            }
        }
    }

    /// Holds the guard authority's control endpoints open and posts the
    /// authority to the receiver, which answers only on them. An endpoint
    /// that cannot open releases those already held.
    pub(crate) fn post_guard_authority(
        &mut self,
        authority: crate::guard_authority::GuardAuthority,
        controls: &[SocketAddr],
        view: Arc<wire::KeyView>,
    ) -> Result<(), DriverError> {
        let mut endpoints = Vec::with_capacity(controls.len());
        for &control in controls {
            match self.hold_send_endpoint(control, None) {
                Ok(endpoint) => endpoints.push(endpoint),
                Err(error) => {
                    for endpoint in endpoints {
                        release(&mut self.send_endpoints, endpoint);
                    }
                    return Err(error);
                }
            }
        }
        let binding = Box::new(crate::agents::roles::AuthBinding(
            crate::agents::roles::Binding::Authority {
                authority: Box::new(authority),
                endpoints: endpoints.clone(),
                view,
            },
        ));
        let posted = self
            .links
            .receiver
            .post(|reply| AgentCommand::Authenticate { reply, binding });
        if posted.is_err() {
            for endpoint in endpoints {
                release(&mut self.send_endpoints, endpoint);
            }
            return Err(DriverError::NetworkBusy);
        }
        Ok(())
    }

    /// Refuses a protected channel on a driver whose challenge table is
    /// configured above the authenticated profile's ceilings (ADR-0086
    /// section 6; H8 R5-04), before anything exists.
    pub(crate) fn check_auth_challenge_ceilings(&self) -> Result<(), DriverError> {
        if self.auth_challenge_ceilings {
            Ok(())
        } else {
            Err(DriverError::AuthenticatedRefused {
                reason: crate::error::AuthRefusal::ChallengeCeiling,
            })
        }
    }

    /// The driver's wire key store, once started, for admission.
    pub(crate) fn wire_keys_mut(&mut self) -> Option<&mut wire::WireKeys> {
        self.wire.as_mut()
    }

    /// The key store's duty (karyos#648): a reload every
    /// [`crate::wire_keys::store::RELOAD_INTERVAL_S`] and the expiry tick;
    /// a changed view is posted to both agents here, one after the other,
    /// so both roles apply it in their next cycle. A view a ring refused
    /// is posted to both again at the next duty.
    fn wire_duty(&mut self) {
        // Bindings a full ring deferred go first, in order.
        let deferred = self
            .wire
            .as_mut()
            .map_or_else(Vec::new, wire::WireKeys::take_deferred);
        for binding in deferred {
            self.post_receiver_binding(binding);
        }
        let Some(wire) = self.wire.as_mut() else {
            return;
        };
        let Some(view) = wire.duty(&self.links.key_fence) else {
            return;
        };
        let receiver = self
            .links
            .receiver
            .post(|reply| AgentCommand::ApplyKeys {
                reply,
                keys: Arc::clone(&view),
            })
            .is_ok();
        let sender = self
            .links
            .sender
            .post(|reply| AgentCommand::ApplyKeys { reply, keys: view })
            .is_ok();
        wire.posted(receiver && sender);
    }

    /// The send endpoint bound to `bind`, opened on first use; one more
    /// publication holds it. With `group_ttl` it sends to multicast groups with
    /// that TTL, over the interface that has `bind`'s address (ADR-0150).
    ///
    /// # Errors
    ///
    /// [`DriverError::GroupTxUnsupported`] when the backend cannot do that,
    /// [`DriverError::NetworkEndpoint`] when it cannot open.
    pub(crate) fn hold_send_endpoint(
        &mut self,
        bind: SocketAddr,
        group_ttl: Option<u8>,
    ) -> Result<EndpointId, DriverError> {
        let groups = group_ttl.map_or(Groups::None, |ttl| {
            let mut group_tx = GroupTx::new();
            group_tx.ttl = ttl;
            group_tx.loopback = self.multicast_loopback;
            Groups::Sends(group_tx)
        });
        self.hold_for(bind, groups, EndpointPurpose::Data, true)
    }

    /// Lets the publisher's `endpoint` move to a new ephemeral port when a
    /// reset cannot bind its port again
    /// ([`crate::agents::endpoints::Endpoints::allow_move`]).
    pub(crate) fn allow_endpoint_move(&mut self, endpoint: EndpointId) {
        self.endpoints.allow_move(endpoint);
    }

    /// What `endpoint` proves of the work exposed on it
    /// ([`crate::agents::endpoints::Endpoints::ended_before`]).
    pub(crate) fn ended_before(
        &self,
        endpoint: EndpointId,
    ) -> Option<crate::agents::ended::EndedBefore> {
        self.endpoints.ended_before(endpoint)
    }

    /// Whether the opened `paths` of one channel to a group are on interfaces of
    /// their own ([`crate::agents::endpoints::Endpoints::paths_apart`]).
    pub(crate) fn paths_apart(&self, paths: impl IntoIterator<Item = (EndpointId, bool)>) -> bool {
        self.endpoints.paths_apart(paths)
    }

    /// Keeps `endpoint` at its address for good
    /// ([`crate::agents::endpoints::Endpoints::pin`]).
    pub(crate) fn pin_endpoint(&mut self, endpoint: EndpointId) {
        self.endpoints.pin(endpoint);
    }

    /// [`Self::hold_send_endpoint`] for a path of a paired unicast paths
    /// channel (karyos#1043): an address no interface of this host has
    /// (`EADDRNOTAVAIL` at the bind) is [`DriverError::UnknownInterface`],
    /// refused at channel admission.
    pub(crate) fn hold_path_endpoint(
        &mut self,
        bind: SocketAddr,
    ) -> Result<EndpointId, DriverError> {
        self.hold_for_open(bind, Groups::None, EndpointPurpose::Data, true)
            .map_err(|(error, errno)| match errno {
                Some(errno)
                    if std::io::Error::from_raw_os_error(errno).kind()
                        == std::io::ErrorKind::AddrNotAvailable =>
                {
                    DriverError::UnknownInterface {
                        interface: bind.ip(),
                    }
                }
                _ => error,
            })
    }

    /// A new send endpoint bound to `bind` for a publication on the `etf`
    /// route with the etf queue `etf` (ADR-0109 points 2 and 5): never
    /// shared, opened with [`SocketsConfig::etf_route`].
    ///
    /// # Errors
    ///
    /// [`DriverError::TimedNetworkUnsupported`] with `EtfPriorityShared`
    /// when another etf publication of this driver declares its priority on
    /// the same interface (by index, whatever address it binds there);
    /// [`DriverError::NetworkBusy`] while the endpoint of that one fails for
    /// good or is about to retire;
    /// [`DriverError::NetworkEndpoint`] when it cannot open.
    pub(crate) fn hold_etf_endpoint(
        &mut self,
        bind: SocketAddr,
        etf: karyos_io::backend::EtfQueue,
    ) -> Result<EndpointId, DriverError> {
        let purpose = EndpointPurpose::Etf {
            interface: etf.interface,
            priority: etf.priority,
        };
        if let Some(entry) = self
            .send_endpoints
            .iter()
            .find(|entry| entry.purpose == purpose)
        {
            // Its row goes with it, and nobody advances its leaf any more.
            if entry.users == 0 || self.endpoints.is_failing(entry.endpoint) {
                return Err(DriverError::NetworkBusy);
            }
            return Err(DriverError::TimedNetworkUnsupported {
                reason: crate::error::TimedNetworkUnsupported::EtfPriorityShared,
            });
        }
        self.hold_for(bind, Groups::None, purpose, false)
    }

    /// The data endpoint bound to `bind`, joined to `multicast` if any,
    /// opened on first use; one more user holds it.
    fn hold_endpoint(
        &mut self,
        bind: SocketAddr,
        multicast: Option<MulticastConfig>,
    ) -> Result<EndpointId, DriverError> {
        self.hold_for(bind, multicast.into(), EndpointPurpose::Data, true)
    }

    /// The endpoint bound to `bind` and joined to the control group `multicast`,
    /// opened on first use; one more user holds it.
    fn hold_control_endpoint(
        &mut self,
        bind: SocketAddr,
        multicast: MulticastConfig,
    ) -> Result<EndpointId, DriverError> {
        let groups = Groups::Joins(multicast);
        self.hold_for(bind, groups, EndpointPurpose::ControlGroup, true)
    }

    /// [`Self::hold_endpoint`] for `purpose`: an entry of another purpose
    /// at the same address is never shared, and with `share` false no
    /// entry is (a new endpoint each time).
    fn hold_for(
        &mut self,
        bind: SocketAddr,
        groups: Groups,
        purpose: EndpointPurpose,
        share: bool,
    ) -> Result<EndpointId, DriverError> {
        self.hold_for_open(bind, groups, purpose, share)
            .map_err(|(error, _)| error)
    }

    /// [`Self::hold_for`], with the OS error number of a socket that could
    /// not open, if that is why it failed.
    fn hold_for_open(
        &mut self,
        bind: SocketAddr,
        groups: Groups,
        purpose: EndpointPurpose,
        share: bool,
    ) -> Result<EndpointId, (DriverError, Option<i32>)> {
        if let Some(entry) = self.send_endpoints.iter_mut().find(|entry| {
            share && (entry.bind, entry.groups, entry.purpose) == (bind, groups, purpose)
        }) {
            // One that fails for good serves nobody more, and its row goes
            // with it: the next add opens a new endpoint.
            if self.endpoints.is_failing(entry.endpoint) {
                return Err((DriverError::NetworkBusy, None));
            }
            entry.users = entry
                .users
                .checked_add(1)
                .ok_or((DriverError::NetworkEndpoint, None))?;
            return Ok(entry.endpoint);
        }
        self.open_at(bind, bind, groups, purpose)
    }

    /// Opens an endpoint at `at`, which one user holds under the key `bind`: they
    /// differ only for a control endpoint that is opened again at its address.
    fn open_at(
        &mut self,
        bind: SocketAddr,
        at: SocketAddr,
        groups: Groups,
        purpose: EndpointPurpose,
    ) -> Result<EndpointId, (DriverError, Option<i32>)> {
        // Two sockets cannot have one port, and one cannot send to groups in two
        // ways: said as such, not as an address in use.
        let other = self.send_endpoints.iter().any(|entry| {
            entry.bind == bind
                && entry.groups != groups
                && [entry.groups, groups]
                    .iter()
                    .any(|groups| matches!(groups, Groups::Sends(_)))
        });
        if bind.port() != 0 && other {
            return Err((DriverError::GroupTxConflict { local: bind }, None));
        }
        let multicast = groups.joined();
        // An endpoint retiring or failing at this fixed address still holds
        // it, and one being reset there needs it again: the add is refused as
        // retryable (karyos#994, karyos#1573). A group on another interface
        // is no conflict if the backend isolates paths.
        if self.endpoints.reserved(at, multicast) {
            return Err((DriverError::NetworkBusy, None));
        }
        // The entry stays keyed by `bind`, so it is shared as before.
        #[cfg(test)]
        let local = self.pinned_bind(at, multicast, purpose);
        #[cfg(not(test))]
        let local = at;
        let mut request = EndpointRequest::new(local);
        request.multicast = multicast;
        request.group_tx = match groups {
            Groups::Sends(group_tx) => Some(group_tx),
            Groups::None | Groups::Joins(_) => None,
        };
        request.etf_route = matches!(purpose, EndpointPurpose::Etf { .. });
        request.device = match purpose {
            EndpointPurpose::PathSocket { device } => device,
            _ => None,
        };
        request.tx_slots = self.endpoint_tables.tx_slots;
        request.max_queues = self.endpoint_tables.max_queues;
        request.max_routes = self.endpoint_tables.max_routes;
        request.require = self.require;
        let capacity = TxDemand {
            routes: u32::from(request.max_routes.get()),
            queues: u32::from(request.max_queues.get()),
            slots: u32::from(request.tx_slots.get()),
        };
        let opened = if purpose == EndpointPurpose::ControlGroup {
            self.endpoints.open_control_group(&self.links, request)
        } else {
            self.endpoints.open(&self.links, request)
        };
        #[cfg(test)]
        if let Err(error) = &opened {
            self.last_open_failure = Some((local, error.clone()));
        }
        let endpoint = opened.map_err(|error| {
            if let crate::agents::endpoints::EndpointError::Open(
                karyos_io::backend::OpenError::InvalidConfig { field, .. },
            ) = error
                && field.starts_with("group_tx")
            {
                return (DriverError::GroupTxUnsupported { field }, None);
            }
            // What a backend answers for an endpoint on a device that has no address.
            if let crate::agents::endpoints::EndpointError::Open(
                karyos_io::backend::OpenError::InvalidConfig {
                    field: "device",
                    value,
                },
            ) = error
            {
                let interface = u32::try_from(value).unwrap_or(u32::MAX);
                return (DriverError::NoInterfaceAddress { interface }, None);
            }
            let (errno, in_use) = match error {
                crate::agents::endpoints::EndpointError::Agent(
                    crate::agents::AgentError::Busy(_),
                ) => {
                    return (DriverError::NetworkBusy, None);
                }
                crate::agents::endpoints::EndpointError::Open(open) => (
                    match open {
                        karyos_io::backend::OpenError::Os { errno, .. } => Some(errno),
                        _ => None,
                    },
                    open.address_in_use(),
                ),
                _ => (None, false),
            };
            // An endpoint retired here a moment ago: a copy of its socket
            // can still hold the address, so the add is refused as
            // retryable, as while it retires (karyos#1573).
            if in_use && self.endpoints.vacated(at, (self.clock)()) {
                return (DriverError::NetworkBusy, errno);
            }
            (DriverError::NetworkEndpoint, errno)
        })?;
        // `local_address` is available immediately after a successful open.
        let local = self.endpoints.local_address(endpoint).unwrap_or(at);
        self.send_endpoints.push(SendEndpoint {
            bind,
            local,
            groups,
            purpose,
            endpoint,
            users: 1,
            capacity,
        });
        Ok(endpoint)
    }

    /// Subscribes `stream_id` on the endpoint bound to `bind` (joined to
    /// `multicast`): the receiver challenges its announcements and
    /// installs its images (control path). A second subscription of the
    /// same endpoint and stream shares the receiver's entry. The receiver's
    /// table is mirrored here: a new key beyond `AgentConfig::subscriptions`
    /// is refused before anything is posted.
    ///
    /// `reliable` is the channel's `reliable` parameter: the receiver
    /// repairs its images' losses with NAKs, otherwise its skip policy
    /// seals them. A second subscription of the same endpoint and stream
    /// shares the first's receiver entry, so it must ask for the same
    /// reliability ([`DriverError::ReliabilityMismatch`] otherwise), and
    /// the same receiver `identity`, configured or not
    /// ([`DriverError::ReceiverIdentityMismatch`] otherwise), and the same
    /// `conflated` lane ([`DriverError::ConflationMismatch`] otherwise).
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkSubscriptionsFull`],
    /// [`DriverError::NetworkEndpoint`], [`DriverError::NetworkBusy`],
    /// [`DriverError::ReliabilityMismatch`],
    /// [`DriverError::ReceiverIdentityMismatch`],
    /// [`DriverError::ConflationMismatch`],
    /// [`DriverError::MulticastTtlMismatch`],
    /// [`DriverError::ControlGroupConflict`] for a second handle whose
    /// channel names `nak-control` groups (`names_control`) other than
    /// those the key's paths joined.
    #[expect(
        clippy::too_many_arguments,
        reason = "the key's options, and its authenticated binding (karyos#648)"
    )]
    pub(crate) fn add_subscription(
        &mut self,
        stream_id: i32,
        (bind, multicast): (SocketAddr, Option<MulticastConfig>),
        later: &[LaterRoute],
        max_term_length: u32,
        (reliable, own_port, names_control): (bool, bool, bool),
        (identity, conflated, register_at, path_skew, ttl): KeyOptions,
        auth: Option<wire::SubscriptionGrant>,
    ) -> Result<NetworkSubscription, DriverError> {
        let group = multicast.is_some();
        let channel_auth = auth.as_ref().map(wire::SubscriptionGrant::channel);
        // A URI subscription on port 0 (`own_port`) asks for an ephemeral
        // port of its own (karyos#656): never another's endpoint, which an
        // address with port 0 would otherwise match. The embedded calls
        // keep sharing a bind address's endpoint, port 0 included.
        let ephemeral = own_port && bind.port() == 0 && multicast.is_none();
        let endpoint = self.hold_for(bind, multicast.into(), EndpointPurpose::Data, !ephemeral)?;
        // Publishers send to its address: a reset never moves it.
        self.endpoints.pin(endpoint);
        let handle = NetworkSubscription {
            endpoint,
            stream_id,
        };
        let asked_controls = self.control_asked(bind, multicast, later);
        if let Some(entry) = self
            .subscriptions
            .iter_mut()
            .find(|entry| (entry.endpoint, entry.stream_id) == (endpoint, stream_id))
        {
            // It has lost paths already, and goes once the ring has room.
            if entry.removing {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::NetworkBusy);
            }
            // One receiver entry per key: a reliable subscriber must not
            // share an unreliable one's delivery, nor the reverse.
            if entry.reliable != reliable {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::ReliabilityMismatch);
            }
            // A second handle shares the key's paths, so it must ask for the
            // same ones; other paths would be dropped unseen.
            let mut asked = [None; LATER_PATHS];
            for (slot, route) in asked.iter_mut().zip(later) {
                *slot = Some(*route);
            }
            if later.len() > LATER_PATHS || asked != entry.later_routes {
                release(&mut self.send_endpoints, endpoint);
                if let Some(count) = self.paths_refused.checked_add(1) {
                    self.paths_refused = count;
                }
                return Err(DriverError::UnsupportedChannel);
            }
            // Its images name one receiver identity: a subscriber must not
            // be counted under another's, nor under a derived one.
            if entry.identity != identity {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::ReceiverIdentityMismatch);
            }
            // Its images gate one lane's seals for one view.
            if entry.conflated != conflated {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::ConflationMismatch);
            }
            // Its images take one authenticated binding, or none: a second
            // handle under other keys is ambiguous (karyos#648).
            if entry.auth != channel_auth {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::AuthenticatedRefused {
                    reason: crate::error::AuthRefusal::Ambiguous,
                });
            }
            // It registers at one `control` address, or at none.
            if entry.register_at != register_at {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::UnsupportedChannel);
            }
            // Its images wait one skew window: a second handle must ask
            // for the same one (karyos#1056).
            if entry.path_skew != path_skew {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::UnsupportedChannel);
            }
            // Its NAKs to a control group leave from one endpoint, which has one
            // TTL (karyos#1709). Without one the TTL has no effect. One that is
            // being replaced counts (karyos#1695), and so does one that waits for
            // its first try to succeed, alone or with its path (karyos#1606).
            let controls = entry.control_admitted.iter().flatten().any(Option::is_some)
                || entry.pending_controls.iter().any(Option::is_some)
                || entry
                    .pending_later
                    .iter()
                    .flatten()
                    .any(|pending| pending.group().is_some());
            if controls && entry.ttl != ttl {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::MulticastTtlMismatch);
            }
            // Its admitted paths' receiver entries run with the control
            // groups they joined, and do not follow a later change: a second
            // handle whose own `nak-control` (`names_control`) asks for
            // others, or for one where a path joined none (a failed join, an
            // unreliable key), is refused (karyos#1086 review). A handle
            // without the key shares what the key joined. A path that waits
            // will join the group it was added with (karyos#1606).
            let waiting = entry
                .pending_later
                .map(|pending| pending.map(|pending| pending.group()));
            let admitted = entry
                .control_admitted
                .into_iter()
                .zip(std::iter::once(None).chain(waiting))
                .map(|(admitted, waiting)| admitted.or(waiting))
                .zip(asked_controls)
                .all(|(admitted, asked)| admitted.is_none_or(|admitted| admitted == asked));
            if names_control && !admitted {
                release(&mut self.send_endpoints, endpoint);
                if entry.pending_controls.iter().any(Option::is_some) {
                    return Err(DriverError::NetworkBusy);
                }
                return Err(DriverError::ControlGroupConflict {
                    data_group: SocketAddr::new(
                        multicast.map_or(bind.ip(), |config| config.group),
                        bind.port(),
                    ),
                });
            }
            let Some(users) = entry.users.checked_add(1) else {
                release(&mut self.send_endpoints, endpoint);
                return Err(DriverError::NetworkBusy);
            };
            entry.users = users;
            return Ok(handle);
        }
        // A first path on an endpoint that is already another
        // subscription's later path of the stream would share its receiver
        // entry: refused (#307 review P2-2).
        if self
            .subscriptions
            .iter()
            .any(|entry| entry.serves(endpoint, stream_id))
        {
            release(&mut self.send_endpoints, endpoint);
            // One that is being removed leaves it by itself.
            let leaves =
                |entry: &NetSubscription| entry.removing && entry.serves(endpoint, stream_id);
            if self.subscriptions.iter().any(leaves) {
                return Err(DriverError::NetworkBusy);
            }
            return Err(DriverError::UnsupportedChannel);
        }
        // A new key: the receiver's table must have room for it and each of
        // its later paths, one entry each (#307 review P2-1).
        let total = self
            .subscriptions
            .iter()
            .try_fold(0usize, |held, entry| held.checked_add(entry.entries()?))
            .and_then(|held| held.checked_add(later.len()))
            .and_then(|held| held.checked_add(1));
        if total.is_none_or(|total| total > self.subscription_capacity) {
            release(&mut self.send_endpoints, endpoint);
            return Err(DriverError::NetworkSubscriptionsFull);
        }
        // A declared path of no address needs its interface, which its control
        // endpoint is bound to (ADR-0158 decision 5).
        let declared = !later.is_empty();
        if let Some(config) = multicast.filter(|_| declared)
            && self.path_has_no_place(endpoint, config)
        {
            release(&mut self.send_endpoints, endpoint);
            return Err(DriverError::UnknownInterface {
                interface: bind.ip(),
            });
        }
        if declared && multicast.is_some() {
            self.endpoints.return_with_interface(endpoint);
        }
        let mut states = if declared {
            path_state::PathStates::new(later.len().saturating_add(1))
        } else {
            path_state::PathStates::default()
        };
        // The places that the later paths need go before every control endpoint.
        let awaited = self.places_for(later);
        // The first subscriber of a multicast key joins its NAK control
        // group, if the table names one (RC-15). A failed join leaves the
        // key without peer suppression input, counted; a passing
        // `NetworkBusy` is retried from the duty cycle (karyos#1606).
        let now = (self.clock)();
        let mut pending_controls = [None; LATER_PATHS + 1];
        let mut control_held = [false; MAX_CONTROL_GROUPS];
        let mut control = None;
        if reliable
            && let Some(config) = multicast
            && let Some((slot, group)) = self.control_group_of(bind, config)
        {
            control_group::hold_slot(&mut self.control_group_uses, &mut control_held, slot);
            match self.try_hold_control_group(bind, config, group, (ttl, awaited)) {
                ControlGroupTry::Joined(endpoint) => control = Some((endpoint, group)),
                ControlGroupTry::Busy => {
                    if let Some(first) = pending_controls.first_mut() {
                        *first = Some(PendingControl {
                            path_index: 0,
                            bind,
                            config,
                            group,
                            opened: None,
                            attempts: 0,
                            next_try_ns: retry_deadline(now),
                        });
                    }
                }
                ControlGroupTry::Failed => {}
            }
        }
        // A multicast key sends its SOLICITs from the driver's unicast
        // control endpoint of its family (network-control-schemas.md §6.3,
        // plan 164): one per driver and family, held by every multicast key
        // and closed with the last. Its multicast CHALLENGEs leave from it
        // too (ADR-0096): only for a key bound to the unspecified address,
        // with no device, so the route lookup, interface and source
        // address are the arrival socket's and only the port differs
        // (decision 2); any other key keeps its arrival socket.
        // ADR-0097 decision 3: decided once, here; a key that holds none
        // sends every CHALLENGE and SOLICIT from its arrival socket.
        // Each path of a channel that declares them has one of its own instead.
        let eligible = self.control_endpoint && bind.ip().is_unspecified() && !declared;
        let solicit = multicast
            .filter(|_| eligible)
            .and_then(|_| self.hold_solicit_endpoint(bind));
        let first_socket = match multicast.filter(|_| declared) {
            Some(config) => {
                let awaited = awaited.saturating_add(self.group_places_for(later, reliable));
                match self.first_path_socket(endpoint, config, awaited) {
                    Ok(socket) => socket,
                    Err(error) => {
                        release(&mut self.send_endpoints, endpoint);
                        if let Some((control, _)) = control {
                            release(&mut self.send_endpoints, control);
                        }
                        self.release_control_groups(&control_held);
                        return Err(error);
                    }
                }
            }
            None => path_socket::PathSocket::default(),
        };
        let from = solicit.or(first_socket.endpoint);
        // A dynamic key's registration state, shared with its receiver.
        let registration = register_at
            .map(|_| std::sync::Arc::new(crate::sessions::register::RegistrationStatus::default()));
        // An authenticated key's binding goes first, in the same ring, so
        // the receiver never establishes an image of the key without it
        // (karyos#648).
        // In the same command as the add, one ring slot (H8 R3-5).
        let auth_installation = auth
            .as_ref()
            .map_or(0, wire::SubscriptionGrant::installation);
        let bound = match auth {
            None => Ok(None),
            Some(wire::SubscriptionGrant::Auth(channel, keys)) => {
                Self::subscription_binding(endpoint, stream_id, channel, keys).map(Some)
            }
            Some(wire::SubscriptionGrant::Enc(channel, keys)) => {
                wire::WireKeys::enc_subscription_binding(endpoint, stream_id, &channel, keys)
                    .map(|binding| Some(Box::new(crate::agents::roles::AuthBinding(binding))))
            }
        };
        let binding = match bound {
            Ok(binding) => binding,
            Err(error) => {
                release(&mut self.send_endpoints, endpoint);
                if let Some((control, _)) = control {
                    release(&mut self.send_endpoints, control);
                }
                if let Some(from) = from {
                    release(&mut self.send_endpoints, from);
                }
                self.release_control_groups(&control_held);
                return Err(error);
            }
        };
        let authenticated = binding.is_some();
        let posted = self.links.receiver.post(|reply| {
            let add = AgentCommand::AddSubscription {
                reply,
                endpoint,
                stream_id,
                max_term_length,
                reliable,
                multicast: group,
                control_group: control,
                identity,
                conflated: conflated.map(|(lane, _)| lane),
                solicit_from: from,
                declared_paths: states.cells.first().cloned().flatten(),
                register_at: register_at.zip(registration.clone()),
                path_skew,
            };
            match binding {
                Some(binding) => AgentCommand::AddAuthenticated {
                    binding,
                    add: Box::new(add),
                },
                None => add,
            }
        });
        if posted.is_err() {
            if authenticated && let Some(wire) = self.wire.as_mut() {
                wire.count_busy();
            }
            release(&mut self.send_endpoints, endpoint);
            if let Some((control, _)) = control {
                release(&mut self.send_endpoints, control);
            }
            if let Some(from) = from {
                release(&mut self.send_endpoints, from);
            }
            self.release_control_groups(&control_held);
            return Err(DriverError::NetworkBusy);
        }
        // Each later path is a receiver entry of its own endpoint; the
        // receiver binds it to the image as a later path of the same
        // publication (RP-1). A path or control group refused with
        // `NetworkBusy` is kept and retried from `Network::duty`; a
        // non-passing refusal is counted once and never retried.
        let mut held = [None; LATER_PATHS];
        // The paths to a group that are held, to compare each further one with.
        let mut apart = ApartStack::new();
        apart.push((endpoint, names_address(multicast)));
        let mut later_routes = [None; LATER_PATHS];
        let mut later_controls = [None; LATER_PATHS];
        let mut pending_later = [None; LATER_PATHS];
        let mut sockets = [path_socket::PathSocket::default(); MAX_PATHS];
        if let Some(first) = sockets.first_mut() {
            *first = first_socket;
        }
        let mut control_admitted: ControlAdmitted = [None; LATER_PATHS + 1];
        if let Some(first) = control_admitted.first_mut() {
            *first = Some(control.map(|(_, group)| group));
        }
        let mut spec = LaterPathSpec {
            endpoint,
            stream_id,
            max_term_length,
            reliable,
            identity,
            conflated,
            path_skew,
            ttl,
            awaited,
            awaited_groups: 0,
            cells: states.cells.clone(),
        };
        for (index, ((((slot, route), control_slot), admitted), (bind, config))) in held
            .iter_mut()
            .zip(later_routes.iter_mut())
            .zip(later_controls.iter_mut())
            .zip(control_admitted.iter_mut().skip(1))
            .zip(later)
            .enumerate()
        {
            *route = Some((*bind, *config));
            let named = config
                .filter(|_| reliable)
                .and_then(|config| self.control_group_of(*bind, config));
            let group = named.map(|(_, group)| group);
            let mut reached = OpenedPath::default();
            let route = (*bind, *config);
            let after = index.checked_add(1).and_then(|next| later.get(next..));
            let after = after.unwrap_or(&[]);
            // And those before it that wait: the table does not have them yet.
            let waiting = |pending: &&PendingLaterPath| pending.opened.data.is_none();
            let before = pending_later.iter().flatten().filter(waiting);
            let (mut places, mut groups) = (0_usize, 0_usize);
            for pending in before {
                places = places.saturating_add(1);
                let route = [(pending.bind, pending.config)];
                groups = groups.saturating_add(self.group_places_for(&route, reliable));
            }
            spec.awaited = self.places_for(after).saturating_add(places);
            spec.awaited_groups = self
                .group_places_for(after, reliable)
                .saturating_add(groups);
            let opened = self.open_and_post_later_path(
                (&spec, index),
                route,
                group,
                &mut reached,
                &mut apart,
            );
            // The add itself is no retry.
            reached.control_attempts = 0;
            // Held also while the path waits: nobody else takes the entry then.
            if let Some((at, _)) = named
                && !matches!(opened, Err(LaterPathError::Failed(_)))
            {
                control_group::hold_slot(&mut self.control_group_uses, &mut control_held, at);
            }
            match opened {
                Ok(opened) => {
                    *slot = Some(opened.path);
                    if let Some(socket) = index.checked_add(1).and_then(|at| sockets.get_mut(at)) {
                        *socket = opened.socket;
                    }
                    *control_slot = opened.control.map(|(control, _)| control);
                    *admitted = Some(opened.control.map(|(_, group)| group));
                    if opened.control_busy
                        && let (Some(config), Some(group)) = (*config, group)
                        && let Some(path_index) = index.checked_add(1)
                        && let Some(pending) = pending_controls.get_mut(path_index)
                    {
                        *pending = Some(PendingControl {
                            path_index,
                            bind: *bind,
                            config,
                            group,
                            opened: None,
                            attempts: 0,
                            next_try_ns: retry_deadline(now),
                        });
                    }
                }
                Err(LaterPathError::Busy) => {
                    if let Some(pending) = pending_later.get_mut(index) {
                        *pending = Some(PendingLaterPath {
                            slot: index,
                            bind: *bind,
                            config: *config,
                            control: named,
                            opened: reached,
                            attempts: 0,
                            next_try_ns: retry_deadline(now),
                        });
                    }
                }
                Err(LaterPathError::Failed(why)) => {
                    if let Some(missing) = states.missing.get_mut(index) {
                        *missing = Some(why);
                    }
                    self.release_opened(reached);
                    self.count_path_failure();
                }
            }
        }
        self.compare_paths = true;
        self.path_states_due = true;
        self.subscriptions.push(NetSubscription {
            endpoint,
            stream_id,
            max_term_length,
            reliable,
            control: control.map(|(control, _)| control),
            solicit,
            sockets,
            states,
            first_multicast: multicast,
            first_names_address: names_address(multicast),
            control_reopens: Default::default(),
            identity,
            conflated,
            register_at,
            path_skew,
            ttl,
            registration,
            later: held,
            watch: PathWatch::default(),
            later_controls,
            later_routes,
            control_held,
            control_admitted,
            auth: channel_auth,
            auth_installation,
            users: 1,
            pending_later,
            pending_controls,
            removing: false,
        });
        Ok(handle)
    }

    /// Posts the receiver binding of the authenticated subscription to
    /// `stream_id` on `endpoint`, its keys checked at admission.
    fn subscription_binding(
        endpoint: EndpointId,
        stream_id: i32,
        channel: karyos_protocol::channel::AuthenticatedChannel,
        keys: wire::SubscriptionKeys,
    ) -> Result<Box<crate::agents::roles::AuthBinding>, DriverError> {
        use crate::agents::roles::{AuthBinding, Binding, BoundAuthority};

        let alias = Alias {
            session_id: 0,
            stream_id,
        };
        let auth = crate::agents::roles::receive_auth::SubscriptionAuth::new(
            endpoint,
            alias,
            &keys.channel,
            &keys.pairwise,
            channel.receiver_id,
        )
        .map_err(|_| DriverError::AuthenticatedRefused {
            reason: crate::error::AuthRefusal::PairwiseKey,
        })?;
        // Each further multicast sender's keys (ADR-0129 decision 3).
        let others = keys
            .others
            .iter()
            .map(|(group, pairwise)| {
                crate::agents::roles::receive_auth::SubscriptionAuth::new(
                    endpoint,
                    alias,
                    group,
                    pairwise,
                    channel.receiver_id,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DriverError::AuthenticatedRefused {
                reason: crate::error::AuthRefusal::PairwiseKey,
            })?;
        let authority = channel.authority.map(|authority| BoundAuthority {
            key_id: authority.key_id,
            authority_id: authority.authority_id,
            guard_id: authority.guard_id,
            control: authority.control,
        });
        Ok(Box::new(AuthBinding(Binding::Subscription {
            auth,
            others,
            authority,
            view: keys.view,
            installation: keys.installation,
            aborted: keys.aborted.map(|aborted| {
                Box::new(aborted) as Box<dyn crate::remote_guard::AbortRecord + Send>
            }),
        })))
    }

    /// The registration state of `subscription`, a `control-mode=dynamic`
    /// one; `None` for any other (karyos#941 item 3).
    pub(crate) fn registration_state(
        &self,
        subscription: NetworkSubscription,
    ) -> Option<crate::sessions::register::RegistrationState> {
        self.subscriptions
            .iter()
            .find(|entry| {
                (entry.endpoint, entry.stream_id) == (subscription.endpoint, subscription.stream_id)
            })
            .and_then(|entry| entry.registration.as_deref())
            .map(crate::sessions::register::RegistrationStatus::get)
    }

    /// One later path of a subscription that could not be held.
    fn count_path_failure(&mut self) {
        if let Some(count) = self.path_failures.checked_add(1) {
            self.path_failures = count;
        }
    }

    /// `max_destinations` (MD-6; karyos#889).
    pub(crate) const fn max_destinations(&self) -> usize {
        self.max_destinations
    }

    /// Whether this driver can isolate the sockets of redundant paths
    /// ([`Backend::isolates_paths`]); a channel with `paths` is refused
    /// while it cannot.
    /// Enters `channel`'s `nak-control` groups, one per path, into the
    /// driver's one control group table (owner item 8, karyos#654), all
    /// or none, before the subscription joins its group; a channel
    /// without the key changes nothing. What it counts goes to the key
    /// (`keep_control_groups`), which also counts each entry its paths
    /// select; an entry a URI added leaves with the last key that counts
    /// it (karyos#1086).
    ///
    /// # Errors
    ///
    /// [`DriverError::ControlGroupConflict`],
    /// [`DriverError::ControlGroupsFull`], [`DriverError::InvalidConfig`],
    /// or [`DriverError::UnsupportedChannel`] for a key on a channel that
    /// is not multicast, a path named by interface name, or a count that
    /// is not one per path (a hand-built channel).
    pub(crate) fn map_nak_control(
        &mut self,
        channel: &karyos_protocol::channel::UdpConfig,
    ) -> Result<control_group::Held, DriverError> {
        use karyos_protocol::channel::{Destination, Interface};
        let Destination::Multicast { group, .. } = channel.destination else {
            return if channel.nak_control.is_empty() {
                Ok([false; MAX_CONTROL_GROUPS])
            } else {
                Err(DriverError::UnsupportedChannel)
            };
        };
        // Each path's interface as `try_hold_control_group` looks it up: an
        // address, `None` for the unspecified one or no interface.
        let interface = |one: Option<&Interface>| match one {
            None => Ok(None),
            Some(Interface::Address(address)) if address.is_unspecified() => Ok(None),
            Some(Interface::Address(address)) => Ok(Some(*address)),
            Some(_) => Err(DriverError::UnsupportedChannel),
        };
        let interfaces = if channel.paths.is_empty() {
            vec![interface(channel.interface.as_ref())?]
        } else {
            channel
                .paths
                .iter()
                .map(|path| interface(Some(path)))
                .collect::<Result<Vec<_>, _>>()?
        };
        if interfaces.len() != channel.nak_control.len() && !channel.nak_control.is_empty() {
            return Err(DriverError::UnsupportedChannel);
        }
        control_group::merge(
            &mut self.control_groups,
            &mut self.control_group_uses,
            interfaces
                .into_iter()
                .zip(channel.nak_control.iter())
                .map(|(interface, control)| ControlGroup {
                    data_group: group,
                    interface,
                    control_group: *control,
                }),
        )
    }

    /// Hands `held`, what [`Self::map_nak_control`] counted for the
    /// channel of `subscription`, to its key when the add opened the key:
    /// the entries its own `nak-control` named stay with it even where no
    /// path joined them, and one the key already counted for a path it
    /// joined is released once. A second handle of a key releases `held`
    /// at once (karyos#1086).
    pub(crate) fn keep_control_groups(
        &mut self,
        subscription: NetworkSubscription,
        held: control_group::Held,
    ) {
        let first = self.subscriptions.iter_mut().find(|entry| {
            (entry.endpoint, entry.stream_id) == (subscription.endpoint, subscription.stream_id)
                && entry.users == 1
        });
        let Some(entry) = first else {
            self.release_control_groups(&held);
            return;
        };
        let mut twice = [false; MAX_CONTROL_GROUPS];
        for ((mine, bridged), again) in entry.control_held.iter_mut().zip(held).zip(&mut twice) {
            if bridged {
                *again = *mine;
                *mine = true;
            }
        }
        self.release_control_groups(&twice);
        let of = (subscription.endpoint, subscription.stream_id);
        let mut entries = self.subscriptions.iter();
        if let Some(index) = entries.position(|entry| (entry.endpoint, entry.stream_id) == of) {
            self.release_lost_groups(index);
        }
    }

    /// Releases the entries of the control group table that the subscription at `index`
    /// holds only for paths that are not there and not tried again
    /// ([`path_table::PathStage::Refused`]): another channel can map them anew.
    fn release_lost_groups(&mut self, index: usize) {
        let Some(entry) = self.subscriptions.get(index) else {
            return;
        };
        let (mut lost, mut needed) = ([false; MAX_CONTROL_GROUPS], [false; MAX_CONTROL_GROUPS]);
        // They are all of one data group, so the first path has the port of the others.
        let Some((bind, _)) = entry.later_routes.iter().flatten().next() else {
            return;
        };
        let first = entry.first_multicast.map(|config| (*bind, config, false));
        let later = entry.later_routes.iter().zip(&entry.states.missing);
        let later = later.filter_map(|(route, missing)| {
            let (bind, config) = (*route)?;
            let missing = missing.map(|why| PathStage::of(PathControls::Missing(why)));
            Some((
                bind,
                config?,
                missing.is_some_and(|it| !it.row().registration),
            ))
        });
        for (bind, config, missing) in first.into_iter().chain(later) {
            let into = if missing { &mut lost } else { &mut needed };
            if let Some((slot, _)) = self.control_group_of(bind, config)
                && let Some(place) = into.get_mut(slot)
            {
                *place = true;
            }
        }
        let Some(entry) = self.subscriptions.get_mut(index) else {
            return;
        };
        for ((lost, needed), mine) in lost.iter_mut().zip(needed).zip(&mut entry.control_held) {
            *lost &= !needed && *mine;
            *mine &= !*lost;
        }
        self.release_control_groups(&lost);
    }

    /// Releases `held` (karyos#1086).
    pub(crate) fn release_control_groups(&mut self, held: &control_group::Held) {
        control_group::release(&mut self.control_groups, &mut self.control_group_uses, held);
    }

    /// The entries of the NAK control group table in use: configured, and
    /// added by channels' `nak-control` while a channel holds them.
    pub(crate) fn control_groups_in_use(&self) -> usize {
        self.control_groups.iter().flatten().count()
    }

    /// The driver's NAK control group table, as configured and as
    /// channels' `nak-control` keys extended it (tests).
    #[cfg(test)]
    pub(crate) fn control_groups(&self) -> &ControlGroups {
        &self.control_groups
    }

    pub(crate) fn paths_isolated(&self) -> bool {
        self.paths_isolated
    }

    /// The backend holding this network's endpoints.
    pub(crate) fn backend(&self) -> &B {
        self.endpoints.backend()
    }

    /// Whether a publication may name a managed guard.
    pub(crate) fn carries_managed_guards(&self) -> bool {
        self.managed_guards
    }

    /// Whether a conflated view of an unreliable channel may open: its
    /// `barrier_ack_timeout` fits the skip deadlines.
    ///
    /// # Errors
    ///
    /// [`crate::agents::BarrierAckBound::FarWindow`] when it does not.
    pub(crate) fn unreliable_view_bound(
        &self,
        path_skew: Option<u64>,
    ) -> Result<(), crate::agents::BarrierAckBound> {
        let Some(skew) = path_skew else {
            return self.unreliable_view_bound;
        };
        // A channel's own `path-skew`: the check at this subscription's
        // admission, with that skew (karyos#1056, the #658 note).
        let (timeout, paths) = self.view_bound_inputs;
        crate::agents::conflated_gate::check_far_window(
            timeout,
            &crate::agents::roles::image_skip_config(
                &crate::paths::PathConfig {
                    path_skew_window: skew,
                    ..paths
                },
                false,
            ),
        )
    }

    /// One channel with `paths` refused: the sockets cannot be isolated.
    pub(crate) fn count_paths_refused(&mut self) {
        if let Some(count) = self.paths_refused.checked_add(1) {
            self.paths_refused = count;
        }
    }

    /// Channels with `paths` refused, and later paths that could not be
    /// held.
    pub(crate) fn path_counters(&self) -> (u64, u64) {
        (self.paths_refused, self.path_failures)
    }

    /// Lets channels with `paths` through, as if the backend isolated their
    /// sockets (tests: on one interface every path sees every datagram).
    #[cfg(test)]
    pub(crate) fn assume_isolated_paths(&mut self) {
        self.paths_isolated = true;
    }

    /// Refuses channels with `paths`, as a backend that cannot isolate their
    /// sockets does (tests of the refusal on a backend that can, karyos#624).
    #[cfg(test)]
    pub(crate) fn assume_unisolated_paths(&mut self) {
        self.paths_isolated = false;
    }

    /// Sets the next try of the pending later paths and control groups of the
    /// subscription at `sub_idx`, for tests that need to control timing.
    #[cfg(test)]
    pub(crate) fn set_pending_next_try(&mut self, sub_idx: usize, next_try_ns: u64) {
        if let Some(entry) = self.subscriptions.get_mut(sub_idx) {
            for p in entry.pending_later.iter_mut().flatten() {
                p.next_try_ns = next_try_ns;
            }
            for p in entry.pending_controls.iter_mut().flatten() {
                p.next_try_ns = next_try_ns;
            }
        }
    }

    /// Holds, pins, checks uniqueness, joins its NAK control group `group` if
    /// any, and posts `AddSubscription` for a later path of a subscription
    /// (karyos#1606). Used by both `add_subscription` and duty-cycle retries.
    /// It goes on from what `opened` has, and leaves there what it reached: on an
    /// error the caller keeps that or releases it ([`Self::release_opened`]).
    /// `apart` has the paths that the subscription holds, and then this one too.
    fn open_and_post_later_path(
        &mut self,
        (spec, slot): (&LaterPathSpec, usize),
        (bind, config): LaterRoute,
        group: Option<SocketAddr>,
        opened: &mut OpenedPath,
        apart: &mut ApartStack,
    ) -> Result<AdmittedLaterPath, LaterPathError> {
        self.forget_failing(opened);
        let full = self.endpoints.free() == 0;
        let path = match opened.data {
            Some(path) => path,
            None => self
                .hold_endpoint(bind, config)
                .map_err(|error| match error {
                    DriverError::NetworkBusy => LaterPathError::Busy,
                    _ if full => LaterPathError::Failed(MissingPath::TableFull),
                    _ => LaterPathError::Failed(MissingPath::Refused),
                })?,
        };
        opened.data = Some(path);
        // A later path on an endpoint another subscription of the stream
        // already uses would merge their receiver entries, and removing
        // one would remove the other's: non-passing, never retried
        // (#307 review P2-2).
        if path == spec.endpoint
            || self
                .subscriptions
                .iter()
                .any(|entry| entry.serves(path, spec.stream_id))
        {
            // One that is being removed leaves each of its endpoints by itself.
            let leaves =
                |entry: &NetSubscription| entry.removing && entry.serves(path, spec.stream_id);
            if path != spec.endpoint && self.subscriptions.iter().any(leaves) {
                return Err(LaterPathError::Busy);
            }
            return Err(LaterPathError::Failed(MissingPath::NotApart));
        }
        // On the interface of a path that is held already, as when the
        // endpoint is shared and its address has moved since: one
        // physical path would count twice. Paired paths have their check
        // of the routes.
        let named = (path, names_address(config));
        if config.is_some() && !self.endpoints.path_apart(named, apart.iter()) {
            return Err(LaterPathError::Failed(MissingPath::NotApart));
        }
        if let Some(config) = config
            && self.path_has_no_place(path, config)
        {
            return Err(LaterPathError::Failed(MissingPath::UnknownInterface));
        }
        self.endpoints.pin(path);
        if config.is_some() {
            self.endpoints.return_with_interface(path);
        }
        // Its own NAK control group, if the table names one for its
        // interface (karyos#1064); a paired unicast path joins none
        // (karyos#1043).
        if let (Some(config), Some(group), PathControl::Open) = (config, group, opened.control) {
            opened.control =
                match self.try_hold_control_group(bind, config, group, (spec.ttl, spec.awaited)) {
                    ControlGroupTry::Joined(endpoint) => PathControl::Joined(endpoint),
                    ControlGroupTry::Busy => {
                        opened.control_attempts = opened.control_attempts.saturating_add(1);
                        if opened.control_attempts >= LATER_RETRY_MAX_ATTEMPTS {
                            self.count_control_join_failure();
                            PathControl::Refused
                        } else {
                            PathControl::Open
                        }
                    }
                    ControlGroupTry::Failed => PathControl::Refused,
                };
        }
        let control = match opened.control {
            PathControl::Joined(endpoint) => group.map(|group| (endpoint, group)),
            PathControl::Open | PathControl::Refused => None,
        };
        // Its control endpoint last (ADR-0158); a paired unicast path has none.
        let socket = match (opened.socket, config) {
            (Some(socket), _) => socket,
            (None, Some(config)) => self
                .hold_path_socket(
                    path,
                    config,
                    spec.awaited.saturating_add(spec.awaited_groups),
                )
                .map_err(|error| match error {
                    DriverError::NoInterfaceAddress { .. } => {
                        LaterPathError::Failed(MissingPath::NoAddress)
                    }
                    _ => LaterPathError::Busy,
                })?,
            (None, None) => path_socket::PathSocket::default(),
        };
        opened.socket = Some(socket);
        let cells = slot.checked_add(1).and_then(|at| spec.cells.get(at));
        let cells = cells.cloned().flatten().unwrap_or_default();
        self.links
            .receiver
            .post(|reply| AgentCommand::AddSubscription {
                reply,
                endpoint: path,
                stream_id: spec.stream_id,
                max_term_length: spec.max_term_length,
                reliable: spec.reliable,
                multicast: config.is_some(),
                control_group: control,
                identity: spec.identity,
                conflated: spec.conflated.map(|(lane, _)| lane),
                solicit_from: socket.endpoint,
                declared_paths: Some(cells),
                register_at: None,
                path_skew: spec.path_skew,
            })
            .map_err(|error| match error {
                AgentError::Busy(_) => LaterPathError::Busy,
                _ => LaterPathError::Failed(MissingPath::Refused),
            })?;
        apart.push(named);
        Ok(AdmittedLaterPath {
            path,
            socket,
            control,
            control_busy: matches!(opened.control, PathControl::Open),
        })
    }

    /// Gives up the endpoints of `opened` that are failing for good or gone: the
    /// next step opens new ones.
    fn forget_failing(&mut self, opened: &mut OpenedPath) {
        if let Some(path) = opened.data
            && self.lost(path)
        {
            release(&mut self.send_endpoints, path);
            opened.data = None;
        }
        if let PathControl::Joined(control) = opened.control
            && self.lost(control)
        {
            release(&mut self.send_endpoints, control);
            opened.control = PathControl::Open;
        }
        if let Some(control) = opened.socket.and_then(|socket| socket.endpoint)
            && self.lost(control)
        {
            release(&mut self.send_endpoints, control);
            opened.socket = None;
        }
    }

    /// Whether `endpoint` has failed for good or is about to.
    fn lost(&self, endpoint: EndpointId) -> bool {
        self.endpoints.is_failing(endpoint) || self.endpoints.local_address(endpoint).is_none()
    }

    /// Releases what a later path that is not admitted has opened.
    fn release_opened(&mut self, opened: OpenedPath) {
        if let Some(path) = opened.data {
            release(&mut self.send_endpoints, path);
        }
        if let PathControl::Joined(control) = opened.control {
            release(&mut self.send_endpoints, control);
        }
        if let Some(control) = opened.socket.and_then(|socket| socket.endpoint) {
            release(&mut self.send_endpoints, control);
        }
    }

    /// Tries to join `group`, the NAK control group of the data path at `bind`
    /// with `config`, distinguishing a passing `NetworkBusy` from a non-passing
    /// failure (karyos#1606), which it counts. The NAKs leave with `ttl`: a key
    /// with another one gets an endpoint of its own on the same port, where the
    /// backend can open it (karyos#1709). Without a place in the endpoint table beside
    /// `awaited` others it waits (ADR-0158).
    fn try_hold_control_group(
        &mut self,
        bind: SocketAddr,
        config: MulticastConfig,
        group: SocketAddr,
        (ttl, awaited): (u8, usize),
    ) -> ControlGroupTry {
        let mut control = config;
        control.group = group.ip();
        control.ttl = ttl;
        control.loopback = self.multicast_loopback;
        let local = SocketAddr::new(bind.ip(), group.port());
        let groups = Groups::Joins(control);
        if !self.has_place(local, groups, EndpointPurpose::ControlGroup, awaited) {
            return ControlGroupTry::Busy;
        }
        match self.hold_control_endpoint(local, control) {
            Ok(endpoint) => ControlGroupTry::Joined(endpoint),
            Err(DriverError::NetworkBusy) => ControlGroupTry::Busy,
            Err(_) => {
                self.count_control_join_failure();
                ControlGroupTry::Failed
            }
        }
    }

    /// One NAK control group that could not be joined.
    fn count_control_join_failure(&mut self) {
        if let Some(count) = self.control_join_failures.checked_add(1) {
            self.control_join_failures = count;
        }
    }

    /// Retries later subscription paths and NAK control groups that failed
    /// with `NetworkBusy`, at a bounded pace (karyos#1606). It allocates only
    /// what the open of a socket does.
    fn retry_later_subscriptions(&mut self, now: u64) {
        for index in 0..self.subscriptions.len() {
            // In steady state nothing waits.
            if self
                .subscriptions
                .get(index)
                .is_none_or(|entry| !entry.waits())
            {
                continue;
            }
            self.retry_later_paths(index, now);
            self.retry_control_groups(index, now);
        }
    }

    /// The later paths of the subscription at `index` that are due.
    fn retry_later_paths(&mut self, index: usize, now: u64) {
        let Some(entry) = self.subscriptions.get(index) else {
            return;
        };
        let spec = LaterPathSpec {
            endpoint: entry.endpoint,
            stream_id: entry.stream_id,
            max_term_length: entry.max_term_length,
            reliable: entry.reliable,
            identity: entry.identity,
            conflated: entry.conflated,
            path_skew: entry.path_skew,
            ttl: entry.ttl,
            awaited: 0,
            awaited_groups: 0,
            cells: entry.states.cells.clone(),
        };
        // One for all of them: two that open in the same cycle are compared
        // with each other too.
        let mut apart = ApartStack::new();
        apart.push((entry.endpoint, entry.first_names_address));
        for (path, route) in entry.later.iter().zip(&entry.later_routes) {
            if let (Some(path), Some((_, config))) = (path, route) {
                apart.push((*path, names_address(*config)));
            }
        }
        for mut item in entry.pending_later.into_iter().flatten() {
            if now < item.next_try_ns {
                continue;
            }
            let group = item.group();
            let route = (item.bind, item.config);
            // It is no other one's place that it takes now.
            if let Some(entry) = self.subscriptions.get_mut(index)
                && let Some(pending) = entry.pending_later.get_mut(item.slot)
            {
                *pending = None;
            }
            let opened = self.open_and_post_later_path(
                (&spec, item.slot),
                route,
                group,
                &mut item.opened,
                &mut apart,
            );
            let waits = matches!(opened, Err(LaterPathError::Busy))
                && !advance_retry(&mut item.attempts, &mut item.next_try_ns, now);
            let Some(entry) = self.subscriptions.get_mut(index) else {
                return;
            };
            if let Some(missing) = entry.states.missing.get_mut(item.slot)
                && !waits
            {
                *missing = match opened {
                    Ok(_) => None,
                    Err(LaterPathError::Failed(why)) => Some(why),
                    Err(LaterPathError::Busy) => Some(MissingPath::Refused),
                };
            }
            if let Some(pending) = entry.pending_later.get_mut(item.slot) {
                *pending = waits.then_some(item);
            }
            let Ok(opened) = opened else {
                if !waits {
                    self.release_opened(item.opened);
                    self.release_lost_groups(index);
                    self.count_path_failure();
                }
                continue;
            };
            self.compare_paths = true;
            if let Some(later) = entry.later.get_mut(item.slot) {
                *later = Some(opened.path);
            }
            if let Some(at) = item.slot.checked_add(1)
                && let Some(socket) = entry.sockets.get_mut(at)
            {
                *socket = opened.socket;
            }
            if let Some(control) = entry.later_controls.get_mut(item.slot) {
                *control = opened.control.map(|(endpoint, _)| endpoint);
            }
            // Of all paths, the first one included.
            let Some(path_index) = item.slot.checked_add(1) else {
                continue;
            };
            if let Some(admitted) = entry.control_admitted.get_mut(path_index) {
                *admitted = Some(opened.control.map(|(_, group)| group));
            }
            if opened.control_busy
                && let (Some(config), Some(group)) = (item.config, group)
                && let Some(pending) = entry.pending_controls.get_mut(path_index)
            {
                *pending = Some(PendingControl {
                    path_index,
                    bind: item.bind,
                    config,
                    group,
                    opened: None,
                    attempts: item.opened.control_attempts,
                    next_try_ns: retry_deadline(now),
                });
            }
        }
    }

    /// The NAK control groups of the subscription at `index` that are due.
    fn retry_control_groups(&mut self, index: usize, now: u64) {
        let Some(entry) = self.subscriptions.get(index) else {
            return;
        };
        let (stream_id, ttl) = (entry.stream_id, entry.ttl);
        let paths: [Option<EndpointId>; LATER_PATHS + 1] = {
            let mut later = entry.later.iter().copied();
            std::array::from_fn(|at| match at {
                0 => Some(entry.endpoint),
                _ => later.next().flatten(),
            })
        };
        for mut item in entry.pending_controls.into_iter().flatten() {
            let Some(endpoint) = paths.get(item.path_index).copied().flatten() else {
                continue;
            };
            if now < item.next_try_ns {
                continue;
            }
            if let Some(control) = item.opened
                && self.lost(control)
            {
                release(&mut self.send_endpoints, control);
                item.opened = None;
            }
            let tried = match item.opened {
                Some(control) => ControlGroupTry::Joined(control),
                None => self.try_hold_control_group(item.bind, item.config, item.group, (ttl, 0)),
            };
            let (mut joined, mut waits) = (None, false);
            match tried {
                ControlGroupTry::Joined(control) => {
                    item.opened = Some(control);
                    let posted =
                        self.links
                            .receiver
                            .post(|reply| AgentCommand::ReplaceControlGroup {
                                reply,
                                endpoint,
                                stream_id,
                                control_group: Some((control, item.group)),
                            });
                    match posted {
                        Ok(()) => joined = Some(control),
                        Err(AgentError::Busy(_)) => waits = true,
                        Err(_) => self.count_control_join_failure(),
                    }
                }
                ControlGroupTry::Busy => waits = true,
                // Counted by the try.
                ControlGroupTry::Failed => {}
            }
            if waits && advance_retry(&mut item.attempts, &mut item.next_try_ns, now) {
                self.count_control_join_failure();
                waits = false;
            }
            if joined.is_none()
                && !waits
                && let Some(control) = item.opened
            {
                release(&mut self.send_endpoints, control);
            }
            let Some(entry) = self.subscriptions.get_mut(index) else {
                return;
            };
            if let Some(pending) = entry.pending_controls.get_mut(item.path_index) {
                *pending = waits.then_some(item);
            }
            if joined.is_none() {
                continue;
            }
            let mut controls = std::iter::once(&mut entry.control).chain(&mut entry.later_controls);
            if let Some(control) = controls.nth(item.path_index) {
                *control = joined;
            }
            if let Some(admitted) = entry.control_admitted.get_mut(item.path_index) {
                *admitted = Some(Some(item.group));
            }
        }
    }

    /// Configured later paths of active subscriptions that are currently
    /// missing (karyos#1606).
    #[must_use]
    pub(crate) fn missing_paths(&self) -> usize {
        self.subscriptions
            .iter()
            .filter(|entry| !entry.removing)
            .map(|entry| {
                entry
                    .later_routes
                    .iter()
                    .zip(entry.later.iter())
                    .filter(|(route, held)| route.is_some() && held.is_none())
                    .count()
            })
            .sum()
    }

    /// The table's entry for the data group `config` on `bind`'s port, on
    /// its interface: its slot and its control group.
    fn control_group_of(
        &self,
        bind: SocketAddr,
        config: MulticastConfig,
    ) -> Option<(usize, SocketAddr)> {
        let data_group = SocketAddr::new(config.group, bind.port());
        let interface = match config.interface {
            InterfaceSel::Address(address) if !address.is_unspecified() => {
                Some(IpAddr::V4(address))
            }
            _ => None,
        };
        control_group::lookup_slot(&self.control_groups, data_group, interface)
    }

    /// The control group the table names for each path of a key, reliable
    /// or not: none for a unicast one (karyos#1086 review).
    fn control_asked(
        &self,
        bind: SocketAddr,
        multicast: Option<MulticastConfig>,
        later: &[LaterRoute],
    ) -> ControlAsked {
        let mut asked = [None; LATER_PATHS + 1];
        let Some(config) = multicast else {
            return asked;
        };
        let routes = std::iter::once((bind, Some(config))).chain(later.iter().copied());
        for (slot, (bind, config)) in asked.iter_mut().zip(routes) {
            *slot = config
                .and_then(|config| self.control_group_of(bind, config).map(|(_, group)| group));
        }
        asked
    }

    /// The driver's unicast control endpoint of `bind`'s address family,
    /// bound to the unspecified address on an ephemeral port: opened on
    /// first use, one more key holds it (plan 164). `None` when it cannot
    /// open (counted): the key's SOLICITs then leave from its own endpoint. One
    /// that failed for good and is being opened again is held as it is.
    fn hold_solicit_endpoint(&mut self, bind: SocketAddr) -> Option<EndpointId> {
        let key = control_recovery::any_port(bind);
        let purpose = EndpointPurpose::Solicit;
        if let Some(failed) = self.recovering(key, purpose) {
            return Some(failed);
        }
        if let Some(failing) = self.hold_failing(key, purpose) {
            return Some(failing);
        }
        #[cfg(test)]
        if self.fail_control_endpoint {
            self.count_solicit_failure();
            return None;
        }
        let held = self.hold_for(key, Groups::None, purpose, true);
        if held.is_err() {
            self.count_solicit_failure();
        }
        held.ok()
    }

    /// One unicast control endpoint that could not open.
    fn count_solicit_failure(&mut self) {
        if let Some(count) = self.solicit_endpoint_failures.checked_add(1) {
            self.solicit_endpoint_failures = count;
        }
    }

    /// Notes each control endpoint of a subscription that is among the endpoints
    /// that have just failed for good. [`Self::recover_controls`] brings the one
    /// for SOLICITs back, and [`Self::reopen_controls`] replaces that of a
    /// control group, which is no longer held. The next try of a path or a control
    /// group that waits with one open replaces that one (karyos#1606).
    fn note_failed_controls(&mut self, now: u64) {
        for failure in &mut self.failed_endpoints {
            let Some((address, users)) = failure.held else {
                continue;
            };
            let failed = Some(failure.endpoint);
            // The holds that are not replaced.
            let mut others = Some(users);
            let noted = |others: &mut Option<usize>| {
                *others = others.and_then(|others| others.checked_sub(1));
            };
            let controls = self.subscriptions.iter().flat_map(|it| it.controls_from());
            let waiting = controls.filter(|held| Some(*held) == failed).count();
            let key = failure.key.filter(|_| waiting > 0);
            let recovers =
                self.control_recovery
                    .endpoint_failed(failure.endpoint, address, key, now);
            if recovers {
                others = others.and_then(|others| others.checked_sub(waiting.max(1)));
            }
            for entry in &mut self.subscriptions {
                let controls = std::iter::once(&mut entry.control).chain(&mut entry.later_controls);
                for (control, state) in controls.zip(&mut entry.control_reopens) {
                    if *control == failed
                        && let Some(route) = failure.joined
                    {
                        *control = None;
                        state.route = Some(route);
                        state.reopen.failed(now);
                        noted(&mut others);
                    }
                }
                // Not told to the receiver yet: the next try opens another one.
                for pending in entry.pending_later.iter_mut().flatten() {
                    if pending.opened.data == failed {
                        pending.opened.data = None;
                        noted(&mut others);
                    }
                    if let PathControl::Joined(control) = pending.opened.control
                        && Some(control) == failed
                    {
                        pending.opened.control = PathControl::Open;
                        noted(&mut others);
                    }
                    if pending.opened.socket.and_then(|socket| socket.endpoint) == failed {
                        pending.opened.socket = None;
                        noted(&mut others);
                    }
                }
                for pending in entry.pending_controls.iter_mut().flatten() {
                    if pending.opened == failed {
                        pending.opened = None;
                        noted(&mut others);
                    }
                }
            }
            failure.replaced |= users > 0 && others == Some(0);
        }
    }

    /// Opens a new endpoint for each control group endpoint that failed for good,
    /// with a pause that doubles, and tells the receiver once per change
    /// (karyos#1695).
    fn reopen_controls(&mut self, now: u64) {
        for index in 0..self.subscriptions.len() {
            // In steady state nothing waits.
            if self
                .subscriptions
                .get(index)
                .is_none_or(|entry| entry.removing || !entry.reopens())
            {
                continue;
            }
            for path in 0..=LATER_PATHS {
                self.reopen_control_group(index, path, now);
            }
        }
    }

    /// The new control group endpoint of `path`, the first one being 0, joins
    /// the group of the failed one, whatever the table names by now: that is
    /// the one its other handles are compared with.
    fn reopen_control_group(&mut self, index: usize, path: usize, now: u64) {
        let Some(entry) = self.subscriptions.get(index) else {
            return;
        };
        let state = entry.control_reopens.get(path).copied();
        let Some(ControlReopen {
            route: Some((bind, config)),
            mut reopen,
        }) = state
        else {
            return;
        };
        let of_path = |first, later: &[Option<EndpointId>; LATER_PATHS]| match path.checked_sub(1) {
            None => first,
            Some(at) => later.get(at).copied().flatten(),
        };
        let Some(endpoint) = of_path(Some(entry.endpoint), &entry.later) else {
            return;
        };
        if reopen.retry.is_none() {
            return;
        }
        let mut control = of_path(entry.control, &entry.later_controls);
        let stream_id = entry.stream_id;
        if reopen.due(now, control) {
            control = match self.hold_control_endpoint(bind, config) {
                Ok(control) => Some(control),
                // The address is another endpoint's for a moment: no failed join.
                Err(DriverError::NetworkBusy) => None,
                Err(_) => {
                    if let Some(count) = self.control_join_failures.checked_add(1) {
                        self.control_join_failures = count;
                    }
                    None
                }
            };
            if control.is_none() {
                reopen.refused(now);
            }
        }
        if let Some(news) = reopen.news(control) {
            let group = SocketAddr::new(config.group, bind.port());
            let posted = self
                .links
                .receiver
                .post(|reply| AgentCommand::ReplaceControlGroup {
                    reply,
                    endpoint,
                    stream_id,
                    control_group: news.map(|control| (control, group)),
                });
            if posted.is_ok() {
                reopen.told(now, news);
            }
        }
        let Some(entry) = self.subscriptions.get_mut(index) else {
            return;
        };
        let mut controls = std::iter::once(&mut entry.control).chain(&mut entry.later_controls);
        if let Some(held) = controls.nth(path) {
            *held = control;
        }
        if let Some(state) = entry.control_reopens.get_mut(path) {
            state.reopen = reopen;
        }
    }

    /// The driver's unicast control endpoints that send SOLICITs (plan
    /// 164), with their bound addresses: port and family. Empty with no
    /// multicast subscription.
    pub(crate) fn solicit_endpoints(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let mut held: [Option<EndpointId>; 2] = [None; 2];
        for entry in &self.subscriptions {
            if let Some(solicit) = entry.solicit
                && !held.contains(&Some(solicit))
                && let Some(slot) = held.iter_mut().find(|slot| slot.is_none())
            {
                *slot = Some(solicit);
            }
        }
        held.into_iter()
            .flatten()
            .filter_map(|endpoint| self.endpoints.local_address(endpoint))
    }

    /// Tests: the `EndpointId` of the unicast SOLICIT control endpoint, if
    /// any multicast subscription holds one.
    #[cfg(test)]
    pub(crate) fn solicit_endpoint_id(&self) -> Option<EndpointId> {
        self.subscriptions.iter().find_map(|entry| entry.solicit)
    }

    /// Tests: the endpoint joined to the NAK control group of each path of the
    /// subscription to `stream_id`, first path first.
    #[cfg(test)]
    pub(crate) fn control_endpoints(&self, stream_id: i32) -> Vec<Option<EndpointId>> {
        self.subscriptions
            .iter()
            .filter(|entry| entry.stream_id == stream_id)
            .flat_map(|entry| std::iter::once(entry.control).chain(entry.later_controls))
            .collect()
    }

    /// Tests: whether the subscription to `stream_id` waits for a control
    /// group endpoint, or its receiver for the news of one.
    #[cfg(test)]
    pub(crate) fn control_reopening(&self, stream_id: i32) -> bool {
        self.subscriptions
            .iter()
            .filter(|entry| entry.stream_id == stream_id)
            .flat_map(|entry| entry.control_reopens)
            .any(|state| state.reopen.retry.is_some())
    }

    /// Tests: the address a new endpoint for `bind` binds: a port of
    /// [`crate::test_ports`] for an IPv4 loopback data endpoint on port 0
    /// once [`Self::pin_data_ports`] was called, `bind` otherwise.
    #[cfg(test)]
    fn pinned_bind(
        &self,
        bind: SocketAddr,
        multicast: Option<MulticastConfig>,
        purpose: EndpointPurpose,
    ) -> SocketAddr {
        let pinned = self.pin_data_ports
            && purpose == EndpointPurpose::Data
            && multicast.is_none()
            && bind.port() == 0
            && bind.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        if pinned {
            SocketAddr::new(bind.ip(), crate::test_ports::test_port())
        } else {
            bind
        }
    }

    /// Tests: the last endpoint that could not open, the address it tried
    /// and its error (an OS error with its errno), if any did.
    #[cfg(test)]
    pub(crate) fn last_open_failure(
        &self,
    ) -> Option<&(SocketAddr, crate::agents::endpoints::EndpointError)> {
        self.last_open_failure.as_ref()
    }

    /// Tests: [`Self::last_open_failure`], forgotten once read, so the next
    /// one belongs to a later add.
    #[cfg(test)]
    pub(crate) fn take_open_failure(
        &mut self,
    ) -> Option<(SocketAddr, crate::agents::endpoints::EndpointError)> {
        self.last_open_failure.take()
    }

    /// Tests: every later IPv4 loopback data endpoint on port 0 binds a
    /// fixed port instead, from outside the ephemeral range
    /// ([`crate::test_ports`]): a publisher of this driver is then a fixed
    /// port one, which a reset whose port is taken fails rather than moves
    /// (`Endpoints::allow_move`).
    #[cfg(test)]
    pub(crate) fn pin_data_ports(&mut self) {
        self.pin_data_ports = true;
    }

    /// Tests: every later endpoint reset finds its address taken by
    /// another socket between its close and its rebind
    /// ([`crate::agents::endpoints::Endpoints::occupy_on_reset`]).
    #[cfg(test)]
    pub(crate) fn occupy_ports_on_reset(&mut self) {
        self.endpoints.occupy_on_reset();
    }

    /// Tests: every later move of a publisher takes it to `port`
    /// ([`crate::agents::endpoints::Endpoints::move_to`]).
    #[cfg(test)]
    pub(crate) fn move_ports_to(&mut self, port: u16) {
        self.endpoints.move_to(port);
    }

    /// Endpoint resets that moved a publisher to a new port
    /// (`endpoint ports moved`).
    pub(crate) fn ports_moved(&self) -> u64 {
        self.endpoints.counters().ports_moved
    }

    /// Resets that waited for the endpoint's own address
    /// (`endpoint reopens waited`).
    pub(crate) fn reopens_waited(&self) -> u64 {
        self.endpoints.counters().reopens_waited
    }

    /// Endpoints that failed, for tests.
    #[cfg(test)]
    pub(crate) fn endpoints_failed(&self) -> u64 {
        self.endpoints.counters().failed
    }

    /// Tests: the sockets that took reset endpoints' addresses
    /// ([`Self::occupy_ports_on_reset`]), handed over.
    #[cfg(test)]
    pub(crate) fn take_occupied(&mut self) -> Vec<std::net::UdpSocket> {
        self.endpoints.take_occupied()
    }

    /// Tests: makes every later control endpoint creation fail.
    #[cfg(test)]
    pub(crate) fn fail_control_endpoint(&mut self) {
        self.fail_control_endpoint = true;
    }

    /// Unicast control endpoints that could not open (plan 164).
    pub(crate) fn solicit_endpoint_failures(&self) -> u64 {
        self.solicit_endpoint_failures
    }

    /// Gives back one handle of `subscription` (control path). With the last
    /// one of its key it stops: its images retire and its endpoints, every
    /// path's, are released. `false` when the key is unknown, or its removal
    /// has begun.
    ///
    /// A ring with less room than the subscription has paths takes a part of
    /// this last removal. That is a removal too: `true`, and [`Self::duty`] posts the
    /// rest as the ring has room. Until then an add of the same key is refused
    /// with [`DriverError::NetworkBusy`].
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when the receiver's ring takes nothing of
    /// it; nothing changes then.
    pub(crate) fn remove_subscription(
        &mut self,
        subscription: NetworkSubscription,
    ) -> Result<bool, DriverError> {
        let NetworkSubscription {
            endpoint,
            stream_id,
        } = subscription;
        let found = self
            .subscriptions
            .iter()
            .position(|entry| (entry.endpoint, entry.stream_id) == (endpoint, stream_id));
        let Some(index) = found else {
            return Ok(false);
        };
        let Some(entry) = self.subscriptions.get_mut(index) else {
            return Ok(false);
        };
        if entry.removing {
            return Ok(false);
        }
        // Another handle still holds the receiver's entry.
        if entry.users > 1 {
            if let Some(users) = entry.users.checked_sub(1) {
                entry.users = users;
            }
            let auth = entry.auth;
            self.release_handle(endpoint, auth);
            return Ok(true);
        }
        match self.post_removal(index) {
            Ok(()) => Ok(true),
            Err(error) => {
                let begun = self.subscriptions.get(index);
                if begun.is_some_and(|entry| entry.removing) {
                    Ok(true)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Posts what the receiver has not been told yet of the removal of the
    /// subscription at `index`, and takes it out of the table with the last
    /// command.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when the ring is full first. The paths
    /// whose removal is posted are gone, and the entry is marked if there is one.
    fn post_removal(&mut self, index: usize) -> Result<(), DriverError> {
        let Some(entry) = self.subscriptions.get(index) else {
            return Ok(());
        };
        let (endpoint, stream_id, later) = (entry.endpoint, entry.stream_id, entry.later);
        // An authenticated key's cleanup goes in the same command, naming its
        // installation (H8 R3-5).
        let cleanup = entry.auth.map(|_| entry.auth_installation);
        // The later paths first, each forgotten once its removal is posted
        // (karyos#1606).
        for (slot, path) in later.into_iter().enumerate() {
            let Some(path) = path else {
                continue;
            };
            self.links
                .receiver
                .post(|reply| AgentCommand::RemoveSubscription {
                    reply,
                    endpoint: path,
                    stream_id,
                })
                .map_err(|_| DriverError::NetworkBusy)?;
            self.forget_later_path(index, slot);
        }
        self.links
            .receiver
            .post(|reply| {
                let remove = AgentCommand::RemoveSubscription {
                    reply,
                    endpoint,
                    stream_id,
                };
                match cleanup {
                    Some(installation) => AgentCommand::RemoveAuthenticated {
                        binding: Box::new(crate::agents::roles::AuthBinding(
                            crate::agents::roles::Binding::Unbind {
                                endpoint,
                                stream_id,
                                installation,
                            },
                        )),
                        remove: Box::new(remove),
                    },
                    None => remove,
                }
            })
            .map_err(|_| DriverError::NetworkBusy)?;
        self.end_tries(index);
        let entry = self.subscriptions.swap_remove(index);
        self.compare_paths = true;
        self.release_control_groups(&entry.control_held);
        for held in entry.control.into_iter().chain(entry.controls_from()) {
            release(&mut self.send_endpoints, held);
        }
        self.end_recoveries();
        self.release_handle(endpoint, entry.auth);
        Ok(())
    }

    /// Releases what each handle of a key holds: its endpoint and, for an
    /// authenticated key, the control peer of its authority, reserved at
    /// admission (karyos#648).
    fn release_handle(&mut self, endpoint: EndpointId, auth: Option<wire::Protected>) {
        let authority = auth.and_then(wire::Protected::authority);
        if let (Some(authority), Some(wire)) = (authority, self.wire.as_mut()) {
            wire.release(authority.control);
        }
        release(&mut self.send_endpoints, endpoint);
    }

    /// Goes on with every removal that has begun, as the ring has room. In
    /// steady state there is none.
    fn finish_removals(&mut self) {
        let mut index = 0;
        while let Some(entry) = self.subscriptions.get(index) {
            // One that ends leaves its place to the last entry.
            if entry.removing && self.post_removal(index).is_ok() {
                continue;
            }
            let Some(next) = index.checked_add(1) else {
                break;
            };
            index = next;
        }
    }

    /// The removal of the later path in `slot` is posted: the subscription at
    /// `index` holds nothing of it any more, and tries for no other one.
    fn forget_later_path(&mut self, index: usize, slot: usize) {
        self.end_tries(index);
        self.compare_paths = true;
        let Some(entry) = self.subscriptions.get_mut(index) else {
            return;
        };
        entry.removing = true;
        // Its findings name places among paths that are no longer all there.
        entry.watch.clear();
        let path = entry.later.get_mut(slot).and_then(Option::take);
        let control = entry.later_controls.get_mut(slot).and_then(Option::take);
        for endpoint in [path, control].into_iter().flatten() {
            release(&mut self.send_endpoints, endpoint);
        }
        self.release_path_socket(index, slot);
    }

    /// Ends the tries of the subscription at `index`, and releases what they
    /// have opened.
    fn end_tries(&mut self, index: usize) {
        let Some(entry) = self.subscriptions.get_mut(index) else {
            return;
        };
        let paths = std::mem::take(&mut entry.pending_later);
        let controls = std::mem::take(&mut entry.pending_controls);
        for pending in paths.into_iter().flatten() {
            self.release_opened(pending.opened);
        }
        for control in controls.into_iter().flatten().filter_map(|it| it.opened) {
            release(&mut self.send_endpoints, control);
        }
    }

    /// Removes `subscription` now, or once the receiver's ring has room
    /// (a client's subscription ending with its client, W5b).
    pub(crate) fn remove_subscription_later(&mut self, subscription: NetworkSubscription) {
        if self.remove_subscription(subscription).is_err() {
            self.pending_unsubscribe.push(subscription);
        }
    }

    /// The handles of `subscription` that are held: none once its removal has
    /// begun, and not those whose removal waits for room in the ring.
    pub(crate) fn subscription_handles(&self, subscription: NetworkSubscription) -> usize {
        let users = self
            .subscriptions
            .iter()
            .find(|entry| {
                !entry.removing
                    && (entry.endpoint, entry.stream_id)
                        == (subscription.endpoint, subscription.stream_id)
            })
            .map_or(0, |entry| entry.users);
        let leaving = self
            .pending_unsubscribe
            .iter()
            .filter(|leaving| **leaving == subscription)
            .count();
        users.saturating_sub(leaving)
    }

    /// Unsubscriptions waiting for room in the receiver's ring.
    #[cfg(test)]
    pub(crate) fn pending_unsubscribes(&self) -> usize {
        self.pending_unsubscribe.len()
    }

    /// The capacity of the unsubscription buffer.
    #[cfg(test)]
    pub(crate) fn pending_unsubscribe_capacity(&self) -> usize {
        self.pending_unsubscribe.capacity()
    }

    /// The image events of the last cycle, for the conductor to apply;
    /// hand the buffer back with [`Network::return_image_events`].
    pub(crate) fn take_image_events(&mut self) -> Vec<ImageEvent> {
        core::mem::take(&mut self.image_events)
    }

    /// Gives the event buffer back, emptied, keeping its capacity.
    pub(crate) fn return_image_events(&mut self, mut events: Vec<ImageEvent>) {
        events.clear();
        self.image_events = events;
    }

    /// Takes the awaiting cells (ADR-0100) the image table registered on
    /// the installed image `slot`.
    pub(crate) fn take_awaiting(
        &mut self,
        slot: SlotRef,
    ) -> Vec<crate::agents::images::AwaitingLane> {
        self.images.take_awaiting(slot)
    }

    /// The lane buffers of the installed image `slot`.
    pub(crate) fn image_lanes(&self, slot: SlotRef) -> Option<Vec<Arc<LogBuffer<T>>>> {
        self.images.installed(slot).map(<[_]>::to_vec)
    }

    /// The conflated lane of the installed image `slot` and a clone of the
    /// link its view shares with the receiver's seal gate.
    #[must_use]
    pub(crate) fn image_freshness(
        &self,
        slot: SlotRef,
    ) -> Option<(Lane, karyos_sys::freshness::FreshnessLink)> {
        self.images
            .freshness(slot)
            .map(|(lane, link)| (lane, link.clone()))
    }

    /// Records the installed image `slot` and the aggregate exposing it;
    /// an unexposed image's lane conductors are taken from `lanes` and
    /// driven here.
    pub(crate) fn record_image(
        &mut self,
        slot: SlotRef,
        source: ImageSource,
        traced: karyos_protocol::trace_hook::PublicationIdentity,
        exposed: Option<crate::embedded::AggregateHandle>,
        lanes: &[Arc<LogBuffer<T>>],
        awaiting: Vec<crate::agents::images::AwaitingLane>,
    ) {
        let mut conductors: Vec<Conductor<Arc<LogBuffer<T>>>> = Vec::new();
        if exposed.is_none() {
            if let Some(count) = self.images_unexposed.checked_add(1) {
                self.images_unexposed = count;
            }
            conductors = lanes
                .iter()
                .filter_map(LogBuffer::<T>::conductor_owned)
                .collect();
            // No client can attach an unexposed image: its awaiting cells
            // (ADR-0100) end at once.
            for waiting in awaiting {
                if let Some(conductor) = conductors.get_mut(waiting.lane) {
                    let _ = conductor.end_subscriber(waiting.cell.cell(), waiting.cell.export());
                }
            }
        }
        self.net_images.push(NetImage {
            slot,
            endpoint: source.endpoint,
            source: source.source,
            traced,
            lanes: lanes.len(),
            exposed,
            conductors,
        });
    }

    /// Whether the aggregate `registration` is the network's: a network
    /// publication's or an exposed image's.
    pub(crate) fn is_network_aggregate(&self, registration: u64) -> bool {
        self.publications
            .iter()
            .any(|publication| publication.registration == registration)
            || self.net_images.iter().any(|image| {
                image
                    .exposed
                    .is_some_and(|handle| handle.registration() == registration)
            })
    }

    /// An index bound for [`Network::exposed_image_at`].
    pub(crate) fn image_slots(&self) -> usize {
        self.net_images.len()
    }

    /// The exposed image at `index` and the endpoint it arrived on; `None`
    /// past the end or for an image driven unexposed.
    pub(crate) fn exposed_image_at(
        &self,
        index: usize,
    ) -> Option<(EndpointId, crate::embedded::AggregateHandle)> {
        self.net_images
            .get(index)
            .and_then(|image| image.exposed.map(|handle| (image.endpoint, handle)))
    }

    /// The endpoint of the image `slot`.
    pub(crate) fn image_endpoint(&self, slot: SlotRef) -> Option<EndpointId> {
        self.net_images
            .iter()
            .find(|image| image.slot == slot)
            .map(|image| image.endpoint)
    }

    /// Drops the conductors of the unexposed image `slot`, which retires.
    pub(crate) fn retire_unexposed(&mut self, slot: SlotRef) {
        if let Some(image) = self.net_images.iter_mut().find(|image| image.slot == slot) {
            image.conductors.clear();
        }
    }

    /// The aggregate exposing the image `slot`, if any.
    pub(crate) fn image_aggregate(
        &self,
        slot: SlotRef,
    ) -> Option<crate::embedded::AggregateHandle> {
        self.net_images
            .iter()
            .find(|image| image.slot == slot)
            .and_then(|image| image.exposed)
    }

    /// The installed image that `handle` exposes.
    pub(crate) fn image_slot(&self, handle: &crate::embedded::AggregateHandle) -> Option<SlotRef> {
        self.net_images
            .iter()
            .find(|image| image.exposed.as_ref() == Some(handle))
            .map(|image| image.slot)
    }

    /// Moves the seal gate of `lane` of the installed image `slot`, and
    /// the conductor's record of its view link, to `link`: a recreated
    /// view's (karyos#658).
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when the receiver's command ring is
    /// full; nothing changes then.
    pub(crate) fn relink_view(
        &mut self,
        slot: SlotRef,
        lane: Lane,
        link: &karyos_sys::freshness::FreshnessLink,
    ) -> Result<(), DriverError> {
        self.links
            .receiver
            .post(|reply| AgentCommand::RelinkView {
                reply,
                slot,
                lane,
                link: link.clone(),
            })
            .map_err(|_| DriverError::NetworkBusy)?;
        let _ = self.images.relink(slot, link.clone());
        Ok(())
    }

    /// Forgets the reclaimed image `slot`.
    pub(crate) fn forget_image(&mut self, slot: SlotRef) {
        self.net_images.retain(|image| image.slot != slot);
    }

    /// Each exposed image with its datagram source, oldest installed
    /// first.
    pub(crate) fn exposed_images_with_source(
        &self,
    ) -> impl DoubleEndedIterator<Item = (EndpointId, SocketAddr, crate::embedded::AggregateHandle)> + '_
    {
        self.net_images.iter().filter_map(|image| {
            image
                .exposed
                .map(|handle| (image.endpoint, image.source, handle))
        })
    }

    /// Each exposed image's aggregate, in install order.
    #[cfg(test)]
    pub(crate) fn exposed_images(
        &self,
    ) -> impl Iterator<Item = crate::embedded::AggregateHandle> + '_ {
        self.net_images.iter().filter_map(|image| image.exposed)
    }

    /// The bound local address of `endpoint` in its current epoch.
    pub(crate) fn endpoint_address(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.endpoints.local_address(endpoint)
    }

    /// The `local` address stored in the send-endpoint row for `endpoint`
    /// (the OS-assigned address at open or the last reset); `None` when the
    /// endpoint has no row (failed, retiring, or not yet held).
    #[cfg(test)]
    pub(crate) fn send_endpoint_local(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.send_endpoints
            .iter()
            .find(|r| r.endpoint == endpoint)
            .map(|r| r.local)
    }

    /// The bound local address of the endpoint `stream_id`'s first
    /// subscription path is on, in its current epoch (a port 0 bind
    /// resolved by the kernel); `None` without such a subscription. One
    /// whose endpoint failed for good is passed over (karyos#1567).
    pub(crate) fn subscription_address(&self, stream_id: i32) -> Option<SocketAddr> {
        self.subscriptions
            .iter()
            .filter(|entry| entry.stream_id == stream_id)
            .find_map(|entry| self.endpoints.local_address(entry.endpoint))
    }

    /// The exposed image aggregate that `matches`, the oldest first.
    pub(crate) fn exposed_image(
        &self,
        matches: impl Fn(&crate::embedded::AggregateHandle) -> bool,
    ) -> Option<crate::embedded::AggregateHandle> {
        self.net_images
            .iter()
            .filter_map(|image| image.exposed)
            .find(|handle| matches(handle))
    }

    /// `AddSubscription` answers the receiver refused despite the mirror:
    /// a drift between the tables, never expected.
    pub(crate) fn subscription_refusals(&self) -> u64 {
        self.subscription_refusals
    }

    /// Drops the receiver's DATA datagrams numbered `nth` (from 0) from
    /// now on, as a lossy path would (tests, Shared mode only).
    #[cfg(test)]
    pub(crate) fn drop_receiver_data(&mut self, nth: &[u64]) {
        if let Agents::Shared(agents) = &mut self.agents {
            agents.receiver.drop_data(nth);
        }
    }

    /// Loses the receiver's DATA with a payload at or past `term_offset`
    /// of the first term, from every path or from one (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its tests need two real paths, on Linux")
    )]
    pub(crate) fn drop_receiver_tail(&mut self, term_offset: u32, one_source: bool) {
        if let Agents::Shared(agents) = &mut self.agents {
            agents.receiver.drop_tail(term_offset, one_source);
        }
    }

    /// The sources whose idle heartbeat past the lost tail arrived at the
    /// receiver (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its tests need two real paths, on Linux")
    )]
    pub(crate) fn receiver_tail_heartbeat_sources(&self) -> usize {
        match &self.agents {
            Agents::Shared(agents) => agents.receiver.tail_heartbeat_sources(),
            _ => 0,
        }
    }

    /// Holds back the attach of the conflated views built from now on, as
    /// if their feeders attached late (tests).
    #[cfg(test)]
    pub(crate) fn defer_view_attach(&mut self) {
        self.defer_view_attach = true;
    }

    /// Whether views are attached late (always `false` outside tests).
    pub(crate) fn defers_view_attach(&self) -> bool {
        #[cfg(test)]
        return self.defer_view_attach;
        #[cfg(not(test))]
        false
    }

    /// What the conflated views of network images did.
    #[must_use]
    pub(crate) fn view_counters(&self) -> NetworkViewCounters {
        self.views
    }

    /// Counts into the views' counters with `count`.
    pub(crate) fn count_views(&mut self, count: impl FnOnce(&mut NetworkViewCounters)) {
        count(&mut self.views);
    }

    /// The conflated lane and table configuration of the subscription to
    /// `stream_id` on `endpoint`, the view an image of that key gets.
    ///
    /// An image installed on a later path's endpoint (its first path lost,
    /// then a path challenge) finds its subscription there too.
    #[must_use]
    pub(crate) fn conflation_of(
        &self,
        endpoint: EndpointId,
        stream_id: i32,
    ) -> Option<(Lane, karyos_sys::conflation::ConflationConfig)> {
        self.subscriptions
            .iter()
            .find(|entry| entry.serves(endpoint, stream_id))
            .and_then(|entry| entry.conflated)
    }

    /// Makes the sender drop every NAK unread (`true`) or read them again
    /// (`false`) (tests, Shared mode only).
    #[cfg(test)]
    pub(crate) fn sender_ignores_naks(&mut self, ignore: bool) {
        if let Agents::Shared(agents) = &mut self.agents {
            if ignore {
                agents.sender.ignore_naks();
            } else {
                agents.sender.heed_naks();
            }
        }
    }

    /// The message tokens of each publication's sender gate, in the
    /// sender's order (tests, Shared mode only).
    #[cfg(test)]
    pub(crate) fn gate_message_tokens(&self) -> Vec<Option<u64>> {
        let mut tokens = Vec::new();
        if let Agents::Shared(agents) = &self.agents {
            let mut index = 0;
            while let Some(gate) = agents.sender.gate_message_tokens(index) {
                tokens.push(gate);
                index += 1;
            }
        }
        tokens
    }

    /// Distinct network subscription keys held, for tests.
    #[cfg(test)]
    pub(crate) fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// The endpoint of each path of the subscription to `stream_id`, the
    /// first path first (tests).
    #[cfg(test)]
    pub(crate) fn subscription_endpoints(&self, stream_id: i32) -> Vec<EndpointId> {
        self.subscriptions
            .iter()
            .find(|entry| entry.stream_id == stream_id)
            .map(|entry| {
                core::iter::once(entry.endpoint)
                    .chain(entry.later.into_iter().flatten())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the endpoint of every path of `subscription` has failed for
    /// good (karyos#1571): if so the subscription receives nothing more and
    /// must be removed and added again to recover. Not while one of its paths
    /// still waits for its address: it can open yet (karyos#1606).
    pub(crate) fn subscription_endpoint_failed(&self, subscription: &NetworkSubscription) -> bool {
        let entry = self.subscriptions.iter().find(|entry| {
            entry.endpoint == subscription.endpoint && entry.stream_id == subscription.stream_id
        });
        let Some(entry) = entry.filter(|entry| !entry.removing) else {
            return false;
        };
        entry.pending_later.iter().all(Option::is_none)
            && core::iter::once(entry.endpoint)
                .chain(entry.later.into_iter().flatten())
                .all(|ep| self.endpoints.local_address(ep).is_none())
    }

    /// The configured identity the receiver holds for each path endpoint
    /// of the subscription to `stream_id`, the first path first (tests,
    /// Shared mode only).
    #[cfg(test)]
    pub(crate) fn path_identities(
        &self,
        stream_id: i32,
    ) -> Vec<Option<crate::membership::ReceiverIdentity>> {
        let (Some(entry), Agents::Shared(agents)) = (
            self.subscriptions
                .iter()
                .find(|entry| entry.stream_id == stream_id),
            &self.agents,
        ) else {
            return Vec::new();
        };
        core::iter::once(entry.endpoint)
            .chain(entry.later.into_iter().flatten())
            .map(|endpoint| agents.receiver.configured_identity(endpoint, stream_id))
            .collect()
    }

    /// Network publications tracked, for tests.
    #[cfg(test)]
    pub(crate) fn publication_count(&self) -> usize {
        self.publications.len()
    }

    /// Images installed but not exposed so far.
    pub(crate) fn images_unexposed(&self) -> u64 {
        self.images_unexposed
    }

    /// NAK control group joins that failed (RC-15): those keys run
    /// without peer suppression input.
    pub(crate) fn control_join_failures(&self) -> u64 {
        self.control_join_failures
    }

    /// Endpoints some publication or subscription holds (tests).
    #[cfg(test)]
    pub(crate) fn held_endpoints(&self) -> usize {
        self.send_endpoints
            .iter()
            .filter(|entry| entry.users > 0)
            .count()
    }

    /// One publication less holds `endpoint`; the last one retires it.
    pub(crate) fn release_send_endpoint(&mut self, endpoint: EndpointId) {
        release(&mut self.send_endpoints, endpoint);
    }

    /// Hands `publication` and its data path to the agents: the receiver
    /// learns its alias, then the sender announces it (control path). The
    /// caller holds its send endpoint.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when an agent's ring is full; nothing
    /// is posted to the sender then.
    #[expect(
        clippy::too_many_arguments,
        reason = "the publication's parts, and its authenticated binding (karyos#648)"
    )]
    pub(crate) fn add_publication(
        &mut self,
        registration: u64,
        publication: Publication,
        mut outbound: Box<Outbound<T>>,
        guard: Option<(
            crate::agents::data::GuardSpec,
            crate::guard_ack::GuardSenderId,
        )>,
        roles: Option<Box<crate::membership::PublicationRoles>>,
        channel: SenderChannel,
        auth: Option<wire::PublicationBinding>,
    ) -> Result<(), DriverError> {
        let (spec, guard_sender) = guard.map_or((None, None), |(spec, id)| (Some(spec), Some(id)));
        let frontier = spec
            .as_ref()
            .map(|spec| SharedFrontier(std::sync::Arc::clone(&spec.frontier)));
        let (endpoint, alias) = (publication.endpoint, publication.alias);
        // Its later paths: each endpoint publishes the alias, so the
        // receiver hands that path's SMs and NAKs to the sender.
        let mut later = [None; LATER_PATHS];
        for (slot, path) in later.iter_mut().zip(outbound.route_endpoints().skip(1)) {
            *slot = Some(path);
        }
        let paths = || core::iter::once(endpoint).chain(later.into_iter().flatten());
        let mine = |key: &(EndpointId, Alias)| key.1 == alias && paths().any(|path| path == key.0);
        let (traced, lanes) = (
            trace::identity(&publication.identity, alias),
            publication.lane_count,
        );
        // One tracked publication per key: the sender's answers then name
        // exactly one entry, and a key freed locally while its old
        // publication is still being removed waits for it (#279 P1).
        if self.publications.iter().any(|entry| {
            entry.alias == alias && entry.paths().any(|held| paths().any(|path| path == held))
        }) {
            return Err(DriverError::NetworkBusy);
        }
        // One control endpoint holds at most one dynamic publication of a
        // stream, since a REGISTER names only its stream (design 2.5, 3.2
        // step 1); the sender refuses it too, this names why.
        if channel.registration.is_some()
            && self.publications.iter().any(|entry| {
                entry.alias.stream_id == alias.stream_id
                    && entry
                        .channel
                        .as_ref()
                        .is_some_and(|held| held.registration.is_some())
                    && entry.paths().any(|held| held == endpoint)
            })
        {
            return Err(DriverError::DynamicPublicationExists {
                stream_id: alias.stream_id,
            });
        }
        // Every destination of a dynamic publication needs a binding at
        // the sender, so the driver's dynamic publications together fit
        // `receiver_bindings` (karyos#941 item 2); one still being removed
        // counts until it is gone.
        if channel.registration.is_some() {
            let dynamic = self
                .publications
                .iter()
                .filter(|entry| {
                    entry
                        .channel
                        .as_ref()
                        .is_some_and(|held| held.registration.is_some())
                })
                .count();
            let needed = dynamic
                .checked_add(1)
                .and_then(|count| count.checked_mul(self.max_destinations));
            if needed.is_none_or(|needed| needed > self.receiver_bindings) {
                return Err(DriverError::ReceiverBindings {
                    needed: needed.unwrap_or(usize::MAX),
                    held: self.receiver_bindings,
                });
            }
        }
        // A reincarnating publication's key stays reserved for its next
        // incarnation, the only add that takes it.
        let others = || {
            self.reincarnations
                .iter()
                .filter(move |next| next.registration != registration)
        };
        if others().any(|next| {
            next.alias == alias
                && next
                    .held
                    .iter()
                    .any(|held| paths().any(|path| path == *held))
        }) {
            return Err(DriverError::NetworkBusy);
        }
        // Each path's alias takes room, held or stale. A queued alias of
        // one of its keys is superseded by the add below, so it takes none.
        // A reincarnating publication's paths keep their room, so its next
        // incarnation's add is not refused for a full table: counted once,
        // by its old entry while that is still being removed.
        let held = self
            .publications
            .iter()
            .map(|entry| entry.paths().count())
            .chain(
                others()
                    .filter(|next| {
                        !self
                            .publications
                            .iter()
                            .any(|entry| entry.registration == next.registration)
                    })
                    .map(|next| next.held.len()),
            )
            .try_fold(0usize, usize::checked_add);
        let stale_only = self
            .stale_aliases
            .iter()
            .filter(|key| {
                !mine(key)
                    && !self.publications.iter().any(|entry| {
                        entry.alias == key.1 && entry.paths().any(|path| path == key.0)
                    })
            })
            .count();
        let total = held
            .and_then(|held| held.checked_add(stale_only))
            .and_then(|held| held.checked_add(paths().count()));
        if total.is_none_or(|total| total > self.capacity) {
            return Err(DriverError::NetworkPublicationsFull);
        }
        // Each endpoint it sends on must hold its routes, queues and TX
        // slots with what its other publications hold and the control
        // reserve, or it could never open and would send nothing
        // (karyos#859).
        let demand = outbound.tx_demand();
        let per_destination = outbound.destination_demand();
        for &(path, need) in &demand {
            self.endpoint_room(path, need)?;
        }
        let mut published = 0usize;
        for path in paths() {
            // An authenticated publication's alias is bound first, so its
            // receivers' envelopes never reach the bare path (karyos#648).
            // In one command with its add (H8 R3-5).
            let authenticated = auth.is_some();
            let encrypted = auth.as_ref().is_some_and(|binding| binding.encrypted);
            let posted = self.links.receiver.post(|reply| {
                let add = AgentCommand::AddPublishedAlias {
                    reply,
                    endpoint: path,
                    alias,
                };
                if authenticated {
                    let published = if encrypted {
                        crate::agents::roles::Binding::EncPublished {
                            endpoint: path,
                            alias,
                        }
                    } else {
                        crate::agents::roles::Binding::Published {
                            endpoint: path,
                            alias,
                        }
                    };
                    AgentCommand::AddAuthenticated {
                        binding: Box::new(crate::agents::roles::AuthBinding(published)),
                        add: Box::new(add),
                    }
                } else {
                    add
                }
            });
            if posted.is_err()
                && authenticated
                && let Some(wire) = self.wire.as_mut()
            {
                wire.count_busy();
            }
            if posted.is_err() {
                // The paths already published are stale now; the capacity
                // check above leaves room for them.
                let mut stale = Stale {
                    queue: &mut self.stale_aliases,
                    overflows: &mut self.stale_overflows,
                };
                for path in paths().take(published) {
                    stale.queue_alias(path, alias);
                }
                return Err(DriverError::NetworkBusy);
            }
            // At most four paths: no overflow.
            if let Some(next) = published.checked_add(1) {
                published = next;
            }
        }
        // A key reused before its stale alias was posted: the new
        // `AddPublishedAlias`, now in the ring, supersedes it, and a removal
        // posted later would drop the new publication's alias. One posted
        // earlier precedes the add in the ring.
        self.stale_aliases.retain(|key| !mine(key));
        let admission = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
        outbound.set_admission_slot(std::sync::Arc::clone(&admission));
        // Its endpoints are held, so none has failed yet.
        let endpoints_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        outbound.set_endpoints_failed(std::sync::Arc::clone(&endpoints_failed));
        // Its remote guard is followed first, on the receiver; its keys
        // and abort authority reach the sender in the same command as the
        // publication, one ring slot (H8 R3-5).
        let (sender_binding, follow) = match auth {
            None => (None, None),
            Some(binding) => (Some(binding.sender), binding.follow),
        };
        let authenticated = sender_binding.is_some();
        let followed = follow.is_none_or(|(follow, _)| {
            self.links
                .receiver
                .post(|reply| AgentCommand::Authenticate {
                    reply,
                    binding: Box::new(crate::agents::roles::AuthBinding(follow)),
                })
                .is_ok()
        });
        let posted = if followed {
            self.links.sender.post(|reply| {
                let add = AgentCommand::AddPublication {
                    reply,
                    publication,
                    outbound,
                    guard: spec,
                    roles,
                };
                match sender_binding {
                    Some(binding) => AgentCommand::AddAuthenticated {
                        binding: Box::new(crate::agents::roles::AuthBinding(binding)),
                        add: Box::new(add),
                    },
                    None => add,
                }
            })
        } else {
            Err(crate::agents::AgentError::Busy(
                crate::agents::AgentKind::Receiver,
            ))
        };
        if posted.is_err() && authenticated {
            // A follow already posted is undone by its own installation
            // id, deferred if the ring is full; nothing else of the
            // refused admission was posted.
            if let Some(wire) = self.wire.as_mut() {
                wire.count_busy();
            }
            if let Some(unfollow) = self
                .wire
                .as_mut()
                .and_then(|wire| wire.unfollow(registration))
            {
                self.post_receiver_binding(Box::new(crate::agents::roles::AuthBinding(unfollow)));
            }
        }
        if posted.is_err() {
            // The receiver learned the aliases: they are stale now. The
            // capacity check above leaves room for them.
            let mut stale = Stale {
                queue: &mut self.stale_aliases,
                overflows: &mut self.stale_overflows,
            };
            for path in paths() {
                stale.queue_alias(path, alias);
            }
            return Err(DriverError::NetworkBusy);
        }
        self.compare_paths = true;
        self.guards_released = false;
        self.publications.push(NetPublication {
            registration,
            endpoint,
            later,
            watch: PathWatch::default(),
            alias,
            state: NetworkPublicationState::Adding,
            remove_posted: false,
            drained: false,
            session_posted: false,
            guard_sender,
            frontier,
            traced,
            lanes,
            demand,
            per_destination,
            adds_pending: Vec::with_capacity(self.max_destinations),
            etf_late_drop_reports: 0,
            limited: None,
            trace_closes: Vec::new(),
            linger: channel.linger,
            channel: Some(channel),
            reincarnating: false,
            history: DestinationHistory::new(self.max_destinations, guard_sender),
            admission,
            endpoints_failed,
        });
        Ok(())
    }

    /// Whether `endpoint` holds `need` more with what its publications
    /// hold and the control reserve (karyos#859). An endpoint not in the
    /// send table (none opened it for sending) is not checked.
    ///
    /// # Errors
    ///
    /// [`DriverError::EndpointCapacity`]: the first limit that `need`
    /// passes, with the endpoint's capacity and what it would take.
    fn endpoint_room(&self, endpoint: EndpointId, need: TxDemand) -> Result<(), DriverError> {
        let Some(capacity) = self
            .send_endpoints
            .iter()
            .find(|entry| entry.endpoint == endpoint)
            .map(|entry| entry.capacity)
        else {
            return Ok(());
        };
        let held = self
            .publications
            .iter()
            .flat_map(|entry| entry.demand.iter())
            .filter(|(held, _)| *held == endpoint)
            .fold(self.control_reserve, |sum, (_, demand)| sum.plus(*demand));
        let total = held.plus(need);
        for (limit, capacity, needed) in [
            (EndpointLimit::TxSlots, capacity.slots, total.slots),
            (EndpointLimit::Queues, capacity.queues, total.queues),
            (EndpointLimit::Routes, capacity.routes, total.routes),
        ] {
            if needed > capacity {
                return Err(DriverError::EndpointCapacity {
                    limit,
                    capacity,
                    needed,
                });
            }
        }
        Ok(())
    }

    /// The next schedule violation a sender reported, for the conductor to
    /// apply (timed-tx.md section 11, TT-6).
    pub(crate) fn pop_schedule_violation(&mut self) -> Option<ScheduleViolation> {
        self.schedule_violations.pending.pop()
    }

    /// The next late etf drop report a sender posted, for the conductor's
    /// error log (ADR-0109 point 7).
    pub(crate) fn pop_etf_late_report(&mut self) -> Option<EtfLateReport> {
        self.schedule_violations.etf_late.pop()
    }

    /// The next endpoint that failed for good, for the conductor's error log
    /// (karyos#1567).
    pub(crate) fn pop_failed_endpoint(&mut self) -> Option<FailedEndpoint> {
        self.failed_endpoints.pop()
    }

    /// What became of the control endpoints that failed for good.
    pub(crate) const fn control_recoveries(&self) -> ControlRecoveries {
        self.control_recovery.counters()
    }

    /// The next recovery of a control endpoint that ended, for the conductor's
    /// error log (ADR-0154 decision 6).
    pub(crate) fn pop_control_outcome(&mut self) -> Option<control_recovery::ControlOutcome> {
        self.control_recovery.pop_outcome()
    }

    /// The next half that stopped on a failure, for the conductor's error
    /// log (karyos#1572).
    pub(crate) fn pop_failed_half(&mut self) -> Option<FailedHalf> {
        self.failed_halves.pop()
    }

    /// The next half past the bound of the backend, for the conductor's error
    /// log.
    pub(crate) fn pop_overdue_half(&mut self) -> Option<OverdueHalf> {
        self.overdue_halves.pop()
    }

    /// The next endpoint that moved to a new port, for the conductor's error
    /// log.
    pub(crate) fn pop_moved_endpoint(&mut self) -> Option<MovedEndpoint> {
        self.moved_endpoints.pop()
    }

    /// Gives each new finding on the paths of a channel to `each`, for the
    /// conductor's error log (karyos#1711).
    pub(crate) fn take_path_reports(&mut self, mut each: impl FnMut(PathReport)) {
        if !std::mem::take(&mut self.path_reports) {
            return;
        }
        let publications = self.publications.iter_mut().map(|entry| {
            let channel = PathChannel::Publication {
                registration: entry.registration,
                alias: entry.alias,
            };
            (channel, entry.endpoint, entry.later, &mut entry.watch)
        });
        let subscriptions = self.subscriptions.iter_mut().map(|entry| {
            let channel = PathChannel::Subscription {
                endpoint: entry.endpoint,
                stream_id: entry.stream_id,
            };
            (channel, entry.endpoint, entry.later, &mut entry.watch)
        });
        for (channel, first, later, watch) in publications.chain(subscriptions) {
            let place = |place: usize| {
                let path = path_endpoints(first, &later).nth(place)?;
                self.endpoints.path_place(path)
            };
            while let Some(finding) = watch.report() {
                let (one, other) = finding.places();
                if let Some((address, interface)) = place(one) {
                    each(PathReport {
                        channel,
                        finding,
                        address,
                        other: other.and_then(place).map(|(address, _)| address),
                        interface,
                    });
                }
            }
        }
    }

    /// The channels whose paths are not all on interfaces of their own now.
    pub(crate) const fn channels_not_apart(&self) -> u64 {
        self.channels_not_apart
    }

    /// Compares the paths of the channels if an endpoint became active or stopped
    /// being so, or a channel was added or went.
    fn refresh_paths(&mut self) {
        let changed = self.endpoints.activity_changed();
        if changed || self.compare_paths {
            self.compare_paths();
        }
        if changed || self.follow_devices {
            self.follow_devices = self.follow_devices();
        }
    }

    /// Compares the paths of every channel to a group, by the interfaces that its
    /// active endpoints report (karyos#1711). It takes nothing away: both paths of
    /// one interface still work.
    fn compare_paths(&mut self) {
        self.compare_paths = false;
        let (endpoints, mut not_apart) = (&self.endpoints, 0_u64);
        let mut compare =
            |first, later: &[Option<EndpointId>; LATER_PATHS], watch: &mut PathWatch| {
                // Alone, whether its endpoint is active or not.
                if later.iter().all(Option::is_none) {
                    watch.clear();
                    return;
                }
                let mut paths = [None; MAX_PATHS];
                for (path, endpoint) in paths.iter_mut().zip(path_endpoints(first, later)) {
                    *path = endpoints.active_group_path(endpoint);
                }
                watch.compare(&paths, endpoints.isolates_paths());
                not_apart = not_apart.saturating_add(u64::from(watch.affected()));
            };
        for entry in &mut self.publications {
            // A refused one has given its endpoints back.
            if entry.state == NetworkPublicationState::Refused {
                entry.watch.clear();
            } else {
                compare(entry.endpoint, &entry.later, &mut entry.watch);
            }
        }
        for entry in &mut self.subscriptions {
            // One that is being removed is no channel any more.
            if entry.removing {
                entry.watch.clear();
            } else {
                compare(entry.endpoint, &entry.later, &mut entry.watch);
            }
        }
        self.channels_not_apart = not_apart;
        self.path_reports = not_apart > 0;
    }

    /// The late etf drop reports of the publication `registration`
    /// (ADR-0109 point 7); `None` for no such network publication.
    pub(crate) fn etf_late_drop_reports(&self, registration: u64) -> Option<u64> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| entry.etf_late_drop_reports)
    }

    /// Schedule violation reports dropped since the last call, for the
    /// driver's `schedule violations dropped` counter: past the bound, or
    /// naming no live publication or incarnation.
    pub(crate) fn take_schedule_violations_dropped(&mut self) -> u64 {
        core::mem::take(&mut self.schedule_violations.dropped)
    }

    /// A report the conductor found stale: its lane is gone, or in another
    /// incarnation.
    pub(crate) fn count_stale_schedule_violation(&mut self) {
        self.schedule_violations.drop_one();
    }

    /// A released guard sender to end, each once, and whether its gate ever ran.
    pub(crate) fn pop_released_guard(&mut self) -> Option<(crate::guard_ack::GuardSenderId, bool)> {
        self.released_guards.ids.pop()
    }

    /// Starts removing the publication `registration`; `false` when it is
    /// not a network publication. Its data path comes back later.
    pub(crate) fn remove_publication(
        &mut self,
        registration: u64,
        trace_closes: Vec<(Lane, u64)>,
    ) -> bool {
        // A reincarnation ends with its publication: nothing is added.
        let reincarnating = self.end_reincarnation(registration);
        // The last publication guarded by a remote guard unfollows it
        // (karyos#648).
        if let Some(unfollow) = self
            .wire
            .as_mut()
            .and_then(|wire| wire.unfollow(registration))
        {
            self.post_receiver_binding(Box::new(crate::agents::roles::AuthBinding(unfollow)));
        }
        let Some(entry) = self
            .publications
            .iter_mut()
            .find(|entry| entry.registration == registration)
        else {
            return reincarnating;
        };
        entry.reincarnating = false;
        // Its sender journals close first, in the same ring; a repeated
        // removal adds to the closes still pending, never replaces them.
        entry.trace_closes.extend(trace_closes);
        if entry.state == NetworkPublicationState::Refused {
            // Nothing reached the sender; its endpoint is released.
            self.publications
                .retain(|entry| entry.registration != registration);
            return true;
        }
        entry.state = NetworkPublicationState::Removing;
        let mut stale = Stale {
            queue: &mut self.stale_aliases,
            overflows: &mut self.stale_overflows,
        };
        post_removals(
            &self.links,
            &mut self.publications,
            &mut stale,
            self.publication_linger,
        );
        true
    }

    /// Why no publication can be added any more: an agent failed, or the
    /// network closed; `None` while it can.
    pub(crate) fn unusable(&self) -> Option<DriverError> {
        if let Some(agent) = self.failed {
            return Some(DriverError::NetworkAgent { agent });
        }
        matches!(self.agents, Agents::Closed).then_some(DriverError::NetworkUnavailable)
    }

    /// The publication identity of the image `handle` exposes (tests).
    #[cfg(test)]
    pub(crate) fn image_traced(
        &self,
        handle: &crate::embedded::AggregateHandle,
    ) -> Option<karyos_protocol::trace_hook::PublicationIdentity> {
        self.net_images
            .iter()
            .find(|image| {
                image
                    .exposed
                    .is_some_and(|exposed| exposed.registration() == handle.registration())
            })
            .map(|image| image.traced)
    }

    /// The network clock's reading.
    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Replaces the network clock, the agents' duty time (tests: a clock
    /// the test holds and steps; karyos#1067).
    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = clock;
    }

    /// A publication whose incarnation ended by a guard close, each once.
    pub(crate) fn pop_closed_session(&mut self) -> Option<u64> {
        self.closed_sessions.pop()
    }

    /// Starts the reincarnation of the network publication `registration`
    /// after a guard reopen, or once its guard's close ended its session
    /// (control path): one extra hold on each of its
    /// send endpoints, then its old session's removal, with no linger.
    /// Returns the estimated end of its alias's quarantine.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkAgent`] once an agent failed,
    /// [`DriverError::NetworkUnavailable`] once the network closed,
    /// [`DriverError::NetworkPublicationsFull`] past the reserved records,
    /// and [`DriverError::UnknownStream`] (naming the lane `stream`) for a
    /// publication not tracked or not added (refused or being removed).
    /// Nothing changes on error.
    pub(crate) fn start_reincarnation(
        &mut self,
        registration: u64,
        stream: u64,
        trace_closes: Vec<(Lane, u64)>,
    ) -> Result<u64, DriverError> {
        if let Some(error) = self.unusable() {
            return Err(error);
        }
        // One record per tracked publication, within the room reserved at
        // start.
        if self.reincarnations.len() >= self.reincarnations.capacity() {
            return Err(DriverError::NetworkPublicationsFull);
        }
        let unknown = DriverError::UnknownStream { stream };
        let entry = self
            .publications
            .iter_mut()
            .find(|entry| entry.registration == registration)
            .filter(|entry| {
                matches!(
                    entry.state,
                    NetworkPublicationState::Adding | NetworkPublicationState::Active
                ) && entry.channel.is_some()
            })
            .ok_or(unknown)?;
        let mut held = Vec::with_capacity(entry.paths().count());
        for path in entry.paths() {
            let Some(endpoint) = self
                .send_endpoints
                .iter_mut()
                .find(|endpoint| endpoint.endpoint == path)
            else {
                continue;
            };
            let Some(users) = endpoint.users.checked_add(1) else {
                for path in held {
                    release(&mut self.send_endpoints, path);
                }
                return Err(DriverError::NetworkEndpoint);
            };
            endpoint.users = users;
            held.push(path);
        }
        let channel = entry.channel.take().ok_or(unknown)?;
        entry.state = NetworkPublicationState::Removing;
        entry.reincarnating = true;
        // Its sender journals close first, in the same ring.
        entry.trace_closes.extend(trace_closes);
        let alias = entry.alias;
        self.reincarnations.push(Reincarnation {
            registration,
            alias,
            held,
            old: OldSender::Leaving,
            swapped: false,
            channel,
            history: None,
        });
        let mut stale = Stale {
            queue: &mut self.stale_aliases,
            overflows: &mut self.stale_overflows,
        };
        post_removals(
            &self.links,
            &mut self.publications,
            &mut stale,
            self.publication_linger,
        );
        self.now()
            .checked_add(self.alias_quarantine)
            .ok_or(DriverError::InvalidConfig)
    }

    /// Where the reincarnation of `registration` stands; `None` when it is
    /// not reincarnating.
    ///
    /// # Errors
    ///
    /// [`DriverError::InvalidConfig`] when the quarantine's end is past
    /// the clock's range.
    pub(crate) fn reincarnation(
        &self,
        registration: u64,
    ) -> Result<Option<ReincarnationPhase>, DriverError> {
        let Some(entry) = self
            .reincarnations
            .iter()
            .find(|entry| entry.registration == registration)
        else {
            return Ok(None);
        };
        let now = self.now();
        let ended = match entry.old {
            OldSender::Leaving => None,
            OldSender::Ended(at) => Some(at),
            OldSender::EndedWithoutTable => {
                return Ok(Some(ReincarnationPhase::DestinationsLost));
            }
        };
        let until_ns = ended
            .unwrap_or(now)
            .checked_add(self.alias_quarantine)
            .ok_or(DriverError::InvalidConfig)?;
        Ok(Some(if ended.is_some() && now >= until_ns {
            ReincarnationPhase::Ready {
                swapped: entry.swapped,
            }
        } else {
            ReincarnationPhase::Waiting { until_ns }
        }))
    }

    /// Records that the conductor swapped in the next incarnation's lanes
    /// of `registration`, and returns what its sender is added with.
    pub(crate) fn reincarnation_swapped(&mut self, registration: u64) -> Option<SenderChannel> {
        let entry = self
            .reincarnations
            .iter_mut()
            .find(|entry| entry.registration == registration)?;
        entry.swapped = true;
        Some(entry.channel.clone())
    }

    /// Ends the reincarnation of `registration`: its sender was posted, or
    /// its publication is removed. Releases the extra endpoint holds, and gives
    /// the next incarnation the history of the destinations; `false` when it
    /// was not reincarnating.
    pub(crate) fn end_reincarnation(&mut self, registration: u64) -> bool {
        let Some(index) = self
            .reincarnations
            .iter()
            .position(|entry| entry.registration == registration)
        else {
            return false;
        };
        let entry = self.reincarnations.swap_remove(index);
        for path in entry.held {
            release(&mut self.send_endpoints, path);
        }
        if let Some(history) = entry.history
            && let Some(next) = self
                .publications
                .iter_mut()
                .find(|next| next.registration == registration)
        {
            next.history = DestinationHistory {
                sender: next.history.sender,
                ..history
            };
        }
        true
    }

    /// Ends every reincarnation: the agents failed or stopped, so no next
    /// incarnation is added.
    fn end_reincarnations(&mut self) {
        for entry in self.reincarnations.drain(..) {
            for path in entry.held {
                release(&mut self.send_endpoints, path);
            }
        }
    }

    /// The state of the network publication `registration`.
    /// The admission state the sender of the network publication
    /// `registration` last observed (karyos#637); `None` before its first
    /// cycle, and for no such publication.
    pub(crate) fn publication_admission(
        &self,
        registration: u64,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        let entry = self
            .publications
            .iter()
            .find(|entry| entry.registration == registration)?;
        // When every path's endpoint failed for good the publication is
        // permanently stalled; report that directly so a client over IPC can
        // tell "slow" from "failed" (karyos#1571). Guard on Active so a
        // Refused publication (whose paths never opened) is not misreported.
        if entry.state == NetworkPublicationState::Active
            && entry
                .paths()
                .all(|path| self.endpoints.local_address(path).is_none())
        {
            return Some(karyos_protocol::cnc::NetworkAdmission::EndpointFailed);
        }
        karyos_protocol::cnc::NetworkAdmission::from_code(u64::from(
            entry.admission.load(std::sync::atomic::Ordering::Relaxed),
        ))
    }

    /// Posts the addition (`add`) or removal of `destination` to the sender
    /// of the network publication `registration` (karyos#630).
    ///
    /// # Errors
    ///
    /// [`DriverError::UnsupportedChannel`] for the addition of a multicast
    /// group; [`DriverError::InvalidConfig`] for no such active publication;
    /// [`DriverError::EndpointCapacity`] for an addition its endpoint
    /// cannot hold with what it holds and the additions not answered yet
    /// (karyos#859); [`DriverError::NetworkBusy`] when the sender's ring is
    /// full or `max_destinations`
    /// additions wait for their answer.
    pub(crate) fn change_destination(
        &mut self,
        registration: u64,
        destination: std::net::SocketAddr,
        add: bool,
    ) -> Result<(), DriverError> {
        // Its endpoint was not opened to send to groups. Refused here: the sender
        // would take the addition and then send nothing.
        if add && destination.ip().is_multicast() {
            return Err(DriverError::UnsupportedChannel);
        }
        let index = self
            .publications
            .iter()
            .position(|entry| {
                entry.registration == registration && entry.state == NetworkPublicationState::Active
            })
            .ok_or(DriverError::InvalidConfig)?;
        // Its sender knows the key of a receiver by its id alone: it would take
        // the address and send nothing there (karyos#1752).
        let unkeyed = self
            .publications
            .get(index)
            .and_then(|entry| entry.channel.as_ref())
            .is_some_and(|channel| {
                channel.auth.is_some()
                    && (channel.destinations.is_some() || channel.registration.is_some())
            });
        if add && unkeyed {
            return Err(DriverError::DestinationReceiverRequired);
        }
        let (endpoint, alias, per_destination, waiting) = self
            .publications
            .get(index)
            .map(|entry| {
                (
                    entry.endpoint,
                    entry.alias,
                    entry.per_destination,
                    entry.adds_pending.len(),
                )
            })
            .ok_or(DriverError::InvalidConfig)?;
        // An addition takes a route, its queues and slots once it opens:
        // checked here as at the add, and held from the post to its answer
        // so that additions in flight count too.
        let hold = per_destination.filter(|_| add);
        if let Some(need) = hold {
            if waiting >= self.max_destinations {
                return Err(DriverError::NetworkBusy);
            }
            self.endpoint_room(endpoint, need)?;
        }
        self.links
            .sender
            .post(|reply| AgentCommand::ChangeDestination {
                reply,
                endpoint,
                alias,
                registration,
                destination,
                add,
            })
            .map_err(|_| DriverError::NetworkBusy)?;
        if let (Some(need), Some(entry)) = (hold, self.publications.get_mut(index)) {
            entry.adds_pending.push(destination);
            entry.hold(endpoint, need, true);
        }
        Ok(())
    }

    /// The answers to the run-time destination changes of the network
    /// publication `registration`, oldest first, taken.
    pub(crate) fn take_destination_changes(
        &mut self,
        registration: u64,
    ) -> Vec<(std::net::SocketAddr, crate::agents::data::DestinationChange)> {
        let history = match self
            .publications
            .iter_mut()
            .find(|entry| entry.registration == registration)
        {
            Some(entry) => Some(&mut entry.history),
            None => self
                .reincarnations
                .iter_mut()
                .find(|entry| entry.registration == registration)
                .and_then(|entry| entry.history.as_mut()),
        };
        history
            .map(|history| history.changes.drain(..).collect())
            .unwrap_or_default()
    }

    /// The history of the destinations of `registration`, also while no
    /// incarnation of it has an entry.
    fn destination_history(&self, registration: u64) -> Option<&DestinationHistory> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| &entry.history)
            .or_else(|| {
                self.reincarnations
                    .iter()
                    .find(|entry| entry.registration == registration)
                    .and_then(|entry| entry.history.as_ref())
            })
    }

    /// How many answers to the changes of the network publication
    /// `registration` were overwritten before they were taken (karyos#1753).
    pub(crate) fn changes_overwritten(&self, registration: u64) -> u64 {
        self.destination_history(registration)
            .map_or(0, |history| history.changes_overwritten)
    }

    /// How many removals of the network publication `registration` were
    /// overwritten by newer ones in its history (karyos#630).
    pub(crate) fn removals_overwritten(&self, registration: u64) -> u64 {
        self.destination_history(registration)
            .map_or(0, |history| history.overwritten)
    }

    /// The destinations the sender of the network publication
    /// `registration` removed, the newest `max_destinations` in order, with
    /// why (karyos#630).
    pub(crate) fn removed_destinations(
        &self,
        registration: u64,
    ) -> Vec<crate::agents::data::DestinationRemoval> {
        self.destination_history(registration)
            .map(|history| history.removed.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Posts the sender's `SenderAbortEnded` for incarnation `incarnation`
    /// of the publication `registration` into the sender agent's event
    /// ring, where the conductor's duty takes it as any agent event
    /// (tests): returns whether the ring took it.
    #[cfg(test)]
    pub(crate) fn post_abort_ended(&self, registration: u64, incarnation: u64) -> bool {
        let Some(entry) = self
            .publications
            .iter()
            .find(|entry| entry.registration == registration)
        else {
            return false;
        };
        self.links.sender.post_event(AgentEvent::SenderAbortEnded {
            endpoint: entry.endpoint,
            alias: entry.alias,
            identity: karyos_protocol::network::Identity {
                driver_id: entry.traced.driver,
                registration_id: registration,
                incarnation,
            },
            interrupted: true,
            lanes: None,
        })
    }

    /// Posts, as the sender, the end of the publication `registration` without
    /// its data path: removed, or `refused` (tests). Returns whether the ring
    /// took it.
    #[cfg(test)]
    pub(crate) fn post_ended_without_table(&self, registration: u64, refused: bool) -> bool {
        let Some((endpoint, alias)) = self.key_of(registration) else {
            return false;
        };
        self.links.sender.post_event(if refused {
            AgentEvent::PublicationRefused {
                agent: AgentKind::Sender,
                endpoint,
                alias,
                registration,
            }
        } else {
            AgentEvent::PublicationRemoved {
                endpoint,
                alias,
                registration,
                outbound: None,
            }
        })
    }

    /// Posts, as the sender, a request to reset the endpoint of the publication
    /// `registration` (tests). Returns whether the ring took it.
    #[cfg(test)]
    pub(crate) fn post_reset_request(&self, registration: u64) -> bool {
        self.key_of(registration).is_some_and(|(endpoint, _)| {
            self.links.sender.post_event(AgentEvent::ResetRequested {
                endpoint,
                standing: None,
            })
        })
    }

    /// The endpoint and alias of the publication `registration` (tests).
    #[cfg(test)]
    pub(crate) fn key_of(&self, registration: u64) -> Option<(EndpointId, Alias)> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| (entry.endpoint, entry.alias))
    }

    /// Whether the Shared sender holds a session of `alias` on
    /// `endpoint`, and whether its receiver still publishes it (tests).
    #[cfg(test)]
    pub(crate) fn alias_held(&self, endpoint: EndpointId, alias: Alias) -> Option<(bool, bool)> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.alias_held(endpoint, alias)),
            Agents::Threads(_) | Agents::Closed => None,
        }
    }

    /// The incarnation of the publication `registration` (tests).
    #[cfg(test)]
    pub(crate) fn incarnation_of(&self, registration: u64) -> Option<u64> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| entry.traced.incarnation)
    }

    pub(crate) fn publication_state(&self, registration: u64) -> Option<NetworkPublicationState> {
        if self
            .reincarnations
            .iter()
            .any(|entry| entry.registration == registration)
        {
            return Some(NetworkPublicationState::Reincarnating);
        }
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| match (entry.state, entry.limited) {
                (NetworkPublicationState::Active, _)
                    if entry
                        .paths()
                        .all(|path| self.endpoints.local_address(path).is_none()) =>
                {
                    NetworkPublicationState::EndpointFailed
                }
                (NetworkPublicationState::Active, Some(limit)) => {
                    NetworkPublicationState::Limited(limit)
                }
                (state, _) => state,
            })
    }

    /// One conductor cycle of network work at the network clock's reading:
    /// the agents when they share this thread, then their events, then the
    /// backend's own work. Returns the work done.
    ///
    /// # Errors
    ///
    /// [`DriverError::BackendEnded`] once, when the backend says that nothing
    /// is left to serve; [`DriverError::NetworkAgent`] once an agent failed
    /// (DN-9), and on every later cycle; [`DriverError::WorkCountOverflow`].
    pub(crate) fn duty(&mut self, lanes: &mut LaneSource<'_>) -> Result<u32, DriverError> {
        let now = (self.clock)();
        let done = self.cycle(now, lanes);
        // Also after an agent has failed: the other endpoints of the backend
        // still need it (ADR-0145 rule 9). Its error wins, because it comes
        // only once and ends the driver.
        let closed = matches!(self.agents, Agents::Closed);
        if !closed && !self.endpoints.poll_backend(now) && !self.ended {
            self.ended = true;
            return Err(DriverError::BackendEnded);
        }
        done
    }

    /// The part of [`Self::duty`] before the backend's.
    fn cycle(&mut self, now: u64, lanes: &mut LaneSource<'_>) -> Result<u32, DriverError> {
        if let Some(agent) = self.failed {
            // The other agent can run on, on its own thread, and fail later.
            if !self.guards_released {
                self.release_guard_senders(self.gates_stopped());
            }
            self.read_failed_halves();
            // A channel can still be removed.
            self.refresh_paths();
            return Err(DriverError::NetworkAgent { agent });
        }
        self.wire_duty();
        let work = match &mut self.agents {
            // The receiver first, as on a shared runner thread.
            Agents::Shared(agents) => guarded(AgentKind::Receiver, || {
                agents
                    .receiver
                    .do_work(&mut self.shared_halves.receiver, now)
            })
            .map_err(|_| AgentKind::Receiver)
            .and_then(|received| {
                guarded(AgentKind::Sender, || {
                    agents.sender.do_work(&mut self.shared_halves.sender, now)
                })
                .map_err(|_| AgentKind::Sender)
                .map(|sent| (received, sent))
            }),
            Agents::Threads(runner) => match runner.failed().first() {
                Some(agent) => Err(*agent),
                None => Ok((0, 0)),
            },
            Agents::Closed => return Ok(0),
        };
        let (received, sent) = match work {
            Ok(work) => work,
            Err(agent) => {
                // A failed agent never answers again (DN-9). Every tracked
                // guard sender ends if the gates stopped, and a close waits
                // for it until its endpoints are gone (karyos#1758).
                if let Agents::Shared(agents) = &self.agents {
                    agents.last_reports(&mut self.shared_halves);
                    // Both give their halves back now, as on a shared
                    // runner thread (ADR-0145 rule 4).
                    self.returned_halves = self.shared_halves.take_halves();
                }
                self.failed = Some(agent);
                self.failure_unlogged = true;
                self.read_failed_halves();
                self.release_guard_senders(self.gates_stopped());
                self.end_reincarnations();
                // A channel can have been removed since the last cycle.
                self.refresh_paths();
                return Err(DriverError::NetworkAgent { agent });
            }
        };
        // The endpoint table before the removals below: the calls that it owes
        // the agents take the room that they have just made. With agents on
        // their own threads the commands of clients can still come before.
        // Answers about endpoints go to the table, which also serves the
        // sender's reset requests at the network clock (W-f); publication
        // answers update the publications.
        let mut events = Some(0u32);
        #[cfg(test)]
        let mut reopened = Some(self.reopened);
        let mut refusals = self.subscription_refusals;
        let violations = &mut self.schedule_violations;
        let control_recovery = &mut self.control_recovery;
        let failed_endpoints = &mut self.failed_endpoints;
        let failed_halves = &mut self.failed_halves;
        let overdue_halves = &mut self.overdue_halves;
        let moved_endpoints = &mut self.moved_endpoints;
        let compare_paths = &mut self.compare_paths;
        let closed_sessions = &mut self.closed_sessions;
        let (publications, send_endpoints, released, trace_events, reincarnations, cells) = (
            &mut self.publications,
            &mut self.send_endpoints,
            &mut self.released_guards,
            &mut self.trace_events,
            &mut self.reincarnations,
            &mut self.cells,
        );
        // The removal's end is read when its answer is applied, not at the
        // cycle's start.
        let clock = self.clock;
        let mut stale = Stale {
            queue: &mut self.stale_aliases,
            overflows: &mut self.stale_overflows,
        };
        self.endpoints.poll(
            &self.links,
            now,
            |event| {
                if let crate::agents::endpoints::EndpointEvent::Reopened { .. } = event {
                    #[cfg(test)]
                    {
                        reopened = reopened.and_then(|count| count.checked_add(1));
                    }
                }
                failed_halves.extend(FailedHalf::of(&event, true));
                if let crate::agents::endpoints::EndpointEvent::HalfOverdue {
                    endpoint,
                    agent,
                    bound,
                } = event
                {
                    overdue_halves.push(OverdueHalf {
                        endpoint,
                        agent,
                        bound,
                    });
                }
                if let crate::agents::endpoints::EndpointEvent::Moved { endpoint, from, to } = event
                {
                    moved_endpoints.push(MovedEndpoint { endpoint, from, to });
                }
                if let crate::agents::endpoints::EndpointEvent::Failed { endpoint, error } = event {
                    failed_endpoints.push(FailedEndpoint {
                        endpoint,
                        error,
                        held: None,
                        joined: None,
                        key: None,
                        replaced: false,
                    });
                }
                events = events.and_then(|count| count.checked_add(1));
            },
            |event| {
                if let AgentEvent::Configured {
                    accepted: false,
                    subscription: Some(_),
                    ..
                } = event
                    && let Some(count) = refusals.checked_add(1)
                {
                    refusals = count;
                }
                if let AgentEvent::ControlPathsLost { failed, images } = event {
                    control_recovery.paths_lost(failed, images);
                    return;
                }
                let Some(event) =
                    trace::TraceEvent::route(event, |traced| trace_events.push(traced))
                else {
                    return;
                };
                *compare_paths |= matches!(
                    event,
                    AgentEvent::PublicationRefused { .. } | AgentEvent::PublicationRemoved { .. }
                );
                // What the trace journals need of a publication's answer:
                // its activation, and its identity once it is gone.
                let added = match &event {
                    AgentEvent::PublicationAdded { registration, .. } => Some(*registration),
                    _ => None,
                };
                if let AgentEvent::PublicationRemoved {
                    endpoint,
                    alias,
                    registration,
                    ..
                } = &event
                    && let Some(entry) = publications.iter().find(|entry| {
                        (entry.endpoint, entry.alias, entry.registration)
                            == (*endpoint, *alias, *registration)
                    })
                {
                    trace_events.push(trace::TraceEvent::PublicationRemoved {
                        traced: entry.traced,
                    });
                }
                publication_answer(
                    publications,
                    send_endpoints,
                    &mut stale,
                    (released, cells, &mut *violations),
                    (reincarnations, closed_sessions, clock),
                    event,
                );
                if let Some(registration) = added
                    && publications.iter().any(|entry| {
                        entry.registration == registration
                            && entry.state == NetworkPublicationState::Active
                    })
                {
                    trace_events.push(trace::TraceEvent::PublicationActive { registration });
                }
            },
        );
        #[cfg(test)]
        if let Some(count) = reopened {
            self.reopened = count;
        }
        self.subscription_refusals = refusals;
        // Sync the local address for endpoints that moved to a new port on
        // reset (karyos#1571): self.moved_endpoints is populated by poll.
        for moved in &self.moved_endpoints {
            if let Some(row) = self
                .send_endpoints
                .iter_mut()
                .find(|r| r.endpoint == moved.endpoint)
            {
                row.local = moved.to;
            }
        }
        // An endpoint that failed for good is gone from the table: nothing
        // shares it any more, and the next hold of its address opens a new
        // one (karyos#1567). Its users' releases then find no row.
        if !self.failed_endpoints.is_empty() {
            let failed = &mut self.failed_endpoints;
            self.send_endpoints.retain(|row| {
                let failure = failed.iter_mut().find(|held| held.endpoint == row.endpoint);
                let gone = failure.is_some();
                if let Some(failure) = failure {
                    failure.held = Some((row.local, row.users));
                    failure.joined = row.groups.joined().map(|group| (row.bind, group));
                    failure.key = Some((row.bind, row.purpose));
                }
                !gone
            });
            // In every state: one that its sender has not taken yet shows it from
            // the first cycle there.
            for entry in &self.publications {
                if entry
                    .paths()
                    .all(|path| self.endpoints.local_address(path).is_none())
                {
                    entry
                        .endpoints_failed
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            self.note_failed_controls(now);
        }
        // Before the news of a control endpoint, which can take the room of a
        // small ring.
        self.finish_removals();
        self.recover_controls(now);
        self.reopen_controls(now);
        self.retry_path_sockets(now);
        self.watch_interfaces(now);
        // A send endpoint no publication holds any more retires; one not
        // active yet is tried again next cycle.
        let (endpoints, links) = (&mut self.endpoints, &self.links);
        self.send_endpoints
            .retain(|entry| entry.users > 0 || endpoints.retire(links, entry.endpoint).is_err());
        // Unsubscriptions the full ring refused earlier.
        // (None in steady state: nothing is taken or freed then.)
        // Retried in place, keeping the preallocated buffer.
        let mut index = 0;
        while let Some(&subscription) = self.pending_unsubscribe.get(index) {
            if self.remove_subscription(subscription).is_ok() {
                self.pending_unsubscribe.swap_remove(index);
            } else {
                // Below the buffer's length, which fits in usize.
                let Some(next) = index.checked_add(1) else {
                    break;
                };
                index = next;
            }
        }
        // Once nothing more goes in this cycle.
        self.refresh_paths();
        // Removals the full ring refused earlier.
        let mut stale = Stale {
            queue: &mut self.stale_aliases,
            overflows: &mut self.stale_overflows,
        };
        post_removals(
            &self.links,
            &mut self.publications,
            &mut stale,
            self.publication_linger,
        );
        self.retry_later_subscriptions(now);
        #[cfg(test)]
        self.check_path_stages();
        // Unexposed images' terms are prepared here; exposed ones are
        // streams the conductor drives.
        for image in &mut self.net_images {
            for conductor in &mut image.conductors {
                let _ = conductor.duty_cycle();
            }
        }
        // Image events go to the conductor, which exposes and retires the
        // images' streams (W3).
        let image_events = &mut self.image_events;
        let images = self.images.poll(&self.links.sessions, lanes, |event| {
            image_events.push(event)
        });
        let overflow = DriverError::WorkCountOverflow {
            count: received,
            delta: sent,
        };
        let retried = u32::from(self.endpoints.retried());
        [sent, events.ok_or(overflow)?, retried, images]
            .into_iter()
            .try_fold(received, u32::checked_add)
            .ok_or(overflow)
    }

    /// Reads the failed halves that the agents have reported, once one of
    /// them has failed: the endpoint table is polled no more. The report can
    /// name the cause of that failure (karyos#1585).
    fn read_failed_halves(&mut self) {
        let failed_halves = &mut self.failed_halves;
        self.endpoints.read_failed_halves(&self.links, |event| {
            failed_halves.extend(FailedHalf::of(&event, false));
        });
    }

    /// Stops the agents, reclaims every endpoint and drains the image
    /// table at the network clock's reading (control path; at most once,
    /// later calls report nothing). It waits for the backend to finish the
    /// endpoints ([`Endpoints::reclaim`]).
    pub(crate) fn close(&mut self, lanes: &mut LaneSource<'_>) -> NetworkShutdown<T, B> {
        let now = (self.clock)();
        let mut shutdown = NetworkShutdown::default();
        let mut stopped_halves = Vec::new();
        // None on a later call, also when a late agent left the table full.
        let open = match self.agents {
            Agents::Closed => 0,
            Agents::Shared(_) | Agents::Threads(_) => self.endpoints.len(),
        };
        let agents = match core::mem::replace(&mut self.agents, Agents::Closed) {
            Agents::Shared(mut agents) => {
                self.links.sender.request_stop();
                self.links.receiver.request_stop();
                // The agents see their flags at the start of a cycle; a
                // failed agent is not run again.
                if self.failed.is_none() {
                    if let Err(error) = guarded(AgentKind::Receiver, || {
                        (&mut agents.receiver as &mut dyn Stop<B>)
                            .cycle(&mut self.shared_halves.receiver, now)
                    }) {
                        shutdown.failures.push(error);
                    }
                    if let Err(error) = guarded(AgentKind::Sender, || {
                        (&mut agents.sender as &mut dyn Stop<B>)
                            .cycle(&mut self.shared_halves.sender, now)
                    }) {
                        shutdown.failures.push(error);
                    }
                    agents.last_reports(&mut self.shared_halves);
                }
                stopped_halves = core::mem::take(&mut self.returned_halves);
                stopped_halves.extend(self.shared_halves.take_halves());
                Some(*agents)
            }
            Agents::Threads(runner) => {
                let mut stopped = runner.stop();
                shutdown.failures.append(&mut stopped.failures);
                shutdown.late.append(&mut stopped.late);
                stopped_halves = core::mem::take(&mut stopped.halves);
                stopped.into_agents()
            }
            Agents::Closed => None,
        };
        if let Some(mut agents) = agents {
            self.cells.extend(agents.take_cells());
            shutdown.agents_stopped = agents.is_stopped();
            let failed = &mut self.failed_endpoints;
            let failed_halves = &mut self.failed_halves;
            let on_event = |event| {
                failed_halves.extend(FailedHalf::of(&event, false));
                if let crate::agents::endpoints::EndpointEvent::Failed { endpoint, error } = event {
                    failed.push(FailedEndpoint {
                        endpoint,
                        error,
                        held: None,
                        joined: None,
                        key: None,
                        replaced: false,
                    });
                }
            };
            shutdown.endpoints_retired =
                self.endpoints
                    .reclaim(&self.links, agents, stopped_halves, self.clock, on_event);
        } else {
            // An agent that did not stop in time: nothing is reclaimed.
            self.read_failed_halves();
        }
        // At most the open ones retired.
        if let Some(dropped) = open.checked_sub(shutdown.endpoints_retired) {
            shutdown.endpoints_dropped = dropped;
        }
        let _ = self.images.poll(&self.links.sessions, lanes, |_| {});
        // The agents are gone: every tracked guard sender is released for
        // the conductor to deregister. A sender thread still running past
        // the stop timeout may still run its gates, so they are left as
        // they are.
        let sender_late = shutdown
            .late
            .iter()
            .any(|late| late.kinds().contains(&AgentKind::Sender));
        self.release_guard_senders(!sender_late);
        self.end_reincarnations();
        shutdown
    }

    /// Each endpoint's effective capabilities of its current epoch, and the
    /// opens and reopens a required capability refused (M3).
    pub(crate) fn endpoint_capabilities(
        &self,
    ) -> (
        impl Iterator<
            Item = (
                EndpointId,
                &karyos_io::sockets::endpoint::CapabilitySnapshot,
            ),
        > + '_,
        u64,
    ) {
        (self.endpoints.capabilities(), self.endpoints.missing())
    }

    /// The agent that failed (DN-9), once, for the error log.
    pub(crate) fn take_agent_failure(&mut self) -> Option<AgentKind> {
        let unlogged = core::mem::take(&mut self.failure_unlogged);
        self.failed.filter(|_| unlogged)
    }

    /// The agents' CnC cells taken back at the close, for the conductor to
    /// free; an agent that did not come back keeps its cells.
    pub(crate) fn take_cells(&mut self) -> Vec<Counter> {
        let mut cells = core::mem::take(&mut self.cells);
        cells.extend(self.images.take_released());
        cells
    }

    /// Reads the backend's own counters into their cells
    /// (`crate::backend_counters`), in every state of the network.
    pub(crate) fn read_backend_counters(&mut self) {
        let endpoints = &mut self.endpoints;
        self.backend_cells
            .read(|values| endpoints.read_backend_counters(values));
    }

    /// The cells of the backend's own counters, for the conductor to free at
    /// the close; no later read is made.
    pub(crate) fn take_backend_cells(&mut self) -> impl Iterator<Item = Counter> + use<T, B> {
        self.backend_cells.take()
    }

    /// Whether no sender gate runs again, once an agent failed: the gates stop only with
    /// the sender. A shared thread runs neither agent again, while a dedicated sender
    /// thread runs on after a receiver failure (#381 review P1), and can fail in any
    /// later cycle. A thread's FAILED is read with Acquire, after its gate's last store.
    pub(crate) fn gates_stopped(&self) -> bool {
        match &self.agents {
            Agents::Threads(runner) => runner.has_failed(AgentKind::Sender),
            Agents::Shared(_) | Agents::Closed => true,
        }
    }

    /// Moves the guard sender of every tracked publication to the released
    /// list (agents stopped or failed) with `gates_stopped`: no sender gate runs
    /// again, so the conductor ends them, and each lane a gate did not finish is
    /// superseded. Without it they stay live.
    fn release_guard_senders(&mut self, gates_stopped: bool) {
        if !gates_stopped {
            return;
        }
        self.guards_released = true;
        for entry in &mut self.publications {
            if let Some(id) = entry.release_guard() {
                self.released_guards.push(id, true);
            }
        }
    }

    /// Counts a guard sender the conductor could not deregister.
    pub(crate) fn count_guard_deregister_failure(&mut self) {
        if let Some(count) = self.guard_deregister_failures.checked_add(1) {
            self.guard_deregister_failures = count;
        }
    }

    /// Released guard senders dropped for a full list, and deregistrations
    /// that failed (tests).
    #[cfg(test)]
    pub(crate) fn guard_release_counts(&self) -> (u64, u64) {
        (self.released_guards.dropped, self.guard_deregister_failures)
    }

    /// Whether the network publication `registration` still holds its
    /// stream: tracked, and the sender still serves it (its removal
    /// lingers until `PublicationRemoved`). A failed or stopped sender
    /// holds nothing (driver-network-agents.md §7: no linger).
    pub(crate) fn holds_publication(&self, registration: u64) -> bool {
        self.failed.is_none()
            && !matches!(self.agents, Agents::Closed)
            && self
                .publications
                .iter()
                .any(|entry| entry.registration == registration)
    }

    /// Whether the agents still run.
    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        !matches!(self.agents, Agents::Closed)
    }

    /// The endpoint and alias of the network publication `registration`,
    /// for tests.
    #[cfg(test)]
    pub(crate) fn publication_route(&self, registration: u64) -> Option<(EndpointId, Alias)> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| (entry.endpoint, entry.alias))
    }

    /// The Shared agents' counters, for test diagnostics.
    #[cfg(test)]
    pub(crate) fn agent_counters(&self) -> String {
        match &self.agents {
            Agents::Shared(agents) => format!(
                "sender {:?} send_sessions {:?} outbound0 {:?} receiver {:?} images {:?}",
                agents.sender.counters(),
                agents.sender.session_counters(),
                agents.sender.outbound_counters(0),
                agents.receiver.counters(),
                self.images.counters()
            ),
            _ => String::new(),
        }
    }

    /// Whether the Shared receiver's entry of `subscription` is multicast,
    /// once it has read the command (tests).
    #[cfg(test)]
    pub(crate) fn receiver_multicast(&self, subscription: NetworkSubscription) -> Option<bool> {
        match &self.agents {
            Agents::Shared(agents) => agents
                .receiver
                .subscription_multicast(subscription.endpoint, subscription.stream_id),
            _ => None,
        }
    }

    /// The Shared receiver's session table, ignored controls and path
    /// counters, for a test's failure message (karyos#1067).
    #[cfg(test)]
    pub(crate) fn receiver_sessions_debug(&self) -> String {
        match &self.agents {
            Agents::Shared(agents) => format!(
                "{} boot {:x} naks {}",
                agents.receiver.sessions_debug(),
                agents.receiver.boot_id_debug(),
                agents.sender.nak_debug()
            ),
            _ => String::new(),
        }
    }

    /// Makes the sender drop the NAKs of one receiver, by its boot id,
    /// that ask for a range in `held`, and answer every other (`None`:
    /// answer all) (tests, Shared mode only).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn sender_ignores_naks_of(
        &mut self,
        held: Option<([u64; 2], crate::agents::roles::HeldRanges)>,
    ) {
        if let Agents::Shared(agents) = &mut self.agents {
            agents.sender.ignore_naks_of(held);
        }
    }

    /// Loses the first arrival of the receiver's DATA datagram at each
    /// term offset of `at`, in the first term: a hole planted by position
    /// (tests, Shared mode only).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn drop_receiver_data_at(&mut self, at: &[u32]) {
        if let Agents::Shared(agents) = &mut self.agents {
            agents.receiver.drop_data_at(at);
        }
    }

    /// Makes the receiver's `drop_receiver_data` record what it loses in
    /// `held` (tests, Shared mode only).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn share_dropped_data(&mut self, held: crate::agents::roles::HeldRanges) {
        if let Agents::Shared(agents) = &mut self.agents {
            agents.receiver.share_dropped(held);
        }
    }

    /// The Shared receiver's boot id, for tests.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn receiver_boot_id(&self) -> Option<[u64; 2]> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.receiver.boot_id()),
            _ => None,
        }
    }

    /// The Shared receiver's authenticated multicast image floors, for
    /// tests.
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast end-to-end tests")
    )]
    pub(crate) fn image_floors(&self) -> Vec<crate::wire_auth::SeqFloor> {
        match &self.agents {
            Agents::Shared(agents) => agents.receiver.image_floors(),
            _ => Vec::new(),
        }
    }

    /// The Shared receiver agent's counters, for tests.
    #[cfg(test)]
    pub(crate) fn receiver_counters(&self) -> Option<crate::agents::roles::ReceiverCounters> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.receiver.counters()),
            _ => None,
        }
    }

    /// The Shared sender's role, for tests.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn sender_role(&mut self) -> Option<&mut crate::agents::roles::SenderRole<T>> {
        match &mut self.agents {
            Agents::Shared(agents) => Some(agents.sender.role_mut()),
            _ => None,
        }
    }

    /// The Shared receiver's role, for tests.
    #[cfg(test)]
    pub(crate) fn receiver_role(&mut self) -> Option<&mut crate::agents::roles::ReceiverRole<T>> {
        match &mut self.agents {
            Agents::Shared(agents) => Some(agents.receiver.role_mut()),
            _ => None,
        }
    }

    /// The Shared receiver's retired images whose `StorageReclaimed` it
    /// handled, for tests.
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux image process tests (n5)")
    )]
    pub(crate) fn receiver_reclaimed_tombstones(&self) -> Option<usize> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.receiver.reclaimed_tombstones()),
            _ => None,
        }
    }

    /// The driver's dynamic registration counters, in Shared mode (tests).
    #[cfg(test)]
    pub(crate) fn registration_counters(
        &self,
    ) -> Option<crate::sessions::register::RegistrationCounters> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.sender.registration_counters()),
            _ => None,
        }
    }

    /// The sender agent's counters, in Shared mode (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast test (T9)")
    )]
    pub(crate) fn sender_counters(&self) -> Option<crate::agents::roles::SenderCounters> {
        match &self.agents {
            Agents::Shared(agents) => Some(agents.sender.counters()),
            _ => None,
        }
    }

    /// Per path of the network publication `registration`, the receivers
    /// whose SMs reached the sender there, in Shared mode (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux two-path test")
    )]
    pub(crate) fn publication_path_bindings(&self, registration: u64) -> Vec<usize> {
        let (Some(entry), Agents::Shared(agents)) = (
            self.publications
                .iter()
                .find(|entry| entry.registration == registration),
            &self.agents,
        ) else {
            return Vec::new();
        };
        entry
            .paths()
            .map(|path| agents.sender.confirmed_bindings(path, entry.alias))
            .collect()
    }

    /// Whether a path of the network publication `registration` has an
    /// established send session, in Shared mode (tests).
    #[cfg(test)]
    pub(crate) fn publication_established(&self, registration: u64) -> bool {
        let (Some(entry), Agents::Shared(agents)) = (
            self.publications
                .iter()
                .find(|entry| entry.registration == registration),
            &self.agents,
        ) else {
            return false;
        };
        entry
            .paths()
            .any(|path| agents.sender.session_established(path, entry.alias))
    }

    /// The endpoint of each path of the network publication
    /// `registration`, the founding one first (tests).
    #[cfg(test)]
    pub(crate) fn publication_paths(&self, registration: u64) -> Vec<EndpointId> {
        self.publications
            .iter()
            .find(|entry| entry.registration == registration)
            .map(|entry| entry.paths().collect())
            .unwrap_or_default()
    }

    /// Whether the Shared receiver has `alias` published on `endpoint`
    /// (tests).
    #[cfg(test)]
    pub(crate) fn receiver_published(&self, endpoint: EndpointId, alias: Alias) -> bool {
        match &self.agents {
            Agents::Shared(agents) => agents.receiver.is_published(endpoint, alias),
            _ => false,
        }
    }

    /// Endpoint resets completed so far, for tests.
    #[cfg(test)]
    pub(crate) fn reopened(&self) -> u64 {
        self.reopened
    }

    /// Images in the image table, for tests.
    #[cfg(test)]
    pub(crate) fn image_count(&self) -> usize {
        self.images.len()
    }

    /// Term bytes the image table charges to its storage budget, for
    /// tests.
    #[cfg(test)]
    pub(crate) fn image_charge(&self) -> u64 {
        self.images.charged()
    }

    /// The image table's counters, for tests.
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux image process tests (n5)")
    )]
    pub(crate) fn image_counters(&self) -> crate::agents::images::ImageCounters {
        self.images.counters()
    }

    /// Stale aliases that found the queue full, for tests.
    #[cfg(test)]
    pub(crate) fn stale_overflows(&self) -> u64 {
        self.stale_overflows
    }

    /// Stale aliases still queued, for tests.
    #[cfg(test)]
    pub(crate) fn stale_queued(&self) -> usize {
        self.stale_aliases.len()
    }

    /// Publications holding send endpoints, over all of them, for tests.
    #[cfg(test)]
    pub(crate) fn send_endpoint_users(&self) -> usize {
        self.send_endpoints.iter().map(|entry| entry.users).sum()
    }

    /// The send endpoints held, for tests.
    #[cfg(test)]
    pub(crate) fn send_endpoints(&self) -> usize {
        self.send_endpoints.len()
    }

    /// The agents whose thread has failed, without a cycle (tests).
    #[cfg(test)]
    pub(crate) fn failed_threads(&self) -> Vec<AgentKind> {
        match &self.agents {
            Agents::Threads(runner) => runner.failed(),
            Agents::Shared(_) | Agents::Closed => Vec::new(),
        }
    }

    /// The links, for tests that talk to the agents directly.
    #[cfg(test)]
    pub(crate) fn links(&self) -> &AgentLinks<B, T> {
        &self.links
    }

    /// What its publications hold of each send endpoint, by the driver's
    /// accounting (tests, karyos#859): `(endpoint, demand)` per endpoint
    /// held.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> Vec<(EndpointId, TxDemand)> {
        self.send_endpoints
            .iter()
            .map(|entry| {
                let held = self
                    .publications
                    .iter()
                    .flat_map(|publication| publication.demand.iter())
                    .filter(|(held, _)| *held == entry.endpoint)
                    .fold(TxDemand::default(), |sum, (_, demand)| sum.plus(*demand));
                (entry.endpoint, held)
            })
            .collect()
    }

    /// The endpoint table, for tests.
    #[cfg(test)]
    pub(crate) fn endpoints_mut(&mut self) -> (&mut Endpoints<B>, &AgentLinks<B, T>) {
        (&mut self.endpoints, &self.links)
    }
}

/// The endpoint of each path of a channel, `first` before the `later` ones.
fn path_endpoints(
    first: EndpointId,
    later: &[Option<EndpointId>; LATER_PATHS],
) -> impl Iterator<Item = EndpointId> + use<> {
    core::iter::once(first).chain((*later).into_iter().flatten())
}

/// One publication less holds `endpoint` in `table`.
fn release(table: &mut [SendEndpoint], endpoint: EndpointId) {
    if let Some(entry) = table.iter_mut().find(|entry| entry.endpoint == endpoint)
        && let Some(users) = entry.users.checked_sub(1)
    {
        entry.users = users;
    }
}

/// Retires an active publication whose incarnation's SESSION_ABORT ended and
/// that no guard of this driver can open again:
/// it is removed with no linger (its gate sends nothing more, no EOS is
/// due), and its alias goes to quarantine with the removal. Returns
/// whether it was active.
fn retire_aborted(entry: &mut NetPublication) -> bool {
    if entry.state != NetworkPublicationState::Active {
        return false;
    }
    entry.state = NetworkPublicationState::Removing;
    entry.linger = Some(0);
    true
}

/// Posts `RemovePublication`, with the `linger`, for every publication
/// being removed that is not posted yet, after its sender journals'
/// closes; then `RemoveSenderSession` for every one whose linger is over,
/// queueing its alias as stale; then `RemovePublishedAlias` for every
/// stale alias. The receiver keeps admitting the alias's controls (SMs
/// and NAKs) through the linger. A full ring leaves the rest for the next
/// cycle.
fn post_removals<T: StreamTerms, B: Backend>(
    links: &AgentLinks<B, T>,
    publications: &mut [NetPublication],
    stale: &mut Stale<'_>,
    linger: u64,
) {
    'entries: for entry in publications
        .iter_mut()
        .filter(|entry| entry.state == NetworkPublicationState::Removing && !entry.remove_posted)
    {
        let publication = entry.traced;
        while let Some(&(lane, number)) = entry.trace_closes.last() {
            let posted = links
                .sender
                .post(|reply| AgentCommand::CloseNetworkJournal {
                    reply,
                    publication,
                    lane,
                    number,
                });
            if posted.is_err() {
                break 'entries;
            }
            let _ = entry.trace_closes.pop();
        }
        let (endpoint, alias, registration) = (entry.endpoint, entry.alias, entry.registration);
        // A reincarnating publication's guard closed its log: no EOS is
        // due, so it does not linger.
        let linger = if entry.reincarnating {
            0
        } else {
            // The channel's own `linger`, else the network's (karyos#652).
            entry.linger.unwrap_or(linger)
        };
        let posted = links.sender.post(|reply| AgentCommand::RemovePublication {
            reply,
            endpoint,
            alias,
            registration,
            linger,
        });
        if posted.is_err() {
            break;
        }
        entry.remove_posted = true;
    }
    for entry in publications.iter_mut().filter(|entry| {
        entry.state == NetworkPublicationState::Removing && entry.drained && !entry.session_posted
    }) {
        let (endpoint, alias, registration) = (entry.endpoint, entry.alias, entry.registration);
        let posted = links
            .sender
            .post(|reply| AgentCommand::RemoveSenderSession {
                reply,
                endpoint,
                alias,
                registration,
            });
        if posted.is_err() {
            break;
        }
        entry.session_posted = true;
        for path in entry.paths() {
            stale.queue_alias(path, alias);
        }
    }
    while let Some((endpoint, alias)) = stale.queue.last().copied() {
        let posted = links
            .receiver
            .post(|reply| AgentCommand::RemovePublishedAlias {
                reply,
                endpoint,
                alias,
            });
        if posted.is_err() {
            break;
        }
        let _ = stale.queue.pop();
    }
}

/// The stale-alias queue and its overflow count.
struct Stale<'a> {
    queue: &'a mut Vec<(EndpointId, Alias)>,
    overflows: &'a mut u64,
}

impl Stale<'_> {
    /// Queues the alias of a tracked publication, once, within the
    /// capacity reserved at start.
    fn queue_alias(&mut self, endpoint: EndpointId, alias: Alias) {
        if self.queue.contains(&(endpoint, alias)) {
            return;
        }
        if self.queue.len() < self.queue.capacity() {
            self.queue.push((endpoint, alias));
        } else if let Some(count) = self.overflows.checked_add(1) {
            *self.overflows = count;
        }
    }
}

impl NetPublication {
    /// The endpoint of each of its paths, the founding one first.
    fn paths(&self) -> impl Iterator<Item = EndpointId> + '_ {
        path_endpoints(self.endpoint, &self.later)
    }

    /// Takes `need` more of `endpoint` into its demand (`take`), or gives
    /// it back (karyos#859).
    fn hold(&mut self, endpoint: EndpointId, need: TxDemand, take: bool) {
        if let Some((_, held)) = self.demand.iter_mut().find(|(path, _)| *path == endpoint) {
            *held = if take {
                held.plus(need)
            } else {
                held.minus(need)
            };
        } else if take {
            self.demand.push((endpoint, need));
        }
    }

    /// Releases its guard sender, once: the sender refused or returned it,
    /// or the agents stopped or failed. Its gate never runs again, so each lane
    /// it did not finish is superseded, once. Not for a gate still running (a
    /// receiver failure on a dedicated runner).
    fn release_guard(&mut self) -> Option<crate::guard_ack::GuardSenderId> {
        if let Some(SharedFrontier(frontier)) = self.frontier.take() {
            supersede(&frontier, self.lanes);
        }
        self.guard_sender.take()
    }
}

/// A publication's submission frontier, the same cell its gate writes:
/// equal only to itself.
#[derive(Debug, Clone)]
struct SharedFrontier(std::sync::Arc<karyos_sys::submission_frontier::SubmissionFrontier>);

impl PartialEq for SharedFrontier {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SharedFrontier {}

/// Supersedes the first `lanes` lanes of `frontier` with
/// `DRIVER_SHUTDOWN`: their gate never runs again. A lane its gate
/// finished keeps its word (the first writer wins).
pub(crate) fn supersede(frontier: &karyos_sys::submission_frontier::SubmissionFrontier, lanes: u8) {
    for lane in (0..lanes).filter_map(|lane| karyos_sys::frame::Lane::try_new(lane).ok()) {
        // A nonzero reason below the superseded bit, on a lane in range:
        // never refused.
        let _ = frontier.supersede(lane, crate::guard_streams::REASON_DRIVER_SHUTDOWN);
    }
}

/// Applies the sender's answer about a publication.
fn publication_answer<T: StreamTerms, B: Backend>(
    publications: &mut Vec<NetPublication>,
    send_endpoints: &mut [SendEndpoint],
    stale: &mut Stale<'_>,
    (released, cells, violations): (
        &mut ReleasedGuards,
        &mut Vec<Counter>,
        &mut ScheduleViolations,
    ),
    (reincarnations, closed_sessions, clock): (&mut [Reincarnation], &mut Vec<u64>, fn() -> u64),
    event: AgentEvent<B, T>,
) {
    // Each tracked publication releases its guard sender once, and the
    // list holds one per tracked publication: it never grows past it.
    // The sender refused it (its gate never ran) or returned it (its gate
    // came back with the data path, through the event ring).
    let mut release_guard = |entry: &mut NetPublication, ran| {
        if let Some(id) = entry.release_guard() {
            released.push(id, ran);
        }
    };
    // Answers name the publication's registration (#279 P1), never only
    // its key.
    let find = |publications: &mut Vec<NetPublication>, endpoint, alias, registration| {
        publications.iter().position(|entry: &NetPublication| {
            (entry.endpoint, entry.alias, entry.registration) == (endpoint, alias, registration)
        })
    };
    match event {
        AgentEvent::PublicationAdded {
            endpoint,
            alias,
            registration,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
                && entry.state == NetworkPublicationState::Adding
            {
                entry.state = NetworkPublicationState::Active;
            }
        }
        AgentEvent::PublicationRefused {
            agent: AgentKind::Sender,
            endpoint,
            alias,
            registration,
        } => {
            if let Some(index) = find(publications, endpoint, alias, registration) {
                if let Some(entry) = publications.get_mut(index) {
                    release_guard(entry, false);
                    // Every path: its send endpoint, and the alias the
                    // receiver learned before the refusal.
                    for path in entry.paths() {
                        release(send_endpoints, path);
                        stale.queue_alias(path, alias);
                    }
                }
                match publications.get_mut(index) {
                    // Removed before the answer: nothing is left to remove.
                    Some(entry) if entry.state == NetworkPublicationState::Removing => {
                        if entry.reincarnating
                            && let Some(next) = reincarnations
                                .iter_mut()
                                .find(|next| next.registration == registration)
                        {
                            next.ended(clock(), None);
                            next.history = Some(publications.swap_remove(index).history);
                        } else {
                            publications.swap_remove(index);
                        }
                    }
                    Some(entry) => entry.state = NetworkPublicationState::Refused,
                    None => {}
                }
            }
        }
        // The sender drains and lingers; a publication it did not hold has
        // nothing to drain.
        AgentEvent::PublicationDraining {
            endpoint,
            alias,
            registration,
            found,
        } => {
            if !found
                && let Some(entry) = find(publications, endpoint, alias, registration)
                    .and_then(|index| publications.get_mut(index))
            {
                entry.drained = true;
            }
        }
        // The linger is over: the next removal step posts
        // `RemoveSenderSession`.
        AgentEvent::SenderSessionDrained {
            endpoint,
            alias,
            registration,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
                && entry.state == NetworkPublicationState::Removing
            {
                entry.drained = true;
            }
        }
        // An authenticated incarnation's SESSION_ABORT ended (acknowledged
        // or interrupted): the incarnation is retired through its removal,
        // with no linger since its gate sends nothing more, and its alias
        // goes to quarantine as for any retired session (guards-and-abort.md,
        // Session abort, sender step 5). The publication goes with it only
        // under a remote guard: a guard of this driver can open again, and
        // its publication then has a next incarnation. A publication already
        // being removed or reincarnated keeps that course.
        // Only its exact incarnation: a report delayed across a
        // replacement retires nothing else (H8).
        AgentEvent::SenderAbortEnded {
            endpoint,
            alias,
            identity,
            ..
        } => {
            if let Some(entry) = find(publications, endpoint, alias, identity.registration_id)
                .and_then(|index| publications.get_mut(index))
                && entry.traced.incarnation == identity.incarnation
            {
                let reopens = entry
                    .channel
                    .as_ref()
                    .is_some_and(|channel| channel.guard.is_some());
                if !reopens {
                    retire_aborted(entry);
                } else if entry.state == NetworkPublicationState::Active
                    && !closed_sessions.contains(&entry.registration)
                {
                    closed_sessions.push(entry.registration);
                }
            }
        }
        // A late etf drop report: counted for the publication it names,
        // and kept for the error log while there is room.
        AgentEvent::EtfLateDropReport {
            endpoint,
            alias,
            registration,
            report,
            count,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
            {
                entry.etf_late_drop_reports = entry.etf_late_drop_reports.saturating_add(count);
                // Every report is counted; one the error log has no room
                // for, or that came as a count only, is logged as a count
                // with the next record.
                let unlogged = count.saturating_sub(u64::from(report.is_some()));
                match report {
                    Some((lane, txtime))
                        if violations.etf_late.len() < violations.etf_late.capacity() =>
                    {
                        let unlogged =
                            unlogged.saturating_add(std::mem::take(&mut violations.etf_unlogged));
                        violations.etf_late.push(EtfLateReport {
                            registration,
                            lane,
                            txtime,
                            unlogged,
                        });
                    }
                    _ => {
                        violations.etf_unlogged = violations
                            .etf_unlogged
                            .saturating_add(unlogged)
                            .saturating_add(u64::from(report.is_some()));
                    }
                }
            }
        }
        // A timed lane missed its deadline under cancel-on-deadline: sealed
        // by the conductor's violation hook if it names the live
        // publication (ADR-0109 point 8).
        AgentEvent::DeadlineMissed {
            endpoint,
            alias,
            registration,
            incarnation,
            lane,
        } => {
            let live = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get(index))
                .is_some_and(|entry| {
                    entry.state == NetworkPublicationState::Active && lane < entry.lanes
                });
            if live {
                violations.push(ScheduleViolation {
                    registration,
                    incarnation,
                    lane,
                    deadline: true,
                });
            } else {
                violations.drop_one();
            }
        }
        // A timed lane's publisher breached its ring: applied by the
        // conductor if it names the live publication.
        AgentEvent::ScheduleViolated {
            endpoint,
            alias,
            registration,
            incarnation,
            lane,
        } => {
            let live = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get(index))
                .is_some_and(|entry| {
                    entry.state == NetworkPublicationState::Active && lane < entry.lanes
                });
            if live {
                violations.push(ScheduleViolation {
                    registration,
                    incarnation,
                    lane,
                    deadline: false,
                });
            } else {
                violations.drop_one();
            }
        }
        // The answer to a run-time destination change: the latest ones are
        // kept.
        AgentEvent::DestinationChanged {
            endpoint,
            alias,
            registration,
            destination,
            add,
            outcome,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
            {
                // An addition refused gives back what its post held; one
                // added keeps it until its removal is reported (karyos#859).
                if let Some(at) = entry
                    .adds_pending
                    .iter()
                    .position(|pending| add && *pending == destination)
                {
                    let _ = entry.adds_pending.swap_remove(at);
                    if outcome != crate::agents::data::DestinationChange::Added
                        && let Some(need) = entry.per_destination
                    {
                        entry.hold(endpoint, need, false);
                    }
                }
                entry.history.answered(destination, outcome);
            }
        }
        // Its sender's endpoint limit, until it opens (karyos#859).
        AgentEvent::PublicationLimit {
            endpoint,
            alias,
            registration,
            limit,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
            {
                entry.limited = limit;
            }
        }
        // A destination its sender removed: kept with the publication, the
        // newest `max_destinations`, an older one overwritten and counted.
        AgentEvent::DestinationRemoved {
            endpoint,
            alias,
            registration,
            removal,
        } => {
            if let Some(entry) = find(publications, endpoint, alias, registration)
                .and_then(|index| publications.get_mut(index))
            {
                // Its route and queues pass to the close list at this
                // report (karyos#859).
                if let Some(need) = entry.per_destination {
                    entry.hold(endpoint, need, false);
                }
                entry.history.removed(removal);
            }
        }
        AgentEvent::PublicationRemoved {
            endpoint,
            alias,
            registration,
            mut outbound,
        } => {
            // Its cells (M2b) go to the conductor to free; the lane readers
            // drop here, on the control path.
            if let Some(mut taken) = outbound.as_mut().and_then(|outbound| outbound.take_cells()) {
                cells.extend(taken.take());
            }
            if let Some(index) = find(publications, endpoint, alias, registration) {
                let mut entry = publications.swap_remove(index);
                release_guard(&mut entry, true);
                for path in entry.paths() {
                    release(send_endpoints, path);
                }
                // The old session's terminal transition: its alias's
                // quarantine runs from here (network-sessions.md).
                if entry.reincarnating
                    && let Some(next) = reincarnations
                        .iter_mut()
                        .find(|next| next.registration == registration)
                {
                    let now = clock();
                    // What the sender removed and could not report any more.
                    if let Some(outbound) = outbound.as_mut() {
                        while let Some(removal) = outbound.removal_unreported() {
                            entry.history.removed(removal);
                            outbound.removal_reported(removal.destination, now);
                        }
                    }
                    next.history = Some(entry.history);
                    next.ended(
                        now,
                        outbound.and_then(|mut outbound| outbound.take_table(now)),
                    );
                }
            }
        }
        _ => {}
    }
}

/// One duty cycle of either agent, for the final cycle of a close.
trait Stop<B: Backend> {
    fn cycle(
        &mut self,
        halves: &mut crate::agents::AgentHalves<B>,
        now: u64,
    ) -> Result<u32, AgentError>;
}

impl<T: StreamTerms, B: Backend> Stop<B> for crate::agents::SenderAgent<B, T> {
    fn cycle(
        &mut self,
        halves: &mut crate::agents::AgentHalves<B>,
        now: u64,
    ) -> Result<u32, AgentError> {
        self.do_work(halves, now)
    }
}

impl<T: StreamTerms, B: Backend> Stop<B> for crate::agents::ReceiverAgent<B, T> {
    fn cycle(
        &mut self,
        halves: &mut crate::agents::AgentHalves<B>,
        now: u64,
    ) -> Result<u32, AgentError> {
        self.do_work(halves, now)
    }
}

pub(crate) mod client;

/// A stream configuration for tests (`net` submodules).
#[cfg(test)]
pub(crate) fn e2e_config(stream_id: i32) -> crate::embedded::StreamConfig {
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{LogBufferConfig, LossPolicy, PublicationMode};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    crate::embedded::StreamConfig {
        buffer: LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap_or_else(|_| unreachable!()),
            spare_slots: 3,
            max_subscribers: 4,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(7),
            lane: Lane::ZERO,
            session_id: 1,
            stream_id,
            claim_deadline: 100,
            publication: PublicationMode::Exclusive,
            schedule_capacity: 0,
        },
        allow_unconnected: true,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}
pub mod control_group;
mod control_recovery;
mod interface_watch;
mod path_socket;
mod path_state;
mod path_table;
mod publish;
mod subscribe;
pub(crate) mod trace;
pub mod wire;

#[cfg(test)]
mod e2e;
#[cfg(test)]
mod netem;

pub use crate::agents::path_health::ControlSendFailures;
pub use control_recovery::ControlRecoveries;
pub use path_state::{MissingPath, NetworkPathState, NoPathSocket, PathAway, PathControls};
pub(crate) use path_state::{PathChange, PathGauges, RecordText};
pub use publish::NetworkGuard;

#[cfg(test)]
mod tests;
