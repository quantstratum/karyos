// SPDX-License-Identifier: Apache-2.0

//! The sender agent's first sends (`quantstratum-docs:
//! karyos/design/driver-network-agents.md` §3.1 steps 8 and 11; phase 5c).
//!
//! An [`Outbound`] publication owns one [`SenderRead`] per lane, one TX
//! queue per lane toward the channel destination and a [`LaneSender`] over
//! them. Each cycle after establishment it stages, per lane, committed
//! frames read at the reader's cursor straight into claimed TX frames
//! (copy staging, S2), then serves the lanes under the data DRR. A head the
//! backend reports `Submitted` moves the reader's registered position: on
//! a reliable channel to the lesser of what was submitted and what every
//! bound receiver consumed (SPEC §4 flow control), on an unreliable one to
//! what was submitted.
//!
//! - **Gate.** Every flush passes `DataGate`, private to this module, and
//!   only [`Outbound::serve`] uses it; control traffic has its own gate in
//!   [`super::control`]. An unguarded publication's gate permits every
//!   candidate. A guarded one ([`Outbound::guard`]) runs its guard's
//!   [`GuardGate`] (G-e2): the probe and the exposure both ask it, every
//!   head is staged and reopened through it, its between gates step runs
//!   once a cycle, and it publishes the applied epoch for the close
//!   acknowledgement. A close is local on sockets (guards-and-abort.md,
//!   "Trusted sockets in Phase 2", O-11 and GC-6): nothing more leaves the
//!   sender, first sends and repairs alike; no abort is sent, and the
//!   receivers' images end at their liveness timeout. There is no channel
//!   option asking for a remote abort; one would be refused fail-closed
//!   until decision 5.
//! - **Allocation.** The lane sender and the per-lane records are
//!   allocated when the publication is added. Queues and routes are opened
//!   on the first cycle of an endpoint epoch and handed to the lane sender
//!   with `reopen`, which allocates nothing.
//! - **Resets.** A new endpoint epoch drops what was staged and not
//!   submitted. A reliable lane rewinds its reader to its restart
//!   position, a block boundary between its retention hold and its
//!   registered position that follows the receivers' consumption, and
//!   sends from there again; an
//!   unreliable lane leaves the gap to the receiver's gap policy.
//! - **Flow control** (multicast-flow-control.md; MC-3, MC-7; ACS 15707).
//!   With its receivers' [`Membership`] attached, each lane stages a first
//!   send only while a whole maximum frame from the cursor stays within
//!   the lane's edge ([`Limit::Edge`]): a read cannot be undone, and a join
//!   window is at least the largest datagram, so this never stalls. With
//!   no receiver window ([`Limit::NoReceiverWindow`]) the lane stages
//!   nothing; while a required loss is unresolved ([`Limit::Held`]) no lane
//!   stages, and `admits` holds what was staged, in order. While a
//!   configured required member has not joined ([`Admission::NotJoined`])
//!   no lane stages either. Each lane's highest submitted position is the
//!   membership's `sent_high`; once a required member has joined, a lane's
//!   registered position follows the least position the required members
//!   consumed ([`Membership::retention`]), never above what was submitted.
//!   A receiver is not expected at its SETUP answer: the answer names no
//!   receiver id, so [`Membership::expect`] is not called and a NAK before
//!   the receiver's first SM counts as context only; an optional member's
//!   tombstone clears only after `receiver_timeout` of silence. This needs
//!   no wire change (coordinator, ACS 15872); a schema that carries the
//!   receiver id at the answer would change it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use karyos_io::backend::driver::{Backend, TxHalf};
use karyos_io::backend::{
    Authority, BackendEpoch, Commit, Exposure, GateDecision, RouteId, SenderGate, SenderToken,
    TxFrame, TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::lanes::routes::MAX_ROUTES;
use karyos_io::lanes::{HeadRate, LaneGate, LaneSender, Left, SenderFailure, Staged};
use karyos_protocol::lanes::drr::{Budget, DrrConfig};
use karyos_protocol::network::{Alias, Identity, Lanes, MAX_LANES, Nak, NakReply};
use karyos_sys::frame::{FrameType, Word0};
use karyos_sys::log_buffer::{
    CanonicalKind, LogBuffer, ReadError, ReadOrigin, ReadOutcome, SenderRead,
};
use karyos_sys::sizing::align_frame;
use karyos_sys::term_bytes::HeapTerms;

use super::ended::{EndedBefore, SenderEnd};
use super::net_trace::{TracedLane, traced_frames, traced_frames_per_datagram};
use super::repair::{NakOutcome, RepairConfig, RepairConfigError, RepairPath};
use super::{AgentError, AgentKind, EndpointId, Half};
use crate::embedded::StreamTerms;
use crate::guard_gate::{Bounds, GateError, GateHead, GateLane, GuardGate};
use crate::membership::{Admission, Limit, Membership};
use crate::repair::admission::Requester;
use crate::repair::scheduler::RepairBudget;
use crate::schedule::{LaneFrame, ScheduleConsumer};
use crate::timed_gate::{LatePolicy, TimedLaneCounters, TimedState};
use karyos_protocol::frame::{Lane, TraceExtension};
use karyos_protocol::trace_hook::{NetPickup, NetworkTraceHook};

/// Membership timer actions per cycle.
const MEMBERSHIP_TIMER_ACTIONS: u32 = 16;

/// A publication's lane reader, over the driver's term backing.
pub type LaneReader<T = HeapTerms> = SenderRead<Arc<LogBuffer<T>>>;

/// Datagrams staged per lane queue at once.
const STAGED_PER_LANE: u16 = 8;

/// What a publication takes of one TX endpoint once its routes and queues
/// are open (karyos#859): routes, queues and pending slots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxDemand {
    /// Routes.
    pub routes: u32,
    /// Queues.
    pub queues: u32,
    /// Pending slots (`max_pending` summed over its queues).
    pub slots: u32,
}

impl TxDemand {
    /// The sum of two demands.
    #[must_use]
    pub fn plus(self, other: Self) -> Self {
        Self {
            routes: self.routes.saturating_add(other.routes),
            queues: self.queues.saturating_add(other.queues),
            slots: self.slots.saturating_add(other.slots),
        }
    }

    /// What is left of it once `other` is given back.
    #[must_use]
    pub fn minus(self, other: Self) -> Self {
        Self {
            routes: self.routes.saturating_sub(other.routes),
            queues: self.queues.saturating_sub(other.queues),
            slots: self.slots.saturating_sub(other.slots),
        }
    }
}

/// The gate of data traffic until phase 7: every candidate is permitted.
/// It records, per lane, the position each submitted head reached.
struct DataGate<'a> {
    lanes: &'a mut [LaneTrack],
    /// A required loss is unresolved: staged heads stay queued (MC-7).
    held: bool,
    /// A guarded publication's gate, which decides every exposure.
    guard: Option<&'a mut GuardGate>,
    /// An authenticated or encrypted publication's provenance check at
    /// exposure (H8 R5-03); `None` on a trusted channel and when only
    /// returning heads.
    seal: Option<SealGate<'a>>,
    /// The lane the sender is flushing: the next check is its exposure.
    flushing: Option<usize>,
}

/// The security provenance of one sealed datagram (H8 R5-03, MP-3): the
/// VM generation and the publication's sealer epoch it was sealed under,
/// recorded with its staged head (no allocation: two words beside it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SealStamp {
    /// [`crate::wire_enc::vm_generation::generation`] when it was sealed.
    vm: u64,
    /// The publication's sealer epoch when it was sealed.
    sealer: u64,
}

/// The final exposure check of a sealed head (H8 R5-03): it may reach the
/// backend only while its provenance is current, no VM generation change
/// is pending and the role's key fence admits the sender. A head the
/// backend kept pending (would block) is checked again at each exposure,
/// so a withdrawal, a sealer retirement, a VM generation change or a key
/// view the role has not applied stops it there.
struct SealGate<'a> {
    /// The publication's current sealer epoch.
    sealer: u64,
    /// The role's key fence, if bound.
    fence: Option<&'a crate::wire_auth::KeyGeneration>,
}

impl SealGate<'_> {
    fn admits(&self, stamp: SealStamp) -> bool {
        stamp.sealer == self.sealer
            && stamp.vm == crate::wire_enc::vm_generation::generation()
            && !crate::wire_enc::vm_generation::quiesced()
            && self
                .fence
                .is_none_or(|fence| fence.admits_now(crate::wire_auth::Side::Sender))
    }
}

impl DataGate<'_> {
    /// Whether `lane`'s staged head may be exposed under its seal: always
    /// on a trusted channel; never without a recorded head.
    fn sealed_head_admits(&self, lane: usize) -> bool {
        let Some(seal) = self.seal.as_ref() else {
            return true;
        };
        self.lanes
            .get(lane)
            .and_then(|track| track.staged.front())
            .is_some_and(|&(_, _, stamp)| seal.admits(stamp))
    }
}

impl SenderGate for DataGate<'_> {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        // The last decision before the backend hands a sealed head to the
        // kernel (H8 R5-03): its provenance and the fences, read now.
        if self.seal.is_some() {
            let lane = self.flushing.take();
            if !lane.is_some_and(|lane| self.sealed_head_admits(lane)) {
                return GateDecision::Deny;
            }
        }
        if let Some(guard) = self.guard.as_deref_mut() {
            return guard.check(candidate);
        }
        match u16::try_from(candidate.tokens.len())
            .ok()
            .and_then(NonZeroU16::new)
        {
            Some(count) => GateDecision::Permit { count },
            None => GateDecision::Deny,
        }
    }

    // The handoff reaches the guard's gate, which judges it (karyos#683,
    // design §4); a gate without a guard has nothing to judge.
    fn handed_over(&mut self, handoff: karyos_io::backend::Handoff) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.handed_over(handoff);
        }
    }
}

impl LaneGate for DataGate<'_> {
    fn admits(&mut self, lane: usize) -> bool {
        // The guard is asked even while held, so a close is seen at once.
        let guarded = self
            .guard
            .as_deref_mut()
            .is_none_or(|guard| guard.admits(lane));
        guarded && !self.held && self.sealed_head_admits(lane)
    }

    fn rate(&mut self, lane: usize, head: Staged) -> HeadRate {
        self.guard
            .as_deref_mut()
            .map_or(HeadRate::Paid, |guard| guard.rate(lane, head))
    }

    // Read by a gate that wraps this one (a timed gate, G7); the lane
    // sender itself does not ask.
    fn aborting(&self, lane: usize) -> bool {
        self.guard
            .as_deref()
            .is_some_and(|guard| guard.aborting(lane))
    }

    fn flushing(&mut self, lane: usize) {
        self.flushing = Some(lane);
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.flushing(lane);
        }
    }

    fn contradicted(&mut self, lane: usize, staged: Staged) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.contradicted(lane, staged);
        }
    }

    fn left(&mut self, lane: usize, staged: Staged, how: Left) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.left(lane, staged, how);
        }
        let Some(track) = self.lanes.get_mut(lane) else {
            return;
        };
        // Heads leave in staging order.
        let ends = track.ends.pop_front().unwrap_or(false);
        let mut left_at = None;
        match track.staged.pop_front() {
            Some((ticket, next, _)) if ticket == staged.ticket => {
                match how {
                    Left::Submitted => track.submitted = Some(next),
                    Left::Dropped => {
                        track.high = track.high.max(next);
                        track.unsent = true;
                    }
                    Left::Returned | Left::Unknown => track.unsent = true,
                }
                left_at = Some(next);
            }
            _ => track.mismatched = true,
        }
        // A timed message's last fragment left (ScheduleConsumer::
        // message_left): sent, maybe sent or lost on the way, at the position
        // its message ends, which a reliable lane releases once acknowledged;
        // returned unsent, which an unreliable lane never sends again.
        let sent = how != Left::Returned;
        track.started = !ends && (sent || track.started);
        if ends {
            match (how, left_at) {
                (Left::Submitted | Left::Unknown | Left::Dropped, Some(end))
                    if track.left_ends.len() < track.left_ends.capacity() =>
                {
                    track.left_ends.push_back(end);
                }
                _ => {
                    if let Some(returned) = track.returned_ends.checked_add(1) {
                        track.returned_ends = returned;
                    }
                }
            }
        }
    }
}

/// Sender cycles between two reset requests of a publication that still
/// needs a reset: one lost to a full event ring, or ignored while its
/// endpoint was busy, is asked again.
pub const RESET_REQUEST_CYCLES: u64 = 64;

/// One lane's staged heads, in order, and what left.
#[derive(Debug)]
struct LaneTrack {
    /// Ticket, the stream position after it and its seal's provenance,
    /// per staged datagram.
    staged: VecDeque<(TxTicket, u64, SealStamp)>,
    /// The position the last submitted head reached, this call.
    submitted: Option<u64>,
    /// The highest position any head reached that was submitted, or dropped
    /// at its flush ([`Left::Dropped`]), which a repair sends (karyos#1634): a
    /// reliable lane's registered position follows the receivers' consumption
    /// up to it, also in cycles that submit nothing.
    high: u64,
    /// A head was returned, dropped or of unknown exposure, this call.
    unsent: bool,
    /// A head left out of staging order, this call.
    mismatched: bool,
    /// Staging stopped at the receivers' edge and has not staged since: a
    /// wait is counted once, not once per idle cycle.
    waiting: bool,
    /// A timed lane's staged datagrams, in step with `staged`: whether each
    /// carries its message's last fragment.
    ends: VecDeque<bool>,
    /// Where each timed message whose last fragment was sent (or may have
    /// been) this call ends, in order.
    left_ends: VecDeque<u64>,
    /// Timed messages whose last fragment was returned unsent this call.
    returned_ends: u32,
    /// A fragment of the timed message being sent left (submitted, or of
    /// unknown exposure) and its last fragment has not: a reliable reset
    /// counts that message as sent.
    started: bool,
}

/// A timed publication's schedule (`quantstratum-docs:
/// karyos/design/timed-tx.md`; P2.11 PR1, the software route): its timed
/// gate's record and each lane's reader of its schedule ring. A timed lane
/// stages one message per datagram, so each head waits for exactly its own
/// time, and only for it.
#[derive(Debug)]
struct Timed {
    state: TimedState,
    /// Per lane, the consumer of its ring; `None` for a lane with none.
    consumers: Vec<Option<ScheduleConsumer>>,
    /// A reliable publication's lanes, per lane: where each sent timed
    /// message ends, oldest first, until the registered position passes it
    /// and its entry is released (a reset rewinds to that position and
    /// reads the messages above it again). Sized by the lane's ring.
    unacknowledged: Vec<VecDeque<u64>>,
    /// Per lane, whether its consumer's violation was reported to the
    /// conductor (`AgentEvent::ScheduleViolated`, posted once).
    reported: Vec<bool>,
    /// Per lane, whether its missed deadline was reported to the conductor
    /// (`AgentEvent::DeadlineMissed`, posted once).
    missed_reported: Vec<bool>,
}

/// The etf route's drop handling of one publication (ADR-0109 points 6
/// to 8), allocated at [`Outbound::set_etf`].
#[derive(Debug)]
struct EtfDrops {
    ledger: etf::EtfLedger,
    /// One drain's reports.
    reports: Vec<karyos_io::sockets::errqueue::ErrEntry>,
    /// Per lane, the catch-up job repairing a dropped range, and the range
    /// it was given.
    jobs: [Option<(crate::repair::jobs::JobRef, (u64, u64))>; MAX_LANES],
}

/// The counters of one outbound publication; checked, sticky on overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutboundCounters {
    /// Datagrams staged.
    pub staged: u64,
    /// Canonical PAD or ABORTED records staged.
    pub records: u64,
    /// Bytes of the datagrams and records staged (M2b), each with the
    /// envelope of a protected channel. With a list of destinations a
    /// datagram counts once, when it is read for them (karyos#1724), and with
    /// redundant paths once, when at least one of them took a copy
    /// (karyos#1738).
    pub bytes: u64,
    /// Datagrams the backend submitted.
    pub submitted: u64,
    /// Calls in which a head was returned, dropped or of unknown exposure.
    pub unsent: u64,
    /// Calls in which a head left out of staging order: a broken
    /// invariant, counted.
    pub mismatched: u64,
    /// Read errors other than `Pending` (see the reader's counters).
    pub read_errors: u64,
    /// Queue setup failures (the partial open is closed again).
    pub queue_failures: u64,
    /// Route setup failures.
    pub route_failures: u64,
    /// Failed opens for an endpoint-wide limit (its route table, queue
    /// entries or TX slots full), of a destination or of the publication's
    /// own path (karyos#859), which never count against the destination
    /// (they are in `route_failures` or `queue_failures` too).
    pub endpoint_limits: u64,
    /// Send faults reported for a lane's head or met by its heartbeat or its
    /// EOS, and lanes found lost at a claim: only a reset brings their queue
    /// back.
    pub send_faults: u64,
    /// Invariant, sender or DRR failures.
    pub send_failures: u64,
    /// Committed datagrams the lane sender refused to record.
    pub staged_refused: u64,
    /// Times a lane's staging came to a stop at the receivers' edge or with
    /// no window, counted once per wait (not per cycle).
    pub window_waits: u64,
    /// Cycles held by an unresolved required loss.
    pub held: u64,
    /// Cycles whose first sends waited for a configured required member's
    /// join.
    pub not_joined: u64,
    /// Times an authenticated lane's staging stopped because it could not
    /// seal: no session key yet, or the key's usage limit reached
    /// (ADR-0086 section 6; manifest 4.3). Nothing is read or sent.
    pub seal_waits: u64,
    /// Times a publication guarded by a remote guard could not send
    /// because it is not admitted yet: its guard has not read open after
    /// recovery and confirmation.
    pub admission_waits: u64,
    /// Datagrams read but not sealed: an invariant failure, the frames
    /// left as a gap the receiver repairs, as a failed commit's.
    pub seal_failures: u64,
    /// Sealed datagrams returned unsent from their queue because their
    /// sealer or VM generation is no longer current (H8 R5-03).
    pub seal_obsolete: u64,
    /// Traced frames not recorded: their EXT did not decode or did not fit
    /// their frame (NT-2).
    pub trace_invalid: u64,
    /// Traced datagrams whose failed commit the lane could not remember
    /// (it holds one range): their frames are never recorded.
    pub trace_unpicked: u64,
    /// A timed lane's frames and its schedule entries disagreed, or its
    /// ring refused a release: a broken invariant, counted; the lane
    /// stages nothing more.
    pub schedule_faults: u64,
    /// Optional destinations removed as slow (MD-7).
    pub removed_slow: u64,
    /// Optional destinations removed after repeated send faults (MD-12).
    pub removed_fault: u64,
    /// Faulted destination queues that refused their retry: the control
    /// path resets the endpoint for a required one (MD-12).
    pub retries_refused: u64,
    /// Repair queues, of any route or destination, that only a reset of
    /// their endpoint brings back: it is asked for (karyos#1667).
    pub repair_queues_lost: u64,
    /// Removed destinations retired: their queues and route closed and
    /// their slot freed (karyos#630, design 3.7).
    pub destinations_retired: u64,
    /// Retired destinations' quarantine records forgotten while still in
    /// their quarantine, to make room (more than `max_destinations` within
    /// one quarantine): the record removed earliest, which may be the
    /// incoming one. An incoming record already past its quarantine is not
    /// kept, and not counted.
    pub quarantine_forgotten: u64,
    /// An increment did not apply.
    pub overflowed: bool,
}

impl OutboundCounters {
    fn bump(&mut self, field: fn(&mut Self) -> &mut u64, by: u64) {
        let value = field(self);
        match value.checked_add(by) {
            Some(next) => *value = next,
            None => self.overflowed = true,
        }
    }
}

/// One publication's data path toward its channel destination.
#[derive(Debug)]
pub struct Outbound<T: StreamTerms = HeapTerms> {
    endpoint: EndpointId,
    alias: Alias,
    destination: SocketAddr,
    readers: Vec<LaneReader<T>>,
    reliable: bool,
    /// The channel's `retransmit-window`, overriding the driver's repair
    /// setting when its repair path is built; `None` keeps that setting.
    retransmit_window: Option<u32>,
    /// The channel's `path-skew` in ns, in place of the path policy's
    /// skew window (karyos#1056).
    path_skew: Option<u64>,
    /// The largest datagram, the channel MTU.
    mtu: usize,
    /// The largest datagram's aligned charge.
    max_frame: u64,
    /// Its receivers, once attached (multicast-flow-control.md).
    membership: Option<Box<Membership>>,
    /// Whether a receiver's status messages are live: its readers' cells
    /// then count for the publication's connection (SPEC.md §4).
    receivers_live: bool,
    /// The data DRR's configuration, which repair reuses.
    drr: DrrConfig,
    /// A reliable publication's repair path, once enabled.
    repair: Option<Box<RepairPath>>,
    /// A guarded publication's gate (guards-and-abort.md; local close only
    /// on sockets, O-11 and GC-6).
    guard: Option<Box<GuardGate>>,
    sender: LaneSender,
    queues: Vec<TxQueueId>,
    tracks: Vec<LaneTrack>,
    /// What the endpoint of each path has proven, once told
    /// ([`Outbound::set_ended`]).
    ended: [Option<EndedBefore>; MAX_ROUTES],
    /// The id of its guard sender, and where its end is told
    /// ([`Outbound::set_guard_end`]).
    guard_end: Option<(u64, Arc<SenderEnd>)>,
    /// The endpoint epoch its queues were opened in.
    opened: Option<BackendEpoch>,
    /// The route its queues were opened on, in that epoch.
    route: Option<RouteId>,
    /// See [`Outbound::needs_reset`]. Only an open in a new epoch clears it.
    needs_reset: bool,
    /// The epoch that its queues were opened in is over, so the reset that it
    /// needed is done, whether they open again or not: it asks for no other.
    epoch_over: bool,
    /// The endpoints that refused one of its routes or queues for their
    /// limit since the sender last asked, with the epoch they refused it
    /// in ([`Outbound::take_limited`]).
    limited: Limited,
    /// The sender cycle its last reset request was posted in, while it
    /// needs a reset.
    reset_requested: Option<u64>,
    /// Report storage for closing queues (allocated at construction).
    report: TxReport,
    next_token: u64,
    counters: OutboundCounters,
    /// Each lane's open network journal, if any (P2.12 step 3).
    traced: [Option<TracedLane>; 4],
    /// The traced frames of the datagram being staged (allocated at
    /// construction, for the most one datagram can hold).
    picked: Vec<(TraceExtension, u64)>,
    /// How its sender frames are authenticated (domain 1, ADR-0086).
    auth: SenderAuth,
    /// The key fence of its role (H8 R3-1): an authenticated publication
    /// seals nothing while it does not admit the sender.
    key_fence: Option<Arc<crate::wire_auth::KeyGeneration>>,
    /// Moves on whenever its sealer is withdrawn, retired or replaced:
    /// a staged head sealed under an older epoch never reaches the
    /// backend (H8 R5-03).
    sealer_epoch: u64,
    /// A remote guard's spec while the publication is admission-pending:
    /// no incarnation is bound to an open epoch and nothing is sent until
    /// the guard's word first reads `(e, Open)`.
    pending_guard: Option<GuardSpec>,
    /// Its remote guard's gate could not be built: it never sends.
    admission_refused: bool,
    /// The redundant paths of a routed publication ([`Outbound::new_routed`]).
    routed: Option<Box<routed::Routed>>,
    /// The destinations of a multi-destination publication
    /// ([`Outbound::set_table`]).
    fanout: Option<Box<fanout::Fanout>>,
    /// The registration policy of a `control-mode=dynamic` publication
    /// (design 3.2; karyos#644): its destinations are its admitted
    /// registrants, none at creation.
    registration: Option<Box<crate::sessions::register::RegistrationPolicy>>,
    /// Per lane, since when it submitted no DATA nor heartbeat: its idle
    /// heartbeat is due `sender_heartbeat_interval` later (SPEC §6).
    idle_since: [Option<u64>; 4],
    /// On one path, when its last open failed and in which epoch: the next
    /// try waits `open_spacing` (karyos#859), not every cycle.
    open_tried: Option<(BackendEpoch, u64)>,
    /// The spacing of its failed opens (`setup_interval`).
    open_spacing: u64,
    /// The endpoint limit that refused its open in this epoch, once
    /// reported (karyos#859): reported once per epoch, cleared at the open.
    limit_state: Option<(BackendEpoch, crate::error::EndpointLimit)>,
    /// A change of `limit_state` not yet posted: `Some(Some(limit))` a limit,
    /// `Some(None)` its open.
    limit_unreported: Option<Option<crate::error::EndpointLimit>>,
    /// On one path, when it last submitted DATA or a PATH_HB: its PATH_HB
    /// is due `path_heartbeat_interval` later (RP-3, karyos#859).
    path_sent: Option<u64>,
    /// The endpoints on which its first sends submitted DATA, or its removal
    /// an EOS, since the last [`Outbound::take_first_sends`] (karyos#1619).
    first_sends: FirstSends,
    /// Its removal linger, once removing (driver-network-agents.md §7).
    removal: Option<Box<removal::Removal>>,
    /// A timed publication's schedule ([`Outbound::set_timed`]).
    timed: Option<Box<Timed>>,
    /// The etf queue of a timed publication on the `etf` route
    /// ([`Outbound::set_etf`], ADR-0109): its lane queues are opened with
    /// it, and each timed head is committed with its send time.
    etf: Option<karyos_io::backend::EtfQueue>,
    /// On the `etf` route, `CLOCK_TAI` less the sender's clock at this
    /// cycle, read once a cycle from the endpoint: a head's time plus it is
    /// its send time. `None` while the clock cannot be read, and then a
    /// timed lane stages nothing.
    tai_offset: Option<i128>,
    /// The host monotonic clock the TAI offset pairs with `CLOCK_TAI`,
    /// read next to it (tests replace it).
    monotonic: fn() -> u64,
    /// `CLOCK_TAI` at this cycle's sample, on the etf route.
    tai_now: Option<u64>,
    /// On the etf route, its drop ledger ([`etf::EtfLedger`], ADR-0109
    /// points 6 to 8), its error queue reports' storage, and per lane the
    /// catch-up job repairing its first dropped range.
    etf_drops: Option<Box<EtfDrops>>,
    /// Its counters' CnC cells (M2b), when the region had room for them:
    /// the sender agent is their only writer.
    cells: Option<crate::agents::AgentCells>,
    /// Its admission state's code as the last cycle observed it
    /// ([`karyos_protocol::cnc::NetworkAdmission::code`]; 0 before the
    /// first), stored for the conductor in the slot it shares, and in the
    /// `network admission` cell (owner item 7, karyos#637). The cell reads
    /// `EndpointFailed` instead once [`Self::endpoints_failed`] is set.
    admission: u8,
    /// The slot the conductor reads the admission state from, when it gave
    /// one ([`Outbound::set_admission_slot`]).
    admission_slot: Option<Arc<AtomicU8>>,
    /// Set by the conductor, for good, once the endpoint of every path failed
    /// for good, which a sender cannot tell from a reset. This agent is the only
    /// writer of the cell, so it stores the state there (karyos#1761).
    endpoints_failed: Option<Arc<AtomicBool>>,
}

/// The guard of a guarded publication, as the conductor hands it to the
/// sender agent: its guard word, the applied-epoch cell registered with
/// the guard's owner (`EmbeddedDriver::register_guard_sender`), the open
/// epoch its incarnation was admitted under and its rate policy.
#[derive(Clone)]
pub struct GuardSpec {
    /// The guard word, as word 0 (in the driver, a view of the guard's
    /// word in the guard words).
    pub word: Arc<dyn karyos_client::SharedWords>,
    /// The cell this publication's gate alone writes. Over several destinations
    /// it is [`Outbound::destinations_cell`]'s, which has their rows.
    pub cell: Arc<karyos_sys::applied_epoch::AppliedEpoch>,
    /// The open epoch.
    pub epoch: u64,
    /// The publication's rate policy.
    pub rate: Option<karyos_sys::rate_limit::RatePolicy>,
    /// The control reserve its gate holds back for cancel and resolve
    /// traffic (R-CORE-21): the largest of its lanes' reserves, rate and
    /// burst apart; `None` without one.
    pub reserve: Option<karyos_sys::rate_limit::Rate>,
    /// When the gate's bucket was empty: `None` for the publication's first
    /// incarnation, whose bucket starts full; for a reincarnation, the time
    /// it began on the network's clock (host monotonic nanoseconds,
    /// `Stream::reincarnated_at`), from which it has earned, so it never
    /// buys a new burst and agrees with its handles' copies (R-CORE-21,
    /// decided 2026-10-28 by QS-COORDINATOR).
    pub empty_since: Option<u64>,
    /// Where the driver publishes a changed rate policy
    /// (`karyos_sys::rate_policy_slot`, at word 0), which the gate reads at
    /// each serve (R-CORE-21); `None`: the policy never changes.
    pub policy: Option<Arc<dyn karyos_client::SharedWords>>,
    /// The submission frontier its gate publishes for the walker, which
    /// records each lane's outcomes by it.
    pub frontier: Arc<karyos_sys::submission_frontier::SubmissionFrontier>,
    /// A managed guard's lease cell (karyos#683): its gate then also needs
    /// the latch clear and the clock before the cutoff, read with the word
    /// in one sequenced read; `None` for a guard that is not managed.
    pub lease: Option<Arc<karyos_sys::guard_lease::LeaseCell>>,
    /// With a lease, the declared bound `σ` on a handoff to the kernel,
    /// nanoseconds (`DriverConfig::managed_handoff_bound`, karyos#683).
    pub handoff_bound: u64,
}

impl std::fmt::Debug for GuardSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardSpec")
            .field("epoch", &self.epoch)
            .field("rate", &self.rate)
            .field("reserve", &self.reserve)
            .finish_non_exhaustive()
    }
}

/// The timed lane frame of a datagram holding one DATA frame read at
/// `position`, from its header's flags. A header that does not decode is
/// a continuation outside a message, which the consumer refuses.
fn data_frame(bytes: &[u8], position: u64) -> LaneFrame {
    use karyos_sys::frame::Word0;

    let word = bytes
        .get(..8)
        .and_then(|word| <[u8; 8]>::try_from(word).ok())
        .and_then(|raw| Word0::unpack(u64::from_le_bytes(raw)).ok());
    let (begin, end) = word.map_or((false, false), |word| {
        (word.flags().begin(), word.flags().end())
    });
    LaneFrame::Data {
        position,
        begin,
        end,
    }
}

/// Reads the lane at its cursor `from` into `out`, no more than a guard's
/// rate pays for at once: a datagram that starts more messages than `burst`
/// would wait for good. No message is empty, so the frame that starts one
/// takes at least 64 bytes, which bounds the messages by the bytes; the first
/// frame goes whole.
fn read_payable<T: StreamTerms>(
    reader: &mut LaneReader<T>,
    from: u64,
    out: &mut [u8],
    burst: Option<u64>,
) -> Result<ReadOutcome, ReadError> {
    let bound = burst
        .and_then(|burst| usize::try_from(burst).ok())
        .and_then(|burst| burst.checked_mul(64))
        .filter(|bound| *bound < out.len());
    if let Some(few) = bound.and_then(|bound| out.get_mut(..bound)) {
        match reader.read_committed(from, ReadOrigin::Cursor, few) {
            Err(ReadError::TooSmall { needed }) => {
                let room = needed.min(out.len());
                let first = out.get_mut(..room).unwrap_or_default();
                return reader.read_committed(from, ReadOrigin::Cursor, first);
            }
            read => return read,
        }
    }
    reader.read_committed(from, ReadOrigin::Cursor, out)
}

/// The messages a datagram of whole frames starts: its DATA frames with the
/// begin flag. A malformed header ends the count (the read validated every
/// frame, so it does not happen).
fn messages_started(bytes: &[u8]) -> u64 {
    messages_within(bytes, u64::MAX).0
}

/// [`messages_started`] by the leading frames that start at most `most`
/// messages, and where those frames end.
pub(super) fn messages_within(bytes: &[u8], most: u64) -> (u64, usize) {
    let mut count = 0u64;
    let mut at = 0usize;
    while let Some((word, length)) = frame_at(bytes, at) {
        if is_data(word) && word.flags().begin() {
            if count == most {
                break;
            }
            // At most one per 32 bytes of the datagram.
            let Some(next) = count.checked_add(1) else {
                break;
            };
            count = next;
        }
        let Some(next) = at.checked_add(length) else {
            break;
        };
        at = next;
    }
    (count, at)
}

/// The first word of the frame at `at` and its aligned length; `None` at the end
/// and for a malformed header.
fn frame_at(bytes: &[u8], at: usize) -> Option<(Word0, usize)> {
    let raw = bytes.get(at..)?.get(..8)?;
    let word = Word0::unpack(u64::from_le_bytes(<[u8; 8]>::try_from(raw).ok()?)).ok()?;
    let length = align_frame(u32::try_from(word.frame_length()).ok()?).ok()?;
    let length = usize::try_from(length)
        .ok()
        .filter(|length| *length >= 32)?;
    Some((word, length))
}

fn is_data(word: Word0) -> bool {
    FrameType::try_from_code(word.frame_type_code()) == Ok(FrameType::Data)
}

/// The first and the last message boundary in a datagram of whole frames that
/// begins at the stream position `start`: where a message begins or ends. A frame
/// that is no DATA is in no message. `None` when every frame is a middle one.
pub(super) fn message_bounds(bytes: &[u8], start: u64) -> Option<Bounds> {
    let mut bounds: Option<Bounds> = None;
    let mut at = 0usize;
    while let Some((word, length)) = frame_at(bytes, at) {
        let end = at.checked_add(length)?;
        let (begins, ends) = if is_data(word) {
            (word.flags().begin(), word.flags().end())
        } else {
            (true, true)
        };
        for (is, offset) in [(begins, at), (ends, end)] {
            if is {
                let position = start.checked_add(u64::try_from(offset).ok()?)?;
                bounds = Some(Bounds {
                    first: bounds.map_or(position, |bounds| bounds.first),
                    last: position,
                });
            }
        }
        at = end;
    }
    bounds
}

/// The boundaries of a canonical record, which is in no message.
pub(super) const fn record_bounds((from, to): (u64, u64)) -> Bounds {
    Bounds {
        first: from,
        last: to,
    }
}

/// Why an outbound publication was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundError {
    /// No reader, more than four, or quanta of another count.
    Lanes,
    /// The DRR refused the quanta for this MTU.
    Quanta,
    /// The MTU is zero or does not fit a datagram.
    Mtu,
    /// No path, more than four, or two paths on one endpoint: a routed
    /// publication finds each route's TX half by its endpoint.
    Routes,
}

/// A sender that goes leaves its readers' cells not counting for the
/// connection before they are released (SPEC.md §4): the publication is
/// unconnected from then on, whatever its receivers did.
impl<T: StreamTerms> Drop for Outbound<T> {
    fn drop(&mut self) {
        for reader in &self.readers {
            let _ = reader.set_receivers_live(false);
        }
    }
}

impl<T: StreamTerms> Outbound<T> {
    /// The data path of the publication `alias` on `endpoint` toward
    /// `destination`, reading `readers` (one per lane, in lane order) into
    /// datagrams of at most `mtu` bytes, served with `quanta`. Allocates
    /// everything its cycles use.
    ///
    /// # Errors
    ///
    /// [`OutboundError`].
    pub fn new(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        readers: Vec<LaneReader<T>>,
        quanta: &Lanes<u64>,
        mtu: u32,
        reliable: bool,
    ) -> Result<Self, OutboundError> {
        let lanes = readers.len();
        if lanes == 0 || lanes != quanta.as_slice().len() {
            return Err(OutboundError::Lanes);
        }
        let max_charge = align_frame(mtu).map_err(|_| OutboundError::Mtu)?;
        let config = DrrConfig::new(quanta.as_slice(), u64::from(max_charge))
            .map_err(|_| OutboundError::Quanta)?;
        // Placeholders until the first cycle opens the real queues.
        let placeholder = TxQueueId::new(BackendEpoch::FIRST, u16::MAX, NonZeroU32::MAX);
        let queues = vec![placeholder; lanes];
        let bound = usize::from(STAGED_PER_LANE);
        let drr = config;
        let sender = LaneSender::new(config, &queues, bound).map_err(|_| OutboundError::Lanes)?;
        let tracks = readers
            .iter()
            .map(|reader| LaneTrack {
                staged: VecDeque::with_capacity(bound),
                submitted: None,
                // Where the lane begins: nothing below it is sent here.
                high: reader.position(),
                unsent: false,
                mismatched: false,
                waiting: false,
                ends: VecDeque::with_capacity(bound),
                left_ends: VecDeque::with_capacity(bound),
                returned_ends: 0,
                started: false,
            })
            .collect();
        Ok(Self {
            endpoint,
            alias,
            destination,
            readers,
            reliable,
            retransmit_window: None,
            path_skew: None,
            receivers_live: false,
            mtu: usize::try_from(mtu).map_err(|_| OutboundError::Mtu)?,
            max_frame: u64::from(max_charge),
            membership: None,
            drr,
            repair: None,
            guard: None,
            sender,
            queues,
            tracks,
            ended: [const { None }; MAX_ROUTES],
            guard_end: None,
            opened: None,
            needs_reset: false,
            epoch_over: false,
            limited: [None; karyos_io::lanes::routes::MAX_ROUTES],
            reset_requested: None,
            report: TxReport::new(),
            next_token: 1,
            counters: OutboundCounters::default(),
            traced: [None; 4],
            picked: Vec::with_capacity(
                usize::try_from(mtu)
                    .ok()
                    .and_then(traced_frames_per_datagram)
                    .ok_or(OutboundError::Mtu)?,
            ),
            routed: None,
            fanout: None,
            registration: None,
            auth: SenderAuth::Off,
            key_fence: None,
            sealer_epoch: 0,
            pending_guard: None,
            admission_refused: false,
            route: None,
            idle_since: [None; 4],
            open_tried: None,
            open_spacing: 0,
            limit_state: None,
            limit_unreported: None,
            path_sent: None,
            first_sends: [None; MAX_ROUTES],
            removal: None,
            timed: None,
            etf: None,
            tai_offset: None,
            monotonic: karyos_sys::host_clock::host_monotonic_ns,
            tai_now: None,
            etf_drops: None,
            cells: None,
            admission: 0,
            admission_slot: None,
            endpoints_failed: None,
        })
    }

    /// With its counters' CnC cells, in `PUBLICATION_CELLS` order (M2b).
    pub(crate) fn set_cells(&mut self, cells: crate::agents::AgentCells) {
        self.cells = Some(cells);
    }

    /// Shares `slot` with the conductor: each cycle stores the admission
    /// state's code there (karyos#637).
    pub(crate) fn set_admission_slot(&mut self, slot: Arc<AtomicU8>) {
        self.admission_slot = Some(slot);
    }

    /// Shares the flag by which the conductor says that the endpoint of every
    /// path failed for good (karyos#1761).
    pub(crate) fn set_endpoints_failed(&mut self, failed: Arc<AtomicBool>) {
        self.endpoints_failed = Some(failed);
    }

    /// The code that the `network admission` cell shows.
    fn admission_shown(&self) -> u64 {
        let failed = self.endpoints_failed.as_ref();
        if failed.is_some_and(|failed| failed.load(Ordering::Relaxed)) {
            karyos_protocol::cnc::NetworkAdmission::EndpointFailed.code()
        } else {
            u64::from(self.admission)
        }
    }

    /// Observes its admission state at `now`, at the end of the sender's
    /// duty cycle, whether or not it staged anything: `Open` without a
    /// membership, else the membership's gate. Stores its code in the slot
    /// the conductor reads and for the `network admission` cell
    /// (karyos#637). A load, a compare and a store: no allocation.
    pub(crate) fn observe_admission(&mut self, now: u64) {
        use karyos_protocol::cnc::NetworkAdmission;

        let state = match self.membership.as_deref().map(|m| m.admission(now)) {
            None | Some(Admission::Open) => NetworkAdmission::Open,
            Some(Admission::NotJoined) => NetworkAdmission::NotJoined,
            Some(Admission::LostRequired) => NetworkAdmission::LostRequired,
        };
        // The codes are 1 to 3: no truncation.
        self.admission = u8::try_from(state.code()).unwrap_or(0);
        if let Some(slot) = &self.admission_slot {
            slot.store(self.admission, Ordering::Relaxed);
        }
    }

    /// Hands its cells back, for the conductor to free (M2b).
    pub(crate) fn take_cells(&mut self) -> Option<crate::agents::AgentCells> {
        self.cells.take()
    }

    /// Stores its counts that changed into its CnC cells, at the end of
    /// the sender's duty cycle (M2b).
    pub(crate) fn publish_cells(&mut self) {
        let admission = self.admission_shown();
        let Some(cells) = self.cells.as_mut() else {
            return;
        };
        let counters = &self.counters;
        // With a list each destination has its own repair path, and the
        // fan-out holds their sums (karyos#1720).
        let (retransmits, naks) = match self.fanout.as_deref() {
            Some(fanout) => (fanout.retransmits, Some(fanout.naks)),
            None => {
                let repair = self
                    .repair
                    .as_deref()
                    .map(RepairPath::counts)
                    .unwrap_or_default();
                (repair.submitted, repair.naks())
            }
        };
        let frames = counters.staged.checked_add(counters.records);
        // A sum past `u64::MAX` keeps the last value stored; no allocation
        // on the duty cycle.
        let counts = [
            frames,
            Some(counters.bytes),
            Some(retransmits),
            naks,
            Some(admission),
            Some(
                self.guard
                    .as_deref()
                    .map_or(0, |gate| gate.counts().policies_refused),
            ),
            Some(
                self.membership
                    .as_deref()
                    .map_or(0, |membership| membership.counters().duplicate_receiver),
            ),
        ];
        // Its gate's rate limiters (R-CORE-40, karyos#741); all 0 without
        // a gate, whose limiters word says none exists.
        let rates = self.guard.as_deref().map_or(
            [Some(0); crate::guard_gate::RATE_CELLS],
            GuardGate::rate_cells,
        );
        let mut values = [0; crate::agents::PUBLICATION_CELLS.len()];
        for ((value, count), stored) in values
            .iter_mut()
            .zip(counts.into_iter().chain(rates))
            .zip(cells.stored())
        {
            *value = count.unwrap_or(*stored);
        }
        cells.publish(&values);
    }

    /// The endpoint it sends on.
    #[must_use]
    pub fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    /// Its alias.
    #[must_use]
    pub fn alias(&self) -> Alias {
        self.alias
    }

    /// Whether it is reliable.
    #[must_use]
    pub fn reliable(&self) -> bool {
        self.reliable
    }

    /// Its channel destination.
    #[must_use]
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> OutboundCounters {
        self.counters
    }

    /// The readers, in lane order.
    #[must_use]
    pub fn readers(&self) -> &[LaneReader<T>] {
        &self.readers
    }

    /// The readers, mutable (tests).
    #[cfg(test)]
    pub(crate) fn readers_mut(&mut self) -> &mut [LaneReader<T>] {
        &mut self.readers
    }

    /// Attaches its receivers' membership: from then on first sends follow
    /// their limits (control path). Each lane's `sent_high` starts at its
    /// reader's cursor, the join point receivers are answered with: a
    /// reader that joined above 0 never sends below it, and a receiver's
    /// first SM reports at least its join.
    pub fn attach_membership(&mut self, mut membership: Box<Membership>) {
        for (lane, (track, reader)) in self.tracks.iter_mut().zip(&self.readers).enumerate() {
            track.high = track.high.max(reader.position());
            if let Some(lane) = u8::try_from(lane).ok().and_then(|l| Lane::try_new(l).ok()) {
                let _ = membership.advance_sent(lane, track.high);
            }
        }
        self.membership = Some(membership);
        self.forget_members();
    }

    /// Sets the channel's `path-skew` in ns (karyos#1056): the window in
    /// which a NAK's copy on another path is absorbed, in place of the
    /// path policy's. Set before the publication is added.
    pub fn set_path_skew(&mut self, skew: Option<u64>) {
        self.path_skew = skew;
    }

    /// Sets the channel's `retransmit-window` (control path), applied when
    /// its repair path is built; `None` keeps the driver's setting.
    pub fn set_retransmit_window(&mut self, window: Option<u32>) {
        self.retransmit_window = window;
    }

    /// Enables its repair path (a reliable publication of `term_length`
    /// terms, incarnation `identity`; control path, allocates).
    ///
    /// # Errors
    ///
    /// [`RepairConfigError`].
    pub fn enable_repair(
        &mut self,
        config: &RepairConfig,
        term_length: u32,
        identity: Identity,
    ) -> Result<(), RepairConfigError> {
        // The channel's window, fixed at its creation, wins over the
        // driver's (owner item 63).
        let config = &RepairConfig {
            retransmit_window: self.retransmit_window.or(config.retransmit_window),
            ..*config
        };
        if self.fanout.is_some() {
            return self.enable_fanout_repair(config, term_length, identity);
        }
        let mut repair = RepairPath::new(
            config,
            self.drr,
            self.mtu,
            (term_length, self.alias, identity),
        )?;
        if self.authenticated() {
            repair.reserve_envelope(crate::wire_auth::ENVELOPE_LEN);
        }
        self.repair = Some(Box::new(repair));
        Ok(())
    }

    /// Guards it with `spec` at `now` (control path, allocates): from then
    /// on its guard's gate decides every exposure, and a close stops every
    /// submission, first sends and repairs alike. Nothing is sent to the
    /// receivers: on sockets a close is local (guards-and-abort.md,
    /// "Trusted sockets in Phase 2", O-11 and GC-6).
    ///
    /// # Errors
    ///
    /// [`GateError`]. Over several destinations the cell of `spec` has to be
    /// [`Outbound::destinations_cell`]'s.
    pub fn guard(&mut self, spec: GuardSpec, now: u64) -> Result<(), GateError> {
        let frontier = spec.frontier;
        let lanes: Vec<GateLane> = (0..self.readers.len())
            .filter_map(|lane| u8::try_from(lane).ok().and_then(|l| Lane::try_new(l).ok()))
            .map(|lane| GateLane {
                lane,
                epoch: spec.epoch,
                bound: usize::from(STAGED_PER_LANE),
            })
            .collect();
        let gate = match (self.fanout.as_deref(), self.routed.as_deref()) {
            // One gate over every destination, with a seat for each.
            (Some(fanout), _) => {
                let seats = fanout.max();
                let rows = self
                    .fanout
                    .as_deref_mut()
                    .and_then(|fanout| fanout.take_rows(&spec.cell))
                    .ok_or(GateError::Rows)?;
                GuardGate::new_seated(
                    spec.word,
                    rows,
                    &lanes,
                    seats,
                    spec.rate,
                    self.max_frame,
                    now,
                )?
            }
            (None, Some(routed)) => GuardGate::new_routed(
                spec.word,
                spec.cell,
                &lanes,
                routed.sender(),
                spec.rate,
                self.max_frame,
                now,
            )?,
            (None, None) => GuardGate::new(
                spec.word,
                spec.cell,
                &lanes,
                &self.sender,
                spec.rate,
                self.max_frame,
                now,
            )?,
        };
        let mut gate = gate;
        for (lane, reader) in self.readers.iter().enumerate() {
            gate.start_at(lane, reader.position());
        }
        gate.set_lease(spec.lease, spec.handoff_bound);
        if let Some(since) = spec.empty_since {
            gate.empty_bucket_since(since, now);
        }
        if let Some(reserve) = spec.reserve {
            gate.set_control_reserve(reserve, now)?;
        }
        gate.set_frontier(frontier);
        if let Some(slot) = spec.policy {
            gate.set_policy_slot(slot);
        }
        self.guard = Some(Box::new(gate));
        self.seat_targets();
        Ok(())
    }

    /// Tests: the clock its managed guard's gate reads on each check.
    #[cfg(test)]
    pub(crate) fn set_guard_lease_clock(&mut self, clock: fn() -> u64) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.set_lease_clock(clock);
        }
    }

    /// Its removal is final for its guard's gate (drained or given up):
    /// the walker records what never left (control path).
    pub(crate) fn finish_removed(&mut self) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.finish_removed();
        }
    }

    /// The last publication of its guard's gate, once nothing is exposed any more.
    pub(crate) fn publish_end(&mut self) {
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.publish();
        }
    }

    /// Returns, through the gate, the staged items of every lane its guard
    /// aborted: such a lane is never flushed again, so an item the kernel
    /// refused before the close (would block) would stay in flight and the
    /// close acknowledgement would never drain. The applied epoch is then
    /// published again with the work drained.
    fn cancel_aborted<X: TxHalf>(&mut self, tx: &mut X) {
        let Self {
            guard: Some(guard),
            sender,
            tracks,
            readers,
            counters,
            timed,
            ..
        } = self
        else {
            return;
        };
        let mut cancelled = false;
        for lane in 0..readers.len() {
            if !LaneGate::aborting(&**guard, lane) || sender.pending(lane).unwrap_or(0) == 0 {
                continue;
            }
            let mut gate = DataGate {
                lanes: tracks,
                held: false,
                guard: Some(&mut **guard),
                seal: None,
                flushing: None,
            };
            // A timed lane's heads leave its timed record too, as dropped.
            let cancelled_now = match timed.as_deref_mut() {
                Some(timed) => sender.cancel(tx, lane, &mut timed.state.view(&mut gate)),
                None => sender.cancel(tx, lane, &mut gate),
            };
            match cancelled_now {
                Ok(_) => cancelled = true,
                Err(_) => counters.bump(|c| &mut c.queue_failures, 1),
            }
        }
        if cancelled {
            guard.between_gates();
        }
    }

    /// Returns, through the gate, the staged heads sealed under a sealer
    /// epoch or VM generation that is no longer current (H8 R5-03): a
    /// withdrawn, retired or replaced sealer, or a VM generation change.
    /// The exposure check already refuses them; this frees their TX slots.
    /// Only items the backend still holds pending are returned: an item it
    /// already handed to the kernel is out of reach (and passed the check
    /// first). The lane's reader moved past them, so the endpoint needs a
    /// reset, which rewinds a reliable lane to its first unsubmitted
    /// position for the next sealer.
    fn cancel_obsolete<X: TxHalf>(&mut self, tx: &mut X) {
        if matches!(self.auth, SenderAuth::Off) {
            return;
        }
        let current = self.seal_stamp();
        let Self {
            guard,
            sender,
            tracks,
            readers,
            counters,
            timed,
            needs_reset,
            ..
        } = self;
        let mut cancelled = false;
        for lane in 0..readers.len() {
            let obsolete = tracks
                .get(lane)
                .is_some_and(|track| track.staged.iter().any(|&(_, _, stamp)| stamp != current));
            let pending = sender.pending(lane).unwrap_or(0);
            if !obsolete || pending == 0 {
                continue;
            }
            let mut gate = DataGate {
                lanes: tracks,
                held: false,
                guard: guard.as_deref_mut(),
                seal: None,
                flushing: None,
            };
            let returned = match timed.as_deref_mut() {
                Some(timed) => sender.cancel(tx, lane, &mut timed.state.view(&mut gate)),
                None => sender.cancel(tx, lane, &mut gate),
            };
            match returned {
                Ok(()) => {
                    let left = pending.saturating_sub(sender.pending(lane).unwrap_or(0));
                    counters.bump(
                        |c| &mut c.seal_obsolete,
                        u64::try_from(left).unwrap_or(u64::MAX),
                    );
                    cancelled |= left > 0;
                }
                Err(_) => counters.bump(|c| &mut c.queue_failures, 1),
            }
        }
        if cancelled {
            *needs_reset = true;
            if let Some(guard) = guard.as_deref_mut() {
                guard.between_gates();
            }
        }
    }

    /// Guards the publication by a remote (followed) guard whose word is
    /// `spec.word` (`crate::remote_guard::RemoteGuard::word`): it is
    /// admission-pending, sending nothing (no DATA, repair, heartbeat or
    /// EOS), until that word first reads `(e, Open)`, which happens only
    /// after the guard's recovery and confirmation. Admission then binds
    /// the incarnation to `e` exactly as [`Outbound::guard`] does for a
    /// local guard (`spec.epoch` is ignored), and from then on its gate
    /// aborts it for good on any other word (guards-and-abort.md, "The
    /// sender gate and applied epoch", step 3).
    pub fn guard_remote(&mut self, spec: GuardSpec) {
        self.pending_guard = Some(spec);
    }

    /// Whether the publication waits for its remote guard's first open.
    #[must_use]
    pub fn admission_pending(&self) -> bool {
        self.pending_guard.is_some() || self.admission_refused
    }

    /// Admits an admission-pending publication at `now` if its guard reads
    /// open; returns whether it may send. A gate that cannot be built
    /// leaves it pending (fail closed).
    fn admit(&mut self, now: u64) -> bool {
        if self.admission_refused {
            self.counters.bump(|c| &mut c.admission_waits, 1);
            return false;
        }
        let Some(spec) = self.pending_guard.as_ref() else {
            return true;
        };
        let open = karyos_sys::guard::load_in(&*spec.word, 0)
            .ok()
            .filter(|state| state.open)
            .map(|state| state.epoch);
        let Some(epoch) = open else {
            self.counters.bump(|c| &mut c.admission_waits, 1);
            return false;
        };
        let Some(mut spec) = self.pending_guard.take() else {
            return false;
        };
        spec.epoch = epoch;
        if self.guard(spec, now).is_err() {
            // Without a gate it never sends.
            self.counters.bump(|c| &mut c.admission_waits, 1);
            self.admission_refused = true;
            return false;
        }
        true
    }

    /// Returns, through the timed gate, the heads still queued on each lane
    /// that missed its deadline under cancel-on-deadline (ADR-0109 point
    /// 8): they will never be sent, so their TX slots and their schedule
    /// entries are freed, each counted dropped. A lane its guard aborts is
    /// [`Self::cancel_aborted`]'s.
    fn cancel_missed<X: TxHalf>(&mut self, tx: &mut X) {
        let Self {
            guard,
            sender,
            tracks,
            readers,
            counters,
            timed: Some(timed),
            ..
        } = self
        else {
            return;
        };
        for lane in 0..readers.len() {
            let guarded = guard
                .as_deref()
                .is_some_and(|guard| LaneGate::aborting(guard, lane));
            if guarded
                || !timed.state.deadline_missed(lane)
                || sender.pending(lane).unwrap_or(0) == 0
            {
                continue;
            }
            let mut gate = DataGate {
                lanes: tracks,
                held: false,
                guard: guard.as_deref_mut(),
                seal: None,
                flushing: None,
            };
            if sender
                .cancel(tx, lane, &mut timed.state.view(&mut gate))
                .is_err()
            {
                counters.bump(|c| &mut c.queue_failures, 1);
            }
        }
    }

    /// Reads from now on what the endpoint of each path proves of the work exposed on
    /// it, from what `ended` gives for it. Without that only the half of a later epoch
    /// proves anything.
    pub(crate) fn set_ended(&mut self, mut ended: impl FnMut(EndpointId) -> Option<EndedBefore>) {
        let mut endpoints = [None; MAX_ROUTES];
        for (slot, endpoint) in endpoints.iter_mut().zip(self.route_endpoints()) {
            *slot = Some(endpoint);
        }
        for (slot, endpoint) in self.ended.iter_mut().zip(endpoints) {
            *slot = endpoint.and_then(&mut ended);
        }
    }

    /// Its guard's gate is the guard sender `sender`, whose end is told in `end`.
    pub(crate) fn set_guard_end(&mut self, sender: u64, end: Arc<SenderEnd>) {
        self.guard_end = Some((sender, end));
    }

    /// What [`Outbound::set_guard_end`] set.
    pub(crate) fn guard_end(&self) -> Option<(u64, Arc<SenderEnd>)> {
        self.guard_end.clone()
    }

    /// Its id as a guard sender.
    pub(crate) fn guard_sender(&self) -> Option<u64> {
        self.guard_end.as_ref().map(|(sender, _)| *sender)
    }

    /// Whether nothing exposed in `epoch` of the endpoint of `path` is left to
    /// submit, as far as that endpoint told.
    fn ended(&self, path: usize, epoch: BackendEpoch) -> bool {
        self.ended
            .get(path)
            .and_then(Option::as_ref)
            .is_some_and(|ended| ended.proves(epoch))
    }

    /// The guard's between gates step at `now`, for a publication on one endpoint
    /// whose TX half is not here. What it had in flight there is over once the
    /// endpoint ended the epoch, also when it never comes back. A lane still open on
    /// one path keeps its copies until it is served, as in [`Outbound::resets_seen`].
    pub(crate) fn tick_without_half(&mut self, now: u64) {
        self.guard_tick(now);
        let _ = self.settle_without_half();
    }

    /// [`Outbound::tick_without_half`] after the guard's step of this cycle. Returns
    /// whether anything was left to settle: once for each epoch over several
    /// destinations, and on one path for each lane that the guard aborted.
    pub(crate) fn settle_without_half(&mut self) -> bool {
        let Some(opened) = self.opened else {
            return false;
        };
        if self.guard.is_none() || self.routed.is_some() || !self.ended(0, opened) {
            return false;
        }
        let settled = if self.fanout.is_some() {
            self.seats_over(opened)
        } else {
            self.settle_old_queues()
        };
        if settled && let Some(guard) = self.guard.as_deref_mut() {
            guard.between_gates();
        }
        settled
    }

    /// The epoch of all that is exposed and not over on `path`: the one in which it was
    /// served there last. What a destination that left had exposed is of it as well.
    /// The gate drops what is of an earlier one before anything of a new one leaves.
    pub(crate) fn exposed_epoch(&self, path: usize) -> Option<BackendEpoch> {
        match self.routed.as_deref() {
            Some(routed) => routed.opened_epoch(path),
            None => self.opened,
        }
    }

    /// Tests: its queues count as opened in `epoch`.
    #[cfg(test)]
    pub(crate) fn set_opened(&mut self, epoch: BackendEpoch) {
        self.opened = Some(epoch);
    }

    /// The guard's between gates step at `now`, for a publication not
    /// served this cycle (not established yet): a close applies and its
    /// applied epoch is published all the same.
    pub fn guard_tick(&mut self, now: u64) {
        let _ = self.admit(now);
        self.leave_seats();
        self.note_members(now);
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.set_now(now);
            guard.between_gates();
        }
    }

    /// Whether its guard keeps back the controls it would send, a SETUP, an ERR
    /// or a PATH_HB, by its word now and its lease as of this cycle. It only saves
    /// work: each control is asked again when it is flushed (karyos#1735).
    pub(crate) fn controls_withheld(&self) -> bool {
        self.guard.as_deref().is_some_and(GuardGate::withholds)
    }

    /// `count` of its controls may have left on `endpoint` in `epoch`: its guard's
    /// gate has them in flight.
    pub(crate) fn controls_uncertain(
        &mut self,
        endpoint: EndpointId,
        count: u64,
        epoch: BackendEpoch,
    ) {
        let path = self.route_endpoints().position(|held| held == endpoint);
        if let (Some(guard), Some(path)) = (self.guard.as_deref_mut(), path) {
            guard.controls_uncertain(path, count, epoch);
        }
    }

    /// What the last reset of each endpoint ended. One of `halves` shows that reset,
    /// and without it only what the endpoint told does: an absent half proves nothing.
    /// Controls that may have left before it are not in flight there any more: the
    /// epoch is the one that they left in, and the queues of DATA can still be of an
    /// earlier one. If the epoch of those is over, no reset is asked for on their
    /// behalf, also when they do not open again.
    pub(crate) fn epochs_seen<B: Backend>(&mut self, halves: &[(EndpointId, Half<B>)]) {
        let doubt = self.guard.as_deref();
        if !doubt.is_some_and(GuardGate::controls_in_doubt) && !self.needs_reset() {
            return;
        }
        for path in 0..MAX_ROUTES {
            let Some(own) = self.route_endpoints().nth(path) else {
                return;
            };
            let epoch = halves.iter().find_map(|(held, half)| match half {
                Half::Tx(tx) if *held == own => Some(tx.capabilities().epoch),
                _ => None,
            });
            let ended = self.ended.get(path).and_then(Option::as_ref);
            let over = |sent: BackendEpoch| match epoch {
                Some(held) => held != sent,
                None => ended.is_some_and(|ended| ended.proves(sent)),
            };
            if let Some(guard) = self.guard.as_deref_mut() {
                guard.controls_reset(path, over);
            }
            match self.routed.as_deref_mut() {
                Some(routed) => routed.epoch_seen(path, over),
                None => self.epoch_over |= self.opened.is_some_and(over),
            }
        }
    }

    /// Its guard's gate, if guarded.
    #[must_use]
    pub fn guard_gate(&self) -> Option<&GuardGate> {
        self.guard.as_deref()
    }

    /// The same, to ask it for a control and to tell it of its handoff.
    pub(crate) fn guard_gate_mut(&mut self) -> Option<&mut GuardGate> {
        self.guard.as_deref_mut()
    }

    /// Charges a control frame of `frame_type` and `length` bytes it is
    /// about to send to its guard's control budget at `now` (R-CORE-21,
    /// karyos#1021): the control bucket when the gate holds a reserve,
    /// never the publication's tokens. `NotControl` when unguarded, which
    /// charges nothing.
    pub(crate) fn admit_control(
        &mut self,
        frame_type: karyos_sys::frame::FrameType,
        length: u64,
        now: u64,
    ) -> crate::guard_gate::ControlAdmission {
        match self.guard.as_deref_mut() {
            Some(gate) => {
                gate.set_now(now);
                gate.admit_control(frame_type, length)
            }
            None => crate::guard_gate::ControlAdmission::NotControl,
        }
    }

    /// Its repair path, if enabled.
    #[must_use]
    pub fn repair(&self) -> Option<&RepairPath> {
        self.repair.as_deref()
    }

    /// See [`OutboundCounters::repair_queues_lost`].
    pub(crate) fn repair_queues_lost(&self) -> u64 {
        self.counters.repair_queues_lost
    }

    /// Gives its repair path the publication's fresh identity (ADR-0114
    /// section 10 step 3).
    pub(crate) fn set_repair_identity(&mut self, identity: Identity) {
        if let Some(repair) = self.repair.as_deref_mut() {
            repair.set_identity(identity);
        }
    }

    /// Admits `nak` from a receiver bound to this publication, whose state
    /// on the lane is `requester`, at `now`. A publication with no repair
    /// path drops it.
    #[cfg(test)]
    pub(crate) fn nak(&mut self, nak: &Nak, requester: Requester, now: u64) -> NakOutcome {
        self.nak_on(nak, requester, (0, true), now)
    }

    /// Admits `nak` from the receiver at `source`, on route `route` (0 on
    /// one path), whatever the publication's shape: a multi-destination
    /// one repairs toward the requester's destination only (MD-8), any
    /// other through [`Outbound::nak_on`]. The one entry point of a NAK.
    pub(crate) fn nak_at(
        &mut self,
        source: std::net::SocketAddr,
        nak: &Nak,
        requester: Requester,
        (route, validated): (usize, bool),
        now: u64,
    ) -> NakOutcome {
        if self.fanout.is_some() {
            return self.nak_from(source, nak, requester, now);
        }
        self.nak_on(nak, requester, (route, validated), now)
    }

    /// [`Outbound::nak`] for a NAK that arrived on route `route` (0 on one
    /// path). One from a `validated` receiver id is recorded to absorb its
    /// copies on other routes (RP-11); one whose receiver id is not
    /// validated yet takes no part in absorption. A multi-destination
    /// publication has no single repair path and drops it: its NAKs go
    /// through [`Outbound::nak_at`], the one entry point.
    pub(crate) fn nak_on(
        &mut self,
        nak: &Nak,
        requester: Requester,
        (route, validated): (usize, bool),
        now: u64,
    ) -> NakOutcome {
        let lane = usize::from(nak.range.lane.get());
        let lanes = u8::try_from(self.readers.len()).unwrap_or(u8::MAX);
        let sent_high = self.tracks.get(lane).map_or(0, |track| track.high);
        match self.repair.as_deref_mut() {
            Some(repair) => repair.nak_on(
                nak,
                (requester, route, validated),
                self.readers.get(lane),
                sent_high,
                lanes,
                now,
            ),
            None => NakOutcome::Dropped,
        }
    }

    /// Whether `nak`, from a bound receiver, on route `route` at `now`, is
    /// a copy of one another route carried within `path_skew_window`: it
    /// is then absorbed, counted, and spends no NAK budget (RP-11).
    pub fn absorbs(&mut self, nak: &Nak, route: usize, now: u64) -> bool {
        self.repair
            .as_deref_mut()
            .is_some_and(|repair| repair.absorbs(nak, route, now))
    }

    /// The route `endpoint` serves: its index on a routed publication, 0
    /// on one path or for an endpoint it does not use.
    #[must_use]
    pub fn route_of(&self, endpoint: EndpointId) -> usize {
        self.routed
            .as_deref()
            .and_then(|routed| routed.endpoints().position(|held| held == endpoint))
            .unwrap_or(0)
    }

    /// Serves its repairs on `tx` within `budget`, which it spends, at `now`;
    /// returns the heads submitted. Step 8 ERRs wait for
    /// [`Outbound::drain_repair_replies`]. `X` is the TX half.
    pub fn serve_repair<X: TxHalf>(
        &mut self,
        tx: &mut X,
        budget: &mut RepairBudget,
        now: u64,
    ) -> u32 {
        if self.fanout.is_some() {
            return self.serve_fanout_repair(tx, budget, now);
        }
        // Over redundant paths `tx` is the founding route's half, as one
        // route of [`Outbound::serve_repair_routes`], which serves every
        // live route (RP-11).
        let open = match self.routed.as_deref() {
            Some(routed) => routed.repair_live(0, tx.capabilities().epoch),
            None => self.open(tx, now),
        };
        if !open {
            return 0;
        }
        self.serve_repair_with(&mut [Some(tx)], budget, now)
    }

    /// Serves its repairs on `routes`, the TX halves of its live routes by
    /// route (one path: its own), within `budget`, which it spends, at
    /// `now`; returns the heads submitted.
    pub(super) fn serve_repair_with<X: TxHalf>(
        &mut self,
        routes: &mut [Option<&mut X>],
        budget: &mut RepairBudget,
        now: u64,
    ) -> u32 {
        if self.repair.is_none() {
            return 0;
        }
        let mut sent_high = [0u64; MAX_LANES];
        for (high, track) in sent_high.iter_mut().zip(&self.tracks) {
            *high = track.high;
        }
        // A guard's close stops repairs too: they are submissions (GC-6).
        // The word is loaded now, so a close since the last cycle's first
        // sends holds every repair of this one.
        let mut closed = [false; MAX_LANES];
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.set_now(now);
            guard.between_gates();
            for (lane, closed) in closed.iter_mut().enumerate() {
                // A managed guard's lease holds repairs back as it holds
                // first sends (karyos#683).
                *closed = LaneGate::aborting(&*guard, lane) || guard.lease_holds(lane);
            }
        }
        // An authenticated publication repairs only under its sealer, and
        // an admission-pending one not at all.
        if !self.auth_ready() || self.admission_pending() {
            return 0;
        }
        let Some(repair) = self.repair.as_deref_mut() else {
            return 0;
        };
        let lost_before = repair.counts().queues_lost;
        let report = repair.serve_guarded(
            routes,
            &mut self.readers,
            (&sent_high, &closed),
            budget,
            now,
            (self.auth.sealer(), self.guard.as_deref_mut()),
        );
        // A repair queue that only a reset brings back asks for the reset of
        // its own endpoint, as a lane's queue does (karyos#1667).
        let lost = repair.counts().queues_lost.saturating_sub(lost_before);
        self.counters.bump(|c| &mut c.repair_queues_lost, lost);
        for (route, lent) in routes.iter().enumerate() {
            if lent.is_none() || !repair.queue_lost(route) {
                continue;
            }
            match self.routed.as_deref_mut() {
                Some(routed) => routed.repair_lost(route),
                None => self.needs_reset = true,
            }
        }
        let frames = report
            .lanes
            .iter()
            .try_fold(0u64, |sum, lane| sum.checked_add(lane.served_frames));
        // At most the cycle's word 0 loads, a u32.
        frames
            .and_then(|frames| u32::try_from(frames).ok())
            .unwrap_or(u32::MAX)
    }

    /// Hands each step 8 ERR waiting to `send`.
    pub fn drain_repair_replies(&mut self, mut send: impl FnMut(&NakReply)) {
        self.drain_repair_replies_on(|reply, _| send(reply));
    }

    /// [`Outbound::drain_repair_replies`] with the endpoint each ERR goes
    /// on: the route its requester asked on (RP-11), the publication's own
    /// endpoint on one path.
    pub fn drain_repair_replies_on(&mut self, mut send: impl FnMut(&NakReply, EndpointId)) {
        let founding = self.endpoint;
        if self.fanout.is_some() {
            self.drain_fanout_replies(&mut |reply| send(reply, founding));
            return;
        }
        let mut endpoints = [founding; MAX_ROUTES];
        if let Some(routed) = self.routed.as_deref() {
            for (slot, endpoint) in endpoints.iter_mut().zip(routed.endpoints()) {
                *slot = endpoint;
            }
        }
        if let Some(repair) = self.repair.as_deref_mut() {
            repair.drain_replies_on(|reply, route| {
                send(reply, endpoints.get(route).copied().unwrap_or(founding));
            });
        }
    }

    /// Whether it repairs: a reliable publication, on its one path or per
    /// destination (MD-8).
    #[must_use]
    pub fn repairs(&self) -> bool {
        self.repair.is_some() || self.fanout_repairs()
    }

    /// Its receivers' membership, if attached.
    pub fn membership_mut(&mut self) -> Option<&mut Membership> {
        self.membership.as_deref_mut()
    }

    /// Its receivers' membership, if attached.
    #[must_use]
    pub fn membership(&self) -> Option<&Membership> {
        self.membership.as_deref()
    }

    /// Records whether a receiver's status messages are live and, on a
    /// change only, makes its readers' cells count for the publication's
    /// connection or not (SPEC.md §4). Returns whether it changed.
    pub fn set_receivers_live(&mut self, live: bool) -> bool {
        if self.receivers_live == live {
            return false;
        }
        self.receivers_live = live;
        for reader in &self.readers {
            let _ = reader.set_receivers_live(live);
        }
        true
    }

    /// Whether a receiver's status messages were live at the last cycle.
    #[must_use]
    pub fn receivers_live(&self) -> bool {
        self.receivers_live
    }

    /// Whether its membership has a live member at `now` (`false` with no
    /// membership attached).
    #[must_use]
    pub fn connected(&self, now: u64) -> bool {
        self.membership
            .as_deref()
            .is_some_and(|membership| membership.connected(now))
    }

    /// The largest datagram's aligned charge: the least join window.
    #[must_use]
    pub fn max_frame(&self) -> u64 {
        self.max_frame
    }

    /// Cancels its pending repairs (NAK service and retransmission), with
    /// no outcome record, as its incarnation aborts (guards-and-abort.md,
    /// Session abort, sender step 2). Repairs already handed to the backend
    /// keep their storage leases until the backend releases them. Returns
    /// the jobs cancelled.
    pub fn cancel_repairs(&mut self) -> u64 {
        let own = self
            .repair
            .as_deref_mut()
            .map_or(0, super::repair::RepairPath::cancel_pending);
        let fanout = self
            .fanout
            .as_deref_mut()
            .map_or(0, fanout::Fanout::cancel_repairs);
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.end_repair_round(false);
        }
        own.saturating_add(fanout)
    }

    /// `lane`'s sent frontier: the highest end handed to the backend, or
    /// left by its path for a repair to send, dropped at its flush
    /// (karyos#1634) or abandoned (karyos#1661). `None` for a lane it does
    /// not have.
    #[must_use]
    pub fn submitted_high(&self, lane: usize) -> Option<u64> {
        self.tracks.get(lane).map(|track| track.high)
    }

    /// Each lane's join point for an answer now: where its next read
    /// starts.
    #[must_use]
    pub fn joins(&self) -> Option<Lanes<u64>> {
        let mut joins = [0u64; 4];
        for (join, reader) in joins.iter_mut().zip(&self.readers) {
            *join = reader.position();
        }
        Lanes::new(joins.get(..self.readers.len())?).ok()
    }

    /// Starts tracing `lane` for `publication`'s journal `number` from the
    /// lane's next position, which it returns (the start fact, §5). `None`
    /// for a lane it does not have or one already traced.
    pub(crate) fn trace(
        &mut self,
        lane: usize,
        publication: karyos_protocol::trace_hook::PublicationIdentity,
        number: u64,
    ) -> Option<u64> {
        let start = self.readers.get(lane)?.position();
        let slot = self.traced.get_mut(lane).filter(|slot| slot.is_none())?;
        *slot = Some(TracedLane {
            publication,
            number,
            start,
            boundary: start,
            unpicked: None,
        });
        Some(start)
    }

    /// Stops tracing `lane` if journal `number` observes it, and returns
    /// its facts.
    pub(crate) fn untrace(&mut self, lane: usize, number: u64) -> Option<TracedLane> {
        let slot = self.traced.get_mut(lane)?;
        if slot.is_some_and(|traced| traced.number == number) {
            slot.take()
        } else {
            None
        }
    }

    /// Stops tracing every lane, handing each one's lane and facts to
    /// `closed`.
    pub(crate) fn untrace_all(&mut self, mut closed: impl FnMut(usize, TracedLane)) {
        for (lane, slot) in self.traced.iter_mut().enumerate() {
            if let Some(traced) = slot.take() {
                closed(lane, traced);
            }
        }
    }

    /// Opens the route and the lane queues on `tx` for its current epoch,
    /// once per epoch; a new epoch drops what the old one staged. A failed
    /// open is tried again `open_spacing` later in the same epoch, not every
    /// cycle, and one refused for an endpoint limit counts in
    /// `endpoint_limits` (karyos#859).
    fn open<X: TxHalf>(&mut self, tx: &mut X, now: u64) -> bool {
        let epoch = tx.capabilities().epoch;
        if self.opened == Some(epoch) {
            return true;
        }
        self.epoch_over = self.opened.is_some();
        let spacing = self.open_spacing;
        if self.open_tried.is_some_and(|(tried, at)| {
            tried == epoch && now.checked_sub(at).is_none_or(|age| age < spacing)
        }) {
            return false;
        }
        let route = match tx.add_route(self.destination) {
            Ok(route) => route,
            Err(error) => {
                self.open_tried = Some((epoch, now));
                self.counters.bump(|c| &mut c.route_failures, 1);
                if error == karyos_io::backend::RouteError::RouteLimit {
                    self.counters.bump(|c| &mut c.endpoint_limits, 1);
                    note_limited(&mut self.limited, self.endpoint, epoch);
                    self.note_limit(epoch, crate::error::EndpointLimit::Routes);
                }
                return false;
            }
        };
        // All or nothing: a partial open is closed again, so a failing
        // endpoint does not leak a route and queues every cycle.
        for lane in 0..self.queues.len() {
            let max_pending = NonZeroU16::new(STAGED_PER_LANE).unwrap_or(NonZeroU16::MIN);
            let mut config = TxQueueConfig::new(Authority::FIRST, route, max_pending);
            config.etf = self.etf;
            let opened = tx.open_queue(config);
            let opened = match opened {
                Ok(opened) => opened,
                Err(error) => {
                    self.open_tried = Some((epoch, now));
                    if fanout::queue_limit(error) {
                        self.counters.bump(|c| &mut c.endpoint_limits, 1);
                        note_limited(&mut self.limited, self.endpoint, epoch);
                        self.note_limit(epoch, endpoint_limit(error));
                    }
                    self.counters.bump(|c| &mut c.queue_failures, 1);
                    for queue in self.queues.iter().take(lane) {
                        let _ = tx.close_queue(*queue, &mut self.report);
                        while self.report.pop_front().is_some() {}
                    }
                    let _ = tx.remove_route(route);
                    return false;
                }
            };
            if let Some(queue) = self.queues.get_mut(lane) {
                *queue = opened;
            }
        }
        // A reliable lane reads again what the reset returned (below), so
        // the etf ledger forgets what the old queues held.
        let rewound = self.opened.is_some() && self.reliable;
        if let Some(drops) = self.etf_drops.as_deref_mut() {
            for lane in 0..self.queues.len() {
                drops.ledger.forget(lane);
            }
            drops.jobs = [None; MAX_LANES];
        }
        for (lane, queue) in self.queues.iter().enumerate() {
            // A guarded lane reopens through its gate, which refunds what
            // the old queue held and never exposed.
            match self.guard.as_deref_mut() {
                Some(guard) => guard.reopen(&mut self.sender, lane, *queue, rewound),
                None => self.sender.reopen(lane, *queue),
            }
        }
        // The repair queue, on the same route and outside the lane sender:
        // without it the publication sends first sends only, and its jobs
        // wait (their submissions report the queue broken).
        if let Some(repair) = self.repair.as_deref_mut() {
            let queue = tx
                .open_queue(TxQueueConfig::new(Authority::FIRST, route, NonZeroU16::MIN))
                .ok();
            if queue.is_none() {
                self.counters.bump(|c| &mut c.queue_failures, 1);
            }
            repair.reopened(queue);
        }
        // A timed lane's heads the reset returned. An unreliable lane sends
        // none of them again, so a message whose last fragment was among
        // them is done, and each is counted dropped. A reliable one reads
        // again from its restart position, below which every entry is
        // released, so its consumer rewinds to its oldest entry not
        // released, and nothing is done or dropped. Only the messages that
        // left (in whole, or in part) are resent at once; the ones only
        // read keep their time.
        let rewinding = self.opened.is_some() && self.reliable;
        if let Some(timed) = self.timed.as_deref_mut() {
            for (lane, track) in self.tracks.iter_mut().enumerate() {
                let _ = timed.state.forget(lane, !rewinding);
                if rewinding {
                    track.ends.clear();
                    let unacknowledged =
                        timed
                            .unacknowledged
                            .get_mut(lane)
                            .map_or(0, |unacknowledged| {
                                let sent = unacknowledged.len();
                                unacknowledged.clear();
                                sent
                            });
                    let sent = unacknowledged
                        .checked_add(track.left_ends.len())
                        .and_then(|sent| sent.checked_add(usize::from(track.started)));
                    track.left_ends.clear();
                    track.returned_ends = 0;
                    track.started = false;
                    if let Some(Some(consumer)) = timed.consumers.get_mut(lane) {
                        let rewound = sent.map(|sent| consumer.rewind(sent));
                        if !matches!(rewound, Some(Ok(()))) {
                            self.counters.bump(|c| &mut c.schedule_faults, 1);
                        }
                    }
                    continue;
                }
                let ended = track.ends.iter().filter(|ends| **ends).count();
                track.ends.clear();
                let ring = self
                    .readers
                    .get(lane)
                    .and_then(|reader| reader.subscription().buffer().schedule_ring());
                if let (Some(Some(consumer)), Some(ring)) = (timed.consumers.get_mut(lane), ring) {
                    for _ in 0..ended {
                        if consumer.message_left(ring).is_err() {
                            self.counters.bump(|c| &mut c.schedule_faults, 1);
                        }
                    }
                }
            }
        }
        for track in &mut self.tracks {
            track.staged.clear();
        }
        // A reset returned what was staged and not submitted. A reliable
        // lane reads it again from its restart position (a block
        // boundary, never below the floor); an unreliable one leaves the
        // gap to the receiver's gap policy (LaneSender::reopen).
        if self.opened.is_some() && self.reliable {
            for reader in &mut self.readers {
                // A faulted reader cannot rewind: its lane is already ended
                // (C-9) and its reads keep failing.
                let _ = reader.rewind();
            }
        }
        self.opened = Some(epoch);
        self.note_opened();
        self.route = Some(route);
        self.needs_reset = false;
        self.epoch_over = false;
        self.reset_requested = None;
        true
    }

    /// What it holds open on its endpoints, given to `held` once per
    /// endpoint: the route, the lane queues and the repair queue it opened
    /// there, in that endpoint's epoch. A removed publication's sender closes
    /// them at its next duty (driver-network-agents.md §7: the sender drops
    /// its queues).
    pub(crate) fn opened_resources(&self, mut held: impl FnMut(Opened)) {
        if let Some(routed) = self.routed.as_deref() {
            routed.opened_resources(self.repair.as_deref(), &mut held);
            return;
        }
        if let Some(fanout) = self.fanout.as_deref() {
            fanout.opened_resources(self.endpoint, &mut held);
            return;
        }
        let (Some(epoch), Some(route)) = (self.opened, self.route) else {
            return;
        };
        let mut queues = [None; OPENED_QUEUES];
        for (slot, queue) in queues.iter_mut().zip(&self.queues) {
            *slot = Some(*queue);
        }
        if let Some(slot) = queues.last_mut() {
            *slot = self.repair.as_deref().and_then(|repair| repair.queue_on(0));
        }
        held(Opened {
            endpoint: self.endpoint,
            epoch,
            route,
            queues,
            sender: None,
            since: None,
        });
    }

    /// The first lane whose publisher breached its schedule ring's
    /// protocol and that was not reported yet (`quantstratum-docs:
    /// karyos/design/timed-tx.md`, section 11, TT-6).
    pub(crate) fn violation_unreported(&self) -> Option<usize> {
        let timed = self.timed.as_deref()?;
        timed
            .consumers
            .iter()
            .zip(&timed.reported)
            .position(|(consumer, reported)| {
                !*reported && consumer.as_ref().is_some_and(ScheduleConsumer::violated)
            })
    }

    /// The first timed lane that missed a deadline under cancel-on-deadline
    /// and is not reported yet (ADR-0109 point 8): the sender cannot seal
    /// its buffer, so it reports it (`AgentEvent::DeadlineMissed`) for the
    /// conductor to seal with `SealReason::DeadlineMissed`.
    pub(crate) fn deadline_unreported(&self) -> Option<usize> {
        let timed = self.timed.as_deref()?;
        (0..timed.missed_reported.len()).find(|lane| {
            timed.missed_reported.get(*lane) == Some(&false) && timed.state.deadline_missed(*lane)
        })
    }

    /// `lane`'s missed deadline was reported: it is not reported again.
    pub(crate) fn deadline_reported(&mut self, lane: usize) {
        if let Some(reported) = self
            .timed
            .as_deref_mut()
            .and_then(|timed| timed.missed_reported.get_mut(lane))
        {
            *reported = true;
        }
    }

    /// `lane`'s violation was reported: it is not reported again.
    pub(crate) fn violation_reported(&mut self, lane: usize) {
        if let Some(reported) = self
            .timed
            .as_deref_mut()
            .and_then(|timed| timed.reported.get_mut(lane))
        {
            *reported = true;
        }
    }

    /// Makes its lanes timed (control path, before it is posted): each lane
    /// whose buffer has a schedule ring holds every head until its
    /// message's requested time, under `policies[lane]` (its tolerance),
    /// counting into `counters[lane]`; the gate's clock starts at `now`,
    /// the network clock.
    ///
    /// # Errors
    ///
    /// [`OutboundError::Lanes`] for a lane's ring that is not one.
    pub(crate) fn set_timed(
        &mut self,
        policies: &[LatePolicy],
        counters: Vec<Option<Arc<TimedLaneCounters>>>,
        now: u64,
    ) -> Result<(), OutboundError> {
        let mut consumers = Vec::with_capacity(self.readers.len());
        for (lane, reader) in self.readers.iter().enumerate() {
            let max_horizon = policies.get(lane).copied().unwrap_or_default().max_horizon;
            let consumer = match reader.subscription().buffer().schedule_ring() {
                Some(ring) => Some(
                    ScheduleConsumer::new(ring, max_horizon).map_err(|_| OutboundError::Lanes)?,
                ),
                None => None,
            };
            consumers.push(consumer);
        }
        let mut state = TimedState::new(policies, usize::from(STAGED_PER_LANE), now);
        state.set_resends_returned(self.reliable);
        for (lane, cells) in counters.into_iter().enumerate() {
            if let Some(cells) = cells {
                state.attach_counters(lane, cells);
            }
        }
        let mut unacknowledged = Vec::with_capacity(self.readers.len());
        for reader in &self.readers {
            let buffer = reader.subscription().buffer();
            let capacity = match (self.reliable, buffer.schedule_ring()) {
                (true, Some(_)) => usize::try_from(buffer.config().schedule_capacity)
                    .map_err(|_| OutboundError::Lanes)?,
                _ => 0,
            };
            unacknowledged.push(VecDeque::with_capacity(capacity));
        }
        let reported = vec![false; consumers.len()];
        let missed_reported = vec![false; consumers.len()];
        self.timed = Some(Box::new(Timed {
            state,
            consumers,
            unacknowledged,
            reported,
            missed_reported,
        }));
        Ok(())
    }

    /// Puts the timed publication on the `etf` route (ADR-0109): its lane
    /// queues are opened as etf queues of `etf` from the next open, and
    /// each timed head is committed with its time in `CLOCK_TAI`, so the
    /// kernel's `etf` leaf releases it then. Its timed gate's policies
    /// carry the declared advance ([`LatePolicy::advance`]) by which a
    /// head is handed over early. Its repair queue stays immediate.
    pub(crate) fn set_etf(
        &mut self,
        etf: karyos_io::backend::EtfQueue,
        advance: u64,
        cancel_on_deadline: bool,
    ) {
        self.etf = Some(etf);
        let bound = self
            .readers
            .first()
            .map(|reader| reader.subscription().buffer().config().schedule_capacity)
            .and_then(|capacity| usize::try_from(capacity).ok())
            .unwrap_or(0);
        self.etf_drops = Some(Box::new(EtfDrops {
            ledger: etf::EtfLedger::new(
                self.readers.len(),
                bound,
                (self.reliable, cancel_on_deadline),
                advance,
            ),
            reports: vec![karyos_io::sockets::errqueue::ErrEntry::Truncated; etf::DRAIN_BATCH],
            jobs: [None; MAX_LANES],
        }));
    }

    /// What its etf drop ledger counted, on the etf route (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn etf_counts(&self) -> Option<etf::EtfCounts> {
        self.etf_drops.as_deref().map(|drops| drops.ledger.counts())
    }

    /// Hands its late drop reports, oldest first, to `post` (which says
    /// whether it took one) for the driver's diagnostic ring, each with the
    /// count it stands for, then those the ledger could only count, as one
    /// count with no report (`None`); one `post` refused is offered again
    /// at the next call.
    pub(crate) fn post_etf_late(
        &mut self,
        mut post: impl FnMut(Option<etf::LateReport>, u64) -> bool,
    ) {
        let Some(drops) = self.etf_drops.as_deref_mut() else {
            return;
        };
        while let Some(report) = drops.ledger.peek_late() {
            if !post(Some(report), report.unrecorded.saturating_add(1)) {
                return;
            }
            drops.ledger.pop_late();
        }
        let unrecorded = drops.ledger.take_unrecorded();
        if unrecorded > 0 && !post(None, unrecorded) {
            drops.ledger.restore_unrecorded(unrecorded);
        }
    }

    /// The etf route's step of a sender duty (ADR-0109 points 6 to 8),
    /// after the cycle's `CLOCK_TAI` sample: drains every lane's error
    /// queue, then retires the expired entries as sent, then queues the
    /// catch-up of each reliable lane's first dropped range on its repair
    /// path, one job at a time per lane, in position order.
    fn etf_duty<X: TxHalf>(&mut self, tx: &mut X) {
        use karyos_io::sockets::errqueue::ErrEntry;

        let Some(drops) = self.etf_drops.as_deref_mut() else {
            return;
        };
        for (lane, queue) in self.queues.iter().enumerate() {
            while let Ok(drained) = tx.drain_etf(*queue, &mut drops.reports) {
                for entry in drops.reports.iter().take(drained) {
                    match *entry {
                        ErrEntry::Txtime { txtime_ns, .. } => {
                            let _ = drops.ledger.drained(lane, txtime_ns);
                            // Under cancel-on-deadline every drop report is
                            // a miss the sender saw, a late one too (its
                            // entry expired, but the qdisc did drop it): the
                            // lane aborts (ADR-0109 point 8). On any other
                            // lane `miss` changes nothing.
                            if let Some(timed) = self.timed.as_deref_mut() {
                                let aborting = self
                                    .guard
                                    .as_deref()
                                    .is_some_and(|guard| LaneGate::aborting(guard, lane));
                                let _ = timed.state.miss(lane, aborting);
                            }
                        }
                        _ => drops.ledger.other_report(),
                    }
                }
                if drained < drops.reports.len() {
                    break;
                }
            }
        }
        if let Some(tai) = self.tai_now {
            let _ = drops.ledger.expire(tai);
        }
        let Some(repair) = self.repair.as_deref_mut() else {
            return;
        };
        for (lane, reader) in self.readers.iter().enumerate() {
            let (Ok(lane8), Some(job)) = (u8::try_from(lane), drops.jobs.get_mut(lane)) else {
                continue;
            };
            // The job's own progress: the lane's watermark restarted at its
            // start, and only it runs on the lane. What it did not send goes
            // back to the ranges, in position order with any newer drops.
            if let Some((current, (from, to))) = *job {
                if repair.catch_up_pending(current) {
                    continue;
                }
                *job = None;
                let through = repair.catch_up_through(lane8).max(from);
                drops.ledger.give_back(lane, (through, to));
            }
            let Some((from, to)) = drops.ledger.take_catch_up(lane) else {
                continue;
            };
            repair.restart_catch_up(lane8, from);
            match repair.catch_up(lane8, (from, to), reader.floor()) {
                super::repair::CatchUp::Queued {
                    job: queued,
                    from: start,
                    ..
                } => *job = Some((queued, (start, to))),
                // A full share tries again next duty.
                super::repair::CatchUp::Full { .. } => drops.ledger.give_back(lane, (from, to)),
                // Below the retention floor, counted lost by the repair
                // path: nothing more to send.
                super::repair::CatchUp::Done => {}
            }
        }
    }

    /// Replaces the monotonic clock the TAI offset pairs with (tests).
    #[cfg(test)]
    pub(crate) fn set_monotonic(&mut self, monotonic: fn() -> u64) {
        self.monotonic = monotonic;
    }

    /// The send time of a head requested at `time` on the sender's clock,
    /// in `CLOCK_TAI` (this cycle's offset), saturated at the ends of
    /// `u64`; `None` without an offset.
    fn txtime(time: u64, tai_offset: Option<i128>) -> Option<u64> {
        let tai = i128::from(time).checked_add(tai_offset?)?;
        Some(u64::try_from(tai.max(0)).unwrap_or(u64::MAX))
    }

    /// What its timed gate counted, if it is timed (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn timed_counts(&self) -> Option<crate::timed_gate::TimedCounts> {
        self.timed.as_deref().map(|timed| timed.state.counts())
    }

    /// One cycle: stage what each lane has committed, serve the lanes within
    /// `budget`, and move each reader's registered position. `consumption`
    /// gives, per lane, the least position every bound receiver consumed: a
    /// reliable lane's restart position follows it (it bounds nothing).
    /// Returns the work done. `X` is the TX half.
    ///
    /// # Errors
    ///
    /// [`AgentError::CountOverflow`].
    pub fn serve<X: TxHalf>(
        &mut self,
        tx: &mut X,
        budget: Budget,
        consumption: Option<&[u64]>,
        now: u64,
    ) -> Result<u32, AgentError> {
        self.serve_traced(tx, budget, consumption, now, None)
    }

    /// [`Outbound::serve`] with the sender's network trace `hook`, which
    /// records a `SenderPickup` for each traced frame of a traced lane.
    ///
    /// # Errors
    ///
    /// [`AgentError::CountOverflow`].
    pub(crate) fn serve_traced<X: TxHalf>(
        &mut self,
        tx: &mut X,
        budget: Budget,
        consumption: Option<&[u64]>,
        now: u64,
        mut hook: Option<&mut (dyn NetworkTraceHook + 'static)>,
    ) -> Result<u32, AgentError> {
        if !self.admit(now) {
            return Ok(0);
        }
        if self.fanout.is_some() {
            return self.serve_fanout(tx, budget, consumption, now);
        }
        let overflow = AgentError::CountOverflow(AgentKind::Sender);
        if !self.open(tx, now) {
            // No queues this cycle, but a guard close still applies, and waits
            // for none of the queues that a reset closed.
            self.guard_tick(now);
            if self.settle_reset(tx.capabilities().epoch) {
                self.guard_tick(now);
            }
            return Ok(0);
        }
        let (limits, held) = self.limits(now);
        // The schedule checks read the sender's clock (timed-tx.md section
        // 11, TT-6).
        if let Some(timed) = self.timed.as_deref_mut() {
            for consumer in timed.consumers.iter_mut().flatten() {
                consumer.set_now(now);
            }
        }
        // On the etf route, the cycle's TAI offset (ADR-0109): `CLOCK_TAI`
        // and the monotonic clock sampled together, not against the
        // cycle's `now`, which an open or a pause may have made stale.
        if self.etf.is_some() {
            let tai = tx.tai_now_ns();
            let monotonic = (self.monotonic)();
            self.tai_now = tai;
            self.tai_offset =
                tai.and_then(|tai| i128::from(tai).checked_sub(i128::from(monotonic)));
            // Drops are drained before the duty expires or stages anything.
            self.etf_duty(tx);
        }
        let mut work = 0u32;
        for lane in 0..self.readers.len() {
            let limit = limits.get(lane).copied().unwrap_or(Limit::Held);
            work = work
                .checked_add(self.stage(tx, lane, limit, hook.as_deref_mut())?)
                .ok_or(overflow.clone())?;
        }
        if let Some(guard) = self.guard.as_deref_mut() {
            guard.set_now(now);
        }
        let seal = (!matches!(self.auth, SenderAuth::Off)).then_some(SealGate {
            sealer: self.sealer_epoch,
            fence: self.key_fence.as_deref(),
        });
        let mut gate = DataGate {
            lanes: &mut self.tracks,
            held,
            guard: self.guard.as_deref_mut(),
            seal,
            flushing: None,
        };
        // A timed publication's heads wait for their time over the data
        // gate, which decides them once due (timed-tx.md section 4).
        let report = match self.timed.as_deref_mut() {
            Some(timed) => {
                timed.state.set_now(now);
                self.sender
                    .serve(tx, &mut timed.state.view(&mut gate), budget)
            }
            None => self.sender.serve(tx, &mut gate, budget),
        };
        // Once a cycle, even with nothing flushed, so a close becomes
        // effective with no pending traffic (DN 3.1 step 10).
        if let Some(guard) = self.guard.as_deref_mut() {
            self.needs_reset |= guard.take_defied().contains(&true);
            guard.between_gates();
        }
        self.cancel_aborted(tx);
        self.cancel_missed(tx);
        self.cancel_obsolete(tx);
        // After the cancel, whose returned heads end their messages too.
        self.release_ended();
        self.handle_failure(tx, report.failure);
        for (track, idle) in self.tracks.iter_mut().zip(&mut self.idle_since) {
            if std::mem::take(&mut track.unsent) {
                self.counters.bump(|c| &mut c.unsent, 1);
            }
            if std::mem::take(&mut track.mismatched) {
                self.counters.bump(|c| &mut c.mismatched, 1);
            }
            if let Some(submitted) = track.submitted.take() {
                self.counters.bump(|c| &mut c.submitted, 1);
                track.high = track.high.max(submitted);
                // DATA left: the lane's idle heartbeat waits again, and so
                // does its path's PATH_HB.
                *idle = Some(now);
                self.path_sent = Some(now);
                if let Some(slot) = self.first_sends.first_mut() {
                    *slot = Some(self.endpoint);
                }
            }
        }
        self.advance_registered(consumption);
        self.release_acknowledged();
        Ok(work)
    }

    /// The endpoints on which its first sends submitted DATA, or its removal
    /// an EOS, since the last call: whose turn the sender ends there
    /// (karyos#1619).
    pub(crate) fn take_first_sends(&mut self) -> FirstSends {
        std::mem::replace(&mut self.first_sends, [None; MAX_ROUTES])
    }

    /// A timed message of `lane` whose last fragment never reached the
    /// queue: its own schedule entry, the newest read, is done; older
    /// messages still queued keep theirs.
    fn timed_message_lost(&mut self, lane: usize) {
        let ring = self
            .readers
            .get(lane)
            .and_then(|reader| reader.subscription().buffer().schedule_ring());
        let consumer = self
            .timed
            .as_deref_mut()
            .and_then(|timed| timed.consumers.get_mut(lane))
            .and_then(Option::as_mut);
        if let (Some(ring), Some(consumer)) = (ring, consumer)
            && consumer.message_lost(ring).is_err()
        {
            self.counters.bump(|c| &mut c.schedule_faults, 1);
        }
    }

    /// Frees the schedule entry of every timed message whose last fragment
    /// left this cycle, in order.
    fn release_ended(&mut self) {
        let Some(timed) = self.timed.as_deref_mut() else {
            return;
        };
        for (lane, track) in self.tracks.iter_mut().enumerate() {
            let returned = std::mem::take(&mut track.returned_ends);
            let ring = self
                .readers
                .get(lane)
                .and_then(|reader| reader.subscription().buffer().schedule_ring());
            let (Some(Some(consumer)), Some(ring)) = (timed.consumers.get_mut(lane), ring) else {
                track.left_ends.clear();
                continue;
            };
            // A reliable lane holds a sent message's entry until it is
            // acknowledged ([`Outbound::release_acknowledged`]); a message
            // returned unsent is read again after the reset.
            if self.reliable {
                if let Some(unacknowledged) = timed.unacknowledged.get_mut(lane) {
                    while let Some(end) = track.left_ends.pop_front() {
                        if unacknowledged.len() < unacknowledged.capacity() {
                            unacknowledged.push_back(end);
                        } else {
                            self.counters.bump(|c| &mut c.schedule_faults, 1);
                        }
                    }
                }
                continue;
            }
            let ended = track.left_ends.len();
            track.left_ends.clear();
            for _ in (0..ended).map(drop).chain((0..returned).map(drop)) {
                if consumer.message_left(ring).is_err() {
                    self.counters.bump(|c| &mut c.schedule_faults, 1);
                }
            }
        }
    }

    /// Frees, in order, the entry of every timed message of a reliable lane
    /// whose end its restart position passed: no reset reads it again.
    fn release_acknowledged(&mut self) {
        let Some(timed) = self.timed.as_deref_mut() else {
            return;
        };
        if !self.reliable {
            return;
        }
        for (lane, reader) in self.readers.iter().enumerate() {
            let acknowledged = reader.restart_position();
            let ring = reader.subscription().buffer().schedule_ring();
            let (Some(unacknowledged), Some(Some(consumer)), Some(ring)) = (
                timed.unacknowledged.get_mut(lane),
                timed.consumers.get_mut(lane),
                ring,
            ) else {
                continue;
            };
            while unacknowledged
                .front()
                .is_some_and(|end| *end <= acknowledged)
            {
                let _ = unacknowledged.pop_front();
                if consumer.message_left(ring).is_err() {
                    self.counters.bump(|c| &mut c.schedule_faults, 1);
                }
            }
        }
    }

    /// The receivers' limits this cycle, and whether a required loss holds
    /// every lane. With no membership attached, first sends are not gated.
    /// A lost required member holds every lane, staged heads included
    /// (MC-7); one not yet joined holds new staging only.
    fn limits(&mut self, now: u64) -> ([Limit; MAX_LANES], bool) {
        let mut limits = [Limit::Edge(u64::MAX); MAX_LANES];
        let mut admission = Admission::Open;
        if let Some(membership) = self.membership.as_deref_mut() {
            // Its events (joins, losses) are not drained yet, deliberately:
            // the conductor that reports them is not wired to the agents.
            // The queue is bounded; overflow is counted (`events_dropped`).
            let _ = membership.timers(now, MEMBERSHIP_TIMER_ACTIONS);
            admission = membership.admission(now);
            for (lane, limit) in limits.iter_mut().enumerate().take(self.readers.len()) {
                if let Some(lane) = u8::try_from(lane).ok().and_then(|l| Lane::try_new(l).ok()) {
                    *limit = membership.limit(lane, now);
                }
            }
        }
        let held = admission == Admission::LostRequired;
        match admission {
            Admission::Open => {}
            Admission::LostRequired => self.counters.bump(|c| &mut c.held, 1),
            Admission::NotJoined => {
                self.counters.bump(|c| &mut c.not_joined, 1);
                limits = [Limit::Held; MAX_LANES];
            }
        }
        (limits, held)
    }

    /// Moves each lane's registered position from its sent frontier, the
    /// publication's limit: to the lesser of what was submitted and what
    /// the required receivers consumed, or to what was submitted with none
    /// (`Membership::retention`); and on a reliable channel raises the
    /// lane's retention hold to `sent - retransmit_window`, lowered by the
    /// same required receivers (SPEC §4, §6; quantstratum-docs:
    /// karyos/design/retention-floor-optional-receivers.md). Optional
    /// receivers bound neither: under `max` a slow one no longer holds the
    /// publisher, and its holes below the floor are unrecoverable.
    /// `consumption`, every bound receiver's least, optional ones included,
    /// only moves a reliable lane's restart position, where a reset reads
    /// again (`SenderRead::restart_at`), so a reset still resends at once
    /// what they had not consumed. Tells the membership its sent bound.
    fn advance_registered(&mut self, consumption: Option<&[u64]>) {
        let retransmit_window = self
            .repair
            .as_deref()
            .map(RepairPath::retransmit_window)
            .or_else(|| self.fanout_retransmit_window())
            .filter(|_| self.reliable)
            .map(u64::from);
        for (lane, (track, reader)) in self.tracks.iter_mut().zip(&mut self.readers).enumerate() {
            let submitted = track.high;
            // The membership's sent frontier (one path: `sent_high`), and
            // the required members' retention bound once one has joined.
            let mut retention = None;
            if let (Some(membership), Some(lane)) = (
                self.membership.as_deref_mut(),
                u8::try_from(lane).ok().and_then(|l| Lane::try_new(l).ok()),
            ) {
                let _ = membership.advance_sent(lane, submitted);
                retention = membership.retention(lane);
            }
            let target = retention.map_or(submitted, |retained| submitted.min(retained));
            // Only a block boundary the reader returned is registered: the
            // registered position is always a valid restart after a reset.
            if let Some(boundary) = reader.boundary_at_or_below(target) {
                let _ = reader.sent(boundary);
            }
            // The hold only grows (`SenderRead::hold_at`); below the
            // window's first bytes it stays at the publication's start,
            // where it was admitted.
            let held = retransmit_window.and_then(|window| match self.fanout.as_deref() {
                Some(fanout) => fanout.hold(lane, submitted, window),
                None => submitted.checked_sub(window),
            });
            if let Some(held) = held {
                let held = retention.map_or(held, |retained| held.min(retained));
                let _ = reader.hold_at(held);
            }
            // With no bound receiver the restart stays at the hold.
            let consumed = consumption.and_then(|positions| positions.get(lane));
            if let Some(consumed) = consumed {
                let _ = reader.restart_at(*consumed);
            }
            if let Some(guard) = self.guard.as_deref_mut() {
                // What the bound receivers consumed says nothing of a
                // destination that is away: it may still ask for less.
                let consumed = consumed.filter(|_| !guard.seated());
                guard.consumed(lane, consumed.map_or(0, |at| *at).max(reader.floor()));
            }
        }
    }

    /// The control path of a send failure (lane-sender.md, outcome
    /// table): a faulted queue (the lane waits for the control path) is
    /// retried, keeping its items; a backend failure, an invariant, a
    /// sender bug, a queue that refuses the retry or an item of unknown
    /// exposure marks the publication as needing an endpoint reset
    /// ([`Outbound::needs_reset`]), which the sender agent counts and the
    /// endpoint table acts on (its own PR, ACS 15721).
    fn handle_failure<X: TxHalf>(&mut self, tx: &mut X, failure: Option<SenderFailure>) {
        match failure {
            None => {}
            // A backend failure (`Failed(Os)`: the half stopped, EBADF and
            // the like) is no send fault: retrying it would loop forever.
            Some(
                SenderFailure::Backend { .. }
                | SenderFailure::Invariant { .. }
                | SenderFailure::Sender { .. }
                | SenderFailure::Drr(_),
            ) => {
                self.counters.bump(|c| &mut c.send_failures, 1);
                self.needs_reset = true;
            }
        }
        for lane in 0..self.queues.len() {
            // An item of unknown exposure waits for the control path: only
            // an endpoint reset resolves it.
            if self.sender.suspended(lane) == Some(true) {
                self.needs_reset = true;
                continue;
            }
            // A faulted queue (the fault left the head pending) is retried,
            // unless the endpoint already needs a reset.
            if !self.needs_reset && self.sender.needs_control(lane) == Some(true) {
                self.counters.bump(|c| &mut c.send_faults, 1);
                let retried = self
                    .queues
                    .get(lane)
                    .is_some_and(|queue| tx.retry_queue(*queue).is_ok());
                if retried {
                    self.sender.retry(lane);
                } else {
                    self.needs_reset = true;
                }
            }
        }
    }

    /// The endpoints that refused one of its routes or queues for their
    /// limit since the last call, which clears them.
    pub(crate) fn take_limited(&mut self) -> Limited {
        std::mem::take(&mut self.limited)
    }

    /// Its open was refused for `limit` in `epoch`: reported once per epoch
    /// (karyos#859).
    pub(super) fn note_limit(&mut self, epoch: BackendEpoch, limit: crate::error::EndpointLimit) {
        if self.limit_state.is_some_and(|(held, _)| held == epoch) {
            return;
        }
        self.limit_state = Some((epoch, limit));
        self.limit_unreported = Some(Some(limit));
    }

    /// It opened: a reported limit ends, and that is reported.
    pub(super) fn note_opened(&mut self) {
        if self.limit_state.take().is_some() {
            self.limit_unreported = Some(None);
        }
    }

    /// Its limit change not yet posted: `Some(Some(limit))` a limit,
    /// `Some(None)` the open that ended it (karyos#859).
    pub(crate) fn limit_unreported(&self) -> Option<Option<crate::error::EndpointLimit>> {
        self.limit_unreported
    }

    /// Its limit change was posted.
    pub(crate) fn limit_reported(&mut self) {
        self.limit_unreported = None;
    }

    /// Whether the endpoint needs a reset before this publication can send
    /// or repair again (a send fault that cannot be retried, an invariant, or
    /// an item of unknown exposure, a repair too). The end of that endpoint
    /// epoch clears it, also when its queues do not open again.
    /// Over redundant paths, whether any route's endpoint needs one.
    #[must_use]
    pub fn needs_reset(&self) -> bool {
        (self.needs_reset && !self.epoch_over)
            || self
                .routed
                .as_deref()
                .is_some_and(|routed| routed.routes_needing_reset().next().is_some())
    }

    /// Whether it or a route of it waits for its open in a new epoch, though the
    /// reset may be done.
    fn waits_for_epoch(&self) -> bool {
        self.needs_reset
            || self
                .routed
                .as_deref()
                .is_some_and(routed::Routed::waits_for_epoch)
    }

    /// For a publication not served: its `endpoint` is held in `epoch`, so a
    /// reset it needed in the earlier epoch it is open in is done. Serving
    /// it would open it in the new one and end the need there; until a
    /// receiver answers it would ask for another reset, and each one
    /// interrupts the answer (karyos#1594). A need of `epoch` itself stays.
    pub(crate) fn reset_done(&mut self, endpoint: EndpointId, epoch: BackendEpoch) {
        if let Some(routed) = self.routed.as_deref_mut() {
            routed.reset_done(endpoint, epoch);
        } else if self.endpoint == endpoint && self.opened.is_some_and(|opened| opened != epoch) {
            self.needs_reset = false;
            self.reset_requested = None;
        }
    }

    /// For a publication not served at `now`: what a reset of the endpoints of
    /// `halves` ended. A need of that reset ends ([`Outbound::reset_done`]).
    /// So does what a lane that its guard aborted had in flight in the old
    /// queues: nothing may open them again, and its close waits for it
    /// (karyos#1731). A lane still open keeps its copies until it is served.
    pub(crate) fn resets_seen<B: Backend>(&mut self, halves: &[(EndpointId, Half<B>)], now: u64) {
        let aborted = self.guard.as_deref().is_some_and(|guard| {
            (0..self.readers.len()).any(|lane| LaneGate::aborting(guard, lane))
        });
        if !aborted && !self.waits_for_epoch() {
            return;
        }
        let mut settled = false;
        for (held, half) in halves {
            let Half::Tx(tx) = half else {
                continue;
            };
            let epoch = tx.capabilities().epoch;
            self.reset_done(*held, epoch);
            settled |= *held == self.endpoint && self.settle_reset(epoch);
        }
        settled |= self.settle_away_aborted(halves);
        if settled {
            self.guard_tick(now);
        }
    }

    /// For a publication not served: gives back what the queues of the lanes that
    /// its guard aborted still hold, as serving it does. A socket had no room for
    /// it, so nothing else ends it, and the close waits for it (karyos#1755).
    /// What a reset ended is not here any more ([`Outbound::resets_seen`], which
    /// comes first).
    pub(crate) fn take_back_aborted<B: Backend>(&mut self, halves: &mut [(EndpointId, Half<B>)]) {
        if self.routed.is_some() {
            self.cancel_aborted_routes(halves);
            return;
        }
        let own = self.endpoint;
        let tx = halves.iter_mut().find_map(|(held, half)| match half {
            Half::Tx(tx) if *held == own => Some(tx),
            _ => None,
        });
        let Some(tx) = tx else {
            return;
        };
        if self.fanout.is_some() {
            self.cancel_aborted_targets(tx);
        } else {
            self.cancel_aborted(tx);
            self.release_ended();
        }
    }

    /// On one path, whose endpoint is held in `epoch`: drops what the lanes
    /// that the guard aborted hold in queues of an earlier epoch. The reset
    /// returned it, and such a lane sends nothing again. Returns whether any
    /// lane held something.
    fn settle_reset(&mut self, epoch: BackendEpoch) -> bool {
        if self.routed.is_some() || self.opened.is_none_or(|opened| opened == epoch) {
            return false;
        }
        self.settle_old_queues()
    }

    /// [`Outbound::settle_reset`], once the epoch of its queues is known to be over.
    fn settle_old_queues(&mut self) -> bool {
        let Some(guard) = self.guard.as_deref_mut() else {
            return false;
        };
        let mut settled = false;
        for (lane, queue) in self.queues.iter().enumerate() {
            let held = guard.holds(lane, 0) || self.sender.needs_control(lane) == Some(true);
            if held && LaneGate::aborting(&*guard, lane) {
                // The queue is gone: the next open gives the lane another.
                guard.reopen(&mut self.sender, lane, *queue, false);
                settled = true;
            }
        }
        settled
    }

    /// Posts, through `post` (which says whether the request was posted),
    /// the reset request of each endpoint that needs one and is due in
    /// sender cycle `cycle` ([`Outbound::reset_request_due`]): the
    /// publication's own, or each route's over redundant paths. Returns the
    /// requests posted and those `post` refused.
    pub fn post_reset_requests(
        &mut self,
        cycle: u64,
        mut post: impl FnMut(EndpointId) -> bool,
    ) -> (u64, u64) {
        let mut done = (0u64, 0u64);
        let mut tally = |posted: bool| {
            let count = if posted { &mut done.0 } else { &mut done.1 };
            if let Some(next) = count.checked_add(1) {
                *count = next;
            }
        };
        if let Some(routed) = self.routed.as_deref_mut() {
            for (endpoint, requested) in routed.reset_requests_due(cycle) {
                let posted = post(endpoint);
                if posted {
                    *requested = Some(cycle);
                }
                tally(posted);
            }
            return done;
        }
        if self.reset_request_due(cycle) {
            let posted = post(self.endpoint);
            if posted {
                self.reset_request_posted(cycle);
            }
            tally(posted);
        }
        done
    }

    /// Whether a reset request is due in sender cycle `cycle`: it needs a
    /// reset, and none was posted in the last [`RESET_REQUEST_CYCLES`].
    #[must_use]
    pub fn reset_request_due(&self, cycle: u64) -> bool {
        self.needs_reset
            && !self.epoch_over
            && self.reset_requested.is_none_or(|at| {
                cycle
                    .checked_sub(at)
                    .is_none_or(|age| age >= RESET_REQUEST_CYCLES)
            })
    }

    /// Records a reset request posted in sender cycle `cycle`.
    pub fn reset_request_posted(&mut self, cycle: u64) {
        self.reset_requested = Some(cycle);
    }

    /// Marks the publication as needing a reset (tests).
    #[cfg(test)]
    pub(crate) fn force_needs_reset(&mut self) {
        self.needs_reset = true;
    }

    /// Stages `lane`'s committed frames, one datagram per claimed TX frame,
    /// until its queue is full or nothing more is committed.
    fn stage<X: TxHalf>(
        &mut self,
        tx: &mut X,
        lane: usize,
        limit: Limit,
        mut hook: Option<&mut (dyn NetworkTraceHook + 'static)>,
    ) -> Result<u32, AgentError> {
        let overflow = AgentError::CountOverflow(AgentKind::Sender);
        let mut staged = 0u32;
        let tai_offset = self.tai_offset;
        // The key fence, read once per staging call (H8 R3-1).
        let fenced = !matches!(self.auth, SenderAuth::Off) && !self.fence_admits();
        let (Some(queue), Some(reader)) =
            (self.queues.get(lane).copied(), self.readers.get_mut(lane))
        else {
            return Ok(0);
        };
        while self
            .sender
            .pending(lane)
            .is_some_and(|pending| pending < usize::from(STAGED_PER_LANE))
        {
            // A lane its guard closed reads nothing more: its cursor stays
            // where the close found it. Nor does one with a header-only frame in
            // doubt, until the reset that it asked for (karyos#1734).
            if self
                .guard
                .as_deref()
                .is_some_and(|guard| guard.aborting(lane) || guard.header_in_doubt(lane, 0))
            {
                break;
            }
            // Nor does a timed lane that missed its deadline under
            // cancel-on-deadline: its incarnation is aborted (ADR-0109
            // point 8).
            if self
                .timed
                .as_deref()
                .is_some_and(|timed| timed.state.deadline_missed(lane))
            {
                break;
            }
            // Nor does a timed lane whose publisher breached the schedule
            // ring's protocol, counted once in `schedule_faults` when it was
            // found; the sender reports it (`ScheduleViolated`), and the
            // conductor seals the lane and retires a remote client
            // (timed-tx.md section 11).
            if self
                .timed
                .as_deref()
                .and_then(|timed| timed.consumers.get(lane))
                .and_then(Option::as_ref)
                .is_some_and(ScheduleConsumer::violated)
            {
                break;
            }
            // On the etf route a timed head needs its send time, so no
            // read is made while `CLOCK_TAI` cannot be read, nor while the
            // lane's in-flight list is full (ADR-0109 point 6).
            if self.etf.is_some() && self.tai_offset.is_none() {
                break;
            }
            if let Some(drops) = self.etf_drops.as_deref_mut()
                && !drops.ledger.has_room(lane)
            {
                break;
            }
            // The receivers' edge, before the read (it cannot be undone):
            // a whole maximum frame from the cursor must fit.
            let from = reader.position();
            let fits = match limit {
                Limit::Edge(edge) => from
                    .checked_add(self.max_frame)
                    .is_some_and(|end| end <= edge),
                Limit::NoReceiverWindow | Limit::Held => false,
            };
            if !fits {
                if let Some(track) = self.tracks.get_mut(lane)
                    && !std::mem::replace(&mut track.waiting, true)
                {
                    self.counters.bump(|c| &mut c.window_waits, 1);
                }
                break;
            }
            // A timed lane sends one frame per datagram: the first frame's
            // length, from a read that copies nothing and moves nothing,
            // bounds the copy, so each head waits for its own time only.
            // An authenticated lane stages only what it can seal, decided
            // before any read moves the cursor. Its frames fit the inner
            // budget, the MTU less the envelope, which the log was sized
            // for (ADR-0086 section 5); the datagram is the whole MTU.
            if !self.auth.ready() || fenced {
                self.counters.bump(|c| &mut c.seal_waits, 1);
                break;
            }
            let inner_mtu = self.mtu.saturating_sub(self.auth.envelope());
            let timed = self
                .timed
                .as_deref()
                .is_some_and(|timed| matches!(timed.consumers.get(lane), Some(Some(_))));
            let cap = if timed {
                match reader.read_committed(from, ReadOrigin::Cursor, &mut []) {
                    Err(ReadError::TooSmall { needed }) => needed.min(inner_mtu),
                    Ok(ReadOutcome::Pending) | Err(ReadError::Retry) => break,
                    Ok(_) | Err(_) => {
                        self.counters.bump(|c| &mut c.read_errors, 1);
                        break;
                    }
                }
            } else {
                inner_mtu
            };
            let Ok(mut frame) = tx.claim_tx(queue, self.mtu) else {
                // With nothing staged no flush tells that the queue is lost,
                // for example when late faults hold all its slots
                // (karyos#1669). A lane with a send fault keeps its head
                // staged, so it is not asked here.
                if !self.needs_reset
                    && self.sender.pending(lane) == Some(0)
                    && super::only_reset_clears(tx, queue)
                {
                    self.counters.bump(|c| &mut c.send_faults, 1);
                    self.needs_reset = true;
                }
                break;
            };
            let Some(out) = frame.bytes_mut().get_mut(..cap) else {
                break;
            };
            // One frame starts one message at most: a timed lane needs no
            // bound.
            let burst = self
                .guard
                .as_deref()
                .filter(|_| !timed)
                .and_then(GuardGate::message_burst);
            let (len, next, record) = match read_payable(reader, from, out, burst) {
                Ok(ReadOutcome::Copied { len, next }) => (len, next, None),
                Ok(ReadOutcome::Canonical { next, record }) => (32, next, Some(record)),
                // Dropping the unused frame frees its slot.
                Ok(ReadOutcome::Pending) => break,
                Err(ReadError::Retry) => break,
                Err(_) => {
                    self.counters.bump(|c| &mut c.read_errors, 1);
                    break;
                }
            };
            // A timed lane's frame takes its message's time from the ring:
            // a first fragment takes its entry, later fragments its time;
            // padding and aborted blocks carry none.
            let mut schedule = None;
            if timed {
                let lane_frame = match record {
                    Some(CanonicalKind::Pad) => LaneFrame::Pad,
                    Some(CanonicalKind::Aborted) => LaneFrame::Aborted { position: from },
                    None => data_frame(frame.bytes_mut().get(..len).unwrap_or_default(), from),
                };
                let ring = reader.subscription().buffer().schedule_ring();
                let consumer = self
                    .timed
                    .as_deref_mut()
                    .and_then(|timed| timed.consumers.get_mut(lane))
                    .and_then(Option::as_mut);
                let (Some(ring), Some(consumer)) = (ring, consumer) else {
                    break;
                };
                let Ok(scheduled) = consumer.frame_scheduled(ring, lane_frame) else {
                    self.counters.bump(|c| &mut c.schedule_faults, 1);
                    break;
                };
                let ends = matches!(lane_frame, LaneFrame::Data { end: true, .. });
                // A message a reliable reset read again was sent once: it
                // goes at once, outside the late policy, counted apart.
                let time = match scheduled {
                    Some(scheduled) if scheduled.replayed => {
                        if let (Some(timed), true) = (self.timed.as_deref_mut(), ends) {
                            timed.state.count_rewound();
                        }
                        None
                    }
                    scheduled => scheduled.map(|scheduled| scheduled.time),
                };
                schedule = Some((time, ends));
            }
            let record = record.is_some();
            // One branch per datagram without a hook.
            let traced = if hook.is_some() {
                self.traced.get(lane).copied().flatten()
            } else {
                None
            };
            if traced.is_some() {
                if record {
                    self.picked.clear();
                } else {
                    let skipped = traced_frames(
                        frame.bytes_mut().get(..len).unwrap_or_default(),
                        from,
                        &mut self.picked,
                    )
                    .ok_or(overflow.clone())?;
                    self.counters.bump(|c| &mut c.trace_invalid, skipped);
                }
            }
            // The messages it starts: a guard's message charge.
            let messages = if record || self.guard.is_none() {
                0
            } else {
                messages_started(frame.bytes_mut().get(..len).unwrap_or_default())
            };
            // The log's charge stays the inner frames'; the datagram is
            // the sealed one.
            let inner_len = len;
            // Its provenance, read before it is sealed: a change after
            // this read makes it obsolete at exposure (H8 R5-03).
            let stamp = SealStamp {
                vm: crate::wire_enc::vm_generation::generation(),
                sealer: self.sealer_epoch,
            };
            let Some(len) = self.auth.seal(frame.bytes_mut(), len) else {
                self.counters.bump(|c| &mut c.seal_failures, 1);
                if traced.is_some() && !remember_unpicked(&mut self.traced, lane, from, next) {
                    self.counters.bump(|c| &mut c.trace_unpicked, 1);
                }
                if let Some((_, true)) = schedule {
                    self.timed_message_lost(lane);
                }
                break;
            };
            let token = SenderToken::new(self.next_token);
            self.next_token = self.next_token.checked_add(1).ok_or(overflow.clone())?;
            // On the etf route a timed head carries its send time; one sent
            // again after a reset (no time) and padding go at once.
            let options = match (self.etf, schedule) {
                (Some(_), Some((Some(time), _))) => {
                    Self::txtime(time, tai_offset).map_or(TxOptions::none(), TxOptions::txtime)
                }
                _ => TxOptions::none(),
            };
            let txtime = options.txtime_ns();
            let Ok(ticket) = frame.commit(Commit {
                len,
                token,
                options,
            }) else {
                // The cursor moved past a read that was not staged: a gap
                // the receiver closes by repair or by its gap policy. A
                // resend after a reset is then these frames' first pickup.
                self.counters.bump(|c| &mut c.queue_failures, 1);
                if traced.is_some() && !remember_unpicked(&mut self.traced, lane, from, next) {
                    self.counters.bump(|c| &mut c.trace_unpicked, 1);
                }
                if let Some((_, true)) = schedule {
                    self.timed_message_lost(lane);
                }
                break;
            };
            let charge = u32::try_from(len)
                .ok()
                .and_then(|len| align_frame(len).ok())
                .map(u64::from);
            let (Some(charge), Ok(len16)) = (charge, u16::try_from(len)) else {
                break;
            };
            // Unreachable: the lane's pending count was checked below its
            // bound and the charge is one aligned datagram of at most the
            // MTU. Counted if it ever happens; the committed item then
            // leaves unrecorded and shows as `mismatched`.
            let staged_head = Staged {
                ticket,
                charge,
                len: len16,
            };
            // A guarded lane stages through its gate, which records the head
            // in step with the sender; a timed one records it, with its
            // time, in the same step.
            let (guard, sender) = (self.guard.as_deref_mut(), &mut self.sender);
            let inner = || match guard {
                Some(guard) => guard
                    .stage(
                        sender,
                        lane,
                        staged_head,
                        GateHead {
                            token,
                            length: u64::try_from(inner_len).unwrap_or(u64::MAX),
                            messages,
                            start: from,
                            end: next,
                        },
                    )
                    .map_err(drop),
                None => sender.staged(lane, staged_head).map_err(drop),
            };
            let refused = match (schedule, self.timed.as_deref_mut()) {
                (Some((time, ends)), Some(timed)) => timed
                    .state
                    .stage_with(lane, (token, ticket), (time, ends), inner)
                    .is_err(),
                _ => inner().is_err(),
            };
            if refused {
                // A message whose last fragment is not staged never leaves:
                // its entry is done (the receiver closes the gap).
                if let Some((_, true)) = schedule {
                    self.timed_message_lost(lane);
                }
                self.counters.bump(|c| &mut c.staged_refused, 1);
                break;
            }
            // On the etf route a timed head handed to the etf queue holds an
            // entry until it is dropped or expires (ADR-0109 point 6); the
            // room was checked before the read.
            if let (Some(txtime), Some(drops)) = (txtime, self.etf_drops.as_deref_mut()) {
                let _ = drops.ledger.reserve(lane, txtime, (from, next));
            }
            if let Some(track) = self.tracks.get_mut(lane) {
                track.staged.push_back((ticket, next, stamp));
                if let Some((_, ends)) = schedule {
                    track.ends.push_back(ends);
                }
                track.waiting = false;
            }
            // The bytes are in TX storage (NT-2). Only a first pickup is
            // recorded: what a reset rewinds and sends again was picked up
            // before, unless its commit had failed.
            if let (Some(traced), Some(hook)) = (traced, hook.as_deref_mut()) {
                pick_up(
                    &self.picked,
                    &mut self.traced,
                    lane,
                    traced,
                    from..next,
                    hook,
                );
            }
            self.counters.bump(
                if record {
                    |c| &mut c.records
                } else {
                    |c| &mut c.staged
                },
                1,
            );
            self.counters.bump(|c| &mut c.bytes, u64::from(len16));
            staged = staged.checked_add(1).ok_or(overflow.clone())?;
        }
        Ok(staged)
    }
}

/// Remembers that the datagram of `lane` read over `from..next` never
/// reached TX storage. `false` when the lane already remembers a range
/// this one does not touch.
pub(super) fn remember_unpicked(
    traced_lanes: &mut [Option<TracedLane>; 4],
    lane: usize,
    from: u64,
    next: u64,
) -> bool {
    let Some(Some(traced)) = traced_lanes.get_mut(lane) else {
        return true;
    };
    traced.unpicked = match traced.unpicked {
        None => Some((from, next)),
        Some((low, high)) if from <= high && low <= next => Some((low.min(from), high.max(next))),
        Some(_) => return false,
    };
    true
}

/// Records the `SenderPickup` of each frame in `picked` from the datagram
/// of `lane` read over `span` that was never picked up before, then moves
/// the lane's pickup boundary and shrinks its unpicked range in
/// `traced_lanes`.
pub(super) fn pick_up(
    picked: &[(TraceExtension, u64)],
    traced_lanes: &mut [Option<TracedLane>; 4],
    lane: usize,
    traced: TracedLane,
    span: core::ops::Range<u64>,
    hook: &mut dyn NetworkTraceHook,
) {
    let Some(lane_id) = u8::try_from(lane)
        .ok()
        .and_then(|lane| Lane::try_new(lane).ok())
    else {
        return;
    };
    for (ext, position) in picked {
        if !traced.first_pickup(*position) {
            continue;
        }
        hook.on_sender_pickup(
            ext,
            &NetPickup {
                publication: traced.publication,
                lane: lane_id,
                position: *position,
                path: 0,
                attempt: 0,
            },
        );
    }
    if let Some(Some(slot)) = traced_lanes.get_mut(lane) {
        slot.boundary = slot.boundary.max(span.end);
        // A rewind resends in order: the range shrinks from its low end.
        slot.unpicked = slot.unpicked.and_then(|(low, high)| {
            let low = if span.contains(&low) { span.end } else { low };
            (low < high).then_some((low, high))
        });
    }
}

/// Test publications: real log buffers, one per lane, with their
/// publication and conductor handles, and the outbound path reading them.
#[cfg(test)]
pub(crate) mod testing {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test helpers, as ADR-0007 allows in tests"
    )]

    use std::net::SocketAddr;
    use std::sync::Arc;

    use karyos_protocol::frame::Lane;
    use karyos_protocol::network::{Alias, Lanes, TermParams};
    use karyos_sys::log_buffer::{
        AppendOptions, ConcurrentPublication, Conductor, DEFAULT_CLAIM_DEADLINE,
        DEFAULT_CORRUPT_RETRIES, LogBuffer, LogBufferConfig, Publication, PublicationMode, Role,
        SenderRead,
    };
    use karyos_sys::sizing::TermLength;
    use karyos_sys::term::TermId;

    use super::{EndpointId, Outbound};

    /// The publishing side of a test publication.
    pub(crate) struct TestLog {
        pub(crate) lanes: Vec<Arc<LogBuffer>>,
        pub(crate) publications: Vec<Publication<Arc<LogBuffer>>>,
        pub(crate) conductors: Vec<Conductor<Arc<LogBuffer>>>,
        /// A concurrent log's handles, per lane ([`outbound_concurrent`]);
        /// `publications` is then empty.
        pub(crate) concurrent: Vec<Vec<ConcurrentPublication<Arc<LogBuffer>>>>,
    }

    std::thread_local! {
        /// The next [`build`]'s datagram MTU, when it differs from its log's.
        static WIRE_MTU: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    }

    /// [`outbound`] whose datagram MTU is `wire`, its log's `term.mtu`
    /// being the inner budget: an authenticated channel's publication.
    pub(crate) fn outbound_wire(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        wire: u32,
        reliable: bool,
    ) -> (Box<Outbound>, TestLog) {
        WIRE_MTU.with(|cell| cell.set(Some(wire)));
        outbound(endpoint, alias, destination, term, 1, reliable)
    }

    /// A publication of `lanes` lanes with `term`, read for `alias` on
    /// `endpoint` toward `destination`; each lane's quantum is four MTUs.
    pub(crate) fn outbound(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        lanes: u8,
        reliable: bool,
    ) -> (Box<Outbound>, TestLog) {
        outbound_joined(endpoint, alias, destination, term, lanes, reliable, 0)
    }

    /// [`outbound`] of one lane with a schedule ring of `capacity`.
    pub(crate) fn outbound_timed(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        capacity: u32,
    ) -> (Box<Outbound>, TestLog) {
        build(
            endpoint,
            alias,
            destination,
            term,
            1,
            false,
            0,
            None,
            None,
            capacity,
        )
    }

    /// [`outbound_timed`] over a reliable channel.
    pub(crate) fn outbound_timed_reliable(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        capacity: u32,
    ) -> (Box<Outbound>, TestLog) {
        build(
            endpoint,
            alias,
            destination,
            term,
            1,
            true,
            0,
            None,
            None,
            capacity,
        )
    }

    /// [`outbound`], with `before` 1000-byte messages appended on each lane
    /// before its reader subscribes: the reader joins above 0.
    pub(crate) fn outbound_joined(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        lanes: u8,
        reliable: bool,
        before: u8,
    ) -> (Box<Outbound>, TestLog) {
        build(
            endpoint,
            alias,
            destination,
            term,
            lanes,
            reliable,
            before,
            None,
            None,
            0,
        )
    }

    /// [`outbound`] over concurrent logs: `publishers` concurrent handles
    /// on each lane, in [`TestLog::concurrent`].
    pub(crate) fn outbound_concurrent(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        lanes: u8,
        reliable: bool,
        publishers: u8,
    ) -> (Box<Outbound>, TestLog) {
        build(
            endpoint,
            alias,
            destination,
            term,
            lanes,
            reliable,
            0,
            None,
            Some(publishers),
            0,
        )
    }

    #[allow(clippy::too_many_arguments, reason = "a test helper")]
    fn build(
        endpoint: EndpointId,
        alias: Alias,
        destination: SocketAddr,
        term: TermParams,
        lanes: u8,
        reliable: bool,
        before: u8,
        routes: Option<&[(EndpointId, SocketAddr)]>,
        concurrent: Option<u8>,
        schedule: u32,
    ) -> (Box<Outbound>, TestLog) {
        let mut log = TestLog {
            lanes: Vec::new(),
            publications: Vec::new(),
            conductors: Vec::new(),
            concurrent: Vec::new(),
        };
        let mut readers = Vec::new();
        for lane in 0..lanes {
            let term_length = TermLength::try_new(term.term_length).unwrap();
            let buffer = Arc::new(
                LogBuffer::new(LogBufferConfig {
                    term_length,
                    // A concurrent log holds a credit per publisher.
                    spare_slots: 2 + concurrent.unwrap_or(1),
                    // A reliable lane's retention hold takes a cell.
                    max_subscribers: if reliable { 3 } else { 2 },
                    mtu: term.mtu,
                    max_reserved: term_length.get() / 8,
                    initial_term_id: TermId::new(term.initial_term_id.cast_unsigned()),
                    lane: Lane::try_new(lane).unwrap(),
                    session_id: alias.session_id,
                    stream_id: alias.stream_id,
                    publication: match concurrent {
                        Some(publishers) => PublicationMode::Concurrent {
                            publishers,
                            allow_non_lse: false,
                        },
                        None => PublicationMode::Exclusive,
                    },
                    claim_deadline: DEFAULT_CLAIM_DEADLINE,
                    schedule_capacity: schedule,
                })
                .unwrap(),
            );
            let mut conductor = buffer.conductor_owned().unwrap();
            if let Some(publishers) = concurrent {
                assert_eq!(before, 0, "a concurrent test log starts empty");
                log.concurrent.push(
                    (0..publishers)
                        .map(|_| conductor.concurrent_publication().unwrap().unwrap())
                        .collect(),
                );
            } else {
                let mut publication = buffer.publication_owned().unwrap().unwrap();
                for i in 0..before {
                    let _ = publication
                        .append(&[i; 1000], AppendOptions::default())
                        .unwrap();
                }
                log.publications.push(publication);
            }
            // A required participant on every channel, with its L_send
            // reservation (S2 2.1).
            let mut reader = SenderRead::new(
                conductor.subscribe_as(Role::Required, true, 1).unwrap(),
                DEFAULT_CORRUPT_RETRIES,
            )
            .unwrap();
            // A reliable lane's retention hold, as the driver admits it.
            if reliable {
                reader
                    .with_hold(conductor.admit_hold(2, reader.sent_position()).unwrap())
                    .unwrap();
            }
            readers.push(reader);
            log.conductors.push(conductor);
            log.lanes.push(buffer);
        }
        // The datagram MTU: the log's, or a larger one whose envelope the
        // log leaves room for (an authenticated channel's, tests).
        let wire = WIRE_MTU.with(|wire| wire.take()).unwrap_or(term.mtu);
        let quanta = vec![u64::from(wire) * 4; usize::from(lanes)];
        let outbound = match routes {
            Some(routes) => Outbound::new_routed(
                routes,
                alias,
                readers,
                &Lanes::new(&quanta).unwrap(),
                term.mtu,
                reliable,
            ),
            None => Outbound::new(
                endpoint,
                alias,
                destination,
                readers,
                &Lanes::new(&quanta).unwrap(),
                wire,
                reliable,
            ),
        }
        .unwrap();
        (Box::new(outbound), log)
    }

    /// [`outbound`] over redundant paths: `routes` names each path's
    /// endpoint and destination, the founding path first.
    pub(crate) fn outbound_routed(
        routes: &[(EndpointId, SocketAddr)],
        alias: Alias,
        term: TermParams,
        lanes: u8,
        reliable: bool,
    ) -> (Box<Outbound>, TestLog) {
        outbound_routed_joined(routes, alias, term, (lanes, 0), reliable)
    }

    /// [`outbound_routed`], whose readers join each lane after `before`
    /// messages of 1000 bytes.
    pub(crate) fn outbound_routed_joined(
        routes: &[(EndpointId, SocketAddr)],
        alias: Alias,
        term: TermParams,
        (lanes, before): (u8, u8),
        reliable: bool,
    ) -> (Box<Outbound>, TestLog) {
        let (endpoint, destination) = routes[0];
        build(
            endpoint,
            alias,
            destination,
            term,
            lanes,
            reliable,
            before,
            Some(routes),
            None,
            0,
        )
    }
}

/// A lane queue per lane, then the repair queue.
pub(crate) const OPENED_QUEUES: usize = 5;
const _: () = assert!(
    karyos_sys::frame::Lane::COUNT == 4,
    "OPENED_QUEUES is a queue per lane and the repair queue"
);

/// The endpoints that refused a route or a queue for their limit, each
/// with the epoch it refused in.
pub(crate) type Limited = [Option<(EndpointId, BackendEpoch)>; MAX_ROUTES];

/// The endpoints on which a publication submitted DATA or an EOS
/// ([`Outbound::take_first_sends`]), one per route.
pub(crate) type FirstSends = [Option<EndpointId>; MAX_ROUTES];

/// The endpoint limit a queue refusal names (karyos#859).
pub(super) const fn endpoint_limit(
    error: karyos_io::backend::QueueError,
) -> crate::error::EndpointLimit {
    match error {
        karyos_io::backend::QueueError::OverCommitted { .. } => {
            crate::error::EndpointLimit::TxSlots
        }
        _ => crate::error::EndpointLimit::Queues,
    }
}

/// Records in `limited` that `endpoint` refused a route or a queue for its
/// limit in `epoch` (`RouteLimit`, `QueueLimit` or `OverCommitted`): on
/// any open path, single, routed or multi-destination. Once per endpoint
/// and epoch; a full table drops it, since the paths' routes bound it.
pub(super) fn note_limited(limited: &mut Limited, endpoint: EndpointId, epoch: BackendEpoch) {
    if limited.contains(&Some((endpoint, epoch))) {
        return;
    }
    if let Some(slot) = limited.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some((endpoint, epoch));
    }
}

/// A publication's route and queues on one endpoint, in one epoch
/// ([`Outbound::opened_resources`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Opened {
    /// The endpoint.
    pub(crate) endpoint: EndpointId,
    /// The epoch they were opened in: a later one dropped them already.
    pub(crate) epoch: BackendEpoch,
    /// The route.
    pub(crate) route: RouteId,
    /// The lane queues, then the repair queue.
    pub(crate) queues: [Option<TxQueueId>; OPENED_QUEUES],
    /// The guard sender whose they were, once they are to be closed.
    pub(crate) sender: Option<u64>,
    /// The first duty that found them in flight, while they wait in the close list.
    pub(crate) since: Option<u64>,
}

pub(super) mod fanout;
pub(crate) use fanout::destination_share;
pub(crate) mod etf;
mod heartbeat;
mod removal;
mod routed;
mod sealing;

pub use sealing::AuthUnsupported;
use sealing::SenderAuth;

pub(crate) use fanout::DestinationTable;
pub use fanout::{
    DEFAULT_MAX_DESTINATIONS, DESTINATION_FAULT_LIMIT, DestinationChange, DestinationRemoval,
    MAX_MAX_DESTINATIONS, RemovalReason, TargetCounters,
};

pub use routed::{MAX_PATH_BACKOFF, MAX_PATH_COPY_ENTRIES, PathCounters, PathPolicy};

#[cfg(test)]
mod tests;
