// SPDX-License-Identifier: Apache-2.0

//! The aggregate subscriber (`quantstratum-docs:
//! karyos/design/aggregate-subscriber.md`, P2.4 l3): one frame-level
//! reader per configured lane of one aggregate, served in DRR order, one
//! frame per DRR step, each complete message delivered once with its lane.
//!
//! A poll first runs a control step outside DRR service, for the lanes the
//! DRR would find ineligible for a reason other than pending data: an
//! overrun applies the lane's rejoin policy, a message left `Ready` by a
//! panicking handler is taken, a lane at its seal moves to its successor,
//! and a lane that ended becomes terminal. The DRR then serves the lanes:
//! its probe peeks each lane's next block without serving it, applying a
//! zero-charge `Interrupted` skip itself, and its serve step calls
//! `serve_frame`, taking a complete message in the same step.
//!
//! Each lane keeps a first-loss position, set by its first overrun,
//! local gap or skipped range and never cleared. The aggregate's terminal
//! is a clean EOS only when every lane closed at its seal on the stream's
//! removal, or an image's at its remote EOS bound, and no lane has a first
//! loss (L6, GU-13).

use std::sync::{Arc, Mutex};

use karyos_protocol::lanes::drr::{Budget, Drr, DrrConfig, LaneSource, Probe, Report, Service};
use karyos_sys::error::SysError;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{
    FrameEnd, FrameReader, FrameStep, LogBuffer, Peek, ReleasedReader, SealReason, SkipReason,
    Stepped,
};
use karyos_sys::term_bytes::{HeapTerms, TermBytes};

use crate::error::ClientError;
use crate::generation::{GenerationLink, Next, Retired, RetiredHandle, Successor};
use crate::link::{Export, Lease, Origin};
use crate::loss::LossReporter;
use crate::subscription::{
    Aborted, ClientSubscription, LaneParts, MessageInfo, Overrun, PollSummary, RejoinOutcome,
    RejoinPolicy, Skipped, apply_rejoin,
};
use crate::trace::DeliveryTrace;

/// A lane's term contradicts what its reader found.
fn corrupt(reason: &'static str) -> ClientError {
    ClientError::Sys(SysError::CorruptTerm { offset: 0, reason })
}

/// Peeks one probe makes: a zero-charge `Interrupted` step is applied and
/// the interrupting frame peeked once more. Such steps cannot chain (the
/// interrupting frame is never a zero-charge step), so the applied step is
/// folded into the probe's own unit of work.
const PEEKS_PER_PROBE: u32 = 2;

/// How a lane ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LaneEnd {
    /// Closed at its seal, with no successor.
    Closed {
        /// The seal position.
        position: u64,
        /// Why the buffer was sealed.
        reason: SealReason,
    },
    /// Closed by its rejoin policy after an overrun.
    ClosedByOverrun(Overrun),
    /// Revoked.
    Revoked {
        /// The reader's position.
        position: u64,
    },
    /// Ended with an error.
    Failed(ClientError),
}

impl LaneEnd {
    /// Whether the lane ended without loss: closed at its seal by the
    /// stream's removal (L6), or, for an image, at the terminal bound its
    /// remote EOS named, reached through a complete prefix
    /// (`EndOfStream`). `Unspecified` is not clean: it also stands for a
    /// reason code this build does not know, which could be a loss. Nor is
    /// `ImageRetired`: a retired image's remote prefix may be unresolved.
    #[must_use]
    pub fn clean(self) -> bool {
        matches!(
            self,
            Self::Closed {
                reason: SealReason::StreamRemoved | SealReason::EndOfStream,
                ..
            }
        )
    }
}

/// What one poll did on one lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LanePoll {
    /// Messages delivered.
    pub delivered: u64,
    /// The overrun the control step handled, with the rejoin outcome.
    pub overrun: Option<(Overrun, RejoinOutcome)>,
    /// The last range skipped.
    pub skipped: Option<Skipped>,
    /// The last aborted block stepped over: the claim that reserved it
    /// never committed, so it carries no message and is no loss.
    pub aborted: Option<Aborted>,
    /// The lane's first loss since its join, if any (never cleared).
    pub first_loss: Option<u64>,
    /// How the lane ended, once it did.
    pub end: Option<LaneEnd>,
    /// A poll that does not move to a successor mapping stopped at the
    /// seal of the lane's mapping, which has one. Never set by
    /// [`AggregateSubscription::poll`], which moves.
    pub stopped_at_seal: bool,
}

/// What a poll has delivered against its bound.
struct Progress {
    /// Messages delivered and accepted.
    delivered: u64,
    /// The most the poll delivers.
    limit: u64,
    /// The handler declined a message: it stays complete on its lane, and
    /// the poll serves nothing more and reads nothing more of any lane,
    /// so no overrun is applied and no block is stepped over after it.
    declined: bool,
    /// Each poll says one lane's report (an image's poll): a lane that
    /// reports more than deliveries is served no more until a poll has
    /// said its report, so none is dropped and none is overwritten, and
    /// the other lanes are served on meanwhile.
    one_report: bool,
}

impl Progress {
    /// Whether the poll may deliver one more message.
    fn open(&self) -> bool {
        !self.declined && self.delivered < self.limit
    }
}

/// What a lane's poll no longer needs and must not free: the reader of a
/// lane that ended, or what a cutover or a closed link left. A poll
/// neither frees nor unmaps (SPEC.md §2 principle 4), so each is handed
/// to the control path through the aggregate's bin ([`Leftovers`]).
#[allow(dead_code, reason = "held only for its drop")]
pub(crate) enum Leftover<T: TermBytes> {
    /// What the reader of a lane that reads no more held: its mapping and
    /// its assembly. Its registry cell was freed in the poll that gave
    /// the reader up ([`FrameReader::release`]).
    Reader(ReleasedReader<Arc<LogBuffer<T>>>),
    /// A predecessor's handle after a move, a successor never used, or
    /// what a closed link kept.
    Retired(Retired<T>),
    /// What a subscription of one lane that its rejoin policy closed
    /// still shared with its driver (karyos#1456): its generation link,
    /// whose last reference a poll must not drop, and the stream lease of
    /// a handle from the direct driver API.
    Bound {
        /// Held only for its drop.
        _link: Option<Arc<GenerationLink<T>>>,
        /// Held only for its drop, after the link's.
        _lease: Option<Lease>,
    },
}

impl<T: TermBytes> core::fmt::Debug for Leftover<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Reader(_) => "Leftover::Reader",
            Self::Retired(_) => "Leftover::Retired",
            Self::Bound { .. } => "Leftover::Bound",
        })
    }
}

/// The bin of a facade's aggregate: what its polls left, which the client
/// drops at its next service (control path). Reserved for
/// [`LEFT_PER_LANE`] entries per lane, so a push never reallocates. A
/// poll only tries its lock: while the client empties it, or while it is
/// full, what a lane left stays in the lane, and a lane at a seal with a
/// successor waits there.
pub(crate) type Leftovers<T> = Arc<Mutex<Vec<Leftover<T>>>>;

/// A bin as the client keeps it: alive while its aggregate is.
pub(crate) type WeakLeftovers<T> = std::sync::Weak<Mutex<Vec<Leftover<T>>>>;

/// What a lane can leave: its reader, the successor its closed link held
/// and what that link kept, once each at its end, and the predecessor of
/// its last move.
pub(crate) const LEFT_PER_LANE: usize = 4;

/// The slot of [`LaneState::left`] a move's predecessor waits in.
const LEFT_BY_MOVE: usize = 3;

/// What one poll of an image's lanes did
/// ([`AggregateSubscription::poll_image`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ImagePoll {
    /// Messages delivered and accepted, over every lane.
    pub(crate) delivered: u32,
    /// The lane whose report this poll says (an overrun, a skipped range,
    /// an aborted block or its end), with what it reports. Each poll says
    /// one, taken in
    /// turn from the lane after the last one said, so each lane's report
    /// is some poll's, none is dropped, and a lane that reports at every
    /// poll hides no other's. Once every lane has ended and every report
    /// is said, each later poll reports the first lane's end again, as a
    /// stream's poll does.
    pub(crate) stopped: Option<(Lane, PollSummary)>,
    /// `stopped` is the first lane's end said again, every lane having
    /// ended: a later poll says it again, where a lane's own report is
    /// one poll's alone.
    pub(crate) again: bool,
    /// A lane stopped at the seal of a mapping that has a successor.
    pub(crate) stopped_at_seal: bool,
    /// The first failed lane and the error it ended with; reported by
    /// every poll. A failed lane ends the subscription: the poll in which
    /// it failed says no lane's report (`stopped` is `None`), and each
    /// later poll serves nothing and says nothing. In that poll every
    /// lane still open gives up its reader to the control path, so none
    /// goes on holding its publisher at a cursor that will not move.
    pub(crate) failed: Option<(Lane, ClientError)>,
}

/// The profile an image's lanes are served under, as the driver gives an
/// image's aggregate: each lane's quantum is four of its largest frames,
/// and the largest charge is the first lane's MTU aligned to a frame.
/// `None` for no lane, more than the DRR takes, a lane with no mapping, or
/// an MTU no frame aligns.
pub(crate) fn image_profile<T: TermBytes>(
    lanes: &[(Lane, ClientSubscription<T>)],
) -> Option<DrrConfig> {
    let mut quanta = [0u64; karyos_protocol::lanes::drr::MAX_LANES];
    let slots = quanta.get_mut(..lanes.len())?;
    for (slot, (_, subscription)) in slots.iter_mut().zip(lanes) {
        *slot = u64::from(subscription.mtu()?).checked_mul(4)?;
    }
    let first = lanes.first()?.1.mtu()?;
    let charge = karyos_sys::sizing::align_frame(first).ok()?;
    DrrConfig::new(slots, u64::from(charge)).ok()
}

/// Empties `bin` (control path): what the polls left moves to `emptied`
/// under the bin's lock, which a poll's own try then never finds held for
/// long, and is dropped once the lock is released. `emptied` comes back
/// empty, with its capacity.
pub(crate) fn empty_leftovers<T: TermBytes>(
    bin: &Mutex<Vec<Leftover<T>>>,
    emptied: &mut Vec<Leftover<T>>,
) {
    {
        let mut bin = bin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        emptied.extend(bin.drain(..));
    }
    emptied.clear();
}

/// The lanes an aggregate was refused, back with the reason, for their
/// owner to release: dropping a handle ends its lease in process and
/// detaches its export for a remote client, with no removal sent.
#[derive(Debug)]
pub(crate) struct Refused<T: TermBytes> {
    /// Why.
    pub(crate) error: ClientError,
    /// The lanes, as they were given.
    pub(crate) lanes: Vec<(Lane, ClientSubscription<T>)>,
}

/// The aggregate's terminal: every configured lane ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Terminal {
    /// Whether it is a clean EOS: every lane closed at its seal with a
    /// normal reason and no lane reported a loss.
    pub clean: bool,
}

/// What one [`AggregateSubscription::poll`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AggregatePoll {
    /// The DRR's report.
    pub drr: Report,
    /// Per configured lane, in lane order.
    pub lanes: Vec<LanePoll>,
    /// Set once every lane ended.
    pub terminal: Option<Terminal>,
}

/// One lane: its frame reader and the subscription state around it.
struct LaneState<T: TermBytes> {
    lane: Lane,
    /// The stream's session, for each message's info.
    session_id: i32,
    reader: Option<FrameReader<Arc<LogBuffer<T>>>>,
    rejoin: RejoinPolicy,
    link: Option<Arc<GenerationLink<T>>>,
    base: u64,
    trace: Option<DeliveryTrace>,
    loss: Option<Box<LossReporter>>,
    /// The charge the last probe found.
    peeked: u32,
    first_loss: Option<u64>,
    end: Option<LaneEnd>,
    poll: LanePoll,
    /// A lane closed at its seal keeps its cell and its mapping: an
    /// image's end is read from the mapping until the image is released.
    keep_sealed: bool,
    /// A holding poll stopped at the seal of a mapping with a successor:
    /// [`LaneState::advance`] moves.
    at_seal: bool,
    /// An advance found that no successor will come: the next poll closes
    /// the lane instead of holding at the seal again.
    no_successor: bool,
    /// The lane ended in the poll that runs.
    ended_now: bool,
    /// Where a handed-over handle came from, kept for its release.
    origin: Option<Origin>,
    /// The aggregate's bin, if it has one (the facade's): where what the
    /// lane leaves goes. Without one it is dropped where it is left.
    bin: Option<Leftovers<T>>,
    /// What the lane left and its bin has not taken yet, held here so
    /// that a poll never drops it: the reader, the closed link's
    /// successor and what the link kept, then a move's predecessor
    /// ([`LEFT_BY_MOVE`]).
    left: [Option<Leftover<T>>; LEFT_PER_LANE],
    _lease: Option<Lease>,
    /// Last: dropped after the mapping.
    _export: Option<Export>,
}

impl<T: TermBytes> LaneState<T> {
    fn new(
        lane: Lane,
        subscription: ClientSubscription<T>,
        keep_sealed: bool,
        bin: Option<Leftovers<T>>,
    ) -> Self {
        let LaneParts {
            inner,
            rejoin,
            link,
            base,
            trace,
            loss,
            origin,
            lease,
            export,
        } = subscription.into_lane_parts();
        // No mapping, no message: the session is then never read.
        let session_id = inner
            .as_ref()
            .map_or(0, |inner| inner.buffer().config().session_id);
        Self {
            lane,
            session_id,
            reader: inner.map(FrameReader::new),
            rejoin,
            link,
            base,
            trace,
            loss,
            peeked: 0,
            first_loss: None,
            end: None,
            poll: LanePoll::default(),
            keep_sealed,
            at_seal: false,
            no_successor: false,
            ended_now: false,
            origin,
            bin,
            left: [None, None, None, None],
            _lease: lease,
            _export: export,
        }
    }

    /// The lane's handle again, for its owner to release (control path:
    /// the reader's assembly is freed). A lane that ended without its cell
    /// gives a handle with no mapping, which still names its registration.
    fn into_subscription(self) -> ClientSubscription<T> {
        ClientSubscription::from_lane_parts(LaneParts {
            inner: self.reader.map(FrameReader::into_subscription),
            rejoin: self.rejoin,
            link: self.link,
            base: self.base,
            trace: self.trace,
            loss: self.loss,
            origin: self.origin,
            lease: self._lease,
            export: self._export,
        })
    }

    /// Records a loss at `position` if it is the lane's first.
    fn lost(&mut self, position: u64) {
        self.first_loss.get_or_insert(position);
    }

    /// Ends the lane: it gives up its reader, unless it closed at its
    /// seal and keeps its mapping (`keep_sealed`), and its link closes.
    /// The closed link stays with the lane: it names the handle at its
    /// release. The reader it gives up frees its registry cell here, and
    /// what it held is left for the control path ([`LaneState::leave`]).
    fn finish(&mut self, end: LaneEnd) {
        let keeps = self.keep_sealed && matches!(end, LaneEnd::Closed { .. });
        self.give_up(!keeps);
        self.end = Some(end);
        self.ended_now = true;
    }

    /// The lane reads no more: it gives up its reader, if `reader`, and
    /// its link closes. What it gives up is left for the control path
    /// ([`LaneState::leave`]). Besides a lane's own end
    /// ([`LaneState::finish`]), this is what a lane still open does when
    /// another lane failed and the subscription is over: it has no end of
    /// its own to report, and its cell must not stay at a cursor that
    /// will never move, where a required reader would hold its publisher
    /// until the application let the subscription go.
    ///
    /// No cell the lane holds can hold a publisher after this: the
    /// reader's and the cell of a successor its link was offered are
    /// freed here, in the poll, and a successor the lane adopted and
    /// could not use was freed where that was found
    /// ([`LaneState::move_to_successor`]). What the link kept and what a
    /// move left are then a predecessor, whose cell is one of a sealed
    /// buffer and holds no publisher, a successor already freed, or a
    /// prepared successor the driver's fence took, which is no cell of
    /// the lane's. What stays for the control path is memory, such a
    /// predecessor, and a remote grant's export.
    fn give_up(&mut self, reader: bool) {
        let reader = if reader { self.reader.take() } else { None };
        let (successor, kept) = match self.link.as_ref() {
            Some(link) => (link.close(), link.take_retired()),
            None => (None, None),
        };
        if let Some(slot) = self.left.get_mut(0) {
            // The reader's cell is freed here, in the poll, by one atomic
            // step: from now it holds its publisher no more, whether the
            // bin takes what is left of it now, at a later poll, or only
            // when the lane is released. Only memory waits for the bin.
            *slot = reader.map(|reader| Leftover::Reader(reader.release()));
        }
        // The offered successor holds a cell of the successor's buffer,
        // with the lane's role: left as it is it would hold the
        // replacement's publisher as the reader held this mapping's. Its
        // cell is freed here too ([`Retired::released`]).
        if let Some(slot) = self.left.get_mut(1) {
            *slot = successor.map(|successor| {
                Leftover::Retired(
                    Retired {
                        _handle: Some(RetiredHandle::Successor(successor)),
                        _export: None,
                    }
                    .released(),
                )
            });
        }
        if let Some(slot) = self.left.get_mut(2) {
            *slot = kept.map(Leftover::Retired);
        }
        self.leave();
    }

    /// Hands what the lane left to the control path. An aggregate with a
    /// bin (the facade's) pushes it there, within the bin's reserve, when
    /// the bin's lock is free: otherwise it stays in the lane for a later
    /// poll to hand over, or for the lane's release. Never allocates,
    /// frees or waits. An aggregate with no bin drops it here, as
    /// [`AggregateSubscription::poll`] always did.
    fn leave(&mut self) {
        let Some(bin) = self.bin.as_ref() else {
            self.left = [None, None, None, None];
            return;
        };
        let mut bin = match bin.try_lock() {
            Ok(bin) => bin,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            // The client is emptying it.
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        for slot in &mut self.left {
            if bin.len() < bin.capacity()
                && let Some(left) = slot.take()
            {
                bin.push(left);
            }
        }
    }

    /// Whether the lane reported more than deliveries and no poll has said
    /// it yet: an overrun, a skipped range, an aborted block or its end.
    fn reported(&self) -> bool {
        self.poll.overrun.is_some()
            || self.poll.skipped.is_some()
            || self.poll.aborted.is_some()
            || self.ended_now
    }

    /// Starts a poll. One that says a single lane's report keeps what the
    /// lane reported until a poll says it ([`LaneState::said`]); any other
    /// starts from nothing.
    fn begin(&mut self, one_report: bool) {
        if one_report {
            self.poll.delivered = 0;
            self.poll.stopped_at_seal = false;
        } else {
            self.poll = LanePoll::default();
            self.ended_now = false;
        }
    }

    /// A poll said the lane's report: the lane is served again.
    fn said(&mut self) {
        self.poll.overrun = None;
        self.poll.skipped = None;
        self.poll.aborted = None;
        self.ended_now = false;
    }

    /// The terminal seal of the mapping the lane reads, as an image's
    /// end: `None` while the lane is open, at a cutover seal, and once it
    /// ended without its cell.
    fn terminal_seal(&self) -> Option<crate::ImageEnd> {
        let (reason, position) = self
            .reader
            .as_ref()?
            .subscription()
            .buffer()
            .terminal_seal()?;
        Some(crate::ImageEnd {
            reason,
            position: position.and_then(|position| self.base.checked_add(position)),
        })
    }

    /// What the lane reports of this poll and of its end, as a
    /// subscription's poll would, with `delivered` messages.
    fn summary(&self, delivered: u32) -> PollSummary {
        let mut summary = PollSummary {
            delivered,
            ..PollSummary::default()
        };
        if let Some((overrun, outcome)) = self.poll.overrun {
            summary.overrun = Some(overrun);
            summary.rejoin = Some(outcome);
        }
        summary.skipped = self.poll.skipped;
        summary.aborted = self.poll.aborted;
        match self.end {
            Some(LaneEnd::Closed { position, reason }) => {
                summary.closed = Some(position);
                summary.close_reason = Some(reason);
            }
            Some(LaneEnd::ClosedByOverrun(overrun)) => summary.closed_by_overrun = Some(overrun),
            Some(LaneEnd::Revoked { position }) => summary.revoked = Some(position),
            Some(LaneEnd::Failed(_)) | None => {}
        }
        summary
    }

    /// Moves to the successor mapping a holding poll stopped before, if it
    /// is offered; otherwise the lane stays at its seal for a later call.
    fn advance(&mut self) {
        if !self.at_seal {
            return;
        }
        match self.move_to_successor() {
            Some(true) => self.at_seal = false,
            // Still pending: the hold stays.
            Some(false) => {}
            // No successor will come: the next poll closes the lane.
            None => {
                self.at_seal = false;
                self.no_successor = true;
            }
        }
    }

    /// Records a stepped record: a skipped range is a loss unless the
    /// reader joined in the middle of a message, and an aborted block is
    /// reported as a stream's poll reports it ([`PollSummary::aborted`]),
    /// with no loss: it never held a message.
    fn stepped(&mut self, kind: Stepped) {
        match kind {
            Stepped::Skipped {
                position,
                extent,
                reason,
            } => {
                let position = self.base + position;
                self.poll.skipped = Some(Skipped {
                    position,
                    extent,
                    reason,
                });
                if reason != SkipReason::JoinedMidMessage {
                    self.lost(position);
                }
            }
            Stepped::Aborted { position, extent } => {
                self.poll.aborted = Some(Aborted::new(self.base + position, extent));
            }
            Stepped::Pad { .. } => {}
        }
    }

    /// Takes a complete message and delivers it to `handler`, which may
    /// decline it: the message then stays complete for a later poll. A
    /// traced lane records the delivery attempt once the handler took it.
    fn take<H>(&mut self, handler: &mut H, progress: &mut Progress)
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        let Some(reader) = self.reader.as_mut() else {
            return;
        };
        let base = self.base;
        let lane = self.lane;
        let session_id = self.session_id;
        let mut taken = None;
        let end = reader.ready_end();
        let delivered = reader.take_if(|bytes, info| {
            let extent = end
                .and_then(|end| end.checked_sub(info.position))
                .and_then(|extent| u32::try_from(extent).ok())
                .unwrap_or(0);
            let info = MessageInfo {
                position: base + info.position,
                extent,
                reserved_value: info.reserved_value,
                end_of_stream: info.end_of_stream,
                extension: info.extension,
                session_id,
                lane,
                image: None,
            };
            taken = Some(info);
            handler(bytes, lane, info)
        });
        match (delivered, taken) {
            (true, Some(info)) => {
                self.poll.delivered += 1;
                progress.delivered = progress.delivered.saturating_add(1);
                if let Some(trace) = self.trace.as_mut() {
                    // The cursor is past the message now.
                    let end = base + reader.subscription().position();
                    trace.attempt(info.trace().as_ref(), lane, info.position, end);
                }
            }
            // Declined: the message waits, and the poll serves no more.
            (false, Some(_)) => progress.declined = true,
            _ => {}
        }
    }

    /// The control step for this lane, outside DRR service: overruns,
    /// `Ready` messages, cutovers and ends. Returns the units of work it
    /// spent: one per lane it peeked. With `hold`, a lane at the seal of a
    /// mapping with a successor stays there.
    fn control<H>(&mut self, handler: &mut H, progress: &mut Progress, hold: bool) -> u32
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        // What the lane left and the bin could not take then: at its end,
        // or the predecessor of a move, which an open lane would otherwise
        // hold until its next cutover or its end.
        if self.left.iter().any(Option::is_some) {
            self.leave();
        }
        if self.end.is_some() {
            return 0;
        }
        // The poll may deliver no more: its handler declined a message of
        // an earlier lane, or its limit is reached. Nothing more is read
        // of any lane, so no overrun is applied and no message is looked
        // at after it. The next poll does it. No lane is starved by this:
        // this step delivers only a message an earlier poll left
        // complete, so it does not fill the limit poll after poll.
        if !progress.open() {
            return 0;
        }
        // Its report waits to be said: nothing more is read of it, so no
        // second report replaces the first.
        if progress.one_report && self.reported() {
            return 0;
        }
        let Some(reader) = self.reader.as_mut() else {
            return 0;
        };
        match reader.peek() {
            // A message waits: taken, since the poll has room for one.
            Ok(Peek::Ready) => self.take(handler, progress),
            Ok(Peek::Ended) => match reader.serve_frame() {
                Ok(FrameStep::Ended(end)) => self.ended(end, hold),
                Ok(_) => {}
                Err(error) => self.finish(LaneEnd::Failed(ClientError::from(error))),
            },
            Ok(Peek::Step { .. } | Peek::Pending) => {}
            Err(error) => self.finish(LaneEnd::Failed(ClientError::from(error))),
        }
        1
    }

    /// Handles a frame reader's end: an overrun applies the rejoin policy,
    /// a seal moves to a successor if there is one, or, with `hold`, stays
    /// before it for [`LaneState::advance`].
    fn ended(&mut self, end: FrameEnd, hold: bool) {
        match end {
            FrameEnd::Overrun {
                from,
                lost_to,
                resume,
            } => {
                let overrun = Overrun {
                    from: self.base + from,
                    lost_to: self.base + lost_to,
                    resume: self.base + resume,
                };
                self.lost(overrun.from);
                let outcome = apply_rejoin(&mut self.rejoin, &overrun);
                if let Some(loss) = &self.loss {
                    loss.report(self.lane.get(), &overrun, &self.rejoin, outcome);
                }
                self.poll.overrun = Some((overrun, outcome));
                if outcome.closed() {
                    self.finish(LaneEnd::ClosedByOverrun(overrun));
                }
            }
            FrameEnd::Revoked { position } => self.finish(LaneEnd::Revoked {
                position: self.base + position,
            }),
            FrameEnd::Closed { position, reason } => {
                // A holding poll leaves a successor for the next advance.
                if hold
                    && !self.no_successor
                    && self.link.is_some()
                    && self.reader.as_ref().is_some_and(|reader| {
                        reader.subscription().buffer().sealed_with_successor()
                    })
                {
                    self.at_seal = true;
                    self.poll.stopped_at_seal = true;
                    return;
                }
                match self.move_to_successor() {
                    // Moved: an earlier hold is over.
                    Some(true) => self.at_seal = false,
                    // A pending cutover: the lane waits, ineligible.
                    Some(false) => {}
                    None => self.finish(LaneEnd::Closed {
                        position: self.base + position,
                        reason,
                    }),
                }
            }
        }
    }

    /// At the seal of the lane's mapping: moves to an offered successor
    /// (`Some(true)`) or finds a pending cutover (`Some(false)`); `None`
    /// when no successor will come. Never allocates or frees: the reader
    /// moves with the buffer the successor came with, and what it leaves
    /// goes to the control path.
    fn move_to_successor(&mut self) -> Option<bool> {
        // The predecessor of its last move is still here (the bin was
        // full, or the client was emptying it): the lane waits at its
        // seal rather than drop it.
        if self.left.get(LEFT_BY_MOVE).is_some_and(Option::is_some) {
            self.leave();
            if self.left.get(LEFT_BY_MOVE).is_some_and(Option::is_some) {
                return Some(false);
            }
        }
        let link = self.link.as_ref()?;
        let reader = self.reader.as_mut()?;
        match link.next(reader.subscription().buffer().sealed_with_successor()) {
            Next::Wait => Some(false),
            // An in-process successor: its cell and the buffer the driver
            // allocated for it on the control path.
            Next::Moved {
                base,
                successor: Successor::Subscription { inner, scratch },
            } => {
                let (moved, inner, scratch) = match reader.replace(inner, scratch) {
                    Ok(predecessor) => (true, predecessor.subscription, predecessor.assembly),
                    // A buffer too short for the successor is a driver
                    // bug: the successor is never used, and this mapping
                    // is the last.
                    Err(unused) => (false, unused.subscription, unused.assembly),
                };
                let left = Retired {
                    _handle: Some(RetiredHandle::Subscription { inner, scratch }),
                    _export: None,
                };
                if let Some(slot) = self.left.get_mut(LEFT_BY_MOVE) {
                    // A predecessor's cell is one of a sealed buffer and
                    // holds no publisher. A successor never used holds a
                    // live cell of the replacement, and the lane ends
                    // here: the cell is freed now.
                    *slot = Some(Leftover::Retired(if moved {
                        left
                    } else {
                        left.released()
                    }));
                }
                self.leave();
                if !moved {
                    return None;
                }
                self.base = base;
                Some(true)
            }
            // A remote successor is activated here, as a stream
            // subscription's is (karyos#1433: a remote client reads every
            // lane of a `karyos:ipc` stream, which is reconfigured). The
            // reader moves to it with the buffer prepared for it, and the
            // predecessor waits in the link for the control path, so the
            // move neither allocates nor frees.
            Next::Moved {
                base,
                successor:
                    Successor::PreparedSubscription {
                        prepared,
                        scratch,
                        export,
                    },
            } => match prepared.activate() {
                Ok(inner) => match reader.replace(inner, scratch) {
                    Ok(predecessor) => {
                        let predecessor_export = self._export.replace(export);
                        self.base = base;
                        link.retire(Retired {
                            _handle: Some(RetiredHandle::Subscription {
                                inner: predecessor.subscription,
                                scratch: predecessor.assembly,
                            }),
                            _export: predecessor_export,
                        });
                        Some(true)
                    }
                    // A buffer too short for the successor is a driver
                    // bug: the successor is never used, and waits in the
                    // closed link for the control path, its cell freed
                    // here: it was adopted, and is the lane's to free.
                    Err(unused) => {
                        link.fail_activation(
                            Retired {
                                _handle: Some(RetiredHandle::Subscription {
                                    inner: unused.subscription,
                                    scratch: unused.assembly,
                                }),
                                _export: Some(export),
                            }
                            .released(),
                        );
                        None
                    }
                },
                // The driver's fence won: this mapping is the last.
                Err(refused) => {
                    link.fail_activation(match refused.prepared {
                        Some(prepared) => Retired {
                            _handle: Some(RetiredHandle::Successor(
                                Successor::PreparedSubscription {
                                    prepared,
                                    scratch,
                                    export,
                                },
                            )),
                            _export: None,
                        },
                        None => Retired {
                            _handle: None,
                            _export: Some(export),
                        },
                    });
                    None
                }
            },
            // A successor of another kind is a driver bug: never used.
            Next::Moved { .. } | Next::End => None,
        }
    }
}

/// An aggregate subscription: one frame reader per configured lane and one
/// DRR (`quantstratum-docs: karyos/design/aggregate-subscriber.md`).
pub struct AggregateSubscription<T: TermBytes = HeapTerms> {
    lanes: Vec<LaneState<T>>,
    drr: Drr,
    /// The facade's bin ([`Leftovers`]); `None` for an aggregate made with
    /// [`AggregateSubscription::new`].
    bin: Option<Leftovers<T>>,
    /// The lane an image's poll looks at first for the report it says:
    /// the one after the lane whose report the last poll said.
    next_report: usize,
    /// Run at the start of each DRR serve step: tests reproduce a race
    /// between a probe's peek and the serve there.
    #[cfg(test)]
    between: Option<Box<dyn FnMut() + Send>>,
    /// Run just before the probe applies a zero-charge step: tests
    /// reproduce a race between the probe's peek and that serve there.
    #[cfg(test)]
    before_zero_charge: Option<Box<dyn FnMut() + Send>>,
}

impl<T: TermBytes> core::fmt::Debug for AggregateSubscription<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AggregateSubscription")
            .field("lanes", &self.lanes.len())
            .field("drr", &self.drr)
            .finish()
    }
}

impl<T: TermBytes> AggregateSubscription<T> {
    /// An aggregate subscription over `lanes`, one subscription per
    /// configured lane in lane order, served under `config` (the
    /// aggregate's profile).
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Protocol`] when `lanes` does not hold one
    /// subscription per configured lane.
    ///
    /// # Allocation
    ///
    /// [`AggregateSubscription::poll`] builds its report, and frees what a
    /// lane's end or its move to a successor mapping leaves, where it
    /// finds it. The facade's subscription of every lane is the data-path
    /// reader: its polls do neither.
    pub fn new(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
    ) -> Result<Self, ClientError> {
        Self::with_lanes(config, lanes, false, false).map_err(|refused| refused.error)
    }

    /// The aggregate subscription over the lanes of one network image, for
    /// the facade's subscription of every lane: as
    /// [`AggregateSubscription::new`], with a bin
    /// ([`AggregateSubscription::leftovers`]) so that its polls free
    /// nothing, and a lane closed at its seal keeps its cell, so the
    /// image's end is read from its mapping until the image is released.
    ///
    /// # Errors
    ///
    /// As [`AggregateSubscription::new`], with the lanes back for their
    /// owner to release.
    pub(crate) fn of_image(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
    ) -> Result<Self, Refused<T>> {
        Self::with_lanes(config, lanes, true, true)
    }

    /// The aggregate subscription over the lanes of one `karyos:ipc`
    /// stream, for the facade's subscription of every lane: as
    /// [`AggregateSubscription::of_image`], and a lane that ends gives up
    /// its cell.
    ///
    /// # Errors
    ///
    /// As [`AggregateSubscription::of_image`].
    pub(crate) fn of_stream(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
    ) -> Result<Self, Refused<T>> {
        Self::with_lanes(config, lanes, false, true)
    }

    fn with_lanes(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
        keep_sealed: bool,
        with_bin: bool,
    ) -> Result<Self, Refused<T>> {
        if lanes.len() != config.lanes() {
            return Err(Refused {
                error: ClientError::Sys(SysError::Protocol {
                    reason: "one subscription per configured lane",
                }),
                lanes,
            });
        }
        // A subscription its rejoin policy already closed has no cell, so
        // its lane could never report a terminal.
        if lanes
            .iter()
            .any(|(_, subscription)| subscription.is_closed_by_overrun())
        {
            return Err(Refused {
                error: ClientError::ClosedByOverrun,
                lanes,
            });
        }
        // The bin's lock is made here, on the control path
        // (`crate::prelocked`): the first use must not be a poll's try,
        // since a poll never allocates
        // (`the_bins_first_try_allocates_nothing`).
        let bin: Option<Leftovers<T>> = with_bin.then(|| {
            Arc::new(crate::prelocked::mutex(Vec::with_capacity(
                lanes.len().saturating_mul(LEFT_PER_LANE),
            )))
        });
        Ok(Self {
            lanes: lanes
                .into_iter()
                .map(|(lane, subscription)| {
                    LaneState::new(lane, subscription, keep_sealed, bin.clone())
                })
                .collect(),
            drr: Drr::new(config),
            bin,
            next_report: 0,
            #[cfg(test)]
            between: None,
            #[cfg(test)]
            before_zero_charge: None,
        })
    }

    /// The bin its polls leave things in, for the client to empty at each
    /// service; `None` for an aggregate made with
    /// [`AggregateSubscription::new`].
    pub(crate) fn leftovers(&self) -> Option<&Leftovers<T>> {
        self.bin.as_ref()
    }

    /// The DRR state, for diagnostics.
    #[must_use]
    pub fn drr(&self) -> &Drr {
        &self.drr
    }

    /// Serves the lanes within `budget`, delivering each complete message
    /// once to `handler` with its lane. The handler gets a slice of the
    /// lane's assembly, valid only for that call, with no loan held; a
    /// required lane acknowledges after it returns. If it panics, the
    /// message is delivered again by a later poll's control step.
    pub fn poll<H>(&mut self, mut handler: H, budget: Budget) -> AggregatePoll
    where
        H: FnMut(&[u8], Lane, MessageInfo),
    {
        let mut taking = |bytes: &[u8], lane: Lane, info: MessageInfo| {
            handler(bytes, lane, info);
            true
        };
        let (drr, _) = self.run(&mut taking, budget, u64::MAX, false, false);
        let lanes: Vec<LanePoll> = self
            .lanes
            .iter()
            .map(|lane| LanePoll {
                first_loss: lane.first_loss,
                end: lane.end,
                ..lane.poll
            })
            .collect();
        let terminal = lanes
            .iter()
            .all(|lane| lane.end.is_some())
            .then(|| Terminal {
                clean: lanes
                    .iter()
                    .all(|lane| lane.first_loss.is_none() && lane.end.is_some_and(LaneEnd::clean)),
            });
        AggregatePoll {
            drr,
            lanes,
            terminal,
        }
    }

    /// The control step and the DRR of one poll: at most `limit` messages
    /// are delivered, `handler` may decline one (it stays complete on its
    /// lane and nothing more is served), and with `hold` no lane moves to
    /// a successor mapping. With `one_report` a lane that reports more
    /// than deliveries is served no more until a poll has said its report
    /// ([`AggregateSubscription::poll_image`]), and the other lanes are
    /// served on. Never allocates; an aggregate with a bin never frees
    /// either ([`LaneState::leave`]).
    fn run<H>(
        &mut self,
        handler: &mut H,
        budget: Budget,
        limit: u64,
        hold: bool,
        one_report: bool,
    ) -> (Report, Progress)
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        for lane in &mut self.lanes {
            lane.begin(one_report);
        }
        let mut progress = Progress {
            delivered: 0,
            limit,
            declined: false,
            one_report,
        };
        // The control step, outside DRR service.
        // Its units come out of the call's work before the DRR runs.
        let mut spent = 0u32;
        for lane in &mut self.lanes {
            spent = spent.saturating_add(lane.control(handler, &mut progress, hold));
        }
        let budget = Budget {
            work: budget.work.saturating_sub(spent),
            ..budget
        };
        let max_charge = self.drr.config().max_charge();
        let drr = self.drr.run(
            budget,
            &mut Source {
                lanes: &mut self.lanes,
                handler,
                progress: &mut progress,
                hold,
                max_charge,
                #[cfg(test)]
                between: self.between.as_mut(),
                #[cfg(test)]
                before_zero_charge: self.before_zero_charge.as_mut(),
            },
        );
        (drr, progress)
    }

    /// One poll of an image's lanes for the facade's subscription of every
    /// lane: at most `limit` messages in all, in DRR order across the
    /// lanes (SPEC.md §7.4), each to `handler` with its lane; `handler`
    /// may decline a message, which ends the poll and waits on its lane
    /// for the next one. With `hold`, no lane moves to a successor
    /// mapping. The DRR's budget is not what bounds it: the poll ends at
    /// `limit`, at a declined message, or when no lane it serves has a
    /// frame.
    ///
    /// A lane that reports more than deliveries (an overrun, a skipped
    /// range or its end) is served no more until a poll has said its
    /// report, so what it delivers next comes after its report, as a
    /// stream subscription's does. The other lanes are served on, so a
    /// lane overrun before every poll starves none. Each poll says one
    /// report, of the first lane that has one from the lane after the
    /// last one said, so no lane's report waits behind another's for
    /// more polls than there are lanes.
    ///
    /// A lane that fails ends the subscription with its error, as a failed
    /// subscription of one lane ends: the poll in which it failed reports
    /// what the lanes delivered and the failure, and no lane's report;
    /// each later poll serves nothing, says nothing and reports the
    /// failure again. So no other lane's overrun, skipped range or end is
    /// said by a poll that fails, where its caller would read it as the
    /// failed lane's.
    ///
    /// Never allocates, frees or unmaps, at a lane's end and at a cutover
    /// included: what a lane leaves goes to the bin
    /// ([`AggregateSubscription::leftovers`]).
    pub(crate) fn poll_image<H>(&mut self, mut handler: H, limit: u32, hold: bool) -> ImagePoll
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        let budget = Budget {
            work: u32::MAX,
            bytes: u64::MAX,
        };
        // A lane failed in an earlier poll: the subscription is over with
        // that error. Nothing more is served or said of any lane; what a
        // lane left and the bin could not take then is still handed to it.
        // This guard is also what keeps a later poll from giving the lanes
        // up a second time, which would drop in the poll what they still
        // hold for a bin that was locked
        // (`a_failed_lanes_siblings_free_their_publishers_while_the_bin_is_locked`).
        let failed = self.lanes.iter().find_map(|lane| match lane.end {
            Some(LaneEnd::Failed(error)) => Some((lane.lane, error)),
            _ => None,
        });
        if failed.is_some() {
            for lane in &mut self.lanes {
                if lane.left.iter().any(Option::is_some) {
                    lane.leave();
                }
            }
            return ImagePoll {
                delivered: 0,
                stopped: None,
                again: false,
                stopped_at_seal: false,
                failed,
            };
        }
        let (_, progress) = self.run(&mut handler, budget, u64::from(limit), hold, true);
        // Within `limit`, a u32.
        let delivered = u32::try_from(progress.delivered).unwrap_or(u32::MAX);
        let mut poll = ImagePoll {
            delivered,
            stopped: None,
            again: false,
            stopped_at_seal: false,
            failed: None,
        };
        let mut every_lane_ended = true;
        for lane in &self.lanes {
            poll.stopped_at_seal |= lane.poll.stopped_at_seal;
            if let Some(LaneEnd::Failed(error)) = lane.end {
                poll.failed.get_or_insert((lane.lane, error));
            }
            every_lane_ended &= lane.end.is_some();
        }
        // A lane failed in this poll: it says no lane's report, which its
        // caller would read as the failed lane's, and no later poll says
        // one. No lane is read again, so each lane still open gives up
        // its reader now, to the bin: a required reader left at its
        // cursor would hold its publisher for as long as the application
        // kept the failed subscription. A lane that ended at its seal
        // keeps what it kept.
        if poll.failed.is_some() {
            for lane in &mut self.lanes {
                if lane.end.is_none() {
                    lane.give_up(true);
                }
            }
            return poll;
        }
        // The report this poll says: in turn, from the lane after the one
        // whose report the last poll said.
        let count = self.lanes.len();
        let first = self.next_report;
        let said = (0..count)
            .filter_map(|step| first.checked_add(step)?.checked_rem(count))
            .find(|&at| self.lanes.get(at).is_some_and(LaneState::reported));
        if let Some(at) = said {
            if let Some(lane) = self.lanes.get_mut(at) {
                poll.stopped = Some((lane.lane, lane.summary(delivered)));
                lane.said();
            }
            self.next_report = at
                .checked_add(1)
                .and_then(|next| next.checked_rem(count))
                .unwrap_or(0);
        } else if every_lane_ended {
            // Every lane ended and every report is said: the stream is
            // over, and each poll says so again with its first lane's
            // end, as a stream's poll does.
            poll.again = true;
            poll.stopped = self
                .lanes
                .first()
                .map(|lane| (lane.lane, lane.summary(delivered)));
        }
        poll
    }

    /// The session of the stream its lanes are of; 0 with no lane.
    pub(crate) fn session_id(&self) -> i32 {
        self.lanes.first().map_or(0, |lane| lane.session_id)
    }

    /// Moves each lane a holding poll left at its mapping's seal to its
    /// successor, when one is offered (the facade's `adopt`).
    pub(crate) fn advance(&mut self) {
        for lane in &mut self.lanes {
            lane.advance();
        }
    }

    /// The largest message a lane can deliver; 0 once no lane has a
    /// mapping. It changes only when a lane moves to a successor mapping.
    pub(crate) fn max_message_length(&self) -> u32 {
        self.lanes
            .iter()
            .filter_map(|lane| lane.reader.as_ref())
            .map(|reader| reader.subscription().buffer().max_message_length())
            .max()
            .unwrap_or(0)
    }

    /// The terminal seal of the mapping the first lane reads, as an
    /// image's end: `None` while that lane is open, at a cutover seal, and
    /// once it ended without its cell.
    pub(crate) fn terminal_seal(&self) -> Option<crate::ImageEnd> {
        self.lanes.first()?.terminal_seal()
    }

    /// The terminal seal of the mapping each lane after the first reads,
    /// with the lane, in lane order: what
    /// [`AggregateSubscription::terminal_seal`] gives of the first.
    pub(crate) fn later_seals(&self) -> impl Iterator<Item = (Lane, Option<crate::ImageEnd>)> + '_ {
        self.lanes
            .iter()
            .skip(1)
            .map(|lane| (lane.lane, lane.terminal_seal()))
    }

    /// The lanes' handles again, in lane order, for their owner to release
    /// (control path: each reader's assembly is freed).
    pub(crate) fn into_subscriptions(self) -> impl Iterator<Item = ClientSubscription<T>> {
        self.lanes.into_iter().map(LaneState::into_subscription)
    }
}

/// The DRR's view of the lanes for one poll.
struct Source<'a, T: TermBytes, H> {
    #[cfg(test)]
    between: Option<&'a mut Box<dyn FnMut() + Send>>,
    #[cfg(test)]
    before_zero_charge: Option<&'a mut Box<dyn FnMut() + Send>>,
    lanes: &'a mut [LaneState<T>],
    handler: &'a mut H,
    progress: &'a mut Progress,
    /// Whether a lane at a seal with a successor stays there.
    hold: bool,
    max_charge: u64,
}

impl<T: TermBytes, H> LaneSource for Source<'_, T, H>
where
    H: FnMut(&[u8], Lane, MessageInfo) -> bool,
{
    fn probe(&mut self, lane: usize) -> Probe {
        self.probe_lane(lane)
    }

    fn serve(&mut self, lane: usize) -> Service {
        #[cfg(test)]
        if let Some(between) = self.between.as_mut() {
            between();
        }
        // The poll's bound is reached or its handler declined a message:
        // nothing more is served, and the visit is kept for the next poll.
        if !self.progress.open() {
            return Service::Halt;
        }
        self.serve_lane(lane)
    }
}

impl<T: TermBytes, H> Source<'_, T, H>
where
    H: FnMut(&[u8], Lane, MessageInfo) -> bool,
{
    /// The probe of `lane` ([`LaneSource::probe`]).
    fn probe_lane(&mut self, lane: usize) -> Probe {
        let Some(state) = self.lanes.get_mut(lane) else {
            return Probe::Ineligible;
        };
        // The poll may deliver no more (its handler declined a message, or
        // its limit is reached): nothing more is
        // read of any lane, so the probe applies no skip and no overrun.
        // It asks for a serve instead, of the smallest charge there is:
        // the serve halts the DRR before it reads or debits anything, and
        // the visit is kept for the next poll ([`Service::Halt`]). A
        // probe that answered `Ineligible` here would forfeit the deficit
        // of a lane that has frames.
        if !self.progress.open() {
            return Probe::Eligible { charge: 1 };
        }
        for _ in 0..PEEKS_PER_PROBE {
            if state.end.is_some() {
                return Probe::Ineligible;
            }
            // Its report waits to be said: the lane is not served, so no
            // second report replaces the first.
            if self.progress.one_report && state.reported() {
                return Probe::Ineligible;
            }
            let Some(reader) = state.reader.as_mut() else {
                return Probe::Ineligible;
            };
            match reader.peek() {
                Ok(Peek::Step { charge: 0 }) => {
                    // An Interrupted skip: applied here, outside DRR
                    // service, and the probe looks at the interrupting
                    // frame.
                    #[cfg(test)]
                    if let Some(hook) = self.before_zero_charge.as_mut() {
                        hook();
                    }
                    match reader.serve_frame() {
                        Ok(FrameStep::Stepped { charge: 0, kind }) => state.stepped(kind),
                        // The reader ended between the peek and the serve:
                        // an overrun was consumed by `serve_frame`, so its
                        // loss and rejoin policy are applied now.
                        Ok(FrameStep::Ended(end)) => {
                            state.ended(end, self.hold);
                            return Probe::Ineligible;
                        }
                        // Nothing was read: a floor or a slot moved first.
                        Ok(FrameStep::Pending) => return Probe::Ineligible,
                        // A copy or a charged step where the peek saw a
                        // zero-charge one: committed frames are immutable,
                        // so the term is corrupt, and nothing is served.
                        Ok(_) => {
                            state.finish(LaneEnd::Failed(corrupt("a zero-charge step changed")));
                            return Probe::Ineligible;
                        }
                        Err(error) => {
                            state.finish(LaneEnd::Failed(ClientError::from(error)));
                            return Probe::Ineligible;
                        }
                    }
                }
                Ok(Peek::Step { charge }) => {
                    if u64::from(charge) > self.max_charge {
                        // Above every frame of the geometry: a corrupt term.
                        state.finish(LaneEnd::Failed(corrupt("charge above every frame")));
                        return Probe::Ineligible;
                    }
                    state.peeked = charge;
                    return Probe::Eligible {
                        charge: u64::from(charge),
                    };
                }
                Ok(Peek::Ready | Peek::Pending | Peek::Ended) => return Probe::Ineligible,
                Err(error) => {
                    state.finish(LaneEnd::Failed(ClientError::from(error)));
                    return Probe::Ineligible;
                }
            }
        }
        Probe::Ineligible
    }

    /// The service of `lane` ([`LaneSource::serve`]).
    fn serve_lane(&mut self, lane: usize) -> Service {
        let Some(state) = self.lanes.get_mut(lane) else {
            return Service::NotServed;
        };
        let Some(reader) = state.reader.as_mut() else {
            return Service::NotServed;
        };
        let peeked = state.peeked;
        let step = match reader.serve_frame() {
            Ok(step) => step,
            Err(error) => {
                state.finish(LaneEnd::Failed(ClientError::from(error)));
                return Service::NotServed;
            }
        };
        let charge = match step {
            FrameStep::Copied { charge }
            | FrameStep::Complete { charge, .. }
            | FrameStep::Stepped { charge, .. } => charge,
            // Nothing was copied between the peek and the serve. An overrun
            // found here was consumed by `serve_frame`, which rejoined: its
            // loss and rejoin policy are applied now, outside any loan.
            FrameStep::Ended(end) => {
                state.ended(end, self.hold);
                return Service::NotServed;
            }
            FrameStep::Ready | FrameStep::Pending => return Service::NotServed,
        };
        if charge != peeked {
            // Committed frames are immutable: served at the peeked charge
            // so the DRR's accounting stays bounded, then the lane ends, and
            // a message it completed is not delivered.
            debug_assert_eq!(charge, peeked, "a committed frame changed its charge");
            state.finish(LaneEnd::Failed(corrupt(
                "a committed frame changed its charge",
            )));
            return Service::Served;
        }
        match step {
            FrameStep::Complete { .. } => state.take(&mut *self.handler, &mut *self.progress),
            FrameStep::Stepped { kind, .. } => state.stepped(kind),
            _ => {}
        }
        Service::Served
    }
}

#[cfg(test)]
mod tests;
