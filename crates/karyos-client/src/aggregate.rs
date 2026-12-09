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

use std::sync::Arc;

use karyos_protocol::lanes::drr::{Budget, Drr, DrrConfig, LaneSource, Probe, Report, Service};
use karyos_sys::error::SysError;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{
    FrameEnd, FrameReader, FrameStep, LogBuffer, Peek, SealReason, SkipReason, Stepped,
};
use karyos_sys::term_bytes::{HeapTerms, TermBytes};

use crate::error::ClientError;
use crate::generation::{GenerationLink, Next, Retired, RetiredHandle, Successor};
use crate::link::{Export, Lease, Origin};
use crate::loss::LossReporter;
use crate::subscription::{
    ClientSubscription, LaneParts, MessageInfo, Overrun, PollSummary, RejoinOutcome, RejoinPolicy,
    Skipped, apply_rejoin,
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
    /// the poll serves nothing more.
    declined: bool,
    /// The poll ends at the first lane that reports more than deliveries
    /// (an image's poll): that lane's report is the poll's, and what
    /// another lane has to report waits for a later poll, so none is
    /// dropped.
    one_stop: bool,
    /// Under `one_stop`, a lane reported: the poll serves nothing more.
    stopped: bool,
}

impl Progress {
    /// Whether the poll may deliver one more message.
    fn open(&self) -> bool {
        !self.declined && !self.stopped && self.delivered < self.limit
    }

    /// Ends a poll that stops at the first report, if a lane `reported`.
    fn note(&mut self, reported: bool) {
        if self.one_stop && reported {
            self.stopped = true;
        }
    }
}

/// What one poll of an image's lanes did
/// ([`AggregateSubscription::poll_image`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ImagePoll {
    /// Messages delivered and accepted, over every lane.
    pub(crate) delivered: u32,
    /// The lane that reported more than deliveries in this poll (an
    /// overrun, a skipped range or its end), with what it reports. The
    /// poll ends at the first such lane, so each lane's report is some
    /// poll's and none is dropped. Once every lane has ended, each later
    /// poll reports the first lane's end again, as a stream's poll does.
    pub(crate) stopped: Option<(Lane, PollSummary)>,
    /// `stopped` is the first lane's end said again, every lane having
    /// ended: a later poll says it again, where a lane's own report is
    /// one poll's alone.
    pub(crate) again: bool,
    /// A lane stopped at the seal of a mapping that has a successor.
    pub(crate) stopped_at_seal: bool,
    /// The error the first failed lane ended with; reported by every poll.
    pub(crate) failed: Option<ClientError>,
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
    _lease: Option<Lease>,
    /// Last: dropped after the mapping.
    _export: Option<Export>,
}

impl<T: TermBytes> LaneState<T> {
    fn new(lane: Lane, subscription: ClientSubscription<T>, keep_sealed: bool) -> Self {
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

    /// Ends the lane: its cell detaches, unless it closed at its seal and
    /// keeps its mapping (`keep_sealed`), and its link closes. The closed
    /// link stays with the lane: it names the handle at its release.
    fn finish(&mut self, end: LaneEnd) {
        if !(self.keep_sealed && matches!(end, LaneEnd::Closed { .. })) {
            drop(self.reader.take());
        }
        if let Some(link) = self.link.as_ref() {
            drop(link.close());
            drop(link.take_retired());
        }
        self.end = Some(end);
        self.ended_now = true;
    }

    /// Whether the lane reported more than deliveries in the poll that
    /// runs: an overrun, a skipped range or its end.
    fn reported(&self) -> bool {
        self.poll.overrun.is_some() || self.poll.skipped.is_some() || self.ended_now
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
    /// reader joined in the middle of a message.
    fn stepped(&mut self, kind: Stepped) {
        if let Stepped::Skipped {
            position,
            extent,
            reason,
        } = kind
        {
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
        if self.end.is_some() {
            return 0;
        }
        let Some(reader) = self.reader.as_mut() else {
            return 0;
        };
        match reader.peek() {
            // A message waits: taken while the poll has room for one.
            Ok(Peek::Ready) => {
                if progress.open() {
                    self.take(handler, progress);
                }
            }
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
    /// when no successor will come.
    fn move_to_successor(&mut self) -> Option<bool> {
        let link = self.link.as_ref()?;
        let reader = self.reader.as_ref()?;
        match link.next(reader.subscription().buffer().sealed_with_successor()) {
            Next::Wait => Some(false),
            Next::Moved {
                base,
                successor: Successor::Subscription { inner, .. },
            } => {
                // The predecessor's cell detaches with its reader.
                self.reader = Some(FrameReader::new(inner));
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
                Ok(inner) => {
                    let reader = self.reader.as_mut()?;
                    let (predecessor, assembly) = reader.replace(inner, scratch);
                    let predecessor_export = self._export.replace(export);
                    self.base = base;
                    link.retire(Retired {
                        _handle: Some(RetiredHandle::Subscription {
                            inner: predecessor,
                            scratch: assembly,
                        }),
                        _export: predecessor_export,
                    });
                    Some(true)
                }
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
    pub fn new(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
    ) -> Result<Self, ClientError> {
        Self::with_lanes(config, lanes, false)
    }

    /// The aggregate subscription over the lanes of one network image, for
    /// the facade's subscription of every lane: as
    /// [`AggregateSubscription::new`], and a lane closed at its seal keeps
    /// its cell, so the image's end is read from its mapping until the
    /// image is released.
    ///
    /// # Errors
    ///
    /// As [`AggregateSubscription::new`].
    pub(crate) fn of_image(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
    ) -> Result<Self, ClientError> {
        Self::with_lanes(config, lanes, true)
    }

    fn with_lanes(
        config: DrrConfig,
        lanes: Vec<(Lane, ClientSubscription<T>)>,
        keep_sealed: bool,
    ) -> Result<Self, ClientError> {
        if lanes.len() != config.lanes() {
            return Err(ClientError::Sys(SysError::Protocol {
                reason: "one subscription per configured lane",
            }));
        }
        // A subscription its rejoin policy already closed has no cell, so
        // its lane could never report a terminal.
        if lanes
            .iter()
            .any(|(_, subscription)| subscription.is_closed_by_overrun())
        {
            return Err(ClientError::ClosedByOverrun);
        }
        Ok(Self {
            lanes: lanes
                .into_iter()
                .map(|(lane, subscription)| LaneState::new(lane, subscription, keep_sealed))
                .collect(),
            drr: Drr::new(config),
            #[cfg(test)]
            between: None,
            #[cfg(test)]
            before_zero_charge: None,
        })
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
    /// a successor mapping. With `one_stop` the poll ends at the first
    /// lane that reports more than deliveries, and no other lane's report
    /// is taken in it. Never allocates.
    fn run<H>(
        &mut self,
        handler: &mut H,
        budget: Budget,
        limit: u64,
        hold: bool,
        one_stop: bool,
    ) -> (Report, Progress)
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        for lane in &mut self.lanes {
            lane.poll = LanePoll::default();
            lane.ended_now = false;
        }
        let mut progress = Progress {
            delivered: 0,
            limit,
            declined: false,
            one_stop,
            stopped: false,
        };
        // The control step, outside DRR service.
        // Its units come out of the call's work before the DRR runs.
        let mut spent = 0u32;
        for lane in &mut self.lanes {
            // A lane reported and the poll ends there: the lanes after it
            // keep what they have to report for a later poll.
            if progress.stopped {
                break;
            }
            spent = spent.saturating_add(lane.control(handler, &mut progress, hold));
            progress.note(lane.reported());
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
    /// `limit`, at a declined message, at the first lane that reports
    /// more than deliveries (an overrun, a skipped range or its end), or
    /// when no lane has a frame. Never allocates.
    pub(crate) fn poll_image<H>(&mut self, mut handler: H, limit: u32, hold: bool) -> ImagePoll
    where
        H: FnMut(&[u8], Lane, MessageInfo) -> bool,
    {
        let budget = Budget {
            work: u32::MAX,
            bytes: u64::MAX,
        };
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
        let mut reported = None;
        let mut every_lane_ended = true;
        for lane in &self.lanes {
            poll.stopped_at_seal |= lane.poll.stopped_at_seal;
            if let Some(LaneEnd::Failed(error)) = lane.end {
                poll.failed.get_or_insert(error);
            }
            every_lane_ended &= lane.end.is_some();
            if reported.is_none() && lane.reported() {
                reported = Some(lane);
            }
        }
        // Every lane ended: the stream is over, and each poll says so
        // again with its first lane's end, as a stream's poll does.
        poll.again = reported.is_none() && every_lane_ended;
        let reported = reported.or_else(|| self.lanes.first().filter(|_| every_lane_ended));
        poll.stopped = reported.map(|lane| (lane.lane, lane.summary(delivered)));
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
        // A lane reported and the poll ends there: no other lane is looked
        // at, so what it has to report is not taken in this poll.
        if self.progress.stopped {
            return Probe::Ineligible;
        }
        let probe = self.probe_lane(lane);
        if self.note(lane) {
            Probe::Ineligible
        } else {
            probe
        }
    }

    fn serve(&mut self, lane: usize) -> Service {
        #[cfg(test)]
        if let Some(between) = self.between.as_mut() {
            between();
        }
        // The poll's bound is reached, its handler declined a message, or
        // a lane reported in a poll that ends there: nothing more is
        // served, and the visit is kept for the next poll.
        if !self.progress.open() {
            return Service::Halt;
        }
        let service = self.serve_lane(lane);
        let _ = self.note(lane);
        service
    }
}

impl<T: TermBytes, H> Source<'_, T, H>
where
    H: FnMut(&[u8], Lane, MessageInfo) -> bool,
{
    /// Notes whether `lane` reported more than deliveries, for a poll that
    /// ends at the first lane that does; returns whether the poll is over.
    fn note(&mut self, lane: usize) -> bool {
        let reported = self.lanes.get(lane).is_some_and(LaneState::reported);
        self.progress.note(reported);
        self.progress.stopped
    }

    /// The probe of `lane` ([`LaneSource::probe`]).
    fn probe_lane(&mut self, lane: usize) -> Probe {
        let Some(state) = self.lanes.get_mut(lane) else {
            return Probe::Ineligible;
        };
        for _ in 0..PEEKS_PER_PROBE {
            if state.end.is_some() {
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
