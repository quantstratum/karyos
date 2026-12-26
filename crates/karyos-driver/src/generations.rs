// SPDX-License-Identifier: Apache-2.0

//! Mapping generations and the cutover of a stream in embedded mode
//! (`quantstratum-docs: karyos/design/mapping-generations.md`, g3).
//!
//! [`EmbeddedDriver::reconfigure_stream`] creates the successor mapping on
//! the control path, marks every handle's generation link pending and seals
//! the current mapping. Once its seal is positioned, a duty cycle opens the
//! cutover: the successor starts at the seal's stream position, each handle
//! is offered a successor capability through its link, and the predecessor
//! is retained while anything still references it. Handles that do not move
//! before the cutover deadline (publishers) or whose progress lease expires
//! (subscribers) are fenced.

use std::sync::{Arc, Weak};

use karyos_client::{GenerationLink, LinkStatus, Successor};
use karyos_io::backend::driver::Backend;
use karyos_sys::error::SysError;
use karyos_sys::log_buffer::{
    Conductor, DEFAULT_CORRUPT_RETRIES, LogBuffer, LogBufferConfig, Role, SealState, SenderRead,
};
use karyos_sys::sizing::TermLength;
use karyos_sys::term::Generation;

use crate::embedded::{AggregateHandle, EmbeddedDriver, Stream, StreamHandle, StreamTerms};
use crate::error::DriverError;

/// What a reconfiguration changes (SPEC.md §4): the term length and the slot
/// count. Everything else is copied from the current mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconfiguration {
    /// The successor's term length.
    pub term_length: TermLength,
    /// The successor's spare slots.
    pub spare_slots: u8,
}

/// One mapping of a stream in its position table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerationInfo {
    /// The mapping generation.
    pub generation: Generation,
    /// The stream position where the mapping starts.
    pub base: u64,
    /// The stream position of its seal, once positioned.
    pub seal: Option<u64>,
}

/// A handle on the stream's current mapping, through its generation link.
#[derive(Debug)]
pub(crate) struct Member<T: StreamTerms> {
    pub(crate) link: Weak<GenerationLink<T>>,
    pub(crate) kind: MemberKind,
    /// Whether the embedding program holds it, through the driver's own
    /// API (`EmbeddedDriver::publication` and its kin), not a client:
    /// such a publication has no registration, and is counted in its
    /// lane's `embedded publications` gauge (karyos#885). Kept across
    /// cutovers.
    pub(crate) host: bool,
}

impl<T: StreamTerms> Member<T> {
    /// Whether it is a live publication handle of the embedding program:
    /// held, not fenced, exclusive or concurrent.
    pub(crate) fn is_live_host_publication(&self) -> bool {
        self.host
            && matches!(self.kind, MemberKind::Exclusive | MemberKind::Concurrent)
            && self
                .link
                .upgrade()
                .is_some_and(|link| link.status() != LinkStatus::Fenced)
    }
}

/// What a member holds on the current mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberKind {
    Exclusive,
    Concurrent,
    Subscriber {
        role: Role,
        cell: usize,
    },
    /// An Archive recording's reader, admitted as `occupant`
    /// (mapping-generations.md, "Recordings").
    Recording {
        role: Role,
        cell: usize,
        occupant: u64,
    },
    Feeder,
}

/// A predecessor mapping, kept while anything references it.
#[derive(Debug)]
pub(crate) struct Retained<T: StreamTerms> {
    pub(crate) generation: Generation,
    pub(crate) base: u64,
    /// Its seal position, local to the mapping.
    pub(crate) seal: u64,
    pub(crate) buffer: Arc<LogBuffer<T>>,
    pub(crate) conductor: Conductor<Arc<LogBuffer<T>>>,
}

/// A cutover in progress.
#[derive(Debug)]
pub(crate) enum Cutover<T: StreamTerms> {
    /// The successor exists; the predecessor's seal is not positioned yet.
    Pending(Box<Pending<T>>),
    /// The successor is current; offered capabilities wait to be taken.
    Open {
        opened_at: u64,
        offers: Vec<Offer<T>>,
    },
}

/// A pending cutover: the successor and the handles waiting for it.
#[derive(Debug)]
pub(crate) struct Pending<T: StreamTerms> {
    successor: Arc<LogBuffer<T>>,
    conductor: Conductor<Arc<LogBuffer<T>>>,
    generation: Generation,
    config: LogBufferConfig,
    snapshot: Vec<Member<T>>,
}

/// A successor capability offered to one handle.
#[derive(Debug)]
pub(crate) struct Offer<T: StreamTerms> {
    link: Weak<GenerationLink<T>>,
    /// A subscriber's progress lease; `None` for a publisher.
    lease: Option<ProgressLease>,
    /// A feeder must move to its successor, but is never deadline-fenced.
    fenceable: bool,
}

/// A subscriber's progress, as sampled by the driver: its predecessor cell,
/// the position last read there and when.
#[derive(Debug, Clone, Copy)]
struct ProgressLease {
    cell: usize,
    sampled: Option<u64>,
    sampled_at: u64,
}

impl<T: StreamTerms> Cutover<T> {
    pub(crate) fn is_pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }

    /// The handles a pending cutover holds while their successors are
    /// prepared; none once it is open.
    pub(crate) fn pending_members(&self) -> &[Member<T>] {
        match self {
            Self::Pending(pending) => &pending.snapshot,
            Self::Open { .. } => &[],
        }
    }

    /// The stream is removed: every handle still waiting is fenced, and a
    /// successor that is not current yet is dropped.
    pub(crate) fn abandon(self) {
        match self {
            Self::Pending(pending) => {
                for member in pending.snapshot {
                    if let Some(link) = member.link.upgrade() {
                        let _ = link.fence();
                    }
                }
            }
            Self::Open { offers, .. } => {
                for offer in offers {
                    if let Some(link) = offer.link.upgrade() {
                        let _ = link.fence();
                    }
                }
            }
        }
    }
}

/// Whether `deadline` has elapsed since `since` at `now`; never for an
/// expiry past the clock's range.
fn expired(since: u64, deadline: u64, now: u64) -> bool {
    since
        .checked_add(deadline)
        .is_some_and(|expiry| now >= expiry)
}

impl<T: StreamTerms> Stream<T> {
    /// One duty cycle of the cutover: opens a pending one once the
    /// predecessor's seal is positioned, then fences the handles whose
    /// deadline or lease expired, and ends the cutover when no offer is
    /// left.
    pub(crate) fn advance_cutover(&mut self, now: u64, deadline: u64) -> Result<(), DriverError> {
        if self.cutover.as_ref().is_some_and(Cutover::is_pending) {
            self.open(now)?;
        }
        let Some(Cutover::Open { opened_at, offers }) = &mut self.cutover else {
            return Ok(());
        };
        let opened_at = *opened_at;
        let predecessor = self.retained.last();
        let spare = &mut self.spare;
        offers.retain_mut(|offer| {
            let Some(link) = offer.link.upgrade() else {
                // The handle is gone, and its reserved capability with it.
                return false;
            };
            if link.status() != LinkStatus::Offered {
                // Moved (admitted) or fenced.
                return false;
            }
            if !offer.fenceable {
                return true;
            }
            match &mut offer.lease {
                None => {
                    if !expired(opened_at, deadline, now) {
                        return true;
                    }
                    if let Some(Successor::Publication(inner)) = link.fence() {
                        *spare = Some(inner);
                    }
                    false
                }
                Some(lease) => {
                    // The linearization point of a fence: this read, then
                    // the link's compare-exchange.
                    let position = predecessor
                        .and_then(|retained| retained.conductor.cell_position(lease.cell));
                    if position != lease.sampled {
                        lease.sampled = position;
                        lease.sampled_at = now;
                        return true;
                    }
                    if !expired(lease.sampled_at, deadline, now) {
                        return true;
                    }
                    // Dropping the reserved cell detaches it.
                    drop(link.fence());
                    false
                }
            }
        });
        if offers.is_empty() {
            self.cutover = None;
        }
        Ok(())
    }

    /// Opens a pending cutover once the predecessor's seal is positioned.
    fn open(&mut self, now: u64) -> Result<(), DriverError> {
        let position = match self.conductor.seal_state() {
            SealState::Positioned { position } | SealState::Retired { position } => position,
            SealState::Active | SealState::Sealed => return Ok(()),
        };
        let Some(Cutover::Pending(pending)) = self.cutover.take() else {
            return Ok(());
        };
        let Pending {
            successor,
            mut conductor,
            generation,
            config,
            snapshot,
        } = *pending;
        // Checked by `reconfigure_stream` before the cutover started.
        let base = self
            .base
            .checked_add(position)
            .ok_or(DriverError::PositionsExhausted)?;
        // The fallible part first: the successor capabilities. On error the
        // waiting handles are fenced, and everything prepared is dropped.
        let mut prepared = Vec::with_capacity(snapshot.len());
        let mut failure = None;
        for member in &snapshot {
            let Some(link) = member.link.upgrade() else {
                continue;
            };
            let issued = match member.kind {
                MemberKind::Exclusive => successor.publication_owned().map(|inner| {
                    inner.map(|inner| (Successor::Publication(inner), member.kind, None))
                }),
                MemberKind::Concurrent => conductor.concurrent_publication().map(|inner| {
                    inner.map(|inner| (Successor::Concurrent(inner), member.kind, None))
                }),
                MemberKind::Subscriber { role, cell } => conductor.subscribe(role).map(|inner| {
                    let kind = MemberKind::Subscriber {
                        role,
                        cell: inner.cell(),
                    };
                    let scratch =
                        vec![0u8; inner.buffer().max_message_length() as usize].into_boxed_slice();
                    let lease = ProgressLease {
                        cell,
                        sampled: self.conductor.cell_position(cell),
                        sampled_at: now,
                    };
                    Some((
                        Successor::Subscription { inner, scratch },
                        kind,
                        Some(lease),
                    ))
                }),
                // A recording's successor cell is admitted as its predecessor
                // was, under a subscriber's progress lease.
                MemberKind::Recording {
                    role,
                    cell,
                    occupant,
                } => conductor
                    .subscribe_as(role, role == Role::Required, occupant)
                    .and_then(|inner| {
                        let kind = MemberKind::Recording {
                            role,
                            cell: inner.cell(),
                            occupant,
                        };
                        let reader = SenderRead::for_recording(inner, DEFAULT_CORRUPT_RETRIES)?;
                        let lease = ProgressLease {
                            cell,
                            sampled: self.conductor.cell_position(cell),
                            sampled_at: now,
                        };
                        Ok(Some((
                            Successor::Recording(Box::new(reader)),
                            kind,
                            Some(lease),
                        )))
                    }),
                MemberKind::Feeder => conductor.subscribe(Role::Required).map(|inner| {
                    let scratch =
                        vec![0u8; inner.buffer().max_message_length() as usize].into_boxed_slice();
                    Some((
                        Successor::Subscription { inner, scratch },
                        MemberKind::Feeder,
                        None,
                    ))
                }),
            };
            match issued {
                Ok(Some(entry)) => prepared.push((link, entry, member.host)),
                // The successor has the predecessor's capacity: a refusal
                // is a broken invariant.
                Ok(None) => {
                    failure = Some(DriverError::Sys(SysError::ResourcesUnavailable));
                    break;
                }
                Err(error) => {
                    failure = Some(DriverError::Sys(error));
                    break;
                }
            }
        }
        if let Some(error) = failure {
            drop(prepared);
            Cutover::Pending(Box::new(Pending {
                successor,
                conductor,
                generation,
                config,
                snapshot,
            }))
            .abandon();
            return Err(error);
        }
        // Effect: nothing below fails.
        let mut offers = Vec::with_capacity(prepared.len());
        let mut members = Vec::with_capacity(prepared.len());
        for (link, (capability, kind, lease), host) in prepared {
            match link.offer(base, capability) {
                Ok(()) => {
                    offers.push(Offer {
                        link: Arc::downgrade(&link),
                        lease,
                        fenceable: !matches!(kind, MemberKind::Feeder),
                    });
                    members.push(Member {
                        link: Arc::downgrade(&link),
                        kind,
                        host,
                    });
                }
                Err(Successor::Publication(inner)) => self.spare = Some(inner),
                Err(_) => {}
            }
        }
        let predecessor = Retained {
            generation: self.generation,
            base: self.base,
            seal: position,
            buffer: core::mem::replace(&mut self.buffer, successor),
            conductor: core::mem::replace(&mut self.conductor, conductor),
        };
        self.retained.push(predecessor);
        self.generation = generation;
        self.base = base;
        self.config = config;
        self.members = members;
        self.cutover = Some(Cutover::Open {
            opened_at: now,
            offers,
        });
        Ok(())
    }

    /// Forgets dropped or fenced members and predecessors nothing references
    /// any more (the driver holds two references: the buffer and its
    /// conductor).
    ///
    /// Before that, drops what the handles left in their links
    /// (karyos#1456): a subscriber's poll neither frees nor unmaps, so
    /// the predecessor it moved from waits there, its cell already free,
    /// holding the predecessor mapping; and a subscriber its rejoin
    /// policy closed leaves there everything it held, the mapping and,
    /// for a handle from the driver's own API, the stream lease. Every
    /// link the driver made is looked at while its handle lives, a
    /// member of the current mapping or not: a link the driver fenced,
    /// or one that closed around a cutover, is no member and may still
    /// leave something. A link that left nothing costs one atomic load
    /// and no lock ([`GenerationLink::drop_left`]); the predecessor is
    /// then counted below without that reference, in the same duty
    /// cycle.
    pub(crate) fn forget_unused(&mut self, charged: &[(u64, u64, u32)]) {
        self.handles.retain(|link| match link.upgrade() {
            Some(link) => {
                let _ = link.drop_left();
                true
            }
            None => false,
        });
        self.members.retain(|member| {
            member
                .link
                .upgrade()
                .is_some_and(|link| link.status() != LinkStatus::Fenced)
        });
        // A remote grant of a predecessor's generation keeps it too, until
        // its Detach or its client's exit proof.
        let (id, incarnation) = (self.id, self.incarnation);
        self.retained.retain(|retained| {
            Arc::strong_count(&retained.buffer) > 2
                || charged.contains(&(id, incarnation, retained.generation.get()))
        });
    }
}

/// A cutover checked and its successor created, not yet started.
pub(crate) struct PreparedCutover<T: StreamTerms> {
    stream: StreamHandle,
    successor: Arc<LogBuffer<T>>,
    conductor: Conductor<Arc<LogBuffer<T>>>,
    generation: Generation,
    config: LogBufferConfig,
}

impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// Replaces the stream's mapping with a successor of another term length
    /// or slot count (SPEC.md §4 mapping generations;
    /// `quantstratum-docs: karyos/design/mapping-generations.md`). Control path: creates the
    /// successor, marks every handle's link pending and seals the current
    /// mapping. Returns the successor's generation. A later duty cycle (or
    /// this call, for a concurrent stream, whose seal is positioned at once)
    /// opens the cutover.
    ///
    /// # Errors
    ///
    /// Without any effect: [`DriverError::UnknownStream`],
    /// [`DriverError::StreamRetiring`], [`DriverError::CutoverPending`] while
    /// a cutover is in progress, `ResourcesUnavailable` when
    /// `max_retained_generations` predecessors are retained,
    /// [`DriverError::GenerationsExhausted`],
    /// [`DriverError::PositionsExhausted`], [`DriverError::ImageCutover`]
    /// for a network image's lane, and the configuration and allocation
    /// errors of the successor. [`DriverError::Sys`] from the descriptor
    /// protocol indicates a broken invariant.
    pub fn reconfigure_stream(
        &mut self,
        stream: StreamHandle,
        reconfiguration: Reconfiguration,
    ) -> Result<Generation, DriverError> {
        let target = self.active_stream_mut(stream)?;
        // An image's lane names the real reason first, whatever the lane
        // count (N-4a).
        if matches!(
            target.config.publication,
            karyos_sys::log_buffer::PublicationMode::Image { .. }
        ) {
            return Err(DriverError::ImageCutover { stream: target.id });
        }
        if target.aggregate.lanes > 1 {
            return Err(DriverError::LaneOfAggregate { stream: target.id });
        }
        let prepared = self.prepare_cutover(stream, reconfiguration)?;
        self.commit_cutover(prepared)
    }

    /// Reconfigures every lane of an aggregate (`quantstratum-docs:
    /// karyos/design/aggregate-ownership.md`, coordinator decision ACS
    /// 14640): every lane's successor is prepared first, privately, and a
    /// lane that cannot be prepared refuses the whole reconfiguration with
    /// no effect; then every lane's cutover is admitted, in lane order, in
    /// one control step. Each lane completes its cutover as a stream does.
    /// A reconfiguration changes the term length and the spare slots, never
    /// the MTU, so the quanta stay valid. Returns the lanes' new generation.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::reconfigure_stream`] for any lane, with no
    /// effect on any lane.
    pub fn reconfigure_aggregate(
        &mut self,
        aggregate: &AggregateHandle,
        reconfiguration: Reconfiguration,
    ) -> Result<Generation, DriverError> {
        let lanes: Vec<StreamHandle> = aggregate.streams().collect();
        let mut prepared = Vec::with_capacity(lanes.len());
        for lane in lanes {
            prepared.push(self.prepare_cutover(lane, reconfiguration)?);
        }
        let mut generation = None;
        for lane in prepared {
            generation.get_or_insert(self.commit_cutover(lane)?);
        }
        generation.ok_or(DriverError::InvalidConfig)
    }

    /// Every check of a cutover and its successor's creation: no effect on
    /// the stream.
    fn prepare_cutover(
        &mut self,
        stream: StreamHandle,
        reconfiguration: Reconfiguration,
    ) -> Result<PreparedCutover<T>, DriverError> {
        let max_retained = self.config.max_retained_generations;
        // A network publication's sender readers follow one mapping; its
        // cutover waits for the sender to follow successors (W2).
        let target = self.active_stream_mut(stream)?;
        let (id, registration) = (target.id, target.aggregate.registration);
        if self
            .net
            .as_ref()
            .is_some_and(|net| net.publication_state(registration).is_some())
        {
            return Err(DriverError::NetworkCutover { stream: id });
        }
        let target = self.active_stream_mut(stream)?;
        // An image's lane is written by the receive owner through the
        // mapping it was given, at the remote sender's geometry; a successor
        // would never be fed (N-4a).
        if matches!(
            target.config.publication,
            karyos_sys::log_buffer::PublicationMode::Image { .. }
        ) {
            return Err(DriverError::ImageCutover { stream: target.id });
        }
        // A guarded stream's walker and rings follow one mapping; cutovers
        // of guarded streams wait for G-d2.
        if target.guarded.is_some() {
            return Err(DriverError::InvalidConfig);
        }
        // A timed lane's schedule ring belongs to its buffer; the handle's
        // publisher would not follow a successor (#234 P1).
        if target.buffer.schedule_ring().is_some() {
            return Err(DriverError::TimedCutover { stream: target.id });
        }
        let id = target.id;
        #[cfg(test)]
        if self.fail_at == Some(id) {
            return Err(DriverError::Sys(SysError::ResourcesUnavailable));
        }
        // A remote successor of the last cutover still waiting for its
        // adoption or its fence keeps that cutover in progress.
        if self.clients.iter().any(|client| {
            client
                .ledger
                .as_ref()
                .is_some_and(|ledger| ledger.unsettled_successor(id))
        }) {
            return Err(DriverError::CutoverPending { stream: id });
        }
        let max_bytes = self.config.max_stream_bytes;
        let target = self.active_stream_mut(stream)?;
        if target.cutover.is_some() {
            return Err(DriverError::CutoverPending { stream: target.id });
        }
        if target.retained.len() >= max_retained {
            self.counters
                .add(crate::counters::Event::RetirementPoolExhausted, 1);
            return Err(DriverError::Sys(SysError::ResourcesUnavailable));
        }
        let generation = target
            .generation
            .get()
            .checked_add(1)
            .and_then(|next| Generation::try_new(next).ok())
            .ok_or(DriverError::GenerationsExhausted)?;
        let config = LogBufferConfig {
            term_length: reconfiguration.term_length,
            spare_slots: reconfiguration.spare_slots,
            ..target.config
        };
        // The successor's maximum end. Publishers keep reserving until the
        // seal below, but only up to the limit read here: this conductor is
        // the only writer of the limit, and no duty cycle runs before the
        // seal stores zero. A granted reservation ends at most the
        // concurrent spread (below half a term) past the limit, and a
        // crossing is clamped at its term's end, at most one term further;
        // so the seal position is below `limit + 2 × term_length`. One
        // mapping spans at most 2^31 terms.
        let old_term = u64::from(target.config.term_length.get());
        let new_span = u64::from(config.term_length.get())
            .checked_mul(1 << 31)
            .ok_or(DriverError::PositionsExhausted)?;
        let maximum = target
            .conductor
            .limit()
            .checked_add(2 * old_term)
            .and_then(|end| end.checked_add(target.base))
            .and_then(|base| base.checked_add(new_span))
            .ok_or(DriverError::PositionsExhausted)?;
        if maximum >= 1 << 63 {
            return Err(DriverError::PositionsExhausted);
        }
        // The table's shape and the cap, both checked before anything is
        // created, as `stage_lane` checks them; the table is the live
        // stream's, already checked at its creation.
        let shape = target
            .conflation
            .map(crate::embedded::conflation_shape)
            .transpose()?;
        crate::embedded::check_lane_bytes(max_bytes, &config, target.conflation.as_ref())?;
        let successor = Arc::new(<T as crate::embedded::sealed::Create>::create(
            self, config, generation, shape,
        )?);
        let conductor = successor
            .conductor_owned()
            .ok_or(SysError::ResourcesUnavailable)?;
        Ok(PreparedCutover {
            stream,
            successor,
            conductor,
            generation,
            config,
        })
    }

    /// The effect of a prepared cutover: the seal, the pending handles and
    /// the cutover's start. Fails only on a broken invariant.
    fn commit_cutover(&mut self, prepared: PreparedCutover<T>) -> Result<Generation, DriverError> {
        let deadline = self.config.cutover_deadline;
        let PreparedCutover {
            stream,
            successor,
            conductor,
            generation,
            config,
        } = prepared;
        let id = self.active_stream_mut(stream)?.id;
        let target = self.active_stream_mut(stream)?;
        // Effect. The seal marks the successor, so a remote handle that sees
        // it waits for its successor rather than closing.
        target.conductor.seal_for_cutover()?;
        target.spare = None;
        let snapshot = target
            .members
            .drain(..)
            .filter(|member| member.link.upgrade().is_some_and(|link| link.set_pending()))
            .collect();
        target.cutover = Some(Cutover::Pending(Box::new(Pending {
            successor,
            conductor,
            generation,
            config,
            snapshot,
        })));
        let now = self.clock_now();
        let target = self.active_stream_mut(stream)?;
        let before = target.generation.get();
        target.advance_cutover(now, deadline)?;
        // A concurrent stream's cutover opens at once.
        if self.active_stream_mut(stream)?.generation.get() != before {
            self.open_remote_successors(id, before, now);
        }
        Ok(generation)
    }

    /// The stream's position table: every retained predecessor, oldest
    /// first, then the current mapping.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::UnknownStream`] for a foreign handle or a
    /// freed stream.
    pub fn generations(&self, stream: StreamHandle) -> Result<Vec<GenerationInfo>, DriverError> {
        let target = self.stream_ref(stream)?;
        let mut table: Vec<GenerationInfo> = target
            .retained
            .iter()
            .map(|retained| GenerationInfo {
                generation: retained.generation,
                base: retained.base,
                seal: retained.base.checked_add(retained.seal),
            })
            .collect();
        let seal = match target.conductor.seal_state() {
            SealState::Positioned { position } | SealState::Retired { position } => {
                target.base.checked_add(position)
            }
            SealState::Active | SealState::Sealed => None,
        };
        table.push(GenerationInfo {
            generation: target.generation,
            base: target.base,
            seal,
        });
        Ok(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::StreamConfig;
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::PublicationMode;
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH};
    use karyos_sys::term::TermId;

    fn stream(driver: &mut EmbeddedDriver) -> StreamHandle {
        driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 6,
                    max_subscribers: 2,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: 100,
                    publication: PublicationMode::Concurrent {
                        publishers: 1,
                        allow_non_lse: true,
                    },
                    schedule_capacity: 0,
                },
                allow_unconnected: true,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap()
    }

    fn reconfiguration() -> Reconfiguration {
        Reconfiguration {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 6,
        }
    }

    /// R-CORE-35: while a stream retains its predecessor mapping after a
    /// cutover, a reader still on it, the driver reports recovering; once
    /// the reader moved on and the predecessor is freed, ready again.
    #[test]
    fn readiness_is_recovering_while_a_cutover_retains_its_predecessor() {
        use crate::embedded::Readiness;
        use karyos_client::MessageLimit;

        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        assert!(driver.startup_complete());
        let mut reader = driver.subscribe(handle, Role::Optional).unwrap();
        let mut writer = driver.concurrent_publication(handle).unwrap();
        let _ = writer.offer(b"before").unwrap();
        assert_eq!(driver.readiness(), Readiness::Ready);
        let _ = driver
            .reconfigure_stream(handle, reconfiguration())
            .unwrap();
        assert_eq!(driver.readiness(), Readiness::Recovering);
        // The reader drains the predecessor and moves on; the writer
        // reaches the successor.
        let _ = writer.offer(b"after");
        let _ = writer.offer(b"after");
        for _ in 0..100 {
            let _ = reader.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
            let _ = driver.do_work().unwrap();
            if driver.readiness() == Readiness::Ready {
                break;
            }
        }
        assert_eq!(driver.readiness(), Readiness::Ready);
    }

    /// karyos#1455: a successor is its stream under a new geometry and
    /// nothing else. Its session id and its stream id are its
    /// predecessor's, so a handle that read them once names the stream
    /// its messages come from after any number of cutovers (the C ABI's
    /// poll report does).
    #[test]
    fn a_successor_keeps_its_streams_session_and_stream_ids() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        let before = driver.active_stream_mut(handle).unwrap().config;
        let wider = Reconfiguration {
            term_length: TermLength::try_new(2 * MIN_TERM_LENGTH).unwrap(),
            spare_slots: 5,
        };
        let generation = driver.reconfigure_stream(handle, wider).unwrap();
        let target = driver.active_stream_mut(handle).unwrap();
        assert_eq!(target.generation.get(), generation.get());
        let after = target.config;
        assert_eq!(
            (after.term_length.get(), after.spare_slots),
            (2 * MIN_TERM_LENGTH, 5)
        );
        assert_eq!(
            (after.session_id, after.stream_id),
            (before.session_id, before.stream_id)
        );
        assert_eq!((after.session_id, after.stream_id), (1, 2));
    }

    /// karyos#1456: a subscriber from the driver's own API, which no
    /// client services, crosses three cutovers. Each move is made by the
    /// reader's polls with no duty cycle of the driver between the
    /// cutover and the move, and never waits. What the move left in the
    /// reader's link holds the predecessor mapping, which the stream
    /// retains meanwhile; one duty cycle reads the link's flag, takes
    /// the entry and frees the predecessor, so that the stream never
    /// keeps a sealed mapping until its next cutover.
    #[test]
    fn a_host_subscriber_crosses_cutovers_and_a_duty_cycle_frees_each_predecessor() {
        use karyos_client::MessageLimit;

        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        assert!(driver.startup_complete());
        let mut reader = driver.subscribe(handle, Role::Optional).unwrap();
        let mut writer = driver.concurrent_publication(handle).unwrap();
        let link = Arc::clone(reader.generation_link().unwrap());
        for round in 0..3u8 {
            let _ = writer.offer(&[round]).unwrap();
            let _ = driver
                .reconfigure_stream(handle, reconfiguration())
                .unwrap();
            // The writer meets the seal and moves.
            let _ = writer.offer(&[round, round]);
            let _ = writer.offer(&[round, round]);
            let mut bytes = 0usize;
            for _ in 0..4 {
                let _ = reader
                    .poll(|message, _| bytes += message.len(), MessageLimit::new(8))
                    .unwrap();
            }
            // The predecessor's message and the successor's: it moved.
            assert!(bytes >= 3, "round {round}: {bytes} bytes");
            assert_eq!(link.status(), LinkStatus::Current, "round {round}");
            // What it left holds the predecessor.
            assert_eq!(driver.generations(handle).unwrap().len(), 2);
            let _ = driver.do_work().unwrap();
            assert_eq!(
                driver.generations(handle).unwrap().len(),
                1,
                "round {round}: the duty cycle kept the predecessor"
            );
            assert!(!link.drop_left(), "round {round}: an entry left");
        }
    }

    /// karyos#1456, the close by the rejoin policy against a real driver:
    /// who gives up what the close left, and when. The poll that closes
    /// gives up no mapping and ends no lease: it leaves them in the
    /// handle's link. The driver's next duty cycle takes them there, for
    /// a subscription a client in its process made and for one from its
    /// own API alike, while the application still holds both handles:
    /// both mappings are given up, and the lease of the handle from the
    /// driver's API ends. The registration and the lease of the
    /// subscription a client made stay the handle's until the
    /// application removes it, as before. A stream removed meanwhile is
    /// freed with the closed handle from the driver's API still held:
    /// no handle keeps a stream until its owner drops it.
    #[test]
    fn a_subscription_closed_by_overrun_gives_its_mapping_up_at_the_drivers_next_duty_cycle() {
        use karyos_client::{
            Client, Context, MessageLimit, RejoinPolicy, StreamId, SubscriberRole,
            SubscriptionOptions,
        };

        /// The references to the stream's mapping.
        fn mapped(driver: &mut EmbeddedDriver, handle: StreamHandle) -> usize {
            Arc::strong_count(&driver.stream(handle).unwrap().buffer)
        }

        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        assert!(driver.startup_complete());
        let mut client = Client::with_conductor(
            driver.connect().unwrap(),
            Context::builder().build().unwrap(),
        );
        let options = SubscriptionOptions::new(SubscriberRole::Optional, RejoinPolicy::Close);
        // The driver runs on this thread: the add waits on another.
        let mut served = std::thread::scope(|scope| {
            let adding = scope
                .spawn(|| client.add_subscription_with("karyos:ipc", StreamId::new(2), options));
            while !adding.is_finished() {
                let _ = driver.do_work().unwrap();
            }
            adding.join().unwrap().unwrap()
        });
        let mut own = driver
            .subscribe(handle, Role::Optional)
            .unwrap()
            .with_rejoin(RejoinPolicy::Close);
        let mut writer = driver.concurrent_publication(handle).unwrap();
        let leases = driver.live_leases(handle).unwrap();
        let held = mapped(&mut driver, handle);
        // More than the stream's terms: both readers are lapped.
        for _ in 0..300 {
            let _ = writer.offer(&[9u8; 1000]);
            let _ = driver.do_work().unwrap();
        }
        let closed = served.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(
            closed
                .stopped
                .is_some_and(|stop| stop.summary.closed_by_overrun.is_some()),
            "{closed:?}"
        );
        let closed = own.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(closed.closed_by_overrun.is_some(), "{closed:?}");
        // The polls that closed gave up no mapping and ended no lease,
        // and the client's service takes nothing: the links are the
        // driver's to serve.
        let _ = client.poll();
        assert_eq!(mapped(&mut driver, handle), held);
        assert_eq!(driver.live_leases(handle).unwrap(), leases);
        // One duty cycle: both mappings given up, both handles still
        // held, and the lease of the driver's own handle ended.
        let _ = driver.do_work().unwrap();
        assert_eq!(mapped(&mut driver, handle), held - 2);
        assert_eq!(driver.live_leases(handle).unwrap(), leases - 1);
        // Both still say they are closed, and nothing more is given up.
        let again = served.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(again.stopped.is_some(), "{again:?}");
        let again = own.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(again.closed_by_overrun.is_some(), "{again:?}");
        let _ = driver.do_work().unwrap();
        assert_eq!(mapped(&mut driver, handle), held - 2);
        assert_eq!(driver.live_leases(handle).unwrap(), leases - 1);
        // The client's handle keeps its registration's lease until the
        // application removes it.
        client.remove_subscription(served);
        assert_eq!(driver.live_leases(handle).unwrap(), leases - 2);
        // Removed, the stream is freed while the driver's own closed
        // handle is still held: it holds neither mapping nor lease.
        drop(writer);
        driver.remove_stream(handle).unwrap();
        for _ in 0..8 {
            let _ = driver.do_work().unwrap();
        }
        assert!(
            matches!(
                driver.live_leases(handle),
                Err(DriverError::UnknownStream { .. })
            ),
            "the closed handle kept the stream"
        );
        let last = own.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(last.closed_by_overrun.is_some(), "{last:?}");
        drop(own);
    }

    /// karyos#1456: the duty cycle looks at the link of every handle the
    /// driver made, a member of the current mapping or not. A subscriber
    /// from the driver's own API is closed by its rejoin policy, and a
    /// cutover starts before any duty cycle ran: the cutover drops the
    /// closed link from the stream's members, since it takes no
    /// successor. What the close left in the link, the predecessor
    /// mapping and the stream lease, is taken by the next duty cycles all
    /// the same: the predecessor is freed and the lease ends, the handle
    /// still held.
    #[test]
    fn a_subscriber_closed_just_before_a_cutover_is_still_relieved_by_the_duty_cycle() {
        use karyos_client::{MessageLimit, RejoinPolicy};

        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        assert!(driver.startup_complete());
        let mut reader = driver
            .subscribe(handle, Role::Optional)
            .unwrap()
            .with_rejoin(RejoinPolicy::Close);
        let mut writer = driver.concurrent_publication(handle).unwrap();
        for _ in 0..300 {
            let _ = writer.offer(&[9u8; 1000]);
            let _ = driver.do_work().unwrap();
        }
        let leases = driver.live_leases(handle).unwrap();
        let closed = reader.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(closed.closed_by_overrun.is_some(), "{closed:?}");
        // No duty cycle between the close and the cutover.
        let _ = driver
            .reconfigure_stream(handle, reconfiguration())
            .unwrap();
        assert_eq!(driver.live_leases(handle).unwrap(), leases);
        // The writer meets the seal and moves.
        let _ = writer.offer(&[1]);
        let _ = writer.offer(&[1]);
        for _ in 0..100 {
            let _ = driver.do_work().unwrap();
            if driver.generations(handle).unwrap().len() == 1 {
                break;
            }
        }
        assert_eq!(
            driver.generations(handle).unwrap().len(),
            1,
            "the closed reader kept the predecessor"
        );
        assert_eq!(
            driver.live_leases(handle).unwrap(),
            leases - 1,
            "the closed reader kept its lease"
        );
        let again = reader.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(again.closed_by_overrun.is_some(), "{again:?}");
    }

    #[test]
    fn the_last_generation_is_not_replaced_and_nothing_changes() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        let last = Generation::try_new((1 << 24) - 1).unwrap();
        driver.active_stream_mut(handle).unwrap().generation = last;
        assert!(matches!(
            driver.reconfigure_stream(handle, reconfiguration()),
            Err(DriverError::GenerationsExhausted)
        ));
        assert_eq!(driver.seal_state(handle).unwrap(), SealState::Active);
        let target = driver.active_stream_mut(handle).unwrap();
        assert!(target.cutover.is_none());
        assert_eq!(target.generation, last);
        // One below the limit is still replaced.
        target.generation = Generation::try_new((1 << 24) - 2).unwrap();
        assert_eq!(
            driver
                .reconfigure_stream(handle, reconfiguration())
                .unwrap(),
            last
        );
    }

    /// SPEC.md §13 "First start and identity limits", generation part: a
    /// stream driven by a real cutover to generation `2^24 - 1` runs on it
    /// (several rotations), and a further cutover request returns the typed
    /// `GenerationsExhausted` without any effect, never a wrapped generation
    /// or a panic. Per mapping-generations.md (owner approved deviation from
    /// SPEC.md §4) the stream keeps running and the caller closes it
    /// explicitly with `remove_stream`, which every handle observes.
    #[test]
    fn a_stream_cut_over_to_the_last_generation_refuses_the_next_and_closes_on_removal() {
        use karyos_client::{ConcurrentOfferOutcome, MessageLimit};

        let last = Generation::try_new((1 << 24) - 1).unwrap();
        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        let mut reader = driver.subscribe(handle, Role::Optional).unwrap();
        let mut writer = driver.concurrent_publication(handle).unwrap();
        let mut seen: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut drain = |reader: &mut karyos_client::ClientSubscription| loop {
            let summary = reader
                .poll(
                    |bytes, info| seen.push((info.position, bytes.to_vec())),
                    MessageLimit::new(8),
                )
                .unwrap();
            assert_eq!(summary.overrun, None);
            if summary.delivered == 0 {
                return (seen.clone(), summary.closed);
            }
        };
        assert!(matches!(
            writer.offer(b"g0").unwrap(),
            ConcurrentOfferOutcome::Accepted { position: 0, .. }
        ));
        // Seed the bookkeeping one below the limit (the test hook of the
        // test above), then reach the last generation by a real cutover:
        // the successor buffer is created for it.
        driver.active_stream_mut(handle).unwrap().generation =
            Generation::try_new((1 << 24) - 2).unwrap();
        assert_eq!(
            driver
                .reconfigure_stream(handle, reconfiguration())
                .unwrap(),
            last
        );
        let end = driver.generations(handle).unwrap()[0].seal.unwrap();
        assert_eq!(
            writer.offer(b"moved").unwrap(),
            ConcurrentOfferOutcome::AdminAction
        );
        assert!(matches!(
            writer.offer(b"moved").unwrap(),
            ConcurrentOfferOutcome::Accepted { position, .. } if position == end
        ));
        let (messages, closed) = drain(&mut reader);
        assert_eq!(
            messages,
            vec![(0, b"g0".to_vec()), (end, b"moved".to_vec())]
        );
        assert_eq!(closed, None);
        let _ = driver.do_work().unwrap();
        let target = driver.active_stream_mut(handle).unwrap();
        assert_eq!(target.buffer.generation(), last);
        assert!(target.retained.is_empty(), "the predecessor was not freed");
        // Several rotations on the last generation: its descriptors and
        // loans carry the 24-bit value.
        let data = vec![3u8; 6000];
        let mut published = 0usize;
        let mut cycles = 0u32;
        while published < 3 * MIN_TERM_LENGTH as usize {
            match writer.offer(&data).unwrap() {
                ConcurrentOfferOutcome::Accepted { .. } => published += data.len(),
                ConcurrentOfferOutcome::AdminAction | ConcurrentOfferOutcome::BackPressured => {}
                other => panic!("unexpected {other:?}"),
            }
            let _ = driver.do_work().unwrap();
            let _ = drain(&mut reader);
            cycles += 1;
            assert!(cycles < 10_000, "no progress on the last generation");
        }
        let (messages, _) = drain(&mut reader);
        assert_eq!(messages.len(), 2 + published / data.len());
        // The next cutover would need generation 2^24: refused, typed, and
        // nothing changes.
        assert!(matches!(
            driver.reconfigure_stream(handle, reconfiguration()),
            Err(DriverError::GenerationsExhausted)
        ));
        assert_eq!(driver.seal_state(handle).unwrap(), SealState::Active);
        let table = driver.generations(handle).unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(
            (table[0].generation, table[0].base, table[0].seal),
            (last, end, None)
        );
        let target = driver.active_stream_mut(handle).unwrap();
        assert!(target.cutover.is_none());
        assert_eq!(target.generation, last);
        // The stream keeps running on its last generation.
        let ConcurrentOfferOutcome::Accepted {
            position: after, ..
        } = writer.offer(b"still").unwrap()
        else {
            panic!("the stream stopped after the refusal");
        };
        let (messages, closed) = drain(&mut reader);
        assert_eq!(messages.last().unwrap(), &(after, b"still".to_vec()));
        assert_eq!(closed, None);
        // The explicit close: every handle observes it.
        driver.remove_stream(handle).unwrap();
        assert_eq!(writer.offer(b"x").unwrap(), ConcurrentOfferOutcome::Closed);
        let _ = driver.do_work().unwrap();
        let seal = driver.generations(handle).unwrap()[0].seal.unwrap();
        assert!(seal > after);
        let (_, closed) = drain(&mut reader);
        assert_eq!(closed, Some(seal));
    }

    #[test]
    fn a_successor_that_could_reach_2_pow_63_is_refused() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let handle = stream(&mut driver);
        // One mapping of this term length spans 2^31 × 2^16 = 2^47 bytes;
        // the seal is below the limit plus two terms.
        let span = (1u64 << 31) * u64::from(MIN_TERM_LENGTH);
        let target = driver.active_stream_mut(handle).unwrap();
        let reach = target.conductor.limit() + 2 * u64::from(MIN_TERM_LENGTH);
        target.base = (1 << 63) - span - reach;
        assert!(matches!(
            driver.reconfigure_stream(handle, reconfiguration()),
            Err(DriverError::PositionsExhausted)
        ));
        assert_eq!(driver.seal_state(handle).unwrap(), SealState::Active);
        let target = driver.active_stream_mut(handle).unwrap();
        target.base = (1 << 63) - span - reach - 1;
        assert!(driver.reconfigure_stream(handle, reconfiguration()).is_ok());
    }
}
