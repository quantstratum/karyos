// SPDX-License-Identifier: Apache-2.0

//! Client admission and command service of the embedded driver
//! (quantstratum-docs: karyos/design/client-commands.md).
//!
//! The sender of a command is the ring it was read from, never a payload
//! field. Each command is decoded, then checked by a preflight that changes
//! nothing (ownership, stream, limits, identity counters); a refused command
//! gets an `Error` response and has no effect. An accepted command applies
//! its effect and transmits exactly one response, after the duty cycle has
//! verified that the broadcast buffer can take it. A driver that cannot
//! answer enters its terminal state instead.
//!
//! Client counters (`quantstratum-docs:
//! karyos/design/observability-and-tools.md`, "Client counters"):
//! `AllocateCounter` allocates a cell of the client counters region owned by
//! the sending client, keyed to a live stream and to a live participant of
//! that client (each optional), within `max_counters_per_client`.
//! `ReleaseCounter` frees the owner's exact allocation; any other
//! `ReleaseCounter` is a protocol violation, which frees nothing and
//! retires the client as faulty, without a response. A client's remaining
//! cells are freed only when its slot is removed after its close flag.
//!
//! Loss reports (`quantstratum-docs:
//! karyos/design/observability-and-tools.md`, "Loss reports from clients"):
//! `ReportLoss` is attributed to the client whose ring carried it. A report
//! naming another driver instance, a stream registration, incarnation or
//! subscription registration this driver never issued, or a live
//! registration that is not a subscription of the sending client on the
//! named stream, is a protocol violation: nothing is recorded and the
//! client is retired as faulty. A live subscription of the sender gives a
//! verified record; one that has already ended gives a record flagged
//! unverified, counted in `loss reports unverified`. Once the named
//! stream is freed, an incarnation above 0 can no longer be checked
//! unless the sender's subscription still bounds it, so such a report is
//! unverified too, whether its registration was removed or reclaimed at
//! its last `Detach` in the same cycle. Every record counts
//! once under the policy actually applied (`overruns rejoin at head`,
//! `overruns snapshot` whether the source rebuilt or failed, `overruns
//! close`), and a `replay` fallback also in `replay fallbacks`.
//!
//! Trace journals (`quantstratum-docs:
//! karyos/design/trace-journal-region.md`, J2 and J3; see
//! `trace_journals`): `TraceJournal` reserves a table entry and creates the
//! journal, on the heap for an in-process client (its writer waits in the
//! client's hand-over table) or as a `Journal` region for a remote client
//! (a `Held` grant of stream 0 in its export ledger, fetched like a log
//! buffer, bound by `max_exports_per_client` and the fetch bounds), and
//! answers `JournalReady` with the journal number (a trace number) and a
//! hand-over key taken from the registration counter, so it never names
//! another grant. The journal names the registration it observes, and one
//! counter issues every registration, so the driver derives its kind from
//! what that registration is (`quantstratum-docs:
//! karyos/design/trace-tool.md`, T4): a live subscription of the sender
//! gives a subscriber journal, a live publication of the sender a publisher
//! journal; anything else (another client's registration, an ended one, a
//! registration never issued) is refused with `UnknownRegistration` before
//! anything is created. The table entry then carries the kind, the
//! registration, its stream and the publication's incarnation, and for a
//! subscriber journal the join position the driver recorded when it
//! registered the subscription (the mapping's base plus the cell's
//! position); a publisher journal has none. It also carries the client's
//! clock provenance word as sent, and the time namespace word (T2): an
//! in-process client shares the driver's namespace on Linux; for a remote
//! client the driver compares the namespace of its pidfd-proven process
//! with its own when it serves the command, never on the data path; off
//! Linux the word is unknown. `CloseJournal` records the boundary of the
//! client's own open journal, once.

use std::sync::Arc;

use karyos_client::ClientConductor;
use karyos_client::link::{
    Capability, ClientLink, HandOverEntry, Lease, LeaseEnd, LeaseState, Owner,
};
use karyos_io::backend::driver::Backend;
use karyos_protocol::cnc::{
    CloseReason, Command, CounterLabel, ErrorCode, Event as DriverEvent, LossPolicyCode,
    MAX_EVENT_LENGTH, MAX_RESPONSE_LENGTH, RejoinOutcomeCode, ReportedLoss, RequestId, Response,
    StreamKey,
};
use karyos_sys::command_ring::{RingConsumer, command_ring};
use karyos_sys::counters::{CounterKeys, KIND_CLIENT, KIND_PUBLICATION, KIND_SUBSCRIBER};
use karyos_sys::frame::Lane;
use karyos_sys::host_clock::age_ns;
use karyos_sys::log_buffer::{LossPolicy, PublicationEnd, Revocation, Role, SealState};
use karyos_sys::record_journal::{JournalDrain, JournalLayout};
use karyos_sys::registration;
use karyos_sys::trace_mirror::{JournalKind, TimeNamespace, WireIds};

use crate::client_counters::Refusal;
use crate::counters::Event;
use crate::embedded::{EmbeddedDriver, StreamTerms};
use crate::error::DriverError;
use crate::generations::MemberKind;
use crate::ledger::{BindingRegion, Grant, GrantState, Ledger, Participant};
use crate::trace_journals::Observed;

/// A guard command's transition (karyos#738).
#[derive(Debug, Clone, Copy)]
enum GuardTransition {
    /// `GuardClose`: close whatever the epoch.
    Close,
    /// `GuardCloseAt`: close only if open at this epoch.
    CloseAt(u64),
    /// `GuardReopen`: reopen only if closed at this epoch.
    Reopen(u64),
}

/// A client's registration in the driver.
/// A lost `hold` participant whose bound has not been withdrawn yet.
#[derive(Debug)]
pub(crate) struct Holding {
    stream: u64,
    /// The incarnation whose buffer holds the cell.
    incarnation: u64,
    key: StreamKey,
    cell: usize,
    occupant: u64,
    registration: u64,
    position: u64,
}

impl Holding {
    /// The stream id of the holding cell.
    pub(crate) fn stream(&self) -> u64 {
        self.stream
    }

    /// The incarnation whose buffer holds the cell.
    pub(crate) fn incarnation(&self) -> u64 {
        self.incarnation
    }
}

#[derive(Debug)]
pub(crate) struct ClientSlot<T: StreamTerms> {
    id: u64,
    /// `None` once the client is retired; the slot itself stays until the
    /// client's producer is known to be detached (its close flag).
    consumer: Option<RingConsumer>,
    pub(crate) link: Arc<ClientLink<T>>,
    /// The client heartbeat last seen and the driver time it was first
    /// seen at; `None` until the first sample.
    seen: Option<(u64, u64)>,
    /// The export ledger of a remote client; `None` for an in-process one
    /// (`quantstratum-docs: karyos/design/ipc-data-path.md`).
    pub(crate) ledger: Option<Ledger>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Publication,
    Subscription,
    /// A remote client's read-only view of a conflated stream's table: no
    /// log buffer participant, so no loss report, no trace journal.
    ConflatedView,
}

/// A publication or subscription registration.
#[derive(Debug)]
pub(crate) struct Registration {
    id: u64,
    client: u64,
    stream: u64,
    kind: Kind,
    end: Arc<LeaseEnd>,
    /// For a subscription: its cell, its occupant id and its role.
    pub(crate) subscriber: Option<(usize, u64, Role)>,
    /// For a subscription: its join position, the stream position of its
    /// cell when the driver registered it (the mapping's base plus the
    /// cell's position), which a trace journal of it carries
    /// (`quantstratum-docs: karyos/design/trace-journal-region.md`, J3).
    pub(crate) join: Option<u64>,
    /// The publication incarnation of its stream when it was registered:
    /// identities, trace and loss records of it name this one
    /// (`quantstratum-docs: karyos/design/guards-and-abort.md`, The fresh
    /// incarnation).
    pub(crate) incarnation: u64,
}

impl<T: StreamTerms> ClientSlot<T> {
    /// The client's id.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Whether the driver still serves the client: neither retired as
    /// faulty or timed out, nor closed.
    pub(crate) fn serving(&self) -> bool {
        self.consumer.is_some() && !self.link.is_closed()
    }
}

impl Registration {
    /// Its registration id.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The stream id this registration belongs to.
    pub(crate) fn stream(&self) -> u64 {
        self.stream
    }

    /// The publication incarnation it was registered on.
    pub(crate) fn incarnation(&self) -> u64 {
        self.incarnation
    }

    /// The client it belongs to.
    pub(crate) fn client(&self) -> u64 {
        self.client
    }

    /// Whether it is a publication, exclusive or concurrent.
    pub(crate) fn is_publication(&self) -> bool {
        self.kind == Kind::Publication
    }
}

impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// Admits a client (control path: allocates its command ring and
    /// broadcast receiver) and returns its conductor.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::TooManyClients`] at `max_clients`,
    /// [`DriverError::ClientIdsExhausted`], [`DriverError::Terminal`]
    /// after the driver entered its terminal state, and
    /// [`DriverError::NotAdmitting`] after
    /// [`EmbeddedDriver::stop_admitting`].
    pub fn connect(&mut self) -> Result<ClientConductor<T>, DriverError> {
        if self.terminal {
            return Err(DriverError::Terminal);
        }
        if !self.admitting {
            return Err(DriverError::NotAdmitting);
        }
        if self.clients.len() >= self.config.max_clients {
            return Err(DriverError::TooManyClients);
        }
        let (producer, consumer) =
            command_ring(self.config.ring_capacity).map_err(|_| DriverError::InvalidConfig)?;
        let link = Arc::new(ClientLink::new());
        let receiver = self.broadcast.receiver();
        let id = self.admit(consumer, Arc::clone(&link), None)?;
        Ok(ClientConductor::new(
            Owner::new(self.id, id),
            producer,
            receiver,
            link,
            self.config.max_pending_per_client,
        )
        .with_counters(self.client_counters.cells()))
    }

    /// Registers an admitted client with its ring's consumer and link, and
    /// the export ledger of a remote client; returns its id. The caller
    /// checked the terminal state and `max_clients`.
    pub(crate) fn admit(
        &mut self,
        consumer: RingConsumer,
        link: Arc<ClientLink<T>>,
        ledger: Option<Ledger>,
    ) -> Result<u64, DriverError> {
        let id = self.next_client;
        let next = id.checked_add(1).ok_or(DriverError::ClientIdsExhausted)?;
        self.next_client = next;
        self.counters.add(Event::ClientsAdmitted, 1);
        self.clients.push(ClientSlot {
            id,
            consumer: Some(consumer),
            link,
            seen: None,
            ledger,
        });
        self.update_stream_gauges();
        Ok(id)
    }

    /// Stops serving a remote client that left with a fetch outstanding
    /// (karyos#851): as a faulty one, its sent grants charged until its
    /// exit proof, but counted in `FetchesAbandonedAtLeave`, not as a
    /// fault.
    #[cfg(target_os = "linux")]
    pub(crate) fn retire_leaving_client(&mut self, client: u64) {
        if let Some(index) = self.clients.iter().position(|slot| slot.id == client) {
            self.stop_serving(index, Event::FetchesAbandonedAtLeave);
        }
    }

    /// Stops serving client `client` (see `retire_faulty`), keeping its
    /// slot until its link is closed.
    #[cfg(target_os = "linux")]
    pub(crate) fn retire_faulty_client(&mut self, client: u64) {
        if let Some(index) = self.clients.iter().position(|slot| slot.id == client) {
            self.retire_faulty(index);
        }
    }

    /// Stops serving remote client `client`, whose socket closed before
    /// its exit proof (karyos#827): as a faulty one, but counted apart,
    /// since a dying process closes its socket first. Its slot stays until
    /// the exit proof.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "remote clients are admitted only on Linux")
    )]
    pub(crate) fn retire_closed_client(&mut self, client: u64) {
        if let Some(index) = self.clients.iter().position(|slot| slot.id == client) {
            self.stop_serving(index, Event::ClientsClosedBeforeExit);
        }
    }

    /// Records the grant of `command` to `client` on the stream `stream`
    /// (an internal id) as `registration`, if that stream is audited.
    fn audit_grant(&mut self, client: u64, stream: u64, command: &Command, registration: u64) {
        if !self.grant_audits.watches(stream) {
            return;
        }
        let role = match command {
            Command::AddPublication { .. } => crate::grant_audit::GrantRole::Publication,
            Command::AddConcurrentPublication { .. } => {
                crate::grant_audit::GrantRole::ConcurrentPublication
            }
            _ => crate::grant_audit::GrantRole::Subscription,
        };
        let Some(found) = self.streams.iter().find(|found| found.id == stream) else {
            return;
        };
        let (stream_id, session_id) = (found.stream_id, found.session_id);
        let audit = crate::grant_audit::GrantAudit {
            client,
            pid: self.client_pid(client),
            uid: self.client_uid(),
            stream_id,
            session_id,
            role,
            registration,
        };
        self.grant_audits.record(audit);
    }

    /// The process of `client`: proven by its pidfd for a remote client,
    /// this process for one of the in-process command ring.
    #[cfg(target_os = "linux")]
    fn client_pid(&self, client: u64) -> Option<u32> {
        if self.ledger(client).is_none() {
            return Some(std::process::id());
        }
        self.admission
            .as_ref()
            .and_then(|admission| admission.pid(client))
    }

    /// Off Linux every client is in process.
    #[cfg(not(target_os = "linux"))]
    fn client_pid(&self, client: u64) -> Option<u32> {
        let _ = client;
        Some(std::process::id())
    }

    /// The uid admission proved every client's: the driver's own.
    #[cfg(target_os = "linux")]
    fn client_uid(&self) -> Option<u32> {
        Some(karyos_sys::ipc::own_uid())
    }

    /// Off Linux the driver does not tell.
    #[cfg(not(target_os = "linux"))]
    fn client_uid(&self) -> Option<u32> {
        None
    }

    /// The client that holds the publication of lane stream `stream`, and
    /// whether it is remote; `None` for one the driver issued itself.
    pub(crate) fn publication_holder(&self, stream: u64) -> Option<(u64, bool)> {
        self.registrations
            .iter()
            .find(|registration| {
                registration.stream == stream && registration.kind == Kind::Publication
            })
            .map(|registration| {
                let client = registration.client;
                (client, self.ledger(client).is_some())
            })
    }

    /// Liveness (quantstratum-docs:
    /// `karyos/design/required-participant-loss.md`): while clients are
    /// admitted, advances the driver heartbeat once per heartbeat interval
    /// and samples each served client's heartbeat. A client whose
    /// heartbeat has not changed for the liveness timeout of driver time is
    /// timed out: it is no longer served and its ring is closed, as for a
    /// faulty client. Timing out is not a detach proof: its slot stays until
    /// its close flag, `Leave` or exit proof. The clock is read only while a
    /// client is admitted. Returns the clients timed out.
    pub(crate) fn serve_liveness(&mut self) -> u32 {
        if self.clients.is_empty() {
            return 0;
        }
        let now = self.clock.now();
        let due = self
            .last_beat
            .is_none_or(|last| age_ns(now, last) >= self.config.heartbeat_interval);
        if due {
            // A closed broadcast buffer stays closed; nothing to advance.
            let _ = self.broadcast.beat();
            self.last_beat = Some(now);
        }
        let timeout = self.config.client_liveness_timeout;
        let mut late = Vec::new();
        for (index, slot) in self.clients.iter_mut().enumerate() {
            // A client that closed since retirement ran is retired on the
            // next cycle, not timed out.
            if slot.link.is_closed() {
                continue;
            }
            let Some(consumer) = slot.consumer.as_ref() else {
                continue;
            };
            let beat = consumer.heartbeat();
            match slot.seen {
                Some((seen, since)) if seen == beat => {
                    if age_ns(now, since) >= timeout {
                        late.push(index);
                    }
                }
                _ => slot.seen = Some((beat, now)),
            }
        }
        let timed_out = u32::try_from(late.len()).unwrap_or(u32::MAX);
        for index in late {
            if let Some(client) = self.clients.get(index).map(|slot| slot.id) {
                self.revoke_client(client);
            }
            self.stop_serving(index, Event::ClientsTimedOut);
        }
        timed_out
    }

    /// Hands every subscriber of a lost client to its stream's loss policy
    /// (quantstratum-docs: `karyos/design/required-participant-loss.md`):
    /// each cell is revoked as its occupant, so a cell that changed hands
    /// is left alone.
    fn revoke_client(&mut self, client: u64) {
        let lost: Vec<(u64, u64, u64, usize, u64, Role)> = self
            .registrations
            .iter()
            .filter(|registration| registration.client == client)
            .filter_map(|registration| {
                registration.subscriber.map(|(cell, occupant, role)| {
                    (
                        registration.id,
                        registration.stream,
                        registration.incarnation,
                        cell,
                        occupant,
                        role,
                    )
                })
            })
            .collect();
        for (registration, stream, incarnation, cell, occupant, role) in lost {
            let Some(target) = self.streams.iter_mut().find(|s| s.id == stream) else {
                continue;
            };
            // The cell is in the buffer of the registration's incarnation.
            let current = incarnation == target.incarnation;
            let policy = target.policy;
            let publication = target.aggregate.registration;
            let lane = target.config.lane.get();
            let closed_lane = target.config.lane;
            let closed_image = target.image_registration();
            let key = StreamKey {
                stream_id: target.stream_id,
                session_id: target.session_id,
            };
            // The loss names an absolute stream position: the
            // incarnation's base plus the cell's buffer position. Both stay
            // below 2^63 (the stream position range), so the checked sum
            // always exists.
            let Some(base) = target.base_of(incarnation) else {
                continue;
            };
            let Some(conductor) = target.conductor_of(incarnation) else {
                continue;
            };
            let Some(position) = base.checked_add(conductor.cell_position(cell).unwrap_or(0))
            else {
                continue;
            };
            // Sealing is idempotent: only the revocation that moves the
            // stream out of `Active` reports its closing. A replaced
            // incarnation is already sealed.
            let was_active = current && conductor.seal_state() == SealState::Active;
            let revocation = conductor.revoke_participant(cell, occupant, policy);
            let revocation = match revocation {
                Ok(Revocation::Stale) | Err(_) => continue,
                Ok(revocation) => revocation,
            };
            self.counters.add(Event::ParticipantsRevoked, 1);
            if role != Role::Required {
                continue;
            }
            self.counters.add(Event::RequiredParticipantsLost, 1);
            let [high, low] = self.driver_id;
            let loss = karyos_sys::diag::LossRecord {
                kind: crate::diagnostics::LossKind::RequiredParticipantLost as u16,
                configured_policy: crate::diagnostics::policy_code(policy),
                applied_policy: crate::diagnostics::policy_code(policy),
                instance: u128::from(high) << 64 | u128::from(low),
                stream_registration: publication,
                lane,
                incarnation,
                stream_id: u64::from(key.stream_id.cast_unsigned()),
                from: position,
                to: position,
                participant: registration,
                client,
                ..karyos_sys::diag::LossRecord::default()
            };
            self.diagnostics.loss(&mut self.counters, loss);
            if matches!(revocation, Revocation::Sealed) && was_active {
                // The `abort` policy sealed the incarnation at `position`.
                let aborted = karyos_sys::diag::LossRecord {
                    kind: crate::diagnostics::LossKind::AbortedIncarnation as u16,
                    ..loss
                };
                self.diagnostics.loss(&mut self.counters, aborted);
            }
            self.emit(&DriverEvent::ParticipantLost {
                stream: key,
                registration,
                client,
                policy: match policy {
                    LossPolicy::Hold => LossPolicyCode::Hold,
                    LossPolicy::Continue => LossPolicyCode::Continue,
                    LossPolicy::Abort => LossPolicyCode::Abort,
                },
                position,
            });
            match revocation {
                Revocation::Holding => self.holding.push(Holding {
                    stream,
                    incarnation,
                    key,
                    cell,
                    occupant,
                    registration,
                    position,
                }),
                Revocation::Withdrawn if policy == LossPolicy::Hold => {
                    self.emit(&DriverEvent::RequiredBoundWithdrawn {
                        stream: key,
                        registration,
                        position,
                    });
                }
                Revocation::Sealed if was_active => self.emit(&DriverEvent::PublicationClosed {
                    stream: key,
                    lane: closed_lane,
                    reason: CloseReason::RequiredParticipantLost,
                    image: closed_image,
                }),
                _ => {}
            }
        }
    }

    /// Reports every lost `hold` participant whose bound a duty cycle's
    /// rescan withdrew (or whose cell was freed by its detach).
    pub(crate) fn report_withdrawn_bounds(&mut self) {
        let mut index = 0;
        while let Some(entry) = self.holding.get(index) {
            let (stream, cell, occupant, incarnation) =
                (entry.stream, entry.cell, entry.occupant, entry.incarnation);
            let still = self
                .streams
                .iter_mut()
                .find(|s| s.id == stream)
                .and_then(|s| s.conductor_of(incarnation))
                .is_some_and(|conductor| conductor.holding(cell, occupant));
            if still {
                index += 1;
                continue;
            }
            let entry = self.holding.swap_remove(index);
            self.emit(&DriverEvent::RequiredBoundWithdrawn {
                stream: entry.key,
                registration: entry.registration,
                position: entry.position,
            });
        }
    }

    /// Transmits a driver event when the broadcast buffer has room for it;
    /// otherwise counts it as not sent. Events are best effort: the
    /// counters record every loss either way.
    pub(crate) fn emit(&mut self, event: &DriverEvent) {
        let _ = self.try_emit(event);
    }

    /// As [`EmbeddedDriver::emit`]; returns whether the event was sent.
    pub(crate) fn try_emit(&mut self, event: &DriverEvent) -> bool {
        let mut out = [0u8; MAX_EVENT_LENGTH];
        let sent = event
            .encode(&mut out)
            .ok()
            .and_then(|length| out.get(..length))
            .filter(|payload| self.broadcast.has_room(payload.len()))
            .map(|payload| self.broadcast.transmit(event.type_id(), payload));
        let sent = matches!(sent, Some(Ok(_)));
        if !sent {
            self.counters.add(Event::EventsNotSent, 1);
        }
        sent
    }

    /// Clients currently admitted, including retired ones whose producer has
    /// not yet detached.
    #[must_use]
    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    /// Frees the driver's copy of every trace point its client no longer
    /// holds (karyos#869).
    pub(crate) fn sweep_point_names(&mut self) {
        let mut index = 0;
        while let Some((client, registration, _)) = self.point_names.get(index) {
            if self.client_counters.holds_point(*client, *registration) {
                index += 1;
            } else {
                let (_, _, cell) = self.point_names.swap_remove(index);
                self.counters.free(cell);
            }
        }
    }

    /// Releases every client whose close flag is set: its ring, its
    /// admission slot, its untaken hand-over entries, its registrations and
    /// its client counter cells (those of an in-process client once its
    /// last counter handle is gone). Handles it still holds keep their
    /// leases.
    pub(crate) fn retire_closed_clients(&mut self) {
        self.client_counters.free_orphans();
        let mut index = 0;
        while let Some(slot) = self.clients.get(index) {
            if slot.link.is_closed() {
                let mut slot = self.clients.swap_remove(index);
                self.counters.add(Event::ClientsRetired, 1);
                slot.link.drop_all(false);
                self.registrations
                    .retain(|registration| registration.client != slot.id);
                // The close flag is the exit proof (or Leave) of a remote
                // client, and the conductor's drop of an in-process one.
                self.client_counters
                    .client_removed(slot.id, slot.link.counter_releases());
                // The close flag of a remote client is its exit proof (or
                // its Leave): every grant it holds ends, sent or not.
                if let Some(ledger) = slot.ledger.take() {
                    for grant in ledger.into_grants() {
                        // Counted when its descriptor left: a grant the
                        // client could have detached, and did not.
                        if grant.sent {
                            self.counters.add(Event::GrantsReleasedAtExit, 1);
                        }
                        self.end_grant(&grant);
                    }
                }
            } else {
                index += 1;
            }
        }
        // The points of the clients just removed.
        self.sweep_point_names();
    }

    /// Stops serving a faulty client: discards its ring and untaken
    /// hand-over entries and its registrations, but keeps its admission slot
    /// until its producer is known to be detached.
    fn retire_faulty(&mut self, index: usize) {
        self.stop_serving(index, Event::ClientsFaulty);
    }

    /// Stops serving client `index`, counting `reason` once: closes and
    /// discards its ring, drops its untaken hand-over entries and forgets
    /// its registrations. The slot stays until the client's close flag.
    fn stop_serving(&mut self, index: usize, reason: Event) {
        if let Some(slot) = self.clients.get_mut(index) {
            if slot.consumer.is_some() {
                self.counters.add(reason, 1);
            }
            // Publish the closure to the producer before discarding the
            // consumer.
            if let Some(mut consumer) = slot.consumer.take() {
                consumer.close();
            }
            slot.link.drop_all(false);
            let client = slot.id;
            // A grant never sent reached no one: it ends at once. Sent ones
            // stay charged until the exit proof.
            let unsent = slot
                .ledger
                .as_mut()
                .map(Ledger::take_unsent)
                .unwrap_or_default();
            self.registrations
                .retain(|registration| registration.client != client);
            for grant in unsent {
                self.end_grant(&grant);
            }
        }
    }

    /// Forgets registrations that ended without a `Remove`, so dropping
    /// handles cannot accumulate registration records:
    ///
    /// - an in-process one whose capability was dropped without `remove`;
    ///   one whose handle was dropped by `remove` stays until its queued
    ///   `Remove` is served (or its client is retired);
    /// - a remote one with no stream grant left in its client's ledger:
    ///   its last grant was detached, or ended unsent. A journal grant
    ///   never keeps one, since its registration word is a journal number.
    ///   It can never get another, since a successor grant is reserved
    ///   only from a grant still in the ledger
    ///   (`open_remote_successors`), and registration ids are never reused.
    ///   A later `RemoveSubscription` or `RemovePublication` of it answers
    ///   `UnknownRegistration`, which the client facade ignores.
    pub(crate) fn sweep_ended_registrations(&mut self) {
        let before = self.registrations.len();
        let clients = &self.clients;
        self.registrations.retain(|registration| {
            if registration.end.state() == LeaseState::Dropped {
                return false;
            }
            clients
                .iter()
                .find(|slot| slot.id == registration.client)
                .and_then(|slot| slot.ledger.as_ref())
                .is_none_or(|ledger| {
                    ledger.grants().iter().any(|grant| {
                        // A journal grant's registration word is its
                        // journal number, another id space.
                        !matches!(grant.participant, Participant::Journal { .. })
                            && grant.registration == registration.id
                    })
                })
        });
        let swept = before - self.registrations.len();
        if swept > 0 {
            self.counters.add(
                Event::RegistrationsSwept,
                u64::try_from(swept).unwrap_or(u64::MAX),
            );
        }
    }

    pub(crate) fn enter_terminal(&mut self) {
        self.terminal = true;
        self.counters.set(Event::Terminal, 1);
        self.broadcast.close();
    }

    /// Serves up to `command_budget` commands, at most one per ring per
    /// visit, from the persistent scan cursor. Returns commands served.
    pub(crate) fn serve_commands(&mut self) -> u32 {
        let mut served = 0u32;
        let rings = self.clients.len();
        let budget = self.config.command_budget;
        let mut visits = 0;
        while !self.terminal && visits < rings && (served as usize) < budget {
            if !self.broadcast.has_room(MAX_RESPONSE_LENGTH) {
                self.enter_terminal();
                break;
            }
            let index = self.scan_cursor % rings;
            self.scan_cursor = (index + 1) % rings;
            visits += 1;
            let Some(slot) = self.clients.get_mut(index) else {
                continue;
            };
            let Some(consumer) = slot.consumer.as_mut() else {
                continue;
            };
            let client = slot.id;
            let link = Arc::clone(&slot.link);
            let bytes = &mut self.command_bytes;
            let copied = match consumer.read() {
                Ok(None) => continue,
                Ok(Some(message)) => {
                    let length = message.payload.len();
                    bytes.get_mut(..length).map(|target| {
                        target.copy_from_slice(message.payload);
                        (message.type_id, length)
                    })
                }
                Err(_) => None,
            };
            let decoded = copied.and_then(|(type_id, length)| {
                Command::decode(type_id, bytes.get(..length).unwrap_or(&[])).ok()
            });
            served += 1;
            let Some(command) = decoded else {
                // Malformed: no response, the client is faulty.
                self.diagnostics.error(
                    &mut self.counters,
                    crate::diagnostics::ErrorCode::ClientProtocolViolation,
                    [client, copied.map_or(0, |(type_id, _)| u64::from(type_id))],
                    "malformed command; the client is retired",
                );
                self.retire_faulty(index);
                continue;
            };
            self.counters.add(Event::CommandsServed, 1);
            let type_id = command.type_id();
            let response = match self.serve(client, &link, command) {
                Ok(response) => response,
                Err(violation) => {
                    // A protocol violation: no response, the client is
                    // faulty.
                    self.diagnostics.error(
                        &mut self.counters,
                        crate::diagnostics::ErrorCode::ClientProtocolViolation,
                        [client, u64::from(type_id)],
                        violation,
                    );
                    self.retire_faulty(index);
                    continue;
                }
            };
            if matches!(response, Response::Error { .. }) {
                self.counters.add(Event::CommandsRefused, 1);
            }
            // A driver sends only the refusal codes it defines; a peer reads
            // any other as `ErrorCode::Unknown` (karyos#819). Only the
            // decoder builds `Unknown`, so this check, run in debug builds
            // only, catches a response relayed from a decoded one.
            debug_assert!(
                !matches!(response, Response::Error { code, .. } if !code.is_defined()),
                "an undefined refusal code"
            );
            let mut out = [0u8; MAX_RESPONSE_LENGTH];
            let sent = response
                .encode(&mut out)
                .ok()
                .and_then(|length| out.get(..length))
                .map(|payload| self.broadcast.transmit(response.type_id(), payload));
            if matches!(sent, Some(Ok(_))) {
                self.counters.add(Event::ResponsesSent, 1);
            } else {
                // A broken invariant after the room check.
                self.enter_terminal();
            }
        }
        served
    }

    /// The lane stream of `stream`'s aggregate on `lane`, or, for `None`,
    /// the lane that carries the aggregate's registration (lane 0, or the
    /// only lane of a stream added with `add_stream`).
    ///
    /// A live key may name a local stream (a network publication's lane
    /// included) and images of the same alias at once, such as a driver's
    /// own network publication and its loopback image (karyos#490;
    /// `quantstratum-docs: karyos/design/per-source-images.md`, D2-2): a
    /// key names the local stream whenever there is one, for every client,
    /// so a local lookup never switches to an image; a network
    /// subscription attaches its images by registration
    /// (`AddImageSubscription`, D2-3). A key with no local stream resolves
    /// to its oldest image, the lowest registration.
    pub(crate) fn find_stream(&self, stream: StreamKey, lane: Option<Lane>) -> Option<usize> {
        self.find_keyed(stream, lane, false)
            .or_else(|| self.find_keyed(stream, lane, true))
    }

    /// The oldest live lane of `stream` on `lane` that is an image, or that
    /// is not one.
    fn find_keyed(&self, stream: StreamKey, lane: Option<Lane>, image: bool) -> Option<usize> {
        // Commands bind by wire key at execution; retiring streams accept
        // nothing new.
        self.streams
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.retiring
                    && s.source.is_some() == image
                    && s.stream_id == stream.stream_id
                    && s.session_id == stream.session_id
                    && lane.map_or(s.id == s.aggregate.registration, |lane| {
                        s.config.lane == lane
                    })
            })
            .min_by_key(|(_, s)| s.aggregate.registration)
            .map(|(index, _)| index)
    }

    /// The lane stream `lane` of the live network image whose aggregate
    /// registration is `image` (`quantstratum-docs:
    /// karyos/design/per-source-images.md`, D2-3). Only an image: a local
    /// stream or a network publication of that registration is not one.
    fn find_image(&self, image: u64, lane: Lane) -> Option<usize> {
        self.streams.iter().position(|s| {
            !s.retiring
                && s.source.is_some()
                && s.aggregate.registration == image
                && s.config.lane == lane
        })
    }

    /// Handed-over publications held for every client; `None` if the sum
    /// does not fit `usize` (checked, SPEC.md §14), which admission treats
    /// as over the hand-over limit.
    pub(crate) fn held_total(&self) -> Option<usize> {
        self.clients
            .iter()
            .try_fold(0usize, |sum, slot| sum.checked_add(slot.link.held()))
    }

    /// Serves one decoded command: its single response, or, for a
    /// protocol violation, which has no effect, the error log's message.
    fn serve(
        &mut self,
        client: u64,
        link: &Arc<ClientLink<T>>,
        command: Command,
    ) -> Result<Response, &'static str> {
        match command {
            Command::ReleaseCounter {
                sequence,
                cell,
                registration,
            } => {
                // Only the owner's release of its exact allocation: anything
                // else frees nothing and is a protocol violation.
                if self.client_counters.release(client, cell, registration) {
                    self.sweep_point_names();
                    Ok(Response::OperationSucceeded {
                        request: RequestId { client, sequence },
                    })
                } else {
                    Err("release of a counter the client does not own; the client is retired")
                }
            }
            Command::ReportLoss { sequence, loss } => {
                self.report_loss(client, &loss)?;
                Ok(Response::OperationSucceeded {
                    request: RequestId { client, sequence },
                })
            }
            _ => self.execute(client, link, command),
        }
    }

    /// Serves `ReportLoss` from `client` (see the module documentation):
    /// appends the loss record and counts the overrun, or returns the
    /// violation's message and records nothing.
    fn report_loss(&mut self, client: u64, loss: &ReportedLoss) -> Result<(), &'static str> {
        if loss.driver != self.driver_id {
            return Err("loss report of another driver instance; the client is retired");
        }
        let issued = |id: u64, next: u64| id != 0 && id < next;
        // An incarnation the driver cannot verify: 0, or above the lane's
        // current one. Once the lane's stream is freed, the bound is the
        // incarnation of the client's own subscription on it, if it still
        // has one (a `ReportLoss` queued ahead of its `Remove`); with none
        // (removed, or reclaimed at its last `Detach`) there is no bound
        // left to check, and the report is recorded unverified.
        let lane_incarnation = self
            .streams
            .iter()
            .find(|s| {
                s.aggregate.registration == loss.stream_registration
                    && s.config.lane.get() == loss.lane
            })
            .map_or_else(
                || {
                    self.registrations
                        .iter()
                        .find(|r| {
                            r.id == loss.subscription
                                && r.client == client
                                && r.kind == Kind::Subscription
                                && !self.streams.iter().any(|s| s.id == r.stream)
                        })
                        .map_or(u64::MAX, |r| r.incarnation)
                },
                |s| s.incarnation,
            );
        let never = loss.incarnation == 0 || loss.incarnation > lane_incarnation;
        if !issued(loss.stream_registration, self.next_stream)
            || never
            || !issued(loss.subscription, self.next_registration)
        {
            return Err("loss report of an identity never issued; the client is retired");
        }
        let verified = match self
            .registrations
            .iter()
            .find(|r| r.id == loss.subscription)
        {
            // The report names the aggregate's registration and the lane;
            // the subscription's lane stream must be that pair.
            // A subscription reports the incarnation it was registered on,
            // the current one or a replaced one it still reads.
            Some(live)
                if live.client == client
                    && live.kind == Kind::Subscription
                    && live.incarnation == loss.incarnation
                    && self.streams.iter().any(|s| {
                        s.id == live.stream
                            && s.aggregate.registration == loss.stream_registration
                            && s.config.lane.get() == loss.lane
                    }) =>
            {
                true
            }
            // The client's own subscription whose stream was freed: ended,
            // as a registration that is gone (a `ReportLoss` queued ahead of
            // its `Remove` is served after the stream frees).
            Some(live)
                if live.client == client
                    && live.kind == Kind::Subscription
                    && !self.streams.iter().any(|s| s.id == live.stream) =>
            {
                false
            }
            Some(_) => {
                return Err(
                    "loss report of a registration that is not the client's subscription on that stream; the client is retired",
                );
            }
            // Ended: its owner can no longer be checked.
            None => false,
        };
        let stream_id = self
            .streams
            .iter()
            .find(|s| s.aggregate.registration == loss.stream_registration)
            .map_or(0, |s| u64::from(s.stream_id.cast_unsigned()));
        let [high, low] = loss.driver;
        self.diagnostics.loss(
            &mut self.counters,
            karyos_sys::diag::LossRecord {
                kind: crate::diagnostics::LossKind::Overrun as u16,
                reason: loss.fallback.map_or(0, |reason| u16::from(reason as u8)),
                lane: loss.lane,
                configured_policy: loss.configured as u8,
                applied_policy: loss.applied as u8,
                flags: if verified {
                    0
                } else {
                    crate::diagnostics::LOSS_UNVERIFIED
                },
                instance: u128::from(high) << 64 | u128::from(low),
                stream_registration: loss.stream_registration,
                incarnation: loss.incarnation,
                stream_id,
                from: loss.from,
                to: loss.to,
                participant: loss.subscription,
                client,
                ..karyos_sys::diag::LossRecord::default()
            },
        );
        if !verified {
            self.counters.add(Event::LossReportsUnverified, 1);
        }
        let applied = match loss.applied {
            RejoinOutcomeCode::ResumedAtHead => Some(Event::OverrunsRejoinAtHead),
            RejoinOutcomeCode::SnapshotRebuilt | RejoinOutcomeCode::SnapshotFailed => {
                Some(Event::OverrunsSnapshot)
            }
            RejoinOutcomeCode::Closed => Some(Event::OverrunsClose),
            RejoinOutcomeCode::Replayed => Some(Event::OverrunsReplayed),
            // An outcome a later protocol version decodes: the loss is
            // recorded above, under no outcome counter of this driver.
            _ => None,
        };
        if let Some(applied) = applied {
            self.counters.add(applied, 1);
        }
        // Only a replay that fell back: one that recovered reports no
        // fallback reason, and is counted as replayed above.
        if loss.fallback.is_some() {
            self.counters.add(Event::ReplayFallbacks, 1);
        }
        Ok(())
    }

    /// Preflight, then effect. Returns the single response.
    ///
    /// # Errors
    ///
    /// A command this driver does not serve: a variant a later protocol
    /// version decodes (`Command` is `#[non_exhaustive]`, owner item 41),
    /// unreachable while the driver and its protocol crate are one version.
    /// The caller treats it as a protocol violation, as it does a command
    /// that does not decode.
    pub(crate) fn execute(
        &mut self,
        client: u64,
        link: &Arc<ClientLink<T>>,
        command: Command,
    ) -> Result<Response, &'static str> {
        let request = RequestId {
            client,
            sequence: command.sequence(),
        };
        let refuse = |code: ErrorCode, detail: u64| Response::Error {
            request,
            code,
            detail,
        };
        // ADR-0100: a parent-aware attach is served as the attach of its
        // parent's role, adopting the parent's awaiting cell; a legacy
        // attach first withdraws its client's awaiting cells of its role
        // on that lane, so none waits for an adopter that will not come.
        self.attach_of = None;
        self.pending_join_loss = None;
        let start_clock = (self.clock.now(), self.awaiting_deadline());
        let command = match command {
            Command::AddImageSubscriptionOf {
                sequence,
                image,
                parent,
                lane,
            } => match self.image_parent(client, image, parent, lane) {
                Some(role) => {
                    self.attach_of = Some(parent);
                    Command::AddImageSubscription {
                        sequence,
                        image,
                        lane,
                        role,
                    }
                }
                None => return Ok(refuse(ErrorCode::UnknownRegistration, parent)),
            },
            Command::AddImageSubscription {
                image, lane, role, ..
            } => {
                if let Some(index) = self.find_image(image, lane) {
                    self.withdraw_client_awaiting(index, client, Role::from(role));
                }
                command
            }
            // An attach by alias that reaches an image is a legacy attach
            // too.
            Command::AddSubscription {
                stream, lane, role, ..
            } => {
                if let Some(index) = self.find_stream(stream, Some(lane)) {
                    self.withdraw_client_awaiting(index, client, Role::from(role));
                }
                command
            }
            other => other,
        };
        let response = match command {
            Command::AddPublication { .. }
            | Command::AddConcurrentPublication { .. }
            | Command::AddSubscription { .. }
            | Command::AddImageSubscription { .. } => {
                // A lane the aggregate does not configure is an unknown
                // stream (quantstratum-docs: karyos/design/aggregate-ownership.md).
                // An image is named by its registration (per-source-images.md,
                // D2-3), its detail.
                let (found, detail) = match command {
                    Command::AddImageSubscription { image, lane, .. } => {
                        (self.find_image(image, lane), image)
                    }
                    Command::AddPublication { stream, lane, .. }
                    | Command::AddConcurrentPublication { stream, lane, .. }
                    | Command::AddSubscription { stream, lane, .. } => (
                        self.find_stream(stream, Some(lane)),
                        u64::from(stream.stream_id.cast_unsigned()),
                    ),
                    _ => (None, 0),
                };
                let Some(index) = found else {
                    return Ok(refuse(ErrorCode::UnknownStream, detail));
                };
                // A guarded stream's publications are bound to the guard's
                // open epoch with an outcome ring: a remote client is granted
                // the binding's regions (G-x2) and binds them (G-x3); a
                // client of the in-process command ring has no such grant,
                // so it is issued none.
                // A concurrent handle's binding is its slot of the shared
                // ring (ADR-0092), granted the same way.
                let remote = self.ledger(client).is_some();
                if matches!(
                    command,
                    Command::AddPublication { .. } | Command::AddConcurrentPublication { .. }
                ) && self
                    .streams
                    .get(index)
                    .is_some_and(|found| found.guarded.is_some() && !remote)
                {
                    return Ok(refuse(ErrorCode::InvalidPublicationMode, detail));
                }
                // A timed lane's handle reads its schedule from the ring's
                // binding (timed-tx.md section 11), granted in process or
                // not, but a `Monotonic` lane only within the driver's time
                // namespace (TT-6a interim): the detail is then the
                // client's namespace code.
                if matches!(command, Command::AddPublication { .. })
                    && let Err(namespace) = self.timed_grantable(client, index)
                {
                    return Ok(refuse(ErrorCode::InvalidPublicationMode, namespace));
                }
                let remote = self.remote_full(client);
                match remote {
                    // The export bound refuses before anything is reserved.
                    Some(true) => return Ok(refuse(ErrorCode::ResourcesUnavailable, detail)),
                    // The same completion as a local attach (ADR-0100):
                    // its join loss and its counter.
                    Some(false) => {
                        let response = self.add_remote(client, index, command, request);
                        return Ok(self.finish_attach(response));
                    }
                    None => {}
                }
                if link.held() >= self.config.max_pending_per_client
                    || self
                        .held_total()
                        .is_none_or(|held| held >= self.config.max_hand_over)
                {
                    return Ok(refuse(ErrorCode::ResourcesUnavailable, detail));
                }
                let registration = self.next_registration;
                let Some(next) = registration.checked_add(1) else {
                    return Ok(refuse(ErrorCode::IdentitiesExhausted, 0));
                };
                let Some(target) = self.streams.get_mut(index) else {
                    return Ok(refuse(ErrorCode::UnknownStream, detail));
                };
                // New handles wait for a pending cutover's successor
                // (quantstratum-docs: karyos/design/mapping-generations.md).
                if target.issuing().is_err() {
                    return Ok(refuse(ErrorCode::ResourcesUnavailable, detail));
                }
                let occupant = self.next_export;
                let mut subscriber = None;
                let mut occupant_used = None;
                let attach_of = self.attach_of.take();
                let clock = start_clock;
                // What an `AddImageSubscriptionOf` owes as an
                // `ImageJoinLoss` (ADR-0100): an optional cell raised to
                // the floor, or a head join for want of an awaiting cell.
                let mut adopted_loss: Option<(u64, u64)> = None;
                let mut head_join = false;
                let mut adopted_start = false;
                // A stream configured allow_unconnected grants it to every
                // publication, as its in-process handles get it
                // (EmbeddedDriver::publication); a client may still ask for
                // it on a stream without it (SPEC.md §4).
                let stream_allows = target.allow_unconnected;
                let (capability, kind) = match command {
                    Command::AddPublication {
                        allow_unconnected, ..
                    } => match target.spare.take() {
                        Some(inner) => (
                            Capability::Publication {
                                inner,
                                allow_unconnected: allow_unconnected || stream_allows,
                            },
                            Kind::Publication,
                        ),
                        None => match target.buffer.publication_owned() {
                            Ok(Some(inner)) => (
                                Capability::Publication {
                                    inner,
                                    allow_unconnected: allow_unconnected || stream_allows,
                                },
                                Kind::Publication,
                            ),
                            Ok(None) => return Ok(refuse(ErrorCode::PublicationTaken, detail)),
                            Err(error) => return Ok(refuse(issue_refusal(&error), detail)),
                        },
                    },
                    Command::AddConcurrentPublication {
                        allow_unconnected, ..
                    } => match target.conductor.concurrent_publication() {
                        Ok(Some(inner)) => (
                            Capability::ConcurrentPublication {
                                inner,
                                allow_unconnected: allow_unconnected || stream_allows,
                            },
                            Kind::Publication,
                        ),
                        Ok(None) => return Ok(refuse(ErrorCode::PublicationTaken, detail)),
                        Err(error) => return Ok(refuse(issue_refusal(&error), detail)),
                    },
                    _ => {
                        let role = subscription_role(&command);
                        // ADR-0100: a parent-aware attach adopts its
                        // parent's awaiting cell in place, at the image's
                        // join (an optional one raised to the floor first).
                        let adopted =
                            attach_of.and_then(|parent| take_awaiting(target, parent, role, clock));
                        match adopted {
                            Some(cell) => {
                                let raised = match role {
                                    Role::Optional | Role::Observer => {
                                        target.conductor.raise_to_floor(&cell).ok().flatten()
                                    }
                                    _ => None,
                                };
                                match karyos_sys::log_buffer::Subscription::adopt(
                                    Arc::clone(&target.buffer),
                                    cell.cell(),
                                    role,
                                    cell.export(),
                                ) {
                                    Ok(inner) => {
                                        subscriber = Some((inner.cell(), cell.export(), role));
                                        adopted_loss = raised;
                                        adopted_start = true;
                                        (Capability::Subscription(inner), Kind::Subscription)
                                    }
                                    Err(_) => {
                                        let _ = target
                                            .conductor
                                            .end_subscriber(cell.cell(), cell.export());
                                        return Ok(refuse(ErrorCode::ResourcesUnavailable, detail));
                                    }
                                }
                            }
                            None => {
                                // A required reader of a `continue` stream
                                // reserves its slots like an optional one.
                                let reserve =
                                    role == Role::Required && target.policy == LossPolicy::Continue;
                                let Some(next_occupant) = occupant.checked_add(1) else {
                                    return Ok(refuse(ErrorCode::IdentitiesExhausted, 0));
                                };
                                match target.conductor.subscribe_as(role, reserve, occupant) {
                                    Ok(inner) => {
                                        subscriber = Some((inner.cell(), occupant, role));
                                        occupant_used = Some(next_occupant);
                                        head_join = attach_of.is_some();
                                        (Capability::Subscription(inner), Kind::Subscription)
                                    }
                                    Err(_) => {
                                        return Ok(refuse(ErrorCode::ResourcesUnavailable, detail));
                                    }
                                }
                            }
                        }
                    }
                };
                // Recorded by the driver, never taken from the client.
                // Checked (SPEC.md §14): the cutover bound keeps every
                // position of a mapping below 2^63, so the sum fits; if it
                // ever did not, the add is refused, and dropping the
                // subscription detaches its cell.
                let join = match subscriber
                    .and_then(|(cell, _, _)| target.conductor.cell_position(cell))
                {
                    Some(position) => match target.base.checked_add(position) {
                        Some(join) => Some(join),
                        None => return Ok(refuse(ErrorCode::ResourcesUnavailable, detail)),
                    },
                    None => None,
                };
                if let Some(parent) = attach_of {
                    self.pending_join_loss =
                        join_loss(target, parent, join, adopted_loss, head_join);
                }
                self.adopted_start = adopted_start;
                // A timed lane's settings are fixed, and written for the
                // handle to read, once its capability is taken and before
                // it is issued (TT-6b); a refusal gives the capability back.
                if matches!(capability, Capability::Publication { .. })
                    && target.fix_schedule().is_err()
                {
                    if let Capability::Publication { inner, .. } = capability {
                        target.spare = Some(inner);
                    }
                    return Ok(refuse(ErrorCode::InvalidPublicationMode, detail));
                }
                // Effect: everything below cannot fail.
                let member = match &capability {
                    Capability::Publication { .. } => MemberKind::Exclusive,
                    Capability::ConcurrentPublication { .. } => MemberKind::Concurrent,
                    Capability::Subscription(inner) => MemberKind::Subscriber {
                        role: subscription_role(&command),
                        cell: inner.cell(),
                    },
                };
                let generation = Some(target.join(member));
                let publication = karyos_protocol::trace_hook::PublicationIdentity {
                    driver: self.driver_id,
                    registration: target.aggregate.registration,
                    stream_id: target.stream_id,
                    session_id: target.session_id,
                    incarnation: target.incarnation,
                };
                let end = Arc::new(LeaseEnd::default());
                let lease = Lease::acquire(&target.leases, &end);
                self.next_registration = next;
                link.hold(
                    HandOverEntry::new(registration, capability, lease)
                        .with_generation(generation)
                        .with_publication(publication),
                );
                let stream_id = target.id;
                let incarnation = target.incarnation;
                if let Some(next) = occupant_used {
                    self.next_export = next;
                }
                self.registrations.push(Registration {
                    id: registration,
                    client,
                    stream: stream_id,
                    kind,
                    end,
                    subscriber,
                    join,
                    incarnation,
                });
                self.audit_grant(client, stream_id, &command, registration);
                match kind {
                    Kind::Publication => Response::PublicationReady {
                        request,
                        registration,
                        key: registration,
                    },
                    // A view is never built here: `add_conflated` builds it.
                    Kind::Subscription | Kind::ConflatedView => Response::SubscriptionReady {
                        request,
                        registration,
                        key: registration,
                    },
                }
            }
            Command::RemovePublication { registration, .. }
            | Command::RemoveSubscription { registration, .. } => {
                // A network subscription the client created by URI (W5b).
                if matches!(command, Command::RemoveSubscription { .. })
                    && self.remove_owned_subscription(client, registration)
                {
                    return Ok(Response::OperationSucceeded { request });
                }
                let kind = if matches!(command, Command::RemovePublication { .. }) {
                    Kind::Publication
                } else {
                    Kind::Subscription
                };
                // A conflated view is removed as a subscription.
                let removes = |found: Kind| {
                    found == kind || (kind == Kind::Subscription && found == Kind::ConflatedView)
                };
                let Some(index) = self
                    .registrations
                    .iter()
                    .position(|r| r.id == registration && r.client == client && removes(r.kind))
                else {
                    return Ok(refuse(ErrorCode::UnknownRegistration, registration));
                };
                self.registrations.swap_remove(index);
                // Drops a capability still held; a taken one was dropped by
                // the client's remove.
                link.drop_entry(registration);
                self.remove_remote(client, registration);
                Response::OperationSucceeded { request }
            }
            Command::AllocateCounter {
                type_id,
                label,
                stream,
                participant,
                ..
            } => self.allocate_counter(client, request, type_id, label, stream, participant),
            // Served by `serve`, which never passes them here.
            Command::ReleaseCounter { registration, .. } => {
                refuse(ErrorCode::UnknownRegistration, registration)
            }
            Command::ReportLoss { loss, .. } => {
                refuse(ErrorCode::UnknownRegistration, loss.subscription)
            }
            Command::TraceJournal {
                capacity,
                payload_words,
                drop_ranges,
                registration,
                provenance,
                ..
            } => self.trace_journal(
                client,
                link,
                request,
                JournalRequest {
                    capacity,
                    payload_words,
                    drop_ranges,
                    registration,
                    provenance,
                },
            ),
            Command::CloseJournal {
                journal, boundary, ..
            } => {
                if self.trace_journals.close(client, journal, boundary) {
                    Response::OperationSucceeded { request }
                } else {
                    refuse(ErrorCode::UnknownRegistration, journal)
                }
            }
            Command::QueryCutover { registration, .. } => {
                // A lapped client resynchronizes a network publication's
                // admission state too, before the answer (karyos#637).
                self.resend_network_admission(client, registration);
                // And a subscription's endpoint failure (karyos#1571).
                self.resend_subscription_endpoint_failure(client, registration);
                match self.query_cutover(client, registration) {
                    Some(state) => Response::CutoverState {
                        request,
                        registration,
                        state,
                    },
                    None => refuse(ErrorCode::UnknownRegistration, registration),
                }
            }
            Command::AddConflatedSubscription { stream, .. } => {
                self.add_conflated(client, request, stream)
            }
            // Local guard control (G1): an admitted client's uid was
            // proved equal to the driver's at admission.
            Command::GuardClose {
                guard,
                operation,
                operator,
                parameters,
                ..
            } => self.guard_command(
                client,
                request,
                guard,
                (operation, operator, parameters),
                GuardTransition::Close,
            ),
            Command::GuardCloseAt {
                guard,
                expected,
                operation,
                operator,
                parameters,
                ..
            } => self.guard_command(
                client,
                request,
                guard,
                (operation, operator, parameters),
                GuardTransition::CloseAt(expected),
            ),
            Command::GuardReopen {
                guard,
                expected,
                operation,
                operator,
                parameters,
                ..
            } => self.guard_command(
                client,
                request,
                guard,
                (operation, operator, parameters),
                GuardTransition::Reopen(expected),
            ),
            // A managed guard's command (karyos#683), on the same G1 trust
            // as the guard commands.
            Command::ManagedGuard {
                guard,
                id,
                request: asked,
                ..
            } => self.managed_command(client, request, guard, id, asked),
            Command::ManagedAttach { .. } => {
                self.attach_managed();
                Response::ManagedConfig {
                    request,
                    handoff_bound: self.config.managed_handoff_bound,
                    cutoff_slack: self.config.guard_cutoff_slack,
                }
            }
            // A rate policy change (R-CORE-21, karyos#740): local control,
            // on the same G1 trust as the guard commands.
            Command::RateChange {
                stream,
                expected,
                authority,
                operation,
                operator,
                parameters,
                policy,
                ..
            } => self.rate_command(
                client,
                request,
                stream,
                (expected, policy),
                (authority, operation, operator, parameters),
            ),
            // Network channels by URI (W5b, net/client.rs).
            Command::AddNetworkPublication {
                stream_id,
                allow_unconnected,
                concurrent,
                uri,
                ..
            } => {
                return self.serve_network_publication(
                    client,
                    link,
                    request,
                    stream_id,
                    (allow_unconnected, concurrent),
                    (uri.as_str(), None),
                );
            }
            // Owner item 7, karyos#637: roles and identities by command.
            Command::AddNetworkPublicationWithRoles {
                stream_id,
                allow_unconnected,
                concurrent,
                uri,
                roles,
                ..
            } => {
                return self.serve_network_publication(
                    client,
                    link,
                    request,
                    stream_id,
                    (allow_unconnected, concurrent),
                    (uri.as_str(), Some(roles)),
                );
            }
            Command::AddNetworkSubscriptionAs {
                stream_id,
                role,
                uri,
                identity,
                ..
            } => {
                return self.serve_network_subscription(
                    client,
                    link,
                    request,
                    stream_id,
                    role,
                    (uri.as_str(), Some(identity)),
                );
            }
            Command::AddNetworkSubscription {
                stream_id,
                role,
                uri,
                ..
            } => {
                return self.serve_network_subscription(
                    client,
                    link,
                    request,
                    stream_id,
                    role,
                    (uri.as_str(), None),
                );
            }
            _ => return Err("a command this driver does not serve"),
        };
        Ok(self.finish_attach(response))
    }

    /// The completion of an attach, local or remote (ADR-0100): once it
    /// succeeded, the join loss it owes is sent and counted, or its start
    /// join is counted.
    fn finish_attach(&mut self, response: Response) -> Response {
        let attached = matches!(response, Response::SubscriptionReady { .. });
        if attached && let Some(event) = self.pending_join_loss.take() {
            self.counters.add(Event::ImageStartJoinsLate, 1);
            self.emit(&event);
        } else if attached && self.adopted_start {
            self.counters.add(Event::ImageStartJoins, 1);
        }
        self.pending_join_loss = None;
        self.adopted_start = false;
        response
    }

    /// The image join deadline a required awaiting cell holds for, when
    /// the driver has a network (ADR-0100).
    pub(crate) fn awaiting_deadline(&self) -> Option<u64> {
        self.config
            .network
            .as_ref()
            .map(|network| network.images.image_join_deadline)
    }

    /// Withdraws `client`'s awaiting cells of `role` on stream `index`
    /// (ADR-0100): a legacy attach never adopts one, so none may wait for
    /// it.
    fn withdraw_client_awaiting(&mut self, index: usize, client: u64, role: Role) {
        let Some(stream) = self.streams.get_mut(index) else {
            return;
        };
        let conductor = &mut stream.conductor;
        stream.awaiting.retain(|awaiting| {
            if awaiting.client == client && awaiting.role == role {
                let _ = conductor.end_subscriber(awaiting.cell.cell(), awaiting.cell.export());
                false
            } else {
                true
            }
        });
    }

    /// The role of network subscription `parent` of `client` when it is
    /// live and of the endpoint and stream id of image `image`'s lane
    /// `lane` (ADR-0100, `AddImageSubscriptionOf`); `None` otherwise.
    fn image_parent(
        &self,
        client: u64,
        image: u64,
        parent: u64,
        lane: Lane,
    ) -> Option<karyos_protocol::cnc::SubscriberRole> {
        let stream = self.streams.get(self.find_image(image, lane)?)?;
        let source = stream.source.as_ref()?;
        self.net_owned.iter().find_map(|owned| match owned.owned {
            crate::net::client::Owned::Subscription { handle, role, .. }
                if owned.registration == parent
                    && owned.client == client
                    && handle.endpoint() == source.endpoint
                    && handle.stream_id() == stream.stream_id =>
            {
                Some(role)
            }
            _ => None,
        })
    }

    /// Serves `GuardClose` and `GuardReopen` (`quantstratum-docs:
    /// karyos/design/guards-and-abort.md`): an admitted client is
    /// authorized by the uid admission proved (G1). Every command is
    /// audited, an unknown guard against the id it named; `asked` is the
    /// operation id, the operator uid the client acts for
    /// (`NO_OPERATOR`: none; root's 0 is a uid) and the parameters digest
    /// (M10).
    fn guard_command(
        &mut self,
        client: u64,
        request: RequestId,
        guard: u64,
        asked: (u64, u64, u64),
        transition: GuardTransition,
    ) -> Response {
        let (operation, operator, parameters) = asked;
        let requester = match operator {
            karyos_protocol::cnc::NO_OPERATOR => crate::guards::Requester::Client(client),
            uid => crate::guards::Requester::Operator { client, uid },
        };
        let now = self.clock.now();
        // An unknown id is still audited, against the id it named.
        let handle = self
            .guards
            .by_id(guard)
            .unwrap_or(crate::guards::GuardHandle {
                driver: self.id,
                guard,
            });
        let asked = (operation, requester, parameters);
        let done = match transition {
            GuardTransition::Close => self
                .guards
                .close(handle, None, asked, now)
                .map(|_| self.seal_guarded_reporting(handle)),
            GuardTransition::CloseAt(expected) => self
                .guards
                .close(handle, Some(expected), asked, now)
                .map(|_| self.seal_guarded_reporting(handle)),
            GuardTransition::Reopen(expected) => self
                .guards
                .reopen(handle, expected, operation, requester, parameters, now)
                .map(|_| ()),
        };
        let state = done.and_then(|()| self.guards.state(handle));
        if let Err(error) = &state {
            self.report_guard_error(guard, error);
        }
        match state {
            Ok(state) => Response::GuardState {
                request,
                guard,
                state,
            },
            Err(error) => {
                let detail = match &error {
                    // The current guard word, as the protocol documents.
                    DriverError::Guard(
                        karyos_sys::guard::GuardError::NotClosedAt { current, .. }
                        | karyos_sys::guard::GuardError::NotOpenAt { current, .. },
                    ) => karyos_sys::guard::encode(*current).unwrap_or(0),
                    _ => guard,
                };
                Response::Error {
                    request,
                    code: crate::guards::error_code(&error),
                    detail,
                }
            }
        }
    }

    /// Serves `ManagedGuard` (karyos#683): the command on the managed
    /// guard, or a read, answered with the guard after it; a close seals
    /// the guard's streams as a local close does.
    pub(crate) fn managed_command(
        &mut self,
        client: u64,
        request: RequestId,
        guard: u64,
        id: karyos_protocol::cnc::ManagedId,
        asked: karyos_protocol::cnc::ManagedRequest,
    ) -> Response {
        let time = self.clock.now();
        let now = self.host_now();
        let handle = crate::guards::GuardHandle {
            driver: self.id,
            guard,
        };
        match self
            .guards
            .managed(handle, (client, id), asked, (time, now))
        {
            Ok(answer) => {
                if answer.closed {
                    self.managed_closed(handle);
                }
                // Its outstanding close is durable before the answer.
                self.store_managed();
                Response::ManagedState {
                    request,
                    outcome: answer.outcome,
                    view: answer.view,
                }
            }
            Err(error) => Response::Error {
                request,
                code: crate::guards::error_code(&error),
                detail: guard,
            },
        }
    }

    /// Serves `RateChange` (R-CORE-21, karyos#740; `quantstratum-docs:
    /// karyos/design/guards-and-abort.md`, Rate limit transitions): the
    /// change of [`EmbeddedDriver::change_rate_policy`], requested by the
    /// client, or by the operator it names (`NO_OPERATOR`: none), and
    /// audited as that path audits, with the command's parameters digest
    /// in the record. Either authority rests on admission (G1), as
    /// `GuardReopen` does: an admitted client's uid was proved equal to the
    /// driver's, so it may act as the driver owner's administrator.
    ///
    /// The key names the active local stream of that key, as
    /// [`EmbeddedDriver::stream_handle`] finds it; an image has no rate
    /// policy, so none is looked for. A key with none is refused with
    /// `UnknownStream`, and is not audited: it names no guard. The answer
    /// is `RateState` with the version after the change, or `Error` whose
    /// detail is the current version for `RateVersionMismatch`, and the
    /// stream key word for every other code.
    fn rate_command(
        &mut self,
        client: u64,
        request: RequestId,
        stream: StreamKey,
        (expected, policy): (u64, karyos_sys::rate_limit::RatePolicy),
        asked: (karyos_protocol::cnc::RateAuthority, u64, u64, u64),
    ) -> Response {
        let (authority, operation, operator, parameters) = asked;
        let key_word = u64::from(stream.stream_id.cast_unsigned())
            | (u64::from(stream.session_id.cast_unsigned()) << 32);
        let refuse = |code: ErrorCode, detail: u64| Response::Error {
            request,
            code,
            detail,
        };
        let Some(handle) = self.stream_handle(stream) else {
            return refuse(ErrorCode::UnknownStream, key_word);
        };
        let requester = match operator {
            karyos_protocol::cnc::NO_OPERATOR => crate::guards::Requester::Client(client),
            uid => crate::guards::Requester::Operator { client, uid },
        };
        let authority = match authority {
            karyos_protocol::cnc::RateAuthority::Safety => crate::guards::RateAuthority::Safety,
            karyos_protocol::cnc::RateAuthority::Administrator => {
                crate::guards::RateAuthority::Administrator
            }
        };
        let by = crate::embedded::RateBy {
            authority,
            operation,
            requester,
            parameters: Some(parameters),
        };
        match self.change_rate_by(handle, expected, policy, by) {
            Ok(version) => Response::RateState {
                request,
                stream,
                version,
            },
            Err(error) => match error {
                DriverError::RateChange(crate::guards::RateChangeError::VersionMismatch {
                    current,
                    ..
                }) => refuse(ErrorCode::RateVersionMismatch, current),
                DriverError::UnknownStream { .. } | DriverError::StreamRetiring { .. } => {
                    refuse(ErrorCode::UnknownStream, key_word)
                }
                other => refuse(crate::guards::error_code(&other), key_word),
            },
        }
    }

    /// Serves `AddConflatedSubscription` (`quantstratum-docs:
    /// karyos/design/conflation-end-to-end.md`, Cross-process views): a
    /// remote client's read-only view of a live conflated stream's table.
    /// Every check first (the stream, its table, the client's export
    /// bounds, identities), then the effects, which cannot fail: the grant
    /// is `Held` under a fresh export and its fetch carries the table's
    /// region reopened read-only. An in-process client takes its view with
    /// `subscribe_conflated` instead, so it is refused here. Session 0
    /// names the stream a `karyos:ipc` URI of the id names, when there is
    /// one, as a facade client asks (F7b-2c); otherwise the key is exact.
    fn add_conflated(&mut self, client: u64, request: RequestId, stream: StreamKey) -> Response {
        let refuse = |code: ErrorCode, detail: u64| Response::Error {
            request,
            code,
            detail,
        };
        let detail = u64::from(stream.stream_id.cast_unsigned());
        let stream = match stream.session_id {
            0 => self.ipc_stream(stream.stream_id).unwrap_or(stream),
            _ => stream,
        };
        let Some(target) = self
            .find_stream(stream, None)
            .and_then(|index| self.streams.get(index))
        else {
            return refuse(ErrorCode::UnknownStream, detail);
        };
        // A stream that is not conflated has no table, as for
        // `subscribe_conflated`; one whose feeder is gone (lost or ended)
        // no longer has one.
        let (Some(config), Some(feeder)) = (target.conflation, target.feeder.as_ref()) else {
            return refuse(ErrorCode::UnknownStream, detail);
        };
        let (stream, generation, incarnation) =
            (target.id, target.generation.get(), target.incarnation);
        let (Ok(value_capacity), Ok(journal_capacity)) = (
            u64::try_from(config.value_capacity),
            u64::try_from(config.journal_capacity),
        ) else {
            return refuse(ErrorCode::ResourcesUnavailable, detail);
        };
        let bytes = conflation_bytes(&feeder.writer);
        let admitted = self
            .remote_full(client)
            .zip(self.ledger(client))
            .map(|(full, ledger)| !full && bytes.is_some_and(|bytes| ledger.fetchable(1, bytes)));
        if admitted != Some(true) {
            return refuse(ErrorCode::ResourcesUnavailable, detail);
        }
        let registration = self.next_registration;
        let Some(next) = registration.checked_add(1) else {
            return refuse(ErrorCode::IdentitiesExhausted, 0);
        };
        let export = self.next_export;
        if !registration::valid_export(export) {
            return refuse(ErrorCode::IdentitiesExhausted, 0);
        }
        // Effect: everything below cannot fail.
        self.next_registration = next;
        self.next_export = export + 1;
        if let Some(ledger) = self.ledger_mut(client) {
            ledger.push(Grant {
                export,
                registration,
                key: registration,
                stream,
                participant: Participant::Conflation,
                state: GrantState::Held,
                sent: false,
                generation,
                incarnation,
                fence_at: None,
                fenced: false,
            });
        }
        self.registrations.push(Registration {
            id: registration,
            client,
            stream,
            kind: Kind::ConflatedView,
            // A remote registration has no in-process lease: it ends with
            // its grant.
            end: Arc::new(LeaseEnd::default()),
            subscriber: None,
            join: None,
            incarnation,
        });
        self.counters.add(Event::GrantsReserved, 1);
        Response::ConflatedReady {
            request,
            registration,
            key: registration,
            keys: config.keys,
            value_capacity,
            journal_capacity,
        }
    }

    /// Serves `TraceJournal` (see the module documentation): every check
    /// first (the observed registration, sizes, bytes budget, a free table
    /// entry, identities, the export bounds and the region of a remote
    /// client), then the effects, which cannot fail.
    fn trace_journal(
        &mut self,
        client: u64,
        link: &Arc<ClientLink<T>>,
        request: RequestId,
        asked: JournalRequest,
    ) -> Response {
        let refuse = |code: ErrorCode| Response::Error {
            request,
            code,
            detail: 0,
        };
        let JournalRequest {
            capacity,
            payload_words,
            drop_ranges,
            registration,
            provenance,
        } = asked;
        // The registration must be a live subscription or publication of
        // the sender; its kind, stream and join position are the driver's
        // record.
        let live = self.registrations.iter().find(|live| {
            live.id == registration
                && live.client == client
                && live.end.state() == LeaseState::Alive
        });
        let Some(live) = live else {
            return Response::Error {
                request,
                code: ErrorCode::UnknownRegistration,
                detail: registration,
            };
        };
        let (kind, join) = match live.kind {
            Kind::Subscription => (JournalKind::Subscriber, live.join),
            Kind::Publication => (JournalKind::Publisher, None),
            // A view delivers no log messages: nothing to journal.
            Kind::ConflatedView => {
                return Response::Error {
                    request,
                    code: ErrorCode::UnknownRegistration,
                    detail: registration,
                };
            }
        };
        let Some((publication, lane, wire)) =
            self.streams.iter().find(|s| s.id == live.stream).map(|s| {
                let wire = WireIds {
                    stream_id: s.stream_id,
                    session_id: s.session_id,
                };
                (s.aggregate.registration, s.config.lane, wire)
            })
        else {
            return Response::Error {
                request,
                code: ErrorCode::UnknownRegistration,
                detail: registration,
            };
        };
        let mut observed = Observed {
            kind,
            registration,
            stream: publication,
            lane,
            // The incarnation the observed registration was made on.
            incarnation: live.incarnation,
            join,
            // The driver's own ids of that stream: a replaced incarnation
            // and a mapping cutover keep them (ADR-0144).
            wire: (kind == JournalKind::Publisher).then_some(wire),
            time_namespace: TimeNamespace::Unknown,
            provenance,
            network: None,
            covers: false,
        };
        let (Ok(capacity), Ok(payload_words), Ok(drop_ranges)) = (
            usize::try_from(capacity),
            usize::try_from(payload_words),
            usize::try_from(drop_ranges),
        ) else {
            return refuse(ErrorCode::ResourcesUnavailable);
        };
        let layout = JournalLayout {
            capacity,
            payload_words,
            drop_ranges,
        };
        let reserved = match self.trace_journals.preflight(&layout) {
            Ok(found) => found,
            Err(crate::trace_journals::Refusal::Exhausted) => {
                return refuse(ErrorCode::TraceJournalsExhausted);
            }
            Err(crate::trace_journals::Refusal::Resources) => {
                return refuse(ErrorCode::ResourcesUnavailable);
            }
        };
        let key = self.next_registration;
        let journal = self.next_trace_number;
        let (Some(next_key), Some(next_journal)) = (key.checked_add(1), journal.checked_add(1))
        else {
            return refuse(ErrorCode::IdentitiesExhausted);
        };
        let bytes = reserved.bytes();
        let drain = match self
            .ledger(client)
            .map(|ledger| (ledger.full(), ledger.fetchable(1, bytes)))
        {
            // A remote client: a region and a `Held` grant.
            Some((false, true)) => {
                let export = self.next_export;
                if !registration::valid_export(export) {
                    return refuse(ErrorCode::IdentitiesExhausted);
                }
                let Some(drain) = self.journal_region(layout) else {
                    return refuse(ErrorCode::ResourcesUnavailable);
                };
                // Effect: everything below cannot fail.
                self.next_export = export + 1;
                if let Some(ledger) = self.ledger_mut(client) {
                    ledger.push(Grant {
                        export,
                        registration: journal,
                        key,
                        stream: 0,
                        participant: Participant::Journal { journal },
                        state: GrantState::Held,
                        sent: false,
                        generation: 0,
                        incarnation: 0,
                        fence_at: None,
                        fenced: false,
                    });
                }
                self.counters.add(Event::GrantsReserved, 1);
                drain
            }
            // Beyond the export bound, or a region no fetch could carry.
            Some(_) => return refuse(ErrorCode::ResourcesUnavailable),
            // An in-process client: a heap journal, its writer held.
            None => {
                let Ok((writer, drain)) = karyos_sys::record_journal::journal_block(layout) else {
                    return refuse(ErrorCode::ResourcesUnavailable);
                };
                link.hold_journal(key, writer);
                drain
            }
        };
        self.next_registration = next_key;
        self.next_trace_number = next_journal;
        observed.time_namespace = self.time_namespace(client);
        self.trace_journals
            .insert(reserved, journal, client, observed, drain);
        Response::JournalReady {
            request,
            journal,
            key,
        }
    }

    /// Whether `client` may hold a handle of the stream at `index` for its
    /// clock domain (`quantstratum-docs: karyos/design/timed-tx.md`,
    /// section 11, TT-6a interim): a lane that is not timed, a `Tai` lane,
    /// or a `Monotonic` lane for a client in the driver's time namespace
    /// (an in-process one, or a remote one proven so). Otherwise the
    /// client's [`TimeNamespace`] code: `Monotonic` is offset per Linux
    /// time namespace, so times on another scale are never scheduled.
    fn timed_grantable(&self, client: u64, index: usize) -> Result<(), u64> {
        let Some(found) = self.streams.get(index) else {
            return Ok(());
        };
        if found.buffer.schedule_ring().is_none() {
            return Ok(());
        }
        let domain = found.schedule.unwrap_or_default().domain;
        if domain != karyos_client::schedule::ClockDomain::Monotonic
            || self.ledger(client).is_none()
        {
            return Ok(());
        }
        monotonic_grantable(self.time_namespace(client))
    }

    /// The time namespace of `client` against the driver's (T2): the same
    /// for an in-process client, compared through the pidfd-proven process
    /// for a remote one.
    #[cfg(target_os = "linux")]
    fn time_namespace(&self, client: u64) -> TimeNamespace {
        if self.ledger(client).is_none() {
            return TimeNamespace::Same;
        }
        self.admission
            .as_ref()
            .and_then(|admission| admission.time_namespace(client))
            .unwrap_or(TimeNamespace::Unknown)
    }

    /// Off Linux the driver cannot tell.
    #[cfg(not(target_os = "linux"))]
    fn time_namespace(&self, client: u64) -> TimeNamespace {
        let _ = client;
        TimeNamespace::Unknown
    }

    /// A journal region for a remote client; `None` when it cannot be
    /// created.
    #[cfg(target_os = "linux")]
    fn journal_region(&mut self, layout: JournalLayout) -> Option<JournalDrain> {
        let (instance, region) = self.admission.as_mut()?.next_region().ok()?;
        karyos_sys::record_journal::journal_region(instance, region, layout).ok()
    }

    /// Remote clients exist only on Linux.
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        reason = "the Linux version creates the region through the admission"
    )]
    fn journal_region(&mut self, _layout: JournalLayout) -> Option<JournalDrain> {
        None
    }

    /// Serves `AllocateCounter` (`quantstratum-docs:
    /// karyos/design/observability-and-tools.md`, "Client counters"): a
    /// nonzero `stream` must be a live, not retiring, stream registration
    /// and a nonzero `participant` a live registration of this client, on
    /// that stream when both are given; otherwise the answer is an `Error`
    /// and nothing is allocated. `key0` is the stream, `key1` the
    /// participant's lane and kind (kind client when there is none) and
    /// `key2` the participant or the client.
    fn allocate_counter(
        &mut self,
        client: u64,
        request: RequestId,
        type_id: u64,
        label: CounterLabel,
        stream: u64,
        participant: u64,
    ) -> Response {
        let refuse = |code: ErrorCode, detail: u64| Response::Error {
            request,
            code,
            detail,
        };
        // `stream` names an aggregate by its registration.
        if stream != 0
            && !self
                .streams
                .iter()
                .any(|s| s.aggregate.registration == stream && !s.retiring)
        {
            return refuse(ErrorCode::UnknownStream, stream);
        }
        let keys = if participant == 0 {
            CounterKeys {
                stream,
                lane: 0,
                kind: KIND_CLIENT,
                participant: client,
            }
        } else {
            let Some(found) = self
                .registrations
                .iter()
                .find(|r| r.id == participant && r.client == client)
                .filter(|r| {
                    stream == 0
                        || self
                            .streams
                            .iter()
                            .any(|s| s.id == r.stream && s.aggregate.registration == stream)
                })
            else {
                return refuse(ErrorCode::UnknownRegistration, participant);
            };
            let lane = self
                .streams
                .iter()
                .find(|s| s.id == found.stream)
                .map_or(0, |s| s.config.lane.get());
            CounterKeys {
                stream,
                lane,
                kind: match found.kind {
                    // A view is a reader of the stream too.
                    Kind::Subscription | Kind::ConflatedView => KIND_SUBSCRIBER,
                    Kind::Publication => KIND_PUBLICATION,
                },
                participant,
            }
        };
        let allocated = if type_id == karyos_sys::counters::TYPE_TRACE_POINT {
            // A trace point is the client's (R-CORE-1): keyed to no stream
            // or participant, its label a printable name.
            if stream != 0 {
                return refuse(ErrorCode::UnknownStream, stream);
            }
            if participant != 0 {
                return refuse(ErrorCode::UnknownRegistration, participant);
            }
            let name = label.as_str();
            if name.is_empty() || name.chars().any(char::is_control) {
                return refuse(ErrorCode::InvalidLabel, 0);
            }
            let allocated = self.client_counters.allocate_point(client, name, keys);
            if let Ok((_, registration, id)) = allocated {
                // The driver's own copy, which tools name the point from
                // (karyos#869), within its own bound so it never takes a
                // cell of the driver's counters: past it, or without a
                // free cell, the point is unnamed there, never misnamed.
                if self.point_names.len() >= self.config.max_trace_point_copies {
                    self.counters.add(Event::TracePointCopiesDropped, 1);
                } else if let Some(cell) = self.counters.allocate_point_name(name, keys, id) {
                    self.point_names.push((client, registration, cell));
                }
            }
            allocated.map(|(cell, registration, _)| (cell, registration))
        } else {
            self.client_counters
                .allocate(client, type_id, label.as_str(), keys)
        };
        match allocated {
            Ok((cell, registration)) => Response::CounterAllocated {
                request,
                cell: cell as u64,
                registration,
            },
            Err(refusal) => {
                // Keyed by client and reason: repeats update one record.
                let (reason, message) = match refusal {
                    Refusal::ClientLimit => (1, "client counter limit reached"),
                    Refusal::Exhausted => (2, "no free client counter cell"),
                    Refusal::IdentitiesExhausted => (3, "counter identities exhausted"),
                    Refusal::TracePointLimit => (4, "client trace point limit reached"),
                    Refusal::TracePointRegistrations => {
                        (5, "client trace point registrations exhausted")
                    }
                    Refusal::TracePointIdsExhausted => (6, "trace point ids exhausted"),
                };
                self.diagnostics.error(
                    &mut self.counters,
                    crate::diagnostics::ErrorCode::CounterAllocationRefused,
                    [client, reason],
                    message,
                );
                match refusal {
                    Refusal::ClientLimit => refuse(ErrorCode::ResourcesUnavailable, 0),
                    Refusal::Exhausted => {
                        self.counters.add(Event::CountersUnavailable, 1);
                        refuse(ErrorCode::ResourcesUnavailable, 0)
                    }
                    Refusal::IdentitiesExhausted => refuse(ErrorCode::IdentitiesExhausted, 0),
                    Refusal::TracePointLimit | Refusal::TracePointRegistrations => {
                        refuse(ErrorCode::ResourcesUnavailable, 0)
                    }
                    Refusal::TracePointIdsExhausted => {
                        self.counters.add(Event::TracePointIdsExhausted, 1);
                        refuse(ErrorCode::TracePointIdsExhausted, 0)
                    }
                }
            }
        }
    }
}

impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// A remote client's `Add*` (`quantstratum-docs:
    /// karyos/design/ipc-data-path.md`, Grants and the export ledger, step
    /// 1): reserves the participant in the buffer under the next export id,
    /// stored in its registration word before anything is sent, records
    /// the grant `Held` and answers with its key. No in-process capability
    /// is created.
    fn add_remote(
        &mut self,
        client: u64,
        index: usize,
        command: Command,
        request: RequestId,
    ) -> Response {
        let refuse = |code: ErrorCode, detail: u64| Response::Error {
            request,
            code,
            detail,
        };
        let registration = self.next_registration;
        let Some(next) = registration.checked_add(1) else {
            return refuse(ErrorCode::IdentitiesExhausted, 0);
        };
        // ADR-0100: a parent-aware attach adopts its parent's awaiting
        // cell, whose registration already names its own export; the grant
        // carries that export, and the export counter is not consumed.
        let attach_of = self.attach_of.take();
        let role = subscription_role(&command);
        let clock = (self.clock.now(), self.awaiting_deadline());
        // The cell stays tracked on its stream until the grant commits, so
        // a refused grant leaves it awaiting, for its expiry or removal.
        let adopted: Option<(usize, u64)> = attach_of.and_then(|parent| {
            let target = self.streams.get(index)?;
            let at = awaiting_index(target, parent, role, clock)?;
            let cell = &target.awaiting.get(at)?.cell;
            Some((cell.cell(), cell.export()))
        });
        let export = adopted.map_or(self.next_export, |(_, export)| export);
        // Export ids stop below the adoption and fence marks; they never
        // wrap.
        if !registration::valid_export(export) {
            return refuse(ErrorCode::IdentitiesExhausted, 0);
        }
        let Some(target) = self.streams.get_mut(index) else {
            return refuse(ErrorCode::UnknownStream, 0);
        };
        let detail = u64::from(target.stream_id.cast_unsigned());
        if target.issuing().is_err() {
            return refuse(ErrorCode::ResourcesUnavailable, detail);
        }
        // A guarded publication's grant carries its binding's three regions
        // beside its log buffer (`quantstratum-docs:
        // karyos/design/guards-and-abort.md`, "The binding across
        // processes"), each its own export and ledger entry.
        // A concurrent one's binding is its slot of the incarnation's shared
        // outcome ring (ADR-0092): `H` is the guarded stream's handle count.
        let guarded = match command {
            Command::AddPublication { .. } => target
                .guarded
                .as_ref()
                .map(|guarded| (guarded.messages, None)),
            Command::AddConcurrentPublication { .. } => target
                .guarded
                .as_ref()
                .map(|guarded| (guarded.messages, guarded.handles())),
            _ => None,
        };
        let stream_id = target.id;
        let records = if guarded.is_some() { 4 } else { 1 };
        // A grant no fetch could carry, or past the export bound with its
        // binding, is refused rather than handed a key, before anything is
        // reserved (one log buffer region per grant: one lane).
        let buffer_bytes = fetch_bytes(&target.buffer);
        let bytes = match guarded {
            Some((messages, handles)) => self
                .binding_bytes(messages, handles)
                .and_then(|binding| buffer_bytes.checked_add(binding)),
            None => Some(buffer_bytes),
        };
        let fetchable = self
            .clients
            .iter()
            .find(|slot| slot.id == client)
            .and_then(|slot| slot.ledger.as_ref())
            .is_some_and(|ledger| {
                ledger.has_room(records)
                    && bytes.is_some_and(|bytes| ledger.fetchable(records, bytes))
            });
        let last_export = u64::try_from(records)
            .ok()
            .and_then(|records| export.checked_add(records - 1));
        if !last_export.is_some_and(registration::valid_export) {
            return refuse(ErrorCode::IdentitiesExhausted, 0);
        }
        if !fetchable {
            return refuse(ErrorCode::ResourcesUnavailable, detail);
        }
        // The binding first, as `publication()` prepares it: the fresh
        // incarnation after a guard reopen, the ring and the cell in their
        // regions. A refusal registers nothing.
        let bound = match guarded {
            Some((_, None)) => match self.prepare_remote_bound(stream_id) {
                Ok(bound) => Some(bound),
                Err(code) => return refuse(code, detail),
            },
            // A concurrent handle registers its publisher slot on the
            // fresh incarnation after a guard reopen, before its ring slot,
            // never on the sealed one.
            Some((_, Some(_))) => match self.reincarnate_stream_if_reopened(stream_id) {
                Ok(()) => None,
                Err(error) => return refuse(crate::guards::error_code(&error), detail),
            },
            None => None,
        };
        let Some(target) = self.streams.iter_mut().find(|found| found.id == stream_id) else {
            return refuse(ErrorCode::UnknownStream, 0);
        };
        let participant = match command {
            Command::AddPublication { .. } => {
                // A spare publication is the driver's own issuance.
                if target.spare.is_some() {
                    return refuse(ErrorCode::PublicationTaken, detail);
                }
                match target.conductor.register_publication(export) {
                    // A timed lane's settings are fixed, and written into
                    // the ring for the remote publisher to read, once it is
                    // registered and before it is granted (TT-6b); a
                    // refusal ends the registration.
                    Ok(true) if target.fix_schedule().is_err() => {
                        let _ = target.conductor.end_publication(export);
                        return refuse(ErrorCode::InvalidPublicationMode, detail);
                    }
                    Ok(true) => Participant::Exclusive,
                    Ok(false) => return refuse(ErrorCode::PublicationTaken, detail),
                    Err(error) => return refuse(issue_refusal(&error), detail),
                }
            }
            Command::AddConcurrentPublication { .. } => {
                match target.conductor.register_concurrent_publication(export) {
                    Ok(Some(slot)) => Participant::Concurrent { slot },
                    Ok(None) => return refuse(ErrorCode::PublicationTaken, detail),
                    Err(error) => return refuse(issue_refusal(&error), detail),
                }
            }
            _ => match adopted {
                Some((cell, _)) => Participant::Subscriber { cell, role },
                None => {
                    let reserve = role == Role::Required && target.policy == LossPolicy::Continue;
                    match target
                        .conductor
                        .register_subscriber_with(role, reserve, export)
                    {
                        Ok(cell) => Participant::Subscriber { cell, role },
                        Err(_) => return refuse(ErrorCode::ResourcesUnavailable, detail),
                    }
                }
            },
        };
        // Recorded by the driver, never taken from the client. Checked
        // (SPEC.md §14), as for a local subscription: if the sum did not
        // fit, the add is refused and the cell ended, which the grant never
        // sent allows.
        let join = match participant {
            Participant::Subscriber { cell, .. } => match target.conductor.cell_position(cell) {
                Some(position) => match target.base.checked_add(position) {
                    Some(join) => Some(join),
                    None => {
                        target.conductor.end_subscriber(cell, export);
                        return refuse(ErrorCode::ResourcesUnavailable, detail);
                    }
                },
                None => None,
            },
            _ => None,
        };
        // A concurrent guarded handle's slot of the shared ring, after its
        // publisher slot, as `concurrent_publication` takes them: a refused
        // slot ends the publisher registration, so a refusal registers
        // nothing (ADR-0092 decisions 2 and 3).
        let shared = match (guarded, participant) {
            (Some((_, Some(_))), Participant::Concurrent { slot }) => {
                match self.prepare_remote_shared(stream_id, client) {
                    Ok(shared) => Some(shared),
                    Err((code, limit)) => {
                        if let Some(target) =
                            self.streams.iter_mut().find(|found| found.id == stream_id)
                        {
                            let _ = target.conductor.end_concurrent_publication(slot, export);
                        }
                        return refuse(code, limit.unwrap_or(detail));
                    }
                }
            }
            _ => None,
        };
        let Some(target) = self.streams.iter_mut().find(|found| found.id == stream_id) else {
            return refuse(ErrorCode::UnknownStream, 0);
        };
        // Effect: everything below cannot fail. ADR-0100: the adopted cell
        // leaves its stream's awaiting list here, an optional one raised to
        // the floor first, and the join loss the attach owes is set.
        let mut join = join;
        if let Some(parent) = attach_of {
            let mut raised = None;
            if adopted.is_some()
                && let Some(cell) = take_awaiting(target, parent, role, clock)
                && matches!(role, Role::Optional | Role::Observer)
            {
                raised = target.conductor.raise_to_floor(&cell).ok().flatten();
                if let Some((_, to)) = raised {
                    join = target.base.checked_add(to).or(join);
                }
            }
            self.pending_join_loss = join_loss(target, parent, join, raised, adopted.is_none());
        }
        self.adopted_start = adopted.is_some();
        let stream = target.id;
        let generation = target.generation.get();
        let incarnation = target.incarnation;
        self.next_registration = next;
        // An adopted awaiting cell's export came from the counter when the
        // image was built: the counter only moves on.
        if adopted.is_none() {
            self.next_export = last_export.map_or(export, |last| last + 1);
        }
        let grant = |export, participant| Grant {
            export,
            registration,
            key: registration,
            stream,
            participant,
            state: GrantState::Held,
            sent: false,
            generation,
            incarnation,
            fence_at: None,
            fenced: false,
        };
        if let Some(ledger) = self.ledger_mut(client) {
            ledger.push(grant(export, participant));
        }
        // The binding's grants, under the same key, and its bound to the
        // walker.
        if let Some(bound) = bound {
            let held = [
                (BindingRegion::Outcomes, Some(Arc::clone(&bound.ring))),
                (BindingRegion::Consumed, Some(Arc::clone(&bound.consumed))),
                (BindingRegion::Guards, None),
            ];
            for (next, (region, words)) in (export + 1..).zip(held) {
                if let Some(ledger) = self.ledger_mut(client) {
                    ledger.push(grant(next, Participant::Binding { region, slot: None }));
                }
                if let Some(words) = words {
                    self.binding_exports.push((next, words));
                }
            }
            self.bind_remote_guard(stream, bound);
        }
        // A concurrent handle's binding: the shared ring, its slot's cell,
        // which names the slot, and the guard words. The writer already
        // reads the cell.
        if let Some(shared) = shared {
            let held = [
                (
                    BindingRegion::Outcomes,
                    None,
                    Some(Arc::clone(&shared.ring)),
                ),
                (
                    BindingRegion::Consumed,
                    Some(shared.slot),
                    Some(Arc::clone(&shared.cell)),
                ),
                (BindingRegion::Guards, None, None),
            ];
            for (next, (region, slot, words)) in (export + 1..).zip(held) {
                if let Some(ledger) = self.ledger_mut(client) {
                    ledger.push(grant(next, Participant::Binding { region, slot }));
                }
                if let Some(words) = words {
                    self.binding_exports.push((next, words));
                }
            }
        }
        let (kind, subscriber) = match participant {
            Participant::Subscriber { cell, role } => {
                (Kind::Subscription, Some((cell, export, role)))
            }
            // Never built here: a journal grant comes from `TraceJournal`.
            Participant::Exclusive
            | Participant::Concurrent { .. }
            | Participant::Journal { .. }
            | Participant::Binding { .. } => (Kind::Publication, None),
            // Never built here either: `AddConflatedSubscription` builds it.
            Participant::Conflation => (Kind::ConflatedView, None),
        };
        self.registrations.push(Registration {
            id: registration,
            client,
            stream,
            kind,
            // A remote registration has no in-process lease: it ends with
            // its grant.
            end: Arc::new(LeaseEnd::default()),
            subscriber,
            join,
            incarnation,
        });
        self.audit_grant(client, stream, &command, registration);
        self.counters.add(Event::GrantsReserved, 1);
        match kind {
            Kind::Publication => Response::PublicationReady {
                request,
                registration,
                key: registration,
            },
            Kind::Subscription | Kind::ConflatedView => Response::SubscriptionReady {
                request,
                registration,
                key: registration,
            },
        }
    }

    /// The bytes of a guarded publication's binding regions, headers
    /// included: its outcome ring for `messages` message records and one
    /// local record, its consumed cell and the guard words.
    /// A concurrent handle's (`handles`, its stream's `H`) is the shared
    /// ring of `H * C_m + C_r + H` records (ADR-0092 decision 4).
    #[cfg(target_os = "linux")]
    fn binding_bytes(&self, messages: u64, handles: Option<u64>) -> Option<u64> {
        use crate::shared_words::region_bytes;
        let capacity = match handles {
            None => karyos_sys::outcome_ring::capacity(messages, 1)?,
            Some(handles) => karyos_sys::outcome_ring::shared::SharedBinding {
                messages,
                ranges: 1,
                guard_index: 0,
                epoch: 0,
                handles,
            }
            .capacity()?,
        };
        let ring = karyos_sys::outcome_ring::ring_words(usize::try_from(capacity).ok()?)?;
        let guards = self.guards.guard_words().words().len();
        region_bytes(ring)?
            .checked_add(region_bytes(1)?)?
            .checked_add(region_bytes(guards)?)
    }

    /// Remote clients exist only on Linux.
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        reason = "the Linux version sizes the driver's guard words"
    )]
    const fn binding_bytes(&self, _messages: u64, _handles: Option<u64>) -> Option<u64> {
        None
    }

    /// The bound of a guarded publication granted to a remote client, its
    /// ring and cell in two new regions; the refusal's code otherwise.
    #[cfg(target_os = "linux")]
    fn prepare_remote_bound(
        &mut self,
        stream: u64,
    ) -> Result<crate::guard_streams::Bound, ErrorCode> {
        let admission = self
            .admission
            .as_mut()
            .ok_or(ErrorCode::ResourcesUnavailable)?;
        let mut ids = admission.region_ids();
        let (instance, ring) = ids
            .next()
            .map_err(|error| crate::guards::error_code(&error))?;
        let (_, cell) = ids
            .next()
            .map_err(|error| crate::guards::error_code(&error))?;
        match self.prepare_remote_guard(stream, instance, ring, cell) {
            Ok(Some(bound)) => Ok(bound),
            Ok(None) => Err(ErrorCode::InvalidPublicationMode),
            Err(error) => Err(crate::guards::error_code(&error)),
        }
    }

    /// The slot of a concurrent guarded handle granted to remote client
    /// `client` in its stream's shared outcome ring, the ring (at the
    /// incarnation's first handle) and the slot's cell in new regions; the
    /// refusal's code otherwise ([`shared_refusal`]), with `H` as its
    /// detail for a handle beyond `H`.
    #[cfg(target_os = "linux")]
    fn prepare_remote_shared(
        &mut self,
        stream: u64,
        client: u64,
    ) -> Result<crate::guard_streams::SharedSlot, (ErrorCode, Option<u64>)> {
        let plain = |code| (code, None);
        let admission = self
            .admission
            .as_mut()
            .ok_or(plain(ErrorCode::ResourcesUnavailable))?;
        let mut ids = admission.region_ids();
        let (instance, ring) = ids
            .next()
            .map_err(|error| plain(crate::guards::error_code(&error)))?;
        let (_, cell) = ids
            .next()
            .map_err(|error| plain(crate::guards::error_code(&error)))?;
        self.attach_remote_concurrent_guard(
            stream,
            client,
            crate::guard_streams::Place::Regions {
                instance,
                ring,
                cell,
            },
        )
        .map_err(|error| {
            let limit = match error {
                DriverError::GuardHandleSlotsExhausted { handles, .. } => Some(handles),
                _ => None,
            };
            (shared_refusal(&error), limit)
        })
    }

    /// Remote clients exist only on Linux.
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        reason = "the Linux version creates the regions through the admission"
    )]
    fn prepare_remote_shared(
        &mut self,
        _stream: u64,
        _client: u64,
    ) -> Result<crate::guard_streams::SharedSlot, (ErrorCode, Option<u64>)> {
        Err((ErrorCode::ResourcesUnavailable, None))
    }

    /// Remote clients exist only on Linux.
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        reason = "the Linux version creates the regions through the admission"
    )]
    fn prepare_remote_bound(
        &mut self,
        _stream: u64,
    ) -> Result<crate::guard_streams::Bound, ErrorCode> {
        Err(ErrorCode::ResourcesUnavailable)
    }

    /// The export ledger of remote client `client`.
    pub(crate) fn ledger(&self, client: u64) -> Option<&Ledger> {
        self.clients
            .iter()
            .find(|slot| slot.id == client)
            .and_then(|slot| slot.ledger.as_ref())
    }

    /// The export ledger of remote client `client`, to change.
    pub(crate) fn ledger_mut(&mut self, client: u64) -> Option<&mut Ledger> {
        self.clients
            .iter_mut()
            .find(|slot| slot.id == client)
            .and_then(|slot| slot.ledger.as_mut())
    }

    /// Whether remote client `client` can take no more: its ledger is full,
    /// or it holds as many registrations as its ledger holds grants
    /// (`max_exports_per_client`). This caps every add that makes a
    /// registration: `AddPublication`, `AddConcurrentPublication`,
    /// `AddSubscription`, `AddImageSubscription` and a conflated view, each
    /// refused, typed, with `ResourcesUnavailable`. A remote registration
    /// whose last grant left the ledger is reclaimed
    /// (`sweep_ended_registrations`), so this counts only what the client
    /// still holds. `None` for an in-process client, whose registrations
    /// end with their handles.
    fn remote_full(&self, client: u64) -> Option<bool> {
        let ledger = self.ledger(client)?;
        let registrations = self
            .registrations
            .iter()
            .filter(|registration| registration.client == client)
            .count();
        Some(ledger.full() || registrations >= ledger.limit())
    }

    /// A remote client's `Remove*` of `registration`: a grant never sent is
    /// ended at once, its participant released in the buffer; a sent one
    /// stays charged until its `Detach` or the client's exit proof.
    fn remove_remote(&mut self, client: u64, registration: u64) {
        let Some(ledger) = self.ledger_mut(client) else {
            return;
        };
        for grant in ledger.take_unsent_of(registration) {
            self.end_grant(&grant);
        }
    }

    /// Ends `grant`'s registration in its stream's buffer. The caller holds
    /// the proof that no access follows: the grant was never sent, or its
    /// `Detach` or the client's exit proof arrived.
    pub(crate) fn end_grant(&mut self, grant: &Grant) {
        // A journal grant names no stream: its writer is gone.
        if let Participant::Journal { journal } = grant.participant {
            self.trace_journals
                .writer_gone(journal, &mut self.diagnostics, &mut self.counters);
            self.counters.add(Event::GrantsEnded, 1);
            return;
        }
        // A view of a conflation table holds nothing in the log buffer: the
        // table only reads as closed or open to it.
        if grant.participant == Participant::Conflation {
            self.counters.add(Event::GrantsEnded, 1);
            return;
        }
        // A region of a guarded publication's binding: the driver drops
        // its hold on a ring or cell; the walker's bound keeps the region
        // until its last outcome record is written. The guard region
        // outlives every grant.
        if let Participant::Binding { slot, .. } = grant.participant {
            self.binding_exports
                .retain(|(export, _)| *export != grant.export);
            // A concurrent handle's slot leaves the shared ring's room
            // minimum once its cell's grant ends (ADR-0092 decision 8), in
            // the incarnation it was granted on only: a later one's ring
            // has its own slots.
            if let Some(slot) = slot {
                self.detach_remote_concurrent_guard(grant.stream, grant.incarnation, slot);
            }
            self.counters.add(Event::GrantsEnded, 1);
            return;
        }
        let Some(stream) = self.streams.iter_mut().find(|s| s.id == grant.stream) else {
            return;
        };
        // The grant's own mapping: its incarnation and generation.
        let Some(conductor) = stream.grant_conductor(grant.incarnation, grant.generation) else {
            return;
        };
        let ended = match grant.participant {
            Participant::Subscriber { cell, .. } => conductor.end_subscriber(cell, grant.export),
            Participant::Exclusive => conductor
                .end_publication(grant.export)
                .is_ok_and(|end| end != PublicationEnd::Stale),
            Participant::Concurrent { slot } => conductor
                .end_concurrent_publication(slot, grant.export)
                .unwrap_or(false),
            Participant::Journal { .. } | Participant::Conflation | Participant::Binding { .. } => {
                false
            }
        };
        if ended {
            self.counters.add(Event::GrantsEnded, 1);
        }
    }
}

/// What a `TraceJournal` asked for.
#[derive(Debug, Clone, Copy)]
struct JournalRequest {
    capacity: u64,
    payload_words: u64,
    drop_ranges: u64,
    /// The observed registration: a subscription or a publication.
    registration: u64,
    /// The clock provenance word, recorded as sent.
    provenance: u64,
}

/// The bytes a fetch of `buffer` carries: its whole region, header
/// included (`quantstratum-docs: karyos/design/ipc-data-path.md`, Bounds);
/// 0 for a heap buffer, which has no region to carry.
pub(crate) fn fetch_bytes<T: StreamTerms>(buffer: &karyos_sys::log_buffer::LogBuffer<T>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        // A full region: its header stride and its structure; a size that
        // does not fit counts as too large.
        <T as crate::embedded::sealed::Create>::region(buffer).map_or(0, |region| {
            region
                .record()
                .structure_length
                .checked_add(karyos_sys::ipc::HEADER_STRIDE)
                .and_then(|bytes| u64::try_from(bytes).ok())
                .unwrap_or(u64::MAX)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = buffer;
        0
    }
}

/// Bytes a fetch of a conflation table's region carries: its header stride
/// and its structure; `None` for a table on the heap, which no remote
/// client can map.
fn conflation_bytes(writer: &karyos_sys::conflation::ConflationWriter) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let bytes = writer
            .region()?
            .record()
            .structure_length
            .checked_add(karyos_sys::ipc::HEADER_STRIDE)
            .and_then(|bytes| u64::try_from(bytes).ok());
        Some(bytes.unwrap_or(u64::MAX))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = writer;
        None
    }
}

/// The refusal code of a failed publication issuance: a kind that does not
/// match the stream's mode, or a resource (staging, loan) not available.
/// The reader role an `AddSubscription` asks for; `Required` for any
/// other command (the callers only reach it for subscriptions).
/// Takes the awaiting cell of `parent` on `stream` (ADR-0100), if one is
/// waiting with `role`.
pub(crate) fn take_awaiting<T: StreamTerms>(
    stream: &mut crate::embedded::Stream<T>,
    parent: u64,
    role: Role,
    clock: (u64, Option<u64>),
) -> Option<karyos_sys::log_buffer::AwaitingCell> {
    let index = awaiting_index(stream, parent, role, clock)?;
    Some(stream.awaiting.swap_remove(index).cell)
}

/// Where `parent`'s awaiting cell of `role` is on `stream` (ADR-0100), if
/// one is waiting and, for a required one, its `image_join_deadline` has
/// not passed: an expired cell is never adopted, and the next
/// `expire_awaiting` ends it.
fn awaiting_index<T: StreamTerms>(
    stream: &crate::embedded::Stream<T>,
    parent: u64,
    role: Role,
    (now, deadline): (u64, Option<u64>),
) -> Option<usize> {
    stream.awaiting.iter().position(|awaiting| {
        awaiting.parent == parent
            && awaiting.role == role
            && (role != Role::Required
                || deadline.is_none_or(|deadline| {
                    now.checked_sub(awaiting.since)
                        .is_none_or(|held| held < deadline)
                }))
    })
}

/// The `ImageJoinLoss` an `AddImageSubscriptionOf` attach of `parent` on
/// `stream` owes (ADR-0100): from the lane's join to where the reader
/// starts, when that is above the join; `None` when it starts at the join.
/// `raised` is an adopted optional cell's skipped range, `head` a join at
/// the head for want of an awaiting cell; positions are the stream's.
fn join_loss<T: StreamTerms>(
    stream: &crate::embedded::Stream<T>,
    parent: u64,
    join: Option<u64>,
    raised: Option<(u64, u64)>,
    head: bool,
) -> Option<DriverEvent> {
    let from = stream.base.checked_add(stream.buffer.join())?;
    let to = match (raised, head) {
        (Some((_, to)), _) => stream.base.checked_add(to)?,
        (None, true) => join?,
        (None, false) => return None,
    };
    (to > from).then_some(DriverEvent::ImageJoinLoss {
        parent,
        image: stream.aggregate.registration,
        lane: stream.config.lane,
        from,
        to,
    })
}

fn subscription_role(command: &Command) -> Role {
    match command {
        Command::AddSubscription { role, .. } | Command::AddImageSubscription { role, .. } => {
            Role::from(*role)
        }
        _ => Role::Required,
    }
}

/// The refusal of a concurrent guarded handle's slot of its shared ring
/// (ADR-0092 decisions 2 and 3): another client's (`GC-7-client`) is an
/// invalid mode, one beyond `H` its own code; a guard refusal as for an
/// exclusive grant.
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "remote clients exist only on Linux")
)]
fn shared_refusal(error: &DriverError) -> ErrorCode {
    match error {
        DriverError::Sys(sys) => issue_refusal(sys),
        DriverError::InvalidPublicationMode => ErrorCode::InvalidPublicationMode,
        DriverError::GuardHandleSlotsExhausted { .. } => ErrorCode::GuardHandlesExhausted,
        other => crate::guards::error_code(other),
    }
}

fn issue_refusal(error: &karyos_sys::error::SysError) -> ErrorCode {
    match error {
        karyos_sys::error::SysError::InvalidPublicationMode { .. } => {
            ErrorCode::InvalidPublicationMode
        }
        _ => ErrorCode::ResourcesUnavailable,
    }
}

/// What a driver leaves behind once its network is closed. It is a guard, so that a
/// client which lives on learns of the end when the backend panics in that close.
struct Leaving<'a, T: StreamTerms, B: Backend>(&'a mut EmbeddedDriver<T, B>);

impl<T: StreamTerms, B: Backend> Drop for Leaving<'_, T, B> {
    fn drop(&mut self) {
        let driver = &mut *self.0;
        // Tools keep the mirror mapped: they learn that no evidence follows.
        driver.trace_journals.end_realtime();
        // Position cells are released in a final pass, not left to their
        // owners' drops outside any pass.
        driver.positions.close(&mut driver.counters);
        driver.broadcast.close();
        for slot in &driver.clients {
            slot.link.drop_all(true);
        }
    }
}

impl<T: StreamTerms, B: Backend> Drop for EmbeddedDriver<T, B> {
    fn drop(&mut self) {
        let leaving = Leaving(self);
        // The agents stop first: nothing may still send from the logs. A
        // late thread is joined, never detached (wiring note W-g).
        if let Some(shutdown) = leaving.0.close_network() {
            for late in shutdown.late {
                let _ = late.join();
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod guarded_grant_tests;

/// Whether a client in `namespace` may hold a `Monotonic` lane: only in
/// the driver's own time namespace; otherwise the namespace's code, for a
/// namespace proven different and for one that could not be compared alike
/// (owner item 58).
fn monotonic_grantable(namespace: TimeNamespace) -> Result<(), u64> {
    match namespace {
        TimeNamespace::Same => Ok(()),
        namespace => Err(namespace.code()),
    }
}

#[cfg(test)]
mod tests {
    use karyos_client::Outcome;
    use karyos_protocol::cnc::{Response, SubscriberRole};
    use karyos_sys::broadcast::Received;
    use karyos_sys::command_ring::RingProducer;
    use karyos_sys::log_buffer::LogBufferConfig;
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    use super::*;
    use crate::embedded::{StreamConfig, StreamHandle};
    use karyos_protocol::cnc::RejoinPolicyCode;

    fn driver() -> EmbeddedDriver {
        driver_with_stream().0
    }

    fn driver_with_stream() -> (EmbeddedDriver, StreamHandle) {
        driver_with_stream_allowing(false)
    }

    /// As [`driver_with_stream`], its stream configured with
    /// `allow_unconnected`.
    fn driver_with_stream_allowing(allow_unconnected: bool) -> (EmbeddedDriver, StreamHandle) {
        let mut driver = EmbeddedDriver::new().unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                },
                allow_unconnected,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        (driver, stream)
    }

    /// A network-enabled driver with a timed network publication of the
    /// same key as [`driver_with_stream`]'s, and its lane's stream: a timed
    /// lane is a network publication's (owner item 65). It sends towards a
    /// loopback port nothing reads.
    fn driver_with_timed_stream() -> (EmbeddedDriver, StreamHandle) {
        driver_with_timed_stream_scheduled(karyos_client::schedule::ScheduleOptions::default())
    }

    /// As [`driver_with_timed_stream`], its schedule `options`: a network
    /// publication takes them at creation.
    fn driver_with_timed_stream_scheduled(
        options: karyos_client::schedule::ScheduleOptions,
    ) -> (EmbeddedDriver, StreamHandle) {
        use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};

        let mut driver = EmbeddedDriver::with_config(crate::DriverConfig {
            network: Some(crate::net::NetworkConfig {
                threading: crate::agents::ThreadingMode::Shared,
                ..crate::net::NetworkConfig::default()
            }),
            ..crate::DriverConfig::default()
        })
        .unwrap();
        let unread = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let channel = UdpConfig {
            retransmit_window: None,
            nak_control: Vec::new(),
            linger: None,
            path_skew: None,
            destination: Destination::Unicast(unread.local_addr().unwrap()),
            interface: Some(Interface::Address(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            ))),
            paths: Vec::new(),
            reliable: true,
            flow_control: None,
            security: Security::Trusted,
            etf: None,
        };
        let publication = driver
            .add_timed_network_publication(
                crate::embedded::AggregateConfig {
                    stream: StreamConfig {
                        buffer: LogBufferConfig {
                            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                            spare_slots: 3,
                            max_subscribers: 4,
                            mtu: DEFAULT_MTU,
                            max_reserved: MIN_TERM_LENGTH / 8,
                            initial_term_id: TermId::new(7),
                            lane: Lane::ZERO,
                            session_id: 1,
                            stream_id: 2,
                            claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                            publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                            schedule_capacity: 4,
                        },
                        allow_unconnected: false,
                        on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                        conflation: None,
                    },
                    quanta: vec![u64::from(DEFAULT_MTU) * 4],
                },
                &channel,
                None,
                options,
            )
            .unwrap();
        let stream = publication.lane(Lane::ZERO).unwrap();
        (driver, stream)
    }

    /// Admits a raw client whose producer the test controls.
    fn raw_client(driver: &mut EmbeddedDriver) -> (u64, RingProducer, Arc<ClientLink>) {
        let (producer, consumer) = command_ring(1024).unwrap();
        let link = Arc::new(ClientLink::new());
        let id = driver.next_client;
        driver.next_client += 1;
        driver.clients.push(ClientSlot {
            id,
            consumer: Some(consumer),
            link: Arc::clone(&link),
            seen: None,
            ledger: None,
        });
        (id, producer, link)
    }

    /// Admits a raw remote client with an export ledger of `limit` grants.
    fn remote_client(driver: &mut EmbeddedDriver, limit: usize) -> (u64, RingProducer) {
        remote_client_with(driver, Ledger::new(limit, 4, 1 << 30))
    }

    /// Admits a raw remote client with `ledger`.
    fn remote_client_with(driver: &mut EmbeddedDriver, ledger: Ledger) -> (u64, RingProducer) {
        let (producer, consumer) = command_ring(1024).unwrap();
        let link = Arc::new(ClientLink::new());
        let id = driver.admit(consumer, link, Some(ledger)).unwrap();
        (id, producer)
    }

    /// Every response the broadcast buffer carries from `observer`'s cursor.
    fn responses(observer: &mut karyos_sys::broadcast::BroadcastReceiver) -> Vec<Response> {
        let mut out = Vec::new();
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            if let Ok(response) = Response::decode(type_id, payload) {
                out.push(response);
            }
        }
        out
    }

    fn ledger(driver: &EmbeddedDriver, client: u64) -> &[Grant] {
        driver
            .clients
            .iter()
            .find(|slot| slot.id == client)
            .and_then(|slot| slot.ledger.as_ref())
            .unwrap()
            .grants()
    }

    fn remote_ledger(driver: &mut EmbeddedDriver, client: u64) -> &mut Ledger {
        driver
            .clients
            .iter_mut()
            .find(|slot| slot.id == client)
            .and_then(|slot| slot.ledger.as_mut())
            .unwrap()
    }

    const KEY: StreamKey = StreamKey {
        stream_id: 2,
        session_id: 1,
    };

    /// `QueryCutover` answers about the sender's own registrations only:
    /// another client's registration, a local client's and an unknown one
    /// are refused alike, so nothing leaks across clients. With no cutover
    /// a live registration is `Current`, and a removed stream's `Closed`.
    #[test]
    fn query_cutover_answers_only_the_senders_registrations() {
        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (owner, mut producer) = remote_client(&mut driver, 4);
        let (_other, mut stranger) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        let _ = driver.do_work().unwrap();
        let registration = ledger(&driver, owner)[0].registration;
        let _ = responses(&mut observer);
        let query = |sequence| Command::QueryCutover {
            sequence,
            registration,
        };
        write(&mut producer, query(2));
        write(&mut stranger, query(3));
        write(
            &mut stranger,
            Command::QueryCutover {
                sequence: 4,
                registration: registration + 1000,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        assert!(
            answers.contains(&Response::CutoverState {
                request: RequestId {
                    client: owner,
                    sequence: 2,
                },
                registration,
                state: karyos_protocol::cnc::CutoverState::Current,
            }),
            "{answers:?}"
        );
        for sequence in [3, 4] {
            assert!(
                answers.iter().any(|answer| matches!(
                    answer,
                    Response::Error {
                        request: RequestId { sequence: s, .. },
                        code: ErrorCode::UnknownRegistration,
                        ..
                    } if *s == sequence
                )),
                "{answers:?}"
            );
        }
        driver.remove_stream(stream).unwrap();
        write(&mut producer, query(5));
        let _ = driver.do_work().unwrap();
        assert!(responses(&mut observer).contains(&Response::CutoverState {
            request: RequestId {
                client: owner,
                sequence: 5,
            },
            registration,
            state: karyos_protocol::cnc::CutoverState::Closed,
        }));
    }

    #[test]
    fn a_remote_subscription_is_reserved_under_an_export_and_answered_with_its_key() {
        let mut driver = driver();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let [
            Response::SubscriptionReady {
                registration, key, ..
            },
        ] = responses(&mut observer)[..]
        else {
            panic!("expected one SubscriptionReady");
        };
        let grants = ledger(&driver, client);
        assert_eq!(grants.len(), 1);
        let grant = grants[0];
        assert_eq!((grant.registration, grant.key), (registration, key));
        assert_eq!(grant.state, GrantState::Held);
        assert!(!grant.sent);
        let Participant::Subscriber { cell, role } = grant.participant else {
            panic!("a subscriber grant");
        };
        assert_eq!(role, Role::Required);
        // Nothing waits in the in-process hand-over table, and the export
        // is in the registration word before anything is sent: a
        // participant adopts the cell with it.
        assert_eq!(driver.clients[0].link.held(), 0);
        let buffer = Arc::clone(&driver.streams[0].buffer);
        assert_eq!(buffer.attached_subscribers(), 1);
        assert!(
            karyos_sys::log_buffer::Subscription::adopt(buffer, cell, Role::Required, grant.export)
                .is_ok()
        );
        assert_eq!(driver.next_export, grant.export + 1);
    }

    #[test]
    fn removing_a_held_remote_grant_ends_it_in_the_buffer() {
        let mut driver = driver();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        let _ = driver.do_work().unwrap();
        let registration = ledger(&driver, client)[0].registration;
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        assert!(matches!(
            responses(&mut observer)[..],
            [
                Response::SubscriptionReady { .. },
                Response::OperationSucceeded { .. }
            ]
        ));
        assert!(ledger(&driver, client).is_empty());
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 0);
        assert!(driver.registrations.is_empty());
    }

    #[test]
    fn the_export_bound_refuses_a_command_without_reserving() {
        let mut driver = driver();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 1);
        for sequence in 1..=2 {
            write(
                &mut producer,
                Command::AddSubscription {
                    sequence,
                    stream: KEY,
                    lane: Lane::ZERO,
                    role: SubscriberRole::Optional,
                },
            );
            let _ = driver.do_work().unwrap();
        }
        let export = driver.next_export;
        assert!(matches!(
            responses(&mut observer)[..],
            [
                Response::SubscriptionReady { .. },
                Response::Error {
                    code: ErrorCode::ResourcesUnavailable,
                    ..
                }
            ]
        ));
        assert_eq!(ledger(&driver, client).len(), 1);
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 1);
        assert_eq!(driver.next_export, export);
    }

    #[test]
    fn a_remote_exclusive_publication_takes_the_one_issuance() {
        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        for sequence in 1..=2 {
            write(
                &mut producer,
                Command::AddPublication {
                    sequence,
                    stream: KEY,
                    lane: Lane::ZERO,
                    allow_unconnected: false,
                },
            );
            let _ = driver.do_work().unwrap();
        }
        assert!(matches!(
            responses(&mut observer)[..],
            [
                Response::PublicationReady { .. },
                Response::Error {
                    code: ErrorCode::PublicationTaken,
                    ..
                }
            ]
        ));
        assert_eq!(
            ledger(&driver, client)[0].participant,
            Participant::Exclusive
        );
        assert!(matches!(
            driver.publication(stream),
            Err(DriverError::PublicationTaken)
        ));
    }

    #[test]
    fn a_closed_remote_client_ends_every_grant_and_a_retired_one_its_unsent() {
        for closed in [true, false] {
            let mut driver = driver();
            let (client, mut producer) = remote_client(&mut driver, 4);
            for sequence in 1..=2 {
                write(
                    &mut producer,
                    Command::AddSubscription {
                        sequence,
                        stream: KEY,
                        lane: Lane::ZERO,
                        role: SubscriberRole::Required,
                    },
                );
                let _ = driver.do_work().unwrap();
            }
            assert_eq!(driver.streams[0].buffer.attached_subscribers(), 2);
            // One grant's descriptor left: only the exit proof ends it.
            let sent = ledger(&driver, client)[0].registration;
            remote_ledger(&mut driver, client).mark_sent(sent);
            let index = driver
                .clients
                .iter()
                .position(|slot| slot.id == client)
                .unwrap();
            if closed {
                // The close flag (exit proof or Leave) ends both.
                driver.clients[index].link.mark_closed();
                let _ = driver.do_work().unwrap();
                assert_eq!(driver.clients(), 0);
                assert_eq!(driver.streams[0].buffer.attached_subscribers(), 0);
            } else {
                // Retired: the unsent grant ends, the sent one stays.
                driver.retire_faulty(index);
                let _ = driver.do_work().unwrap();
                assert_eq!(driver.streams[0].buffer.attached_subscribers(), 1);
                assert_eq!(ledger(&driver, client).len(), 1);
                assert_eq!(ledger(&driver, client)[0].registration, sent);
            }
        }
    }

    #[test]
    fn an_unadopted_successor_is_fenced_and_the_predecessor_freed_after_its_grant_ends() {
        let mut driver = EmbeddedDriver::with_config(crate::embedded::DriverConfig {
            cutover_deadline: 1,
            ..crate::embedded::DriverConfig::default()
        })
        .unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                },
                allow_unconnected: false,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let old = ledger(&driver, client)[0];
        remote_ledger(&mut driver, client).mark_sent(old.export);
        let _ = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        let start = std::time::Instant::now();
        while counter(&driver, "grants fenced") == 0 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "never fenced"
            );
            let _ = driver.do_work().unwrap();
        }
        // The successor was never sent: it ends at once; the old grant stays.
        let left = ledger(&driver, client);
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].export, old.export);
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 0);
        let mut fenced = false;
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            fenced |= matches!(
                karyos_protocol::cnc::Event::decode(type_id, payload),
                Ok(karyos_protocol::cnc::Event::Fenced { registration, .. })
                    if registration == old.registration
            );
        }
        assert!(fenced);
        // The predecessor is retained while the old grant is charged, and
        // freed once the client's exit proof ends it.
        assert_eq!(driver.generations(stream).unwrap().len(), 2);
        driver.clients[0].link.mark_closed();
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.generations(stream).unwrap().len(), 1);
    }

    #[test]
    fn a_fenced_sent_successor_is_not_moved_by_a_later_cutover() {
        let mut driver = EmbeddedDriver::with_config(crate::embedded::DriverConfig {
            cutover_deadline: 50_000_000,
            ..crate::embedded::DriverConfig::default()
        })
        .unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                },
                allow_unconnected: false,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let old = ledger(&driver, client)[0];
        remote_ledger(&mut driver, client).mark_sent(old.export);
        let first = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        // The successor's descriptor leaves, but its participant never
        // adopts it: the fence wins and the sent grant stays charged.
        let start = std::time::Instant::now();
        while counter(&driver, "grants fenced") == 0 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "never fenced"
            );
            let _ = driver.do_work().unwrap();
            let successor = ledger(&driver, client)
                .iter()
                .find(|grant| grant.generation == first.get() && !grant.sent)
                .map(|grant| grant.export);
            if let Some(export) = successor {
                remote_ledger(&mut driver, client).mark_sent(export);
            }
        }
        let fenced = ledger(&driver, client)
            .iter()
            .find(|grant| grant.generation == first.get())
            .copied()
            .unwrap();
        assert!(fenced.sent && fenced.fenced && fenced.fence_at.is_none());
        let _ = responses(&mut observer);
        // A later cutover moves nothing: the client never reached `first`.
        let second = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
        }
        let grants = ledger(&driver, client);
        assert_eq!(grants.len(), 2, "{grants:?}");
        assert!(grants.iter().all(|grant| grant.generation != second.get()));
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            assert!(
                !matches!(
                    karyos_protocol::cnc::Event::decode(type_id, payload),
                    Ok(karyos_protocol::cnc::Event::SuccessorReady { .. })
                ),
                "a fenced grant was moved"
            );
        }
    }

    fn counter(driver: &EmbeddedDriver, label: &str) -> u64 {
        let reader = driver.counters();
        (0..reader.capacity())
            .find_map(|index| match reader.read(index) {
                karyos_sys::counters::CellRead::Allocated {
                    metadata, value, ..
                } if metadata.label() == label.as_bytes() => Some(value),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn a_cutover_reserves_the_successor_of_a_sent_remote_grant() {
        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        // Its descriptor left: the participant is mapped in its process.
        let old = ledger(&driver, client)[0];
        remote_ledger(&mut driver, client).mark_sent(old.export);
        let _ = responses(&mut observer);
        let generation = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        // A cutover opens on the writer's next call; without one, a duty
        // cycle positions the seal.
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
        }
        let grants = ledger(&driver, client);
        assert_eq!(grants.len(), 2, "{grants:?}");
        let successor = grants
            .iter()
            .find(|grant| grant.generation == generation.get())
            .copied()
            .unwrap();
        assert_eq!(successor.registration, old.registration);
        assert_ne!(successor.export, old.export);
        assert_eq!(successor.state, GrantState::Held);
        assert!(successor.fence_at.is_some());
        // Told with SuccessorReady, carrying the new key.
        let mut events = Vec::new();
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            if let Ok(event) = karyos_protocol::cnc::Event::decode(type_id, payload) {
                events.push(event);
            }
        }
        assert!(
            events.iter().any(|event| matches!(
                event,
                karyos_protocol::cnc::Event::SuccessorReady { registration, key, generation: g, .. }
                    if *registration == old.registration
                        && *key == successor.key
                        && *g == u64::from(generation.get())
            )),
            "{events:?}"
        );
        // The predecessor stays while the old grant is charged.
        assert_eq!(driver.generations(stream).unwrap().len(), 2);
        // A second reconfiguration waits for the successor to settle.
        assert!(matches!(
            driver.reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 5,
                }
            ),
            Err(DriverError::CutoverPending { .. })
        ));
    }

    #[test]
    fn a_successor_beyond_the_export_bound_is_fenced_at_once() {
        // At `max_exports_per_client`; the fetch bound needs a region, so
        // the admission tests cover it.
        let (mut driver, stream) = driver_with_stream();
        let bounds = Ledger::new(1, 4, 1 << 30);
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client_with(&mut driver, bounds);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let old = ledger(&driver, client)[0];
        remote_ledger(&mut driver, client).mark_sent(old.export);
        let _ = responses(&mut observer);
        driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
        }
        // Nothing was reserved; the client is told at once.
        let grants = ledger(&driver, client);
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert_eq!(grants[0].export, old.export);
        let mut events = Vec::new();
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            if let Ok(event) = karyos_protocol::cnc::Event::decode(type_id, payload) {
                events.push(event);
            }
        }
        assert!(
            events.iter().any(|event| matches!(
                event,
                karyos_protocol::cnc::Event::Fenced { registration, .. }
                    if *registration == old.registration
            )),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, karyos_protocol::cnc::Event::SuccessorReady { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn a_sent_grant_outlives_its_remove_and_keeps_its_stream() {
        let (mut driver, stream) = driver_with_stream();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        let _ = driver.do_work().unwrap();
        let registration = ledger(&driver, client)[0].registration;
        // A descriptor of it left: it is charged until Detach or exit.
        remote_ledger(&mut driver, client).mark_sent(registration);
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration,
            },
        );
        driver.remove_stream(stream).unwrap();
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(ledger(&driver, client).len(), 1);
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 1);
        assert_eq!(driver.streams.len(), 1);
    }

    /// A remote subscription of `KEY` by `client`, granted, fetched and
    /// detached: what is left is its registration.
    fn detached_subscription(
        driver: &mut EmbeddedDriver,
        producer: &mut RingProducer,
        client: u64,
        sequence: u64,
    ) -> u64 {
        write(
            producer,
            Command::AddSubscription {
                sequence,
                stream: KEY,
                lane: Lane::ZERO,
                // Required: a guarded stream's walker holds the slot credit
                // an optional reader would need.
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let grant = *ledger(driver, client).last().unwrap();
        let ledger = remote_ledger(driver, client);
        ledger.set_state(grant.export, crate::ledger::GrantState::Exported);
        let detached = ledger.detach(grant.export).unwrap();
        driver.end_grant(&detached);
        assert!(!ledger_names(driver, client, grant.stream));
        grant.registration
    }

    fn ledger_names(driver: &EmbeddedDriver, client: u64, stream: u64) -> bool {
        ledger(driver, client)
            .iter()
            .any(|grant| grant.stream == stream)
    }

    /// The errors `observer` has not read yet, as (sequence, code, detail).
    fn errors(
        observer: &mut karyos_sys::broadcast::BroadcastReceiver,
    ) -> Vec<(u64, ErrorCode, u64)> {
        responses(observer)
            .into_iter()
            .filter_map(|response| match response {
                Response::Error {
                    request,
                    code,
                    detail,
                } => Some((request.sequence, code, detail)),
                _ => None,
            })
            .collect()
    }

    /// A remote registration whose last grant left the ledger is reclaimed
    /// at the next cycle: it does not keep its retiring stream, which
    /// frees; a later `RemoveSubscription` of it answers
    /// `UnknownRegistration`, and the client is still served.
    #[test]
    fn a_remote_registration_with_no_grant_left_is_reclaimed() {
        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let registration = detached_subscription(&mut driver, &mut producer, client, 1);
        let _ = driver.do_work().unwrap();
        assert!(driver.registrations.is_empty(), "reclaimed");
        driver.remove_stream(stream).unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(
            driver.stream_state(stream).unwrap(),
            crate::embedded::StreamState::Freed
        );
        let _ = responses(&mut observer);
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        assert_eq!(
            errors(&mut observer),
            [(2, ErrorCode::UnknownRegistration, registration)]
        );
        assert!(
            driver
                .clients
                .iter()
                .any(|slot| slot.id == client && slot.serving())
        );
    }

    /// A registration that still has a grant is kept: an undetached remote
    /// subscription stays registered across cycles.
    #[test]
    fn a_remote_registration_with_a_grant_is_kept() {
        let (mut driver, _stream) = driver_with_stream();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(ledger(&driver, client).len(), 1);
        assert_eq!(driver.registrations.len(), 1, "its grant keeps it");
    }

    /// A journal grant whose journal number equals a registration's id does
    /// not keep that registration: the two are different id spaces.
    #[test]
    fn a_journal_grant_with_a_colliding_number_keeps_no_registration() {
        let (mut driver, _stream) = driver_with_stream();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let registration = detached_subscription(&mut driver, &mut producer, client, 1);
        let export = driver.next_export;
        remote_ledger(&mut driver, client).push(Grant {
            export,
            registration,
            key: 0,
            stream: 0,
            participant: Participant::Journal {
                journal: registration,
            },
            state: GrantState::Held,
            sent: false,
            generation: 0,
            incarnation: 0,
            fence_at: None,
            fenced: false,
        });
        let _ = driver.do_work().unwrap();
        assert!(
            driver.registrations.is_empty(),
            "the journal grant does not keep it"
        );
        assert_eq!(ledger(&driver, client).len(), 1, "the journal grant stays");
    }

    /// A reclaimed registration's id is never reused, nor its stream's: a
    /// new stream of the same key in the freed slot gets a new id, and a
    /// `RemoveSubscription` of the old registration answers
    /// `UnknownRegistration`, leaving the new stream, its registration and
    /// its grant untouched.
    #[test]
    fn a_reclaimed_registration_never_names_a_later_stream() {
        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let old = detached_subscription(&mut driver, &mut producer, client, 1);
        let freed_id = driver.streams[0].id;
        driver.remove_stream(stream).unwrap();
        let _ = driver.do_work().unwrap();
        assert!(driver.streams.is_empty(), "freed");
        let config = StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: KEY.session_id,
                stream_id: KEY.stream_id,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: false,
            on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
            conflation: None,
        };
        let later = driver.add_stream(config).unwrap();
        let later_id = driver.streams[0].id;
        assert_ne!(later_id, freed_id, "a freed id is never reused");
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 2,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        let _ = driver.do_work().unwrap();
        let new = ledger(&driver, client)[0].registration;
        assert_ne!(new, old, "a registration id is never reused");
        let _ = responses(&mut observer);
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 3,
                registration: old,
            },
        );
        let _ = driver.do_work().unwrap();
        assert_eq!(
            errors(&mut observer),
            [(3, ErrorCode::UnknownRegistration, old)]
        );
        let left: Vec<u64> = driver
            .registrations
            .iter()
            .map(Registration::stream)
            .collect();
        assert_eq!(left, [later_id], "the later stream's registration stays");
        assert!(ledger_names(&driver, client, later_id), "its grant stays");
        assert_eq!(
            driver.stream_state(later).unwrap(),
            crate::embedded::StreamState::Active
        );
    }

    /// The cap: a remote client holds at most `max_exports_per_client`
    /// registrations (its ledger's limit), and the next add is refused,
    /// typed, with `ResourcesUnavailable`; the client is still served.
    #[test]
    fn a_remote_client_is_refused_at_its_ledger_limit() {
        let (mut driver, _stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 2);
        for sequence in 1..=3 {
            write(
                &mut producer,
                Command::AddSubscription {
                    sequence,
                    stream: KEY,
                    lane: Lane::ZERO,
                    role: SubscriberRole::Required,
                },
            );
        }
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(driver.registrations.len(), 2);
        assert!(matches!(
            errors(&mut observer)[..],
            [(3, ErrorCode::ResourcesUnavailable, _)]
        ));
        assert!(
            driver
                .clients
                .iter()
                .any(|slot| slot.id == client && slot.serving())
        );
    }

    fn write(producer: &mut RingProducer, command: Command) {
        let mut bytes = [0u8; karyos_protocol::cnc::MAX_COMMAND_LENGTH];
        let length = command.encode(&mut bytes).unwrap();
        producer.write(command.type_id(), &bytes[..length]).unwrap();
    }

    #[test]
    fn a_malformed_command_retires_but_keeps_the_slot_until_close() {
        let mut driver = driver();
        let (_, mut producer, link) = raw_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        producer.write(0x99, &[0; 8]).unwrap();
        let _ = driver.do_work().unwrap();
        // No response, client retired and told so, slot still charged.
        assert_eq!(observer.receive(), Received::Pending);
        // The error log names the client and the command type.
        let mut records = Vec::new();
        let _ = driver
            .error_log()
            .scan(&mut 0, |record| records.push(record));
        assert_eq!(records.len(), 1);
        assert_eq!(
            (records[0].code, records[0].key),
            (
                crate::diagnostics::ErrorCode::ClientProtocolViolation as u32,
                [driver.clients[0].id, 0x99]
            )
        );
        assert_eq!(driver.clients(), 1);
        assert!(driver.clients[0].consumer.is_none());
        assert!(producer.is_closed());
        assert!(producer.write(1, &[0; 8]).is_err());
        // The producer detaches, then the close flag is set.
        drop(producer);
        link.mark_closed();
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 0);
    }

    /// karyos#637 review: a repeated `receiver_id` decodes, so the decoder
    /// stays linear, and the driver refuses it with `InvalidRoles` once it
    /// has bounded the counts; the client is served, not retired.
    #[test]
    fn a_repeated_receiver_is_refused_by_the_driver() {
        use karyos_protocol::cnc::ErrorCode;
        use karyos_protocol::roles::{PublicationRoles, Strategy};

        let mut driver = EmbeddedDriver::with_config(crate::DriverConfig {
            network: Some(crate::net::NetworkConfig {
                threading: crate::agents::ThreadingMode::Shared,
                ..crate::net::NetworkConfig::default()
            }),
            ..crate::DriverConfig::default()
        })
        .unwrap();
        let (_, mut producer, _link) = raw_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        write(
            &mut producer,
            Command::AddNetworkPublicationWithRoles {
                sequence: 1,
                stream_id: 10,
                allow_unconnected: true,
                concurrent: false,
                uri: karyos_protocol::cnc::ChannelUri::new("karyos:udp?group=239.255.0.10:40000")
                    .unwrap(),
                roles: PublicationRoles {
                    strategy: Strategy::Min,
                    required: vec![77, 77],
                    tags: Vec::new(),
                },
            },
        );
        let _ = driver.do_work().unwrap();
        assert!(matches!(
            responses(&mut observer)[..],
            [Response::Error {
                code: ErrorCode::InvalidRoles,
                ..
            }]
        ));
        assert!(driver.clients[0].consumer.is_some());
        assert!(!producer.is_closed());
    }

    /// #289 P1: a command ring whose largest record cannot carry a command
    /// with the longest URI is refused at start; 8192 bytes is the smallest
    /// power of two that can, and the default.
    #[test]
    fn a_ring_too_small_for_the_largest_command_is_refused() {
        use crate::embedded::DriverConfig;
        assert_eq!(DriverConfig::default().ring_capacity, 8192);
        for ring_capacity in [1024, 4096] {
            assert!(matches!(
                EmbeddedDriver::with_config(DriverConfig {
                    ring_capacity,
                    ..DriverConfig::default()
                }),
                Err(DriverError::InvalidConfig)
            ));
        }
        assert!(EmbeddedDriver::with_config(DriverConfig::default()).is_ok());
    }

    /// W5a: a client's URI commands reach the driver, which refuses them
    /// until W5b serves them; a URI over the command cap is refused by the
    /// client, with nothing submitted.
    #[test]
    fn network_commands_are_refused_until_served() {
        let mut driver = driver();
        let mut client = driver.connect().unwrap();
        assert!(matches!(
            client.add_network_publication(&"k".repeat(513), 10, false),
            Err(karyos_client::ConductorError::UriTooLong)
        ));
        assert!(matches!(
            client.add_network_subscription("", 10, SubscriberRole::Optional),
            Err(karyos_client::ConductorError::EmptyUri)
        ));
        assert!(matches!(
            client.add_network_subscription("karyos:tcp", 10, SubscriberRole::Optional),
            Err(karyos_client::ConductorError::InvalidChannel { .. })
        ));
        // The longest URI a command carries reaches the driver on the
        // default ring (#289 P1): a valid one of exactly 512 bytes.
        let mut long = String::from("karyos:udp?destinations=");
        let mut port = 40_000u32;
        // Destinations until a guard name of 1 to 64 bytes completes 512.
        while long.len() < 512 - "|guard=".len() - 64 {
            if !long.ends_with('=') {
                long.push(';');
            }
            long.push_str(&format!("127.0.0.1:{port}"));
            port += 1;
        }
        long.push_str("|guard=");
        let guard = 512 - long.len();
        long.push_str(&"g".repeat(guard));
        assert_eq!(long.len(), 512);
        let publication = client.add_network_publication(&long, 10, false).unwrap();
        let subscription = client
            .add_network_subscription(
                "karyos:udp?endpoint=127.0.0.1:40124",
                11,
                SubscriberRole::Required,
            )
            .unwrap();
        // One command per client ring and cycle.
        for _ in 0..2 {
            let _ = driver.do_work().unwrap();
        }
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert_eq!(done.len(), 2, "only the two submitted commands: {done:?}");
        for (completion, (sequence, stream)) in
            done.iter().zip([(publication, 10), (subscription, 11)])
        {
            assert_eq!(completion.sequence, sequence);
            assert!(
                matches!(
                    completion.outcome,
                    Outcome::Refused {
                        code: ErrorCode::UnsupportedChannel,
                        detail,
                    } if detail == stream
                ),
                "{:?}",
                completion.outcome
            );
        }
    }

    #[test]
    fn a_retired_client_sees_its_ring_closed() {
        let mut driver = driver();
        let mut client = driver.connect().unwrap();
        let request = client
            .add_publication(
                StreamKey {
                    stream_id: 2,
                    session_id: 1,
                },
                false,
            )
            .unwrap();
        // The driver retires this client as faulty while the broadcast and
        // the driver stay open.
        driver.retire_faulty(0);
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].sequence, request);
        assert!(matches!(done[0].outcome, Outcome::Unknown));
        assert!(matches!(
            client.add_publication(
                StreamKey {
                    stream_id: 2,
                    session_id: 1
                },
                false
            ),
            Err(karyos_client::ConductorError::Closed)
        ));
        assert!(!driver.is_terminal());
        // The slot stays until the client drops its conductor.
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 1);
        drop(client);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 0);
    }

    #[test]
    fn a_retired_client_resolves_pending_under_a_tiny_poll_budget() {
        let mut driver = driver();
        let mut retired = driver.connect().unwrap();
        let mut busy = driver.connect().unwrap();
        let request = retired
            .add_subscription(
                StreamKey {
                    stream_id: 9,
                    session_id: 1,
                },
                SubscriberRole::Optional,
            )
            .unwrap();
        driver.retire_faulty(0);
        // The busy client keeps one response per cycle in the broadcast; the
        // retired client polls one record per cycle and never sees Pending.
        let mut done = Vec::new();
        for _ in 0..3 {
            let _ = busy
                .add_subscription(
                    StreamKey {
                        stream_id: 9,
                        session_id: 1,
                    },
                    SubscriberRole::Optional,
                )
                .unwrap();
            let _ = driver.do_work().unwrap();
            let report = retired.poll(1, |completion| done.push(completion));
            assert!(!report.drained);
            let _ = busy.poll(usize::MAX, |_| {});
        }
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].sequence, request);
        assert!(matches!(done[0].outcome, Outcome::Unknown));
    }

    #[test]
    fn another_clients_registration_cannot_be_removed() {
        let mut driver = driver();
        let mut owner = driver.connect().unwrap();
        let _ = owner
            .add_publication(
                StreamKey {
                    stream_id: 2,
                    session_id: 1,
                },
                false,
            )
            .unwrap();
        let _ = driver.do_work().unwrap();
        let mut handle = None;
        let _ = owner.poll(usize::MAX, |completion| {
            if let Outcome::Publication(publication) = completion.outcome {
                handle = Some(publication);
            }
        });
        let handle = handle.unwrap();
        let registration = handle.origin().unwrap().registration();
        let (intruder, mut producer, _link) = raw_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        write(
            &mut producer,
            Command::RemovePublication {
                sequence: 1,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        else {
            panic!("expected a response");
        };
        assert_eq!(
            Response::decode(type_id, payload).unwrap(),
            Response::Error {
                request: RequestId {
                    client: intruder,
                    sequence: 1
                },
                code: ErrorCode::UnknownRegistration,
                detail: registration,
            }
        );
        assert_eq!(driver.registrations.len(), 1);
        drop(handle);
    }

    #[test]
    fn dropped_handles_do_not_accumulate_registrations() {
        let mut driver = EmbeddedDriver::with_config(crate::embedded::DriverConfig {
            max_pending_per_client: 1,
            max_hand_over: 1,
            ..crate::embedded::DriverConfig::default()
        })
        .unwrap();
        let mut other = self::driver();
        // Reuse the test stream configuration of `driver()`.
        let stream = other.streams.pop().unwrap();
        driver.streams.push(stream);
        let mut client = driver.connect().unwrap();
        for _ in 0..50 {
            let _ = client
                .add_subscription(
                    StreamKey {
                        stream_id: 2,
                        session_id: 1,
                    },
                    SubscriberRole::Optional,
                )
                .unwrap();
            let _ = driver.do_work().unwrap();
            let mut taken = 0;
            let _ = client.poll(usize::MAX, |completion| {
                assert!(matches!(completion.outcome, Outcome::Subscription(_)));
                taken += 1;
            });
            assert_eq!(taken, 1);
            // The handle was dropped inside the callback without remove.
            let _ = driver.do_work().unwrap();
            assert!(driver.registrations.is_empty());
        }
    }

    #[test]
    fn a_queued_remove_survives_other_drops() {
        let mut driver = EmbeddedDriver::with_config(crate::embedded::DriverConfig {
            max_pending_per_client: 1,
            max_hand_over: 1,
            ..crate::embedded::DriverConfig::default()
        })
        .unwrap();
        let mut other = self::driver();
        driver.streams.push(other.streams.pop().unwrap());
        let mut client = driver.connect().unwrap();
        let mut handles = Vec::new();
        for _ in 0..2 {
            let _ = client
                .add_subscription(
                    StreamKey {
                        stream_id: 2,
                        session_id: 1,
                    },
                    SubscriberRole::Required,
                )
                .unwrap();
            let _ = driver.do_work().unwrap();
            let _ = client.poll(usize::MAX, |completion| match completion.outcome {
                Outcome::Subscription(handle) => handles.push(handle),
                other => panic!("unexpected {other:?}"),
            });
        }
        let second = handles.pop().unwrap();
        let first = handles.pop().unwrap();
        let remove = client.remove_subscription(first).unwrap();
        drop(second);
        let _ = driver.do_work().unwrap();
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].sequence, remove);
        assert!(matches!(done[0].outcome, Outcome::Succeeded));
        assert!(driver.registrations.is_empty());
    }

    #[test]
    fn registration_exhaustion_refuses_without_effect() {
        let mut driver = driver();
        driver.next_registration = u64::MAX;
        let (client, mut producer, link) = raw_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        write(
            &mut producer,
            Command::AddPublication {
                sequence: 1,
                stream: StreamKey {
                    stream_id: 2,
                    session_id: 1,
                },
                lane: Lane::ZERO,
                allow_unconnected: false,
            },
        );
        let _ = driver.do_work().unwrap();
        let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        else {
            panic!("expected a response");
        };
        assert_eq!(
            Response::decode(type_id, payload).unwrap(),
            Response::Error {
                request: RequestId {
                    client,
                    sequence: 1
                },
                code: ErrorCode::IdentitiesExhausted,
                detail: 0,
            }
        );
        assert_eq!(link.held(), 0);
        assert!(driver.registrations.is_empty());
        // The publication was not issued: it is still available.
        assert!(
            driver.streams[0]
                .buffer
                .publication_owned()
                .unwrap()
                .is_some()
        );
    }

    /// A join position that does not fit (checked, SPEC.md §14) refuses
    /// the add, local or remote, and leaves no subscriber behind.
    #[test]
    fn a_join_position_that_does_not_fit_refuses_the_subscription() {
        let (mut driver, stream) = driver_with_stream();
        let _first = driver.subscribe(stream, Role::Required).unwrap();
        let mut writer = driver.publication(stream).unwrap();
        let _ = writer.offer(b"moves the head").unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 1);
        driver.streams[0].base = u64::MAX;
        let mut observer = driver.broadcast.receiver();
        let (local, mut local_producer, link) = raw_client(&mut driver);
        let (remote, mut remote_producer) = remote_client(&mut driver, 4);
        let add = |sequence| Command::AddSubscription {
            sequence,
            stream: KEY,
            lane: Lane::ZERO,
            role: SubscriberRole::Required,
        };
        write(&mut local_producer, add(1));
        write(&mut remote_producer, add(2));
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        for (client, sequence) in [(local, 1), (remote, 2)] {
            assert!(
                answers.contains(&Response::Error {
                    request: RequestId { client, sequence },
                    code: ErrorCode::ResourcesUnavailable,
                    detail: 2,
                }),
                "{answers:?}"
            );
        }
        assert_eq!(link.held(), 0);
        assert!(ledger(&driver, remote).is_empty());
        assert_eq!(driver.streams[0].buffer.attached_subscribers(), 1);
        // Control: with the base back, the same adds succeed.
        driver.streams[0].base = 0;
        write(&mut local_producer, add(3));
        write(&mut remote_producer, add(4));
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        assert!(
            !answers
                .iter()
                .any(|answer| matches!(answer, Response::Error { .. })),
            "{answers:?}"
        );
        assert_eq!(link.held(), 1);
        assert_eq!(ledger(&driver, remote).len(), 1);
    }

    /// A heap driver with stream 2 conflated.
    fn driver_with_conflated_stream() -> (EmbeddedDriver, StreamHandle) {
        let mut driver = EmbeddedDriver::new().unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                },
                allow_unconnected: false,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: Some(karyos_sys::conflation::ConflationConfig {
                    keys: 4,
                    value_capacity: 8,
                    journal_capacity: 1024,
                    refresh: false,
                }),
            })
            .unwrap();
        (driver, stream)
    }

    /// Records a view of stream 0's table for remote client `client`, as
    /// `add_conflated` does (a heap driver has no table region to grant);
    /// `sent` as if its descriptor left. Returns its registration.
    fn push_view(driver: &mut EmbeddedDriver, client: u64, sent: bool) -> u64 {
        let (registration, export) = (driver.next_registration, driver.next_export);
        driver.next_registration += 1;
        driver.next_export += 1;
        let (stream, generation) = (driver.streams[0].id, driver.streams[0].generation.get());
        let ledger = remote_ledger(driver, client);
        ledger.push(Grant {
            incarnation: crate::embedded::FIRST_INCARNATION,
            export,
            registration,
            key: registration,
            stream,
            participant: Participant::Conflation,
            state: GrantState::Held,
            sent: false,
            generation,
            fence_at: None,
            fenced: false,
        });
        if sent {
            ledger.mark_sent(export);
        }
        driver.registrations.push(Registration {
            incarnation: crate::embedded::FIRST_INCARNATION,
            id: registration,
            client,
            stream,
            kind: Kind::ConflatedView,
            end: Arc::new(LeaseEnd::default()),
            subscriber: None,
            join: None,
        });
        registration
    }

    /// A view is a remote grant: an in-process client is refused (its view
    /// comes from `subscribe_conflated`), and so is a remote client of a
    /// heap driver, whose table has no region; a stream that is not
    /// conflated is unknown to the command.
    #[test]
    fn a_view_needs_a_remote_client_and_a_region() {
        let (mut driver, _stream) = driver_with_conflated_stream();
        let mut observer = driver.broadcast.receiver();
        let (local, mut local_producer, _link) = raw_client(&mut driver);
        let (remote, mut remote_producer) = remote_client(&mut driver, 4);
        let add = |sequence, stream_id| Command::AddConflatedSubscription {
            sequence,
            stream: StreamKey {
                stream_id,
                session_id: 1,
            },
        };
        write(&mut local_producer, add(1, 2));
        write(&mut remote_producer, add(2, 2));
        write(&mut remote_producer, add(3, 3));
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        for (client, sequence, code, detail) in [
            (local, 1, ErrorCode::ResourcesUnavailable, 2),
            (remote, 2, ErrorCode::ResourcesUnavailable, 2),
            (remote, 3, ErrorCode::UnknownStream, 3),
        ] {
            assert!(
                answers.contains(&Response::Error {
                    request: RequestId { client, sequence },
                    code,
                    detail,
                }),
                "{answers:?}"
            );
        }
        assert!(driver.registrations.is_empty());
        assert!(ledger(&driver, remote).is_empty());
    }

    /// `QueryCutover` answers about log buffer registrations only: a view
    /// is unknown to it.
    #[test]
    fn query_cutover_ignores_a_view() {
        let (mut driver, _stream) = driver_with_conflated_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let registration = push_view(&mut driver, client, true);
        write(
            &mut producer,
            Command::QueryCutover {
                sequence: 1,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        assert_eq!(
            responses(&mut observer),
            vec![Response::Error {
                request: RequestId {
                    client,
                    sequence: 1
                },
                code: ErrorCode::UnknownRegistration,
                detail: registration,
            }]
        );
    }

    /// A cutover neither moves nor fences a sent view: no successor is
    /// reserved for it and no event names it.
    #[test]
    fn a_cutover_neither_moves_nor_fences_a_view() {
        let (mut driver, stream) = driver_with_conflated_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, _producer) = remote_client(&mut driver, 4);
        let registration = push_view(&mut driver, client, true);
        let _ = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        for _ in 0..8 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(driver.streams[0].generation.get(), 1);
        let grants = ledger(&driver, client);
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert!(!grants[0].fenced && grants[0].fence_at.is_none());
        let mut events = Vec::new();
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            if let Ok(event) = karyos_protocol::cnc::Event::decode(type_id, payload) {
                events.push(event);
            }
        }
        assert!(
            !events.iter().any(|event| matches!(
                event,
                karyos_protocol::cnc::Event::SuccessorReady { registration: r, .. }
                | karyos_protocol::cnc::Event::Fenced { registration: r, .. }
                    if *r == registration
            )),
            "{events:?}"
        );
    }

    /// `RemoveSubscription` removes a view whose descriptor never left and
    /// ends its grant.
    #[test]
    fn removing_an_unsent_view_ends_its_grant() {
        let (mut driver, _stream) = driver_with_conflated_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let registration = push_view(&mut driver, client, false);
        let ended = counter(&driver, "grants ended");
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 1,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        assert_eq!(
            responses(&mut observer),
            vec![Response::OperationSucceeded {
                request: RequestId {
                    client,
                    sequence: 1
                },
            }]
        );
        assert!(ledger(&driver, client).is_empty());
        assert!(driver.registrations.is_empty());
        assert_eq!(counter(&driver, "grants ended"), ended + 1);
    }

    /// A fence deadline that cannot be represented (`now` plus the
    /// cutover deadline overflows) gives no successor: the sent grant is
    /// fenced at once (SPEC.md §14), never left waiting forever.
    #[test]
    fn an_unrepresentable_fence_deadline_fences_at_once() {
        let (mut driver, stream) = driver_with_stream();
        driver.config.cutover_deadline = u64::MAX;
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let old = ledger(&driver, client)[0];
        remote_ledger(&mut driver, client).mark_sent(old.export);
        let _ = responses(&mut observer);
        let _ = driver
            .reconfigure_stream(
                stream,
                crate::generations::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                },
            )
            .unwrap();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(ledger(&driver, client).len(), 1);
        let mut events = Vec::new();
        while let Received::Message {
            type_id, payload, ..
        } = observer.receive()
        {
            if let Ok(event) = karyos_protocol::cnc::Event::decode(type_id, payload) {
                events.push(event);
            }
        }
        assert!(
            events.iter().any(|event| matches!(
                event,
                karyos_protocol::cnc::Event::Fenced { registration, .. }
                    if *registration == old.registration
            )),
            "{events:?}"
        );
    }

    fn allocate(sequence: u64, label: &str, stream: u64, participant: u64) -> Command {
        Command::AllocateCounter {
            sequence,
            type_id: 7,
            label: CounterLabel::new(label).unwrap(),
            stream,
            participant,
        }
    }

    /// R-CORE-1: the driver checks a trace point's label again, so a
    /// client that skips its own check cannot store an empty name or one
    /// with a control character; nor key a point to a stream or a
    /// participant. A valid one is published with its id as its value.
    #[test]
    fn the_driver_refuses_a_hostile_trace_point_label() {
        let (mut driver, _stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (_client, mut producer, _link) = raw_client(&mut driver);
        let point = |sequence, label: &str, stream, participant| Command::AllocateCounter {
            sequence,
            type_id: karyos_sys::counters::TYPE_TRACE_POINT,
            label: CounterLabel::new(label).unwrap(),
            stream,
            participant,
        };
        let cases = [
            (point(1, "", 0, 0), ErrorCode::InvalidLabel),
            (point(2, "bell\u{7}", 0, 0), ErrorCode::InvalidLabel),
            (point(3, "next\u{85}line", 0, 0), ErrorCode::InvalidLabel),
            (point(4, "keyed", 9, 0), ErrorCode::UnknownStream),
            (point(5, "keyed", 0, 9), ErrorCode::UnknownRegistration),
        ];
        for (command, expected) in cases {
            write(&mut producer, command);
            let _ = driver.do_work().unwrap();
            match responses(&mut observer)[..] {
                [Response::Error { code, .. }] => assert_eq!(code, expected),
                ref other => panic!("expected one Error, got {other:?}"),
            }
        }
        write(&mut producer, point(6, "fine \"quoted\"", 0, 0));
        let _ = driver.do_work().unwrap();
        let [ref answer] = responses(&mut observer)[..] else {
            panic!("expected one response");
        };
        let (cell, _) = allocated(answer);
        let karyos_sys::counters::CellRead::Allocated { value, .. } = client_cell(&driver, cell)
        else {
            panic!("not allocated");
        };
        assert_eq!(value, 1, "the first id of the instance");
    }

    /// The driver's copies of trace points in its counters region
    /// (karyos#869): label, client and id.
    fn point_names(driver: &EmbeddedDriver) -> Vec<(String, u64, u64)> {
        let reader = driver.counters();
        (0..reader.capacity())
            .filter_map(|index| match reader.read(index) {
                karyos_sys::counters::CellRead::Allocated {
                    metadata, value, ..
                } if metadata.type_id == karyos_sys::counters::TYPE_TRACE_POINT => Some((
                    String::from_utf8_lossy(metadata.label()).into_owned(),
                    metadata.keys.participant,
                    value,
                )),
                _ => None,
            })
            .collect()
    }

    /// karyos#869: the driver keeps its own copy of each trace point, in a
    /// region clients never write. A client rewriting its cell's value
    /// changes the copy neither in name nor in id; the copy goes with the
    /// point's release.
    #[test]
    fn a_trace_points_driver_copy_ignores_a_client_rewrite() {
        let (mut driver, _stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer, _link) = raw_client(&mut driver);
        write(
            &mut producer,
            Command::AllocateCounter {
                sequence: 1,
                type_id: karyos_sys::counters::TYPE_TRACE_POINT,
                label: CounterLabel::new("md.tick").unwrap(),
                stream: 0,
                participant: 0,
            },
        );
        let _ = driver.do_work().unwrap();
        let [ref answer] = responses(&mut observer)[..] else {
            panic!("expected one response");
        };
        let (cell, registration) = allocated(answer);
        assert_eq!(
            point_names(&driver),
            vec![("md.tick".to_owned(), client, 1)]
        );
        driver.client_counters.overwrite(registration, 99);
        let karyos_sys::counters::CellRead::Allocated { value, .. } = client_cell(&driver, cell)
        else {
            panic!("not allocated");
        };
        assert_eq!(value, 99, "the client's own cell is rewritten");
        let _ = driver.do_work().unwrap();
        assert_eq!(
            point_names(&driver),
            vec![("md.tick".to_owned(), client, 1)]
        );
        write(
            &mut producer,
            Command::ReleaseCounter {
                sequence: 2,
                cell,
                registration,
            },
        );
        let _ = driver.do_work().unwrap();
        assert!(point_names(&driver).is_empty());
    }

    /// karyos#869: the copies have cells of their own, past
    /// `counters_capacity`, and a bound: past `max_trace_point_copies` a
    /// point gets no copy and is counted, and a released copy makes room.
    #[test]
    fn trace_point_copies_are_bounded_apart_from_the_driver_counters() {
        let config = crate::DriverConfig {
            max_trace_point_copies: 1,
            ..crate::DriverConfig::default()
        };
        let mut driver = EmbeddedDriver::with_config(config).unwrap();
        assert_eq!(
            driver.counters().capacity(),
            config.counters_capacity + 1,
            "the copies' cells are added to the driver's own"
        );
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer, _link) = raw_client(&mut driver);
        let point = |sequence, label: &str| Command::AllocateCounter {
            sequence,
            type_id: karyos_sys::counters::TYPE_TRACE_POINT,
            label: CounterLabel::new(label).unwrap(),
            stream: 0,
            participant: 0,
        };
        write(&mut producer, point(1, "first"));
        write(&mut producer, point(2, "second"));
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        let answers = responses(&mut observer);
        assert_eq!(answers.len(), 2, "{answers:?}");
        assert_eq!(point_names(&driver), vec![("first".to_owned(), client, 1)]);
        assert_eq!(driver.counters.value(Event::TracePointCopiesDropped), 1);
        let (cell, registration) = allocated(&answers[0]);
        write(
            &mut producer,
            Command::ReleaseCounter {
                sequence: 3,
                cell,
                registration,
            },
        );
        write(&mut producer, point(4, "third"));
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(point_names(&driver), vec![("third".to_owned(), client, 3)]);
    }

    fn client_cell(driver: &EmbeddedDriver, cell: u64) -> karyos_sys::counters::CellRead {
        driver
            .client_counters()
            .read(usize::try_from(cell).unwrap())
    }

    fn allocated(response: &Response) -> (u64, u64) {
        match *response {
            Response::CounterAllocated {
                cell, registration, ..
            } => (cell, registration),
            other => panic!("expected CounterAllocated, got {other:?}"),
        }
    }

    #[test]
    fn a_client_counter_is_keyed_to_its_client_stream_and_participant() {
        let (mut driver, stream) = driver_with_stream();
        let stream_registration = driver.trace_identity(stream).unwrap().registration;
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer, link) = raw_client(&mut driver);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Optional,
            },
        );
        let _ = driver.do_work().unwrap();
        let [Response::SubscriptionReady { registration, .. }] = responses(&mut observer)[..]
        else {
            panic!("expected one SubscriptionReady");
        };
        // Keep the capability held, so the registration stays live.
        assert_eq!(link.held(), 1);
        let stream_id = stream_registration;
        write(&mut producer, allocate(2, "client wide", 0, 0));
        let _ = driver.do_work().unwrap();
        write(
            &mut producer,
            allocate(3, "per subscription", stream_id, registration),
        );
        let _ = driver.do_work().unwrap();
        write(&mut producer, allocate(4, "per stream", stream_id, 0));
        let _ = driver.do_work().unwrap();
        let answered = responses(&mut observer);
        assert_eq!(answered.len(), 3);
        let expected = [
            ("client wide", 0, 0, KIND_CLIENT, client),
            (
                "per subscription",
                stream_id,
                0,
                KIND_SUBSCRIBER,
                registration,
            ),
            ("per stream", stream_id, 0, KIND_CLIENT, client),
        ];
        for (response, (label, key0, lane, kind, key2)) in answered.iter().zip(expected) {
            let (cell, registration) = allocated(response);
            let karyos_sys::counters::CellRead::Allocated {
                metadata,
                value: 0,
                release_pending: false,
            } = client_cell(&driver, cell)
            else {
                panic!("expected an allocated cell");
            };
            assert_eq!(metadata.registration_id, registration);
            assert_eq!(metadata.type_id, 7);
            assert_eq!(metadata.label(), label.as_bytes());
            assert_eq!(
                metadata.keys,
                CounterKeys {
                    stream: key0,
                    lane,
                    kind,
                    participant: key2,
                }
            );
        }
        assert_eq!(driver.client_counters.owned_by(client), Some(3));
    }

    #[test]
    fn a_counter_for_an_unknown_stream_or_a_foreign_participant_is_refused() {
        let (mut driver, stream) = driver_with_stream();
        let stream_registration = driver.trace_identity(stream).unwrap().registration;
        let mut observer = driver.broadcast.receiver();
        let (_owner, mut owner_producer, _owner_link) = raw_client(&mut driver);
        write(
            &mut owner_producer,
            Command::AddPublication {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                allow_unconnected: false,
            },
        );
        let _ = driver.do_work().unwrap();
        let [Response::PublicationReady { registration, .. }] = responses(&mut observer)[..] else {
            panic!("expected one PublicationReady");
        };
        let (client, mut producer, _link) = raw_client(&mut driver);
        let other_stream = stream_registration + 100;
        for (sequence, command) in [
            // A stream registration never issued.
            (1, allocate(1, "x", other_stream, 0)),
            // Another client's participant.
            (2, allocate(2, "x", 0, registration)),
            // A participant never issued.
            (3, allocate(3, "x", 0, registration + 100)),
        ] {
            write(&mut producer, command);
            let _ = driver.do_work().unwrap();
            let [Response::Error { request, code, .. }] = responses(&mut observer)[..] else {
                panic!("expected one Error");
            };
            assert_eq!(request.sequence, sequence);
            let expected = if sequence == 1 {
                ErrorCode::UnknownStream
            } else {
                ErrorCode::UnknownRegistration
            };
            assert_eq!(code, expected);
        }
        // The owner's participant on another stream than the one named.
        let second = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    stream_id: 3,
                    ..driver.streams[0].config
                },
                allow_unconnected: false,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        let second = driver.trace_identity(second).unwrap().registration;
        write(&mut owner_producer, allocate(2, "x", second, registration));
        let _ = driver.do_work().unwrap();
        assert!(matches!(
            responses(&mut observer)[..],
            [Response::Error {
                code: ErrorCode::UnknownRegistration,
                ..
            }]
        ));
        // A retiring stream takes no new counter.
        driver.remove_stream(stream).unwrap();
        write(&mut producer, allocate(4, "x", stream_registration, 0));
        let _ = driver.do_work().unwrap();
        assert!(matches!(
            responses(&mut observer)[..],
            [Response::Error {
                code: ErrorCode::UnknownStream,
                ..
            }]
        ));
        assert_eq!(driver.client_counters.owned_by(client), Some(0));
        let reader = driver.client_counters();
        assert!(
            (0..reader.capacity())
                .all(|cell| reader.read(cell) == karyos_sys::counters::CellRead::Free)
        );
    }

    #[test]
    fn counters_per_client_and_cells_are_bounded() {
        let mut driver = EmbeddedDriver::with_config(crate::embedded::DriverConfig {
            client_counters_capacity: 3,
            max_counters_per_client: 2,
            ..crate::embedded::DriverConfig::default()
        })
        .unwrap();
        let mut observer = driver.broadcast.receiver();
        let (first, mut first_producer, _first_link) = raw_client(&mut driver);
        let (second, mut second_producer, _second_link) = raw_client(&mut driver);
        for sequence in 1..=3 {
            write(&mut first_producer, allocate(sequence, "x", 0, 0));
            let _ = driver.do_work().unwrap();
        }
        let answered = responses(&mut observer);
        assert!(matches!(
            answered[..],
            [
                Response::CounterAllocated { .. },
                Response::CounterAllocated { .. },
                Response::Error {
                    code: ErrorCode::ResourcesUnavailable,
                    ..
                }
            ]
        ));
        // The region has one cell left: the second client takes it, then
        // finds none free, which counts `counters unavailable`.
        let unavailable = counter(&driver, "counters unavailable");
        for sequence in 1..=2 {
            write(&mut second_producer, allocate(sequence, "y", 0, 0));
            let _ = driver.do_work().unwrap();
        }
        assert!(matches!(
            responses(&mut observer)[..],
            [
                Response::CounterAllocated { .. },
                Response::Error {
                    code: ErrorCode::ResourcesUnavailable,
                    ..
                }
            ]
        ));
        assert_eq!(counter(&driver, "counters unavailable"), unavailable + 1);
        // Both refusals are in the error log, keyed by client and reason.
        let mut refused = Vec::new();
        let _ = driver.error_log().scan(&mut 0, |record| {
            if record.code == crate::diagnostics::ErrorCode::CounterAllocationRefused as u32 {
                refused.push(record.key);
            }
        });
        assert_eq!(refused, [[first, 1], [second, 2]]);
        assert_eq!(driver.client_counters.owned_by(first), Some(2));
        assert_eq!(driver.client_counters.owned_by(second), Some(1));
        // A release makes room for the same client again.
        let (cell, registration) = allocated(&answered[0]);
        write(
            &mut first_producer,
            Command::ReleaseCounter {
                sequence: 4,
                cell,
                registration,
            },
        );
        write(&mut first_producer, allocate(5, "x", 0, 0));
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        let answered = responses(&mut observer);
        assert!(matches!(
            answered[..],
            [
                Response::OperationSucceeded { .. },
                Response::CounterAllocated { .. }
            ]
        ));
        // The freed cell was reused with a fresh registration.
        let (reused, fresh) = allocated(&answered[1]);
        assert_eq!(reused, cell);
        assert_ne!(fresh, registration);
    }

    #[test]
    fn a_foreign_or_stale_release_is_a_protocol_violation_and_frees_nothing() {
        // Another client's allocation, the owner's cell with a wrong
        // registration, and a cell the owner does not hold.
        for case in 0..3u64 {
            let mut driver = driver();
            let mut observer = driver.broadcast.receiver();
            let (owner, mut owner_producer, _owner_link) = raw_client(&mut driver);
            write(&mut owner_producer, allocate(1, "owned", 0, 0));
            let _ = driver.do_work().unwrap();
            let [ref response] = responses(&mut observer)[..] else {
                panic!("expected one response");
            };
            let (cell, registration) = allocated(response);
            let (sender, mut producer) = if case == 0 {
                let (intruder, producer, _link) = raw_client(&mut driver);
                (intruder, producer)
            } else {
                (owner, owner_producer)
            };
            let (named_cell, named_registration) = match case {
                0 => (cell, registration),
                1 => (cell, registration + 1),
                _ => (cell + 1, registration),
            };
            write(
                &mut producer,
                Command::ReleaseCounter {
                    sequence: 9,
                    cell: named_cell,
                    registration: named_registration,
                },
            );
            let faulty = counter(&driver, "clients faulty");
            let _ = driver.do_work().unwrap();
            // No response, the sender retired as faulty, the cell intact.
            assert_eq!(responses(&mut observer), Vec::new(), "case {case}");
            assert_eq!(counter(&driver, "clients faulty"), faulty + 1);
            let slot = driver
                .clients
                .iter()
                .find(|slot| slot.id == sender)
                .unwrap();
            assert!(slot.consumer.is_none());
            assert!(matches!(
                client_cell(&driver, cell),
                karyos_sys::counters::CellRead::Allocated {
                    release_pending: false,
                    ..
                }
            ));
            assert_eq!(driver.client_counters.owned_by(owner), Some(1));
            // The violation is in the error log under the sender.
            let mut violations = Vec::new();
            let _ = driver.error_log().scan(&mut 0, |record| {
                if record.code == crate::diagnostics::ErrorCode::ClientProtocolViolation as u32 {
                    violations.push(record.key[0]);
                }
            });
            assert!(violations.contains(&sender), "case {case}");
        }
    }

    #[test]
    fn cells_are_freed_only_when_the_slot_is_removed_after_the_close_flag() {
        let mut driver = driver();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(&mut producer, allocate(1, "kept", 0, 0));
        let _ = driver.do_work().unwrap();
        let [ref response] = responses(&mut observer)[..] else {
            panic!("expected one response");
        };
        let (cell, _) = allocated(response);
        let index = driver
            .clients
            .iter()
            .position(|slot| slot.id == client)
            .unwrap();
        // Retired as faulty (as a timeout or a closed socket would): the
        // cell stays charged.
        driver.retire_faulty(index);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.client_counters.owned_by(client), Some(1));
        assert!(matches!(
            client_cell(&driver, cell),
            karyos_sys::counters::CellRead::Allocated { .. }
        ));
        // The exit proof (the close flag) frees it with the slot.
        driver.clients[index].link.mark_closed();
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 0);
        assert_eq!(driver.client_counters.owned_by(client), Some(0));
        assert_eq!(
            client_cell(&driver, cell),
            karyos_sys::counters::CellRead::Free
        );
    }

    fn take_counter(
        driver: &mut EmbeddedDriver,
        client: &mut ClientConductor,
        stream: u64,
        participant: u64,
    ) -> karyos_client::ClientCounterHandle {
        let sequence = client
            .allocate_counter(9, "messages handled", stream, participant)
            .unwrap();
        let _ = driver.do_work().unwrap();
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        let [completion] = <[_; 1]>::try_from(done).unwrap();
        assert_eq!(completion.sequence, sequence);
        match completion.outcome {
            Outcome::Counter(counter) => counter,
            other => panic!("expected a counter, got {other:?}"),
        }
    }

    #[test]
    fn an_in_process_client_writes_its_counter_and_releases_it() {
        let (mut driver, stream) = driver_with_stream();
        let stream_registration = driver.trace_identity(stream).unwrap().registration;
        let mut client = driver.connect().unwrap();
        let first = take_counter(&mut driver, &mut client, stream_registration, 0);
        assert_eq!(first.increment(4), Ok(4));
        assert_eq!(
            first.increment(u64::MAX),
            Err(karyos_sys::counters::CounterError::Overflow)
        );
        let (cell, registration) = (first.cell() as u64, first.registration());
        let karyos_sys::counters::CellRead::Allocated {
            metadata, value, ..
        } = client_cell(&driver, cell)
        else {
            panic!("expected an allocated cell");
        };
        assert_eq!((metadata.registration_id, value), (registration, 4));
        assert_eq!(metadata.keys.kind, KIND_CLIENT);
        assert_eq!(metadata.keys.stream, stream_registration);
        // `release` queues it; the next poll sends it and the driver frees
        // the cell. The conductor reports nothing for it.
        first.release();
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        let _ = driver.do_work().unwrap();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert!(done.is_empty());
        assert_eq!(client.pending(), 0);
        assert_eq!(
            client_cell(&driver, cell),
            karyos_sys::counters::CellRead::Free
        );
        // Dropping a handle releases it too.
        let second = take_counter(&mut driver, &mut client, 0, 0);
        second.set(11);
        let cell = second.cell() as u64;
        drop(second);
        let _ = client.poll(usize::MAX, |_| {});
        let _ = driver.do_work().unwrap();
        assert_eq!(
            client_cell(&driver, cell),
            karyos_sys::counters::CellRead::Free
        );
        assert_eq!(
            driver.client_counters.owned_by(client.owner().client),
            Some(0)
        );
    }

    /// A stream configured `allow_unconnected` grants it to an in-process
    /// client's publication, which asked without it: an offer with no
    /// subscriber is accepted. On a stream without it the same request's
    /// publication is not connected (SPEC.md §4).
    #[test]
    fn a_streams_allow_unconnected_reaches_a_clients_publication() {
        for allow in [false, true] {
            let (mut driver, _stream) = driver_with_stream_allowing(allow);
            let mut client = driver.connect().unwrap();
            let _ = client.add_publication(KEY, false).unwrap();
            let _ = driver.do_work().unwrap();
            let mut publication = None;
            let _ = client.poll(usize::MAX, |completion| {
                if let Outcome::Publication(handle) = completion.outcome {
                    publication = Some(handle);
                }
            });
            let mut publication = publication.unwrap();
            let outcome = publication.offer(b"alone").unwrap();
            if allow {
                assert!(
                    matches!(outcome, karyos_client::OfferOutcome::Accepted { .. }),
                    "{outcome:?}"
                );
            } else {
                assert_eq!(outcome, karyos_client::OfferOutcome::NotConnected);
            }
        }
    }

    #[test]
    fn a_counter_keyed_to_an_in_process_participant_names_its_lane_and_kind() {
        let (mut driver, stream) = driver_with_stream();
        let stream_registration = driver.trace_identity(stream).unwrap().registration;
        let mut client = driver.connect().unwrap();
        let _ = client.add_publication(KEY, false).unwrap();
        let _ = driver.do_work().unwrap();
        let mut publication = None;
        let _ = client.poll(usize::MAX, |completion| {
            if let Outcome::Publication(handle) = completion.outcome {
                publication = Some(handle);
            }
        });
        let publication = publication.unwrap();
        let registration = publication.origin().unwrap().registration();
        let counter = take_counter(&mut driver, &mut client, stream_registration, registration);
        let karyos_sys::counters::CellRead::Allocated { metadata, .. } =
            client_cell(&driver, counter.cell() as u64)
        else {
            panic!("expected an allocated cell");
        };
        assert_eq!(
            metadata.keys,
            CounterKeys {
                stream: stream_registration,
                lane: 0,
                kind: KIND_PUBLICATION,
                participant: registration,
            }
        );
        drop(publication);
    }

    /// A handle can outlive its conductor: the client's slot goes with the
    /// close flag, but its cells stay charged until the last handle is gone.
    #[test]
    fn a_handle_outliving_its_conductor_keeps_its_cell() {
        let mut driver = driver();
        let mut client = driver.connect().unwrap();
        let id = client.owner().client;
        let kept = take_counter(&mut driver, &mut client, 0, 0);
        let forgotten_release = take_counter(&mut driver, &mut client, 0, 0);
        let (kept_cell, other_cell) = (kept.cell() as u64, forgotten_release.cell() as u64);
        // Released but never sent: the conductor closes first.
        drop(forgotten_release);
        drop(client);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 0);
        assert_eq!(driver.client_counters.owned_by(id), Some(2));
        // A new allocation takes another cell; the old writer still writes
        // only its own.
        let mut other = driver.connect().unwrap();
        let fresh = take_counter(&mut driver, &mut other, 0, 0);
        assert_ne!(fresh.cell() as u64, kept_cell);
        assert_ne!(fresh.cell() as u64, other_cell);
        assert_eq!(kept.increment(2), Ok(2));
        assert!(matches!(
            client_cell(&driver, kept_cell),
            karyos_sys::counters::CellRead::Allocated { value: 2, .. }
        ));
        drop(kept);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.client_counters.owned_by(id), Some(0));
        for cell in [kept_cell, other_cell] {
            assert_eq!(
                client_cell(&driver, cell),
                karyos_sys::counters::CellRead::Free
            );
        }
        drop(fresh);
    }

    #[test]
    fn a_driver_that_stopped_admitting_refuses_connect_and_serves_its_clients() {
        let mut driver = driver();
        assert!(driver.is_admitting());
        let mut client = driver.connect().unwrap();
        driver.stop_admitting();
        driver.stop_admitting();
        assert!(!driver.is_admitting());
        assert!(matches!(driver.connect(), Err(DriverError::NotAdmitting)));
        // The client admitted before is still served.
        let request = client
            .add_publication(
                StreamKey {
                    stream_id: 2,
                    session_id: 1,
                },
                false,
            )
            .unwrap();
        let _ = driver.do_work().unwrap();
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].sequence, request);
        assert!(!matches!(done[0].outcome, Outcome::Unknown));
        assert_eq!(driver.clients(), 1);
        drop(client);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.clients(), 0);
    }

    #[test]
    fn the_terminal_state_serves_nothing_and_makes_pending_unknown() {
        let mut driver = driver();
        let mut client = driver.connect().unwrap();
        let request = client
            .add_publication(
                StreamKey {
                    stream_id: 2,
                    session_id: 1,
                },
                false,
            )
            .unwrap();
        driver.enter_terminal();
        assert!(driver.is_terminal());
        assert_eq!(driver.do_work().unwrap(), 0);
        let mut done = Vec::new();
        let _ = client.poll(usize::MAX, |completion| done.push(completion));
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].sequence, request);
        assert!(matches!(done[0].outcome, Outcome::Unknown));
        assert!(matches!(driver.connect(), Err(DriverError::Terminal)));
    }

    /// A driver with a stream, a raw client and one subscription of it;
    /// returns the client, its producer and the subscription's
    /// registration.
    fn reporting_client(driver: &mut EmbeddedDriver) -> (u64, RingProducer, u64) {
        let (client, mut producer, _link) = raw_client(driver);
        let mut observer = driver.broadcast.receiver();
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                // Required: the stream's slot credit admits one optional
                // reader only, and the driver does not check the role.
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let answered = responses(&mut observer);
        let [Response::SubscriptionReady { registration, .. }] = answered[..] else {
            panic!("expected the subscription, got {answered:?}");
        };
        (client, producer, registration)
    }

    /// A report of `subscription` on the driver's first stream.
    fn reported(driver: &EmbeddedDriver, subscription: u64) -> ReportedLoss {
        ReportedLoss {
            driver: driver.driver_id,
            stream_registration: driver.streams[0].id,
            incarnation: crate::embedded::FIRST_INCARNATION,
            subscription,
            lane: 0,
            from: 4096,
            to: 12_288,
            configured: RejoinPolicyCode::RejoinAtHead,
            applied: RejoinOutcomeCode::ResumedAtHead,
            fallback: None,
        }
    }

    fn losses(driver: &EmbeddedDriver) -> Vec<karyos_sys::diag::LossRecord> {
        let mut records = Vec::new();
        let _ = driver
            .loss_report()
            .scan(&mut 0, |_, record| records.push(record));
        records
    }

    #[test]
    fn a_loss_report_of_a_live_subscription_is_recorded_verified() {
        let mut driver = driver();
        let (client, mut producer, subscription) = reporting_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        let loss = ReportedLoss {
            lane: 0,
            configured: RejoinPolicyCode::Snapshot,
            applied: RejoinOutcomeCode::SnapshotRebuilt,
            ..reported(&driver, subscription)
        };
        write(&mut producer, Command::ReportLoss { sequence: 2, loss });
        let _ = driver.do_work().unwrap();
        assert_eq!(
            responses(&mut observer),
            vec![Response::OperationSucceeded {
                request: RequestId {
                    client,
                    sequence: 2
                }
            }]
        );
        let [record] = losses(&driver)[..] else {
            panic!("expected one loss record");
        };
        let [high, low] = driver.driver_id;
        assert_eq!(
            karyos_sys::diag::LossRecord { time: 0, ..record },
            karyos_sys::diag::LossRecord {
                time: 0,
                kind: crate::diagnostics::LossKind::Overrun as u16,
                reason: 0,
                lane: 0,
                configured_policy: 2,
                applied_policy: 2,
                flags: 0,
                instance: u128::from(high) << 64 | u128::from(low),
                stream_registration: driver.streams[0].id,
                incarnation: 1,
                stream_id: 2,
                from: 4096,
                to: 12_288,
                participant: subscription,
                client,
            }
        );
        assert!(record.time > 0);
        assert_eq!(counter(&driver, "overruns snapshot"), 1);
        assert_eq!(counter(&driver, "loss reports unverified"), 0);
        assert_eq!(counter(&driver, "clients faulty"), 0);
    }

    /// A three-lane aggregate on stream 5, session 1.
    fn three_lanes(driver: &mut EmbeddedDriver) -> crate::embedded::AggregateHandle {
        driver
            .add_aggregate(crate::embedded::AggregateConfig {
                stream: StreamConfig {
                    buffer: LogBufferConfig {
                        term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                        spare_slots: 3,
                        max_subscribers: 4,
                        mtu: DEFAULT_MTU,
                        max_reserved: MIN_TERM_LENGTH / 8,
                        initial_term_id: TermId::new(7),
                        lane: Lane::ZERO,
                        session_id: 1,
                        stream_id: 5,
                        claim_deadline: 100,
                        publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                        schedule_capacity: 0,
                    },
                    allow_unconnected: true,
                    on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                    conflation: None,
                },
                quanta: vec![u64::from(DEFAULT_MTU.next_multiple_of(32)); 3],
            })
            .unwrap()
    }

    /// The lane word selects the lane stream of the aggregate a command
    /// names; a lane the aggregate does not configure is an unknown
    /// stream.
    #[test]
    fn a_command_names_one_lane_of_the_aggregate() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let aggregate = three_lanes(&mut driver);
        let lane = |number| Lane::try_new(number).unwrap();
        let lane_id = |driver: &EmbeddedDriver, number| {
            driver
                .stream_ref(aggregate.lane(lane(number)).unwrap())
                .unwrap()
                .id
        };
        let (client, mut producer, _link) = raw_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        let key = StreamKey {
            stream_id: 5,
            session_id: 1,
        };
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: key,
                lane: lane(2),
                role: SubscriberRole::Optional,
            },
        );
        write(
            &mut producer,
            Command::AddPublication {
                sequence: 2,
                stream: key,
                lane: lane(1),
                allow_unconnected: true,
            },
        );
        write(
            &mut producer,
            Command::AddConcurrentPublication {
                sequence: 3,
                stream: key,
                lane: lane(3),
                allow_unconnected: true,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let [
            Response::SubscriptionReady {
                registration: subscription,
                ..
            },
            Response::PublicationReady {
                registration: publication,
                ..
            },
            Response::Error {
                request,
                code,
                detail,
            },
        ] = answers[..]
        else {
            panic!("{answers:?}");
        };
        let stream_of = |id| {
            driver
                .registrations
                .iter()
                .find(|registration| registration.id == id)
                .unwrap()
                .stream
        };
        assert_eq!(stream_of(subscription), lane_id(&driver, 2));
        assert_eq!(stream_of(publication), lane_id(&driver, 1));
        assert_eq!(
            request,
            RequestId {
                client,
                sequence: 3
            }
        );
        assert_eq!((code, detail), (ErrorCode::UnknownStream, 5));
    }

    /// A loss report names the aggregate's registration and the lane: a
    /// subscription on lane 2 is verified when the report names lane 2,
    /// and a report naming another lane retires the client.
    #[test]
    fn a_loss_report_names_the_aggregate_and_the_lane() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let aggregate = three_lanes(&mut driver);
        let lane = |number| Lane::try_new(number).unwrap();
        let registration = driver
            .stream_ref(aggregate.lane(lane(0)).unwrap())
            .unwrap()
            .id;
        let lane_two = driver
            .stream_ref(aggregate.lane(lane(2)).unwrap())
            .unwrap()
            .id;
        let (client, mut producer, _link) = raw_client(&mut driver);
        let subscription = driver.next_registration;
        driver.next_registration += 1;
        driver.registrations.push(Registration {
            incarnation: crate::embedded::FIRST_INCARNATION,
            id: subscription,
            client,
            stream: lane_two,
            kind: Kind::Subscription,
            end: Arc::new(LeaseEnd::default()),
            subscriber: None,
            join: None,
        });
        let report = |lane| ReportedLoss {
            driver: driver.driver_id,
            stream_registration: registration,
            incarnation: crate::embedded::FIRST_INCARNATION,
            subscription,
            lane,
            from: 0,
            to: 64,
            configured: RejoinPolicyCode::RejoinAtHead,
            applied: RejoinOutcomeCode::ResumedAtHead,
            fallback: None,
        };
        let (two, one) = (report(2), report(1));
        write(
            &mut producer,
            Command::ReportLoss {
                sequence: 1,
                loss: two,
            },
        );
        let _ = driver.do_work().unwrap();
        let [record] = losses(&driver)[..] else {
            panic!("expected one loss record");
        };
        assert_eq!(record.flags, 0);
        assert_eq!((record.stream_registration, record.lane), (registration, 2));
        assert_eq!(record.stream_id, 5);
        write(
            &mut producer,
            Command::ReportLoss {
                sequence: 2,
                loss: one,
            },
        );
        let _ = driver.do_work().unwrap();
        assert_eq!(counter(&driver, "clients faulty"), 1);
    }

    #[test]
    fn a_loss_report_of_an_ended_subscription_is_recorded_unverified() {
        let mut driver = driver();
        let (_, mut producer, subscription) = reporting_client(&mut driver);
        let mut observer = driver.broadcast.receiver();
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration: subscription,
            },
        );
        let loss = reported(&driver, subscription);
        write(&mut producer, Command::ReportLoss { sequence: 3, loss });
        let _ = driver.do_work().unwrap();
        let _ = driver.do_work().unwrap();
        assert_eq!(responses(&mut observer).len(), 2);
        let [record] = losses(&driver)[..] else {
            panic!("expected one loss record");
        };
        assert_eq!(record.flags, crate::diagnostics::LOSS_UNVERIFIED);
        assert_eq!(record.participant, subscription);
        assert_eq!(counter(&driver, "loss reports unverified"), 1);
        assert_eq!(counter(&driver, "overruns rejoin at head"), 1);
        assert_eq!(counter(&driver, "clients faulty"), 0);
    }

    /// Reincarnates the guarded `stream` once (a close, a reopen and a
    /// fresh handle, dropped), so its current incarnation is 2.
    fn reincarnated(driver: &mut EmbeddedDriver, stream: StreamHandle) {
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        // The stream needs a reader to accept the offer the seal is placed
        // after; it goes with the old incarnation.
        let reader = driver
            .subscribe(stream, karyos_sys::log_buffer::Role::Required)
            .unwrap();
        let mut publication = driver.publication(stream).unwrap();
        assert!(matches!(
            publication.offer(b"x").unwrap(),
            karyos_client::OfferOutcome::Accepted { .. }
        ));
        let _ = driver.close_guard(guard, 2).unwrap();
        drop(publication);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        drop(driver.publication(stream).unwrap());
        drop(reader);
        assert_eq!(driver.streams[0].incarnation, 2);
    }

    /// A report on incarnation 2 of `stream_registration`'s lane 0.
    fn reported_on(
        driver: &EmbeddedDriver,
        stream_registration: u64,
        subscription: u64,
    ) -> ReportedLoss {
        ReportedLoss {
            stream_registration,
            incarnation: 2,
            ..reported(driver, subscription)
        }
    }

    /// Serves `loss` from `client` in the cycle that frees the stream, and
    /// returns whether the client is still served.
    fn served_after_free(
        driver: &mut EmbeddedDriver,
        stream: StreamHandle,
        producer: &mut RingProducer,
        client: u64,
        loss: ReportedLoss,
    ) -> bool {
        driver.remove_stream(stream).unwrap();
        write(producer, Command::ReportLoss { sequence: 9, loss });
        let _ = driver.do_work().unwrap();
        assert_eq!(
            driver.stream_state(stream).unwrap(),
            crate::embedded::StreamState::Freed
        );
        driver
            .clients
            .iter()
            .any(|slot| slot.id == client && slot.serving())
    }

    /// #420 re-check: the remote order. A remote subscriber of incarnation
    /// 2 detaches its last grant; in one cycle the driver reclaims its
    /// registration, frees the stream and then serves its `ReportLoss`,
    /// with no registration left to bound it: recorded unverified, the
    /// client kept.
    #[test]
    fn a_remote_loss_report_after_reclaim_and_free_is_unverified() {
        let (mut driver, stream) = driver_with_stream();
        reincarnated(&mut driver, stream);
        let stream_registration = driver.streams[0].id;
        let (client, mut producer) = remote_client(&mut driver, 4);
        let subscription = detached_subscription(&mut driver, &mut producer, client, 1);
        let loss = reported_on(&driver, stream_registration, subscription);
        assert!(served_after_free(
            &mut driver,
            stream,
            &mut producer,
            client,
            loss
        ));
        assert!(driver.registrations.is_empty(), "reclaimed");
        assert_eq!(counter(&driver, "clients faulty"), 0);
        assert_eq!(counter(&driver, "loss reports unverified"), 1);
        assert_eq!(losses(&driver).len(), 1);
    }

    /// #420 re-check: the in-process order. The subscription is removed,
    /// the stream frees, then the report on incarnation 2 is served:
    /// recorded unverified, the client kept.
    #[test]
    fn an_in_process_loss_report_after_remove_and_free_is_unverified() {
        let (mut driver, stream) = driver_with_stream();
        reincarnated(&mut driver, stream);
        let stream_registration = driver.streams[0].id;
        let (client, mut producer, subscription) = reporting_client(&mut driver);
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration: subscription,
            },
        );
        let _ = driver.do_work().unwrap();
        assert!(driver.registrations.is_empty(), "removed");
        let loss = reported_on(&driver, stream_registration, subscription);
        assert!(served_after_free(
            &mut driver,
            stream,
            &mut producer,
            client,
            loss
        ));
        assert_eq!(counter(&driver, "clients faulty"), 0);
        assert_eq!(counter(&driver, "loss reports unverified"), 1);
        assert_eq!(losses(&driver).len(), 1);
    }

    /// The refusals stand on a freed stream too: incarnation 0 and a stream
    /// registration never issued retire the client, recording nothing.
    #[test]
    fn a_loss_report_after_free_still_refuses_what_was_never_issued() {
        type Case = fn(&mut ReportedLoss, u64);
        let cases: [(&str, Case); 3] = [
            ("incarnation 0", |loss, _| loss.incarnation = 0),
            ("stream never issued", |loss, next| {
                loss.stream_registration = next;
            }),
            ("subscription never issued", |loss, _| {
                loss.subscription = u64::MAX;
            }),
        ];
        for (name, case) in cases {
            let (mut driver, stream) = driver_with_stream();
            reincarnated(&mut driver, stream);
            let stream_registration = driver.streams[0].id;
            let (client, mut producer) = remote_client(&mut driver, 4);
            let subscription = detached_subscription(&mut driver, &mut producer, client, 1);
            let mut loss = reported_on(&driver, stream_registration, subscription);
            case(&mut loss, driver.next_stream);
            assert!(
                !served_after_free(&mut driver, stream, &mut producer, client, loss),
                "{name}"
            );
            assert_eq!(counter(&driver, "clients faulty"), 1, "{name}");
            assert_eq!(counter(&driver, "loss reports unverified"), 0, "{name}");
            assert_eq!(losses(&driver), Vec::new(), "{name}");
        }
    }

    #[test]
    fn a_loss_report_of_a_foreign_or_never_issued_identity_is_a_violation() {
        type Case = fn(&mut ReportedLoss, u64);
        let cases: [(&str, Case); 10] = [
            ("another driver instance", |loss, _| loss.driver[1] ^= 1),
            ("incarnation 0", |loss, _| loss.incarnation = 0),
            ("subscription 0", |loss, _| loss.subscription = 0),
            ("subscription never issued", |loss, next| {
                loss.subscription = next;
            }),
            ("stream 0", |loss, _| loss.stream_registration = 0),
            ("stream never issued", |loss, _| {
                loss.stream_registration += 1;
            }),
            ("another incarnation", |loss, _| loss.incarnation = 2),
            ("another stream", |loss, _| loss.stream_registration = 1),
            // Patched below: another client's live subscription, and this
            // client's publication.
            ("another client's subscription", |_, _| {}),
            ("a publication", |_, _| {}),
        ];
        for (name, case) in cases {
            let mut driver = driver();
            // A second stream, issued and live, before the reported one.
            let mut other = self::driver();
            let mut moved = other.streams.pop().unwrap();
            moved.id = driver.next_stream;
            moved.stream_id = 3;
            driver.next_stream += 1;
            driver.streams.insert(0, moved);
            let stream = driver.streams[1].id;
            let (owner, _owner_producer, foreign) = reporting_client(&mut driver);
            let (sender, mut producer, subscription) = reporting_client(&mut driver);
            let mut loss = ReportedLoss {
                stream_registration: stream,
                ..reported(&driver, subscription)
            };
            case(&mut loss, driver.next_registration);
            if name == "another stream" {
                loss.stream_registration = driver.streams[0].id;
            }
            if name == "another client's subscription" {
                loss.subscription = foreign;
                assert_ne!(owner, sender);
            }
            if name == "a publication" {
                let mut observer = driver.broadcast.receiver();
                write(
                    &mut producer,
                    Command::AddPublication {
                        sequence: 5,
                        stream: KEY,
                        lane: Lane::ZERO,
                        allow_unconnected: true,
                    },
                );
                let _ = driver.do_work().unwrap();
                let [Response::PublicationReady { registration, .. }] =
                    responses(&mut observer)[..]
                else {
                    panic!("expected the publication");
                };
                loss.subscription = registration;
            }
            let mut observer = driver.broadcast.receiver();
            let faulty = counter(&driver, "clients faulty");
            write(&mut producer, Command::ReportLoss { sequence: 9, loss });
            let _ = driver.do_work().unwrap();
            // No response, the sender retired as faulty, nothing recorded.
            assert_eq!(responses(&mut observer), Vec::new(), "{name}");
            assert_eq!(counter(&driver, "clients faulty"), faulty + 1, "{name}");
            let slot = driver
                .clients
                .iter()
                .find(|slot| slot.id == sender)
                .unwrap();
            assert!(slot.consumer.is_none(), "{name}");
            assert_eq!(losses(&driver), Vec::new(), "{name}");
            for label in [
                "overruns rejoin at head",
                "loss reports unverified",
                "replay fallbacks",
            ] {
                assert_eq!(counter(&driver, label), 0, "{name}: {label}");
            }
            // The violation is in the error log under the sender and the
            // command type.
            let mut violations = Vec::new();
            let _ = driver.error_log().scan(&mut 0, |record| {
                if record.code == crate::diagnostics::ErrorCode::ClientProtocolViolation as u32 {
                    violations.push(record.key);
                }
            });
            assert_eq!(violations, vec![[sender, 0x08]], "{name}");
        }
    }

    #[test]
    fn overruns_are_counted_by_the_policy_applied() {
        let mut driver = driver();
        let (_, mut producer, subscription) = reporting_client(&mut driver);
        let replay = Some(karyos_protocol::cnc::FallbackReasonCode::NoArchive);
        let reports = [
            (
                RejoinPolicyCode::RejoinAtHead,
                RejoinOutcomeCode::ResumedAtHead,
                None,
            ),
            (
                RejoinPolicyCode::Snapshot,
                RejoinOutcomeCode::SnapshotRebuilt,
                None,
            ),
            (
                RejoinPolicyCode::Snapshot,
                RejoinOutcomeCode::SnapshotFailed,
                None,
            ),
            (RejoinPolicyCode::Close, RejoinOutcomeCode::Closed, None),
            (
                RejoinPolicyCode::Replay,
                RejoinOutcomeCode::ResumedAtHead,
                replay,
            ),
            (
                RejoinPolicyCode::Replay,
                RejoinOutcomeCode::SnapshotFailed,
                replay,
            ),
            (RejoinPolicyCode::Replay, RejoinOutcomeCode::Closed, replay),
            // A replay that recovered: no fallback reason.
            (RejoinPolicyCode::Replay, RejoinOutcomeCode::Replayed, None),
        ];
        for (sequence, (configured, applied, fallback)) in (2..).zip(reports) {
            let loss = ReportedLoss {
                configured,
                applied,
                fallback,
                ..reported(&driver, subscription)
            };
            write(&mut producer, Command::ReportLoss { sequence, loss });
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(counter(&driver, "overruns rejoin at head"), 2);
        assert_eq!(counter(&driver, "overruns snapshot"), 3);
        assert_eq!(counter(&driver, "overruns close"), 2);
        assert_eq!(counter(&driver, "overruns replayed"), 1);
        assert_eq!(counter(&driver, "replay fallbacks"), 3);
        assert_eq!(counter(&driver, "loss reports unverified"), 0);
        let records = losses(&driver);
        assert_eq!(records.len(), 8);
        // A fallback keeps its reason and its secondary's outcome.
        assert_eq!(
            records
                .iter()
                .map(|r| (r.configured_policy, r.applied_policy, r.reason))
                .collect::<Vec<_>>(),
            vec![
                (1, 1, 0),
                (2, 2, 0),
                (2, 3, 0),
                (3, 4, 0),
                (4, 1, 1),
                (4, 3, 1),
                (4, 4, 1),
                (4, 5, 0)
            ]
        );
    }

    /// The host clock of the managed guard tests below, one per test.
    static MANAGED_HOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn managed_host() -> u64 {
        MANAGED_HOST.load(std::sync::atomic::Ordering::Relaxed)
    }
    static DUTY_HOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn duty_host() -> u64 {
        DUTY_HOST.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// karyos#683 (design §§1, 3, 9, "Managed guards"): over the control
    /// path, a managed guard refuses the local commands with
    /// `ManagedGuard`, a managed command on another guard is refused
    /// `NotManaged`, an attach latches and raises the generation, a
    /// recovery cutoff then a recovery reopen open it, and every answer
    /// carries the guard after the command, with its id.
    #[test]
    fn managed_guard_commands_over_the_control_path() {
        use karyos_protocol::cnc::{
            ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest, ManagedView,
        };
        MANAGED_HOST.store(1_000, std::sync::atomic::Ordering::Relaxed);
        let (mut driver, _stream) = driver_with_stream();
        driver.set_host_clock(managed_host);
        let managed = driver.add_managed_guard("replicated").unwrap();
        let local = driver.add_guard("local").unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let id = |sequence| ManagedId {
            session: 5,
            sequence,
        };
        let token = 1 << 63 | 5 << 24;
        let commands = [
            Command::GuardReopen {
                sequence: 1,
                guard: managed.id(),
                expected: 1,
                operation: 1,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
            Command::ManagedGuard {
                sequence: 2,
                guard: local.id(),
                id: id(1),
                request: ManagedRequest::Read,
            },
            Command::ManagedAttach { sequence: 3 },
            Command::ManagedGuard {
                sequence: 4,
                guard: managed.id(),
                id: id(2),
                request: ManagedRequest::Command(ManagedCommand::RecoveryCutoff {
                    generation: 1,
                    token,
                    until: 5_000,
                    grant: 8,
                }),
            },
            // Decided before the attach: stale.
            Command::ManagedGuard {
                sequence: 5,
                guard: managed.id(),
                id: id(3),
                request: ManagedRequest::Command(ManagedCommand::RecoveryReopen {
                    word: 1,
                    generation: 0,
                    token,
                }),
            },
            Command::ManagedGuard {
                sequence: 6,
                guard: managed.id(),
                id: id(4),
                request: ManagedRequest::Command(ManagedCommand::RecoveryReopen {
                    word: 1,
                    generation: 1,
                    token,
                }),
            },
        ];
        let count = commands.len();
        for command in commands {
            write(&mut producer, command);
        }
        let mut answers = Vec::new();
        for _ in 0..count {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let request = |sequence| RequestId { client, sequence };
        let latched = |generation, recovery, cutoff| ManagedView {
            word: 1,
            latched: true,
            generation,
            loss: 1,
            recovery,
            cutoff,
            live: cutoff.is_some(),
        };
        let expected = [
            Response::Error {
                request: request(1),
                code: ErrorCode::ManagedGuard,
                detail: managed.id(),
            },
            Response::Error {
                request: request(2),
                code: ErrorCode::NotManaged,
                detail: local.id(),
            },
            Response::ManagedConfig {
                request: request(3),
                handoff_bound: crate::DriverConfig::default().managed_handoff_bound,
                cutoff_slack: crate::DriverConfig::default().guard_cutoff_slack,
            },
            Response::ManagedState {
                request: request(4),
                outcome: ManagedOutcome::Applied,
                view: latched(1, Some(token), Some(5_000)),
            },
            Response::ManagedState {
                request: request(5),
                outcome: ManagedOutcome::Stale,
                view: latched(1, Some(token), Some(5_000)),
            },
            Response::ManagedState {
                request: request(6),
                outcome: ManagedOutcome::Applied,
                view: ManagedView {
                    word: 2,
                    latched: false,
                    generation: 1,
                    loss: 1,
                    recovery: None,
                    cutoff: Some(5_000),
                    live: true,
                },
            },
        ];
        for answer in expected {
            assert!(answers.contains(&answer), "{answer:?} in {answers:?}");
        }
        // The local transition was refused and audited as refused; the
        // recovery reopen audited as a reopen by the client.
        let audit = driver.guard_audit().records;
        assert!(audit.iter().any(|record| record.guard == managed.id()
            && record.outcome == crate::guards::AuditOutcome::Refused(ErrorCode::ManagedGuard)));
        assert!(audit.iter().any(|record| record.guard == managed.id()
            && record.outcome == crate::guards::AuditOutcome::Reopened
            && record.requester == crate::guards::Requester::Client(client)
            && record.operation == 4));
        // In process, the local commands are refused too.
        assert!(matches!(
            driver.close_guard(managed, 9),
            Err(DriverError::ManagedGuard)
        ));
        assert!(matches!(
            driver.reopen_guard(managed, 2, 9),
            Err(DriverError::ManagedGuard)
        ));
    }

    static CMD_HOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn cmd_host() -> u64 {
        CMD_HOST.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// karyos#683 review: an expiry that a command finds before the duty
    /// does is the driver's own latch, audited as the driver's close, never
    /// under the command's requester and operation.
    #[test]
    fn an_expiry_a_command_finds_is_audited_as_the_drivers_close() {
        use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};
        CMD_HOST.store(10, std::sync::atomic::Ordering::Relaxed);
        let (mut driver, _stream) = driver_with_stream();
        driver.set_host_clock(cmd_host);
        let guard = driver.add_managed_guard("replicated").unwrap();
        let id = |sequence| ManagedId {
            session: 3,
            sequence,
        };
        let token = 1 << 63;
        for (sequence, command) in [
            (
                1,
                ManagedCommand::RecoveryCutoff {
                    generation: 0,
                    token,
                    until: 100,
                    grant: 1,
                },
            ),
            (
                2,
                ManagedCommand::RecoveryReopen {
                    word: 1,
                    generation: 0,
                    token,
                },
            ),
        ] {
            let (outcome, _) = driver
                .managed_guard(guard, id(sequence), ManagedRequest::Command(command))
                .unwrap();
            assert_eq!(outcome, ManagedOutcome::Applied);
        }
        CMD_HOST.store(100, std::sync::atomic::Ordering::Relaxed);
        // No duty ran: the extension finds the expiry, latches, and is
        // refused on the generation it raised.
        let (outcome, view) = driver
            .managed_guard(
                guard,
                id(3),
                ManagedRequest::Command(ManagedCommand::ExtendCutoff {
                    generation: 0,
                    until: 500,
                }),
            )
            .unwrap();
        assert_eq!(
            (outcome, view.latched, view.word),
            (ManagedOutcome::Stale, true, 3)
        );
        let closes: Vec<_> = driver
            .guard_audit()
            .records
            .into_iter()
            .filter(|record| record.outcome == crate::guards::AuditOutcome::Closed)
            .map(|record| (record.requester, record.operation))
            .collect();
        assert_eq!(closes, [(crate::guards::Requester::InProcess, 0)]);
    }

    static BREACH_HOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn breach_host() -> u64 {
        BREACH_HOST.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// karyos#683 (design §4, when the bound breaks): a late exposure a
    /// sender reports on one managed guard latches every managed guard on
    /// the next duty, closing the open ones, and is kept with its times;
    /// `managed_breach_limit` of them within the window disable every
    /// managed guard, whose recovery reopen is then refused.
    #[test]
    fn a_late_exposure_latches_every_managed_guard_and_too_many_disable() {
        use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};
        use karyos_sys::guard_lease::Breach;
        BREACH_HOST.store(10, std::sync::atomic::Ordering::Relaxed);
        let (mut driver, _stream) = driver_with_stream();
        driver.config.managed_breach_limit = 2;
        driver.config.managed_breach_window = 1_000;
        driver.set_host_clock(breach_host);
        let first = driver.add_managed_guard("first").unwrap();
        let second = driver.add_managed_guard("second").unwrap();
        let mut sequence = 0;
        // Opens `guard` under `token` with a cutoff far ahead.
        let mut open = |driver: &mut EmbeddedDriver, guard, token| {
            let read = |driver: &mut EmbeddedDriver, sequence| {
                driver
                    .managed_guard(
                        guard,
                        ManagedId {
                            session: 1,
                            sequence,
                        },
                        ManagedRequest::Read,
                    )
                    .unwrap()
                    .1
            };
            sequence += 1;
            let view = read(driver, sequence);
            let mut run = |command| {
                sequence += 1;
                driver
                    .managed_guard(
                        guard,
                        ManagedId {
                            session: 1,
                            sequence,
                        },
                        ManagedRequest::Command(command),
                    )
                    .unwrap()
                    .0
            };
            let cutoff = run(ManagedCommand::RecoveryCutoff {
                generation: view.generation,
                token,
                until: 1_000_000,
                grant: 1,
            });
            let reopen = run(ManagedCommand::RecoveryReopen {
                word: view.word,
                generation: view.generation,
                token,
            });
            (cutoff, reopen)
        };
        let applied = (ManagedOutcome::Applied, ManagedOutcome::Applied);
        assert_eq!(open(&mut driver, first, 1 << 63 | 1), applied);
        assert_eq!(open(&mut driver, second, 1 << 63 | 2), applied);
        let breach = Breach {
            t0: 20,
            t1: 90,
            cutoff: 1_000_000,
        };
        driver.guards.lease(first).unwrap().report_breach(breach);
        BREACH_HOST.store(30, std::sync::atomic::Ordering::Relaxed);
        let _ = driver.do_work().unwrap();
        for guard in [first, second] {
            assert!(
                !driver.guard_state(guard).unwrap().open,
                "every one latched"
            );
        }
        assert_eq!(
            driver.managed_late_exposures(first).unwrap(),
            (vec![breach], 1, false)
        );
        // Recovered, the first breaches again within the window: disabled,
        // and its next recovery reopen is refused.
        assert_eq!(open(&mut driver, first, 1 << 63 | 3), applied);
        driver.guards.lease(first).unwrap().report_breach(breach);
        BREACH_HOST.store(40, std::sync::atomic::Ordering::Relaxed);
        let _ = driver.do_work().unwrap();
        let (_, count, disabled) = driver.managed_late_exposures(first).unwrap();
        assert_eq!((count, disabled), (2, true));
        assert_eq!(
            open(&mut driver, first, 1 << 63 | 4),
            (ManagedOutcome::Applied, ManagedOutcome::Condition)
        );
        // The driver treats its managed guards as one route (design §4):
        // the other is disabled with it.
        assert_eq!(
            open(&mut driver, second, 1 << 63 | 5),
            (ManagedOutcome::Applied, ManagedOutcome::Condition)
        );
        assert!(driver.managed_late_exposures(second).unwrap().2);
    }

    /// karyos#683 (design §3, "Driver-owned expiry"): with no agent at all,
    /// the driver's duty closes an open managed guard at its cutoff,
    /// latches it, and seals its streams' close; an extension that arrives
    /// after the cutoff is refused, and a host clock that steps back latches
    /// as a fault.
    #[test]
    fn the_duty_latches_a_managed_guard_at_its_cutoff() {
        use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};
        DUTY_HOST.store(100, std::sync::atomic::Ordering::Relaxed);
        let (mut driver, _stream) = driver_with_stream();
        driver.set_host_clock(duty_host);
        let guard = driver.add_managed_guard("replicated").unwrap();
        let id = ManagedId {
            session: 1,
            sequence: 1,
        };
        let run = |driver: &mut EmbeddedDriver, request| {
            driver.managed_guard(guard, id, request).unwrap()
        };
        let (outcome, _) = run(
            &mut driver,
            ManagedRequest::Command(ManagedCommand::RecoveryCutoff {
                generation: 0,
                token: 1 << 63,
                until: 1_000,
                grant: 1,
            }),
        );
        assert_eq!(outcome, ManagedOutcome::Applied);
        let (outcome, view) = run(
            &mut driver,
            ManagedRequest::Command(ManagedCommand::RecoveryReopen {
                word: 1,
                generation: 0,
                token: 1 << 63,
            }),
        );
        assert_eq!(
            (outcome, view.word, view.latched),
            (ManagedOutcome::Applied, 2, false)
        );
        // Before the cutoff the duty leaves it open.
        DUTY_HOST.store(999, std::sync::atomic::Ordering::Relaxed);
        let _ = driver.do_work().unwrap();
        assert!(driver.guard_state(guard).unwrap().open);
        // At it, the duty closes and latches it, with nothing asked.
        DUTY_HOST.store(1_000, std::sync::atomic::Ordering::Relaxed);
        let _ = driver.do_work().unwrap();
        // An expiry a command finds is the driver's own close, never
        // audited under the command (karyos#683 review).
        assert!(!driver.guard_audit().records.iter().any(|record| {
            record.outcome == crate::guards::AuditOutcome::Closed
                && record.requester == crate::guards::Requester::Client(0)
        }));
        let state = driver.guard_state(guard).unwrap();
        assert_eq!((state.epoch, state.open), (3, false));
        let (_, view) = run(&mut driver, ManagedRequest::Read);
        assert_eq!((view.latched, view.generation, view.loss), (true, 1, 1));
        assert!(driver.guard_audit().records.iter().any(|record| {
            record.guard == guard.id()
                && record.outcome == crate::guards::AuditOutcome::Closed
                && record.requester == crate::guards::Requester::InProcess
        }));
        // A grant that arrives after the cutoff extends nothing.
        let (outcome, _) = run(
            &mut driver,
            ManagedRequest::Command(ManagedCommand::ExtendCutoff {
                generation: 0,
                until: 9_000,
            }),
        );
        assert_eq!(outcome, ManagedOutcome::Stale);
        // A host clock that steps back is a fault: every managed guard
        // latches again, raising its generation.
        DUTY_HOST.store(500, std::sync::atomic::Ordering::Relaxed);
        let _ = driver.do_work().unwrap();
        let (_, view) = run(&mut driver, ManagedRequest::Read);
        assert_eq!((view.latched, view.generation, view.loss), (true, 2, 2));
    }

    /// `GuardClose` and `GuardReopen` from an admitted client (G1): the
    /// answer carries the guard's word, a stale reopen carries the current
    /// word, an unknown guard is refused, and every command is audited
    /// with the client as requester.
    #[test]
    fn guard_commands_transition_and_audit() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let id = guard.id();
        for command in [
            Command::GuardReopen {
                sequence: 1,
                guard: id,
                expected: 1,
                operation: 70,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
            Command::GuardReopen {
                sequence: 2,
                guard: id,
                expected: 1,
                operation: 71,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
            Command::GuardClose {
                sequence: 3,
                guard: id,
                operation: 72,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
            Command::GuardClose {
                sequence: 4,
                guard: 99,
                operation: 73,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
        ] {
            write(&mut producer, command);
        }
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let request = |sequence| RequestId { client, sequence };
        let state = |epoch: u64| karyos_sys::guard::GuardState {
            epoch,
            open: epoch.is_multiple_of(2),
        };
        assert!(
            answers.contains(&Response::GuardState {
                request: request(1),
                guard: id,
                state: state(2),
            }),
            "{answers:?}"
        );
        assert!(
            answers.contains(&Response::Error {
                request: request(2),
                code: ErrorCode::GuardNotClosedAt,
                detail: 5,
            }),
            "{answers:?}"
        );
        assert!(
            answers.contains(&Response::GuardState {
                request: request(3),
                guard: id,
                state: state(3),
            }),
            "{answers:?}"
        );
        assert!(
            answers.contains(&Response::Error {
                request: request(4),
                code: ErrorCode::UnknownGuard,
                detail: 99,
            }),
            "{answers:?}"
        );
        assert_eq!(driver.guard_state(guard).unwrap(), state(3));
        let audit = driver.guard_audit();
        assert_eq!(audit.overwritten, 0);
        let operations: Vec<_> = audit
            .records
            .iter()
            .map(|record| (record.operation, record.requester, record.outcome))
            .collect();
        let by = crate::guards::Requester::Client(client);
        assert_eq!(
            operations,
            [
                (70, by, crate::guards::AuditOutcome::Reopened),
                (
                    71,
                    by,
                    crate::guards::AuditOutcome::Refused(ErrorCode::GuardNotClosedAt)
                ),
                (72, by, crate::guards::AuditOutcome::Closed),
                (
                    73,
                    by,
                    crate::guards::AuditOutcome::Refused(ErrorCode::UnknownGuard)
                ),
            ]
        );
    }

    /// karyos#738: `GuardCloseAt` from an admitted client closes a guard
    /// open at the expected epoch, and refuses one that moved since with
    /// `GuardNotOpenAt` and the current word; both are audited.
    #[test]
    fn a_guard_close_at_an_epoch_refuses_a_guard_that_moved() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let id = guard.id();
        let close_at = |sequence, expected, operation| Command::GuardCloseAt {
            sequence,
            guard: id,
            expected,
            operation,
            operator: karyos_protocol::cnc::NO_OPERATOR,
            parameters: 0,
        };
        for command in [
            Command::GuardReopen {
                sequence: 1,
                guard: id,
                expected: 1,
                operation: 80,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
            close_at(2, 2, 81),
            close_at(3, 2, 82),
        ] {
            write(&mut producer, command);
        }
        let mut answers = Vec::new();
        for _ in 0..4 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let request = |sequence| RequestId { client, sequence };
        assert!(
            answers.contains(&Response::GuardState {
                request: request(2),
                guard: id,
                state: karyos_sys::guard::GuardState {
                    epoch: 3,
                    open: false,
                },
            }),
            "{answers:?}"
        );
        // Closed at 3 since: the word of (3, closed) is 6.
        assert!(
            answers.contains(&Response::Error {
                request: request(3),
                code: ErrorCode::GuardNotOpenAt,
                detail: 6,
            }),
            "{answers:?}"
        );
        let audit = driver.guard_audit();
        let outcomes: Vec<_> = audit
            .records
            .iter()
            .map(|record| (record.operation, record.outcome))
            .collect();
        assert_eq!(
            outcomes,
            [
                (80, crate::guards::AuditOutcome::Reopened),
                (81, crate::guards::AuditOutcome::Closed),
                (
                    82,
                    crate::guards::AuditOutcome::Refused(ErrorCode::GuardNotOpenAt)
                ),
            ]
        );
    }

    /// karyos#740 (R-CORE-21): `RateChange` from an admitted client. The
    /// safety path tightens and an administrator loosens, the version
    /// moves, a stale version, a loosening on the safety path, a policy
    /// below the reserve and an invalid policy come back with their codes
    /// and details, an unknown key is `UnknownStream`, and every request
    /// that names the guarded stream is audited with the client (or its
    /// operator) and the command's digest.
    #[test]
    fn a_rate_change_command_moves_the_version_and_is_audited() {
        use crate::guards::{AuditOutcome, GuardRate, RateAuthority, Requester};
        use karyos_protocol::cnc::{RateAuthority as Wire, rate_parameters};
        use karyos_sys::rate_limit::{Rate, RatePolicy};

        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        let policy = |per_second, burst| RatePolicy {
            messages: Rate { per_second, burst },
            bytes: None,
        };
        driver
            .guard_stream(
                stream,
                guard,
                4,
                Some(GuardRate::publication(policy(100, 10)).with_reserve(Rate {
                    per_second: 5,
                    burst: 2,
                })),
            )
            .unwrap();
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let key = StreamKey {
            stream_id: 2,
            session_id: 1,
        };
        let key_word = 2 | (1 << 32);
        let none = karyos_protocol::cnc::NO_OPERATOR;
        let asks = [
            // (sequence, expected, authority, operator, policy)
            (1, 1, Wire::Safety, none, policy(50, 10)),
            (2, 1, Wire::Safety, none, policy(40, 10)),
            (3, 2, Wire::Safety, 1000, policy(60, 10)),
            (4, 2, Wire::Safety, none, policy(4, 10)),
            (5, 2, Wire::Administrator, 1000, policy(200, 20)),
            (6, 3, Wire::Administrator, none, policy(0, 0)),
        ];
        let digest =
            |(_, expected, authority, operator, policy): (u64, u64, Wire, u64, RatePolicy),
             operation| {
                rate_parameters(key, expected, authority, operation, operator, &policy)
            };
        for ask in asks {
            let (sequence, expected, authority, operator, policy) = ask;
            write(
                &mut producer,
                Command::RateChange {
                    sequence,
                    stream: key,
                    expected,
                    authority,
                    operation: 90 + sequence,
                    operator,
                    parameters: digest(ask, 90 + sequence),
                    policy,
                },
            );
        }
        let unknown = StreamKey {
            stream_id: 9,
            session_id: 1,
        };
        write(
            &mut producer,
            Command::RateChange {
                sequence: 7,
                stream: unknown,
                expected: 3,
                authority: Wire::Administrator,
                operation: 97,
                operator: none,
                parameters: 0,
                policy: policy(10, 10),
            },
        );
        let mut answers = Vec::new();
        for _ in 0..8 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let request = |sequence| RequestId { client, sequence };
        let error = |sequence, code, detail| Response::Error {
            request: request(sequence),
            code,
            detail,
        };
        let state = |sequence, version| Response::RateState {
            request: request(sequence),
            stream: key,
            version,
        };
        for expected in [
            state(1, 2),
            error(2, ErrorCode::RateVersionMismatch, 2),
            error(3, ErrorCode::RateNotATightening, key_word),
            error(4, ErrorCode::RateReserveCrossed, key_word),
            state(5, 3),
            error(6, ErrorCode::RateInvalidPolicy, key_word),
            error(7, ErrorCode::UnknownStream, 9 | (1 << 32)),
        ] {
            assert!(answers.contains(&expected), "{expected:?} in {answers:?}");
        }
        let audit: Vec<_> = driver
            .guard_audit()
            .records
            .iter()
            .map(|record| {
                (
                    record.operation,
                    record.before,
                    record.after,
                    record.requester,
                    record.outcome,
                    record.parameters,
                )
            })
            .collect();
        let by = Requester::Client(client);
        let operator = Requester::Operator { client, uid: 1000 };
        let refused = AuditOutcome::Refused;
        assert_eq!(
            audit,
            [
                (
                    91,
                    1,
                    2,
                    by,
                    AuditOutcome::RateChanged {
                        authority: RateAuthority::Safety
                    },
                    digest(asks[0], 91)
                ),
                (
                    92,
                    2,
                    2,
                    by,
                    refused(ErrorCode::RateVersionMismatch),
                    digest(asks[1], 92)
                ),
                (
                    93,
                    2,
                    2,
                    operator,
                    refused(ErrorCode::RateNotATightening),
                    digest(asks[2], 93)
                ),
                (
                    94,
                    2,
                    2,
                    by,
                    refused(ErrorCode::RateReserveCrossed),
                    digest(asks[3], 94)
                ),
                (
                    95,
                    2,
                    3,
                    operator,
                    AuditOutcome::RateChanged {
                        authority: RateAuthority::Administrator
                    },
                    digest(asks[4], 95)
                ),
                (
                    96,
                    3,
                    3,
                    by,
                    refused(ErrorCode::RateInvalidPolicy),
                    digest(asks[5], 96)
                ),
            ]
        );
        // The embedded API sees the version the commands left.
        assert_eq!(
            driver.change_rate_policy(stream, 3, policy(200, 20), (RateAuthority::Safety, 98)),
            Ok(3)
        );
    }

    /// M10: a client acting for an operator names the operator's uid and
    /// the request's parameters digest; the driver's audit and the tools'
    /// audit ring record both, with the client, and a command without an
    /// operator (`NO_OPERATOR`) stays the client's own. Root's uid 0 is an
    /// operator: the ring tells it by `requester_kind` 2, not by word 8.
    #[test]
    fn an_operator_command_is_audited_with_its_uid_and_digest() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let id = guard.id();
        let reopen = karyos_protocol::cnc::guard_parameters(id, 1, 80, 1000, b"open");
        let none = karyos_protocol::cnc::NO_OPERATOR;
        let close = karyos_protocol::cnc::guard_parameters(id, 0, 81, none, b"");
        let root = karyos_protocol::cnc::guard_parameters(id, 0, 82, 0, b"");
        for command in [
            Command::GuardReopen {
                sequence: 1,
                guard: id,
                expected: 1,
                operation: 80,
                operator: 1000,
                parameters: reopen,
            },
            Command::GuardClose {
                sequence: 2,
                guard: id,
                operation: 81,
                operator: none,
                parameters: close,
            },
            // Root's uid 0 is an operator, not none.
            Command::GuardClose {
                sequence: 3,
                guard: id,
                operation: 82,
                operator: 0,
                parameters: root,
            },
        ] {
            write(&mut producer, command);
        }
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        let audit: Vec<_> = driver
            .guard_audit()
            .records
            .iter()
            .map(|record| (record.operation, record.requester, record.parameters))
            .collect();
        assert_eq!(
            audit,
            [
                (
                    80,
                    crate::guards::Requester::Operator { client, uid: 1000 },
                    reopen
                ),
                (81, crate::guards::Requester::Client(client), close),
                (
                    82,
                    crate::guards::Requester::Operator { client, uid: 0 },
                    root
                ),
            ]
        );
        let mut cursor = 0;
        let mut ring = Vec::new();
        let _ = driver.guard_audit_ring().scan(&mut cursor, |_, record| {
            ring.push((
                record.operation,
                record.requester_kind,
                record.requester,
                record.operator,
                record.parameters,
            ));
        });
        assert_eq!(
            ring,
            [
                (80, 2, client, 1000, reopen),
                (81, 1, client, 0, close),
                (82, 2, client, 0, root)
            ]
        );
    }

    /// The embedded API (G1, in process): the same transitions and audit.
    #[test]
    fn guard_api_transitions_and_audit() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        assert_eq!(driver.guard("orders"), Some(guard));
        assert_eq!(driver.guard("quotes"), None);
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        assert_eq!(
            driver.close_guard(guard, 2),
            Ok(karyos_sys::guard::Closed::Now { epoch: 3 })
        );
        assert_eq!(
            driver.close_guard(guard, 3),
            Ok(karyos_sys::guard::Closed::Already { epoch: 3 })
        );
        let (mut other, _) = driver_with_stream();
        assert_eq!(other.close_guard(guard, 4), Err(DriverError::UnknownGuard));
        let audit = driver.guard_audit();
        assert_eq!(audit.records.len(), 3);
        assert!(
            audit
                .records
                .iter()
                .all(|record| record.requester == crate::guards::Requester::InProcess)
        );
        assert_eq!(other.guard_audit().records.len(), 1);
    }

    /// A reopen beyond the last epoch is refused with `GuardExhausted`
    /// over CnC; the guard stays closed, and the refusal is audited.
    #[test]
    fn a_guard_at_its_last_epoch_cannot_reopen() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        let last = karyos_sys::guard::MAX_EPOCH;
        let word = karyos_sys::guard::encode(karyos_sys::guard::GuardState {
            epoch: last,
            open: false,
        })
        .unwrap();
        driver.guards.set_word(guard, word);
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::GuardReopen {
                sequence: 1,
                guard: guard.id(),
                expected: last,
                operation: 5,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        assert!(
            answers.contains(&Response::Error {
                request: RequestId {
                    client,
                    sequence: 1
                },
                code: ErrorCode::GuardExhausted,
                detail: guard.id(),
            }),
            "{answers:?}"
        );
        assert_eq!(
            driver.guard_state(guard).unwrap(),
            karyos_sys::guard::GuardState {
                epoch: last,
                open: false
            }
        );
        let audit = driver.guard_audit();
        let record = audit.records.last().unwrap();
        assert_eq!(
            (record.guard, record.before, record.after, record.outcome),
            (
                guard.id(),
                word,
                word,
                crate::guards::AuditOutcome::Refused(ErrorCode::GuardExhausted)
            )
        );
    }

    /// A corrupt guard word is refused, never opened, and reported in the
    /// error log (G2).
    #[test]
    fn a_corrupt_guard_word_is_reported() {
        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        // An open bit on an odd epoch.
        let word = (3 << 1) | 1;
        driver.guards.set_word(guard, word);
        assert_eq!(
            driver.close_guard(guard, 1),
            Err(DriverError::Guard(karyos_sys::guard::GuardError::Corrupt {
                word
            }))
        );
        let mut records = Vec::new();
        let _ = driver
            .error_log()
            .scan(&mut 0, |record| records.push(record));
        assert!(
            records.iter().any(|record| record.code
                == crate::diagnostics::ErrorCode::GuardWordCorrupt as u32
                && record.key == [guard.id(), word]),
            "{records:?}"
        );
    }

    /// A client's `GuardClose` seals the streams the guard binds, as the
    /// embedded API does.
    #[test]
    fn a_client_guard_close_seals_the_guarded_stream() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let (_client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::GuardClose {
                sequence: 1,
                guard: guard.id(),
                operation: 9,
                operator: karyos_protocol::cnc::NO_OPERATOR,
                parameters: 0,
            },
        );
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(
            driver.seal_reason(stream).unwrap(),
            Some(karyos_sys::log_buffer::SealReason::GuardClosed)
        );
    }

    /// A client's `GuardClose` replaces the answer of the close before it, as the
    /// embedded API does: a sender that ended settled is not in the new one, and
    /// one that is not settled is (karyos#1758).
    #[test]
    fn a_client_guard_close_replaces_the_answer_of_the_one_before() {
        use karyos_sys::applied_epoch::Applied;

        let (mut driver, _stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let (_client, mut producer) = remote_client(&mut driver, 4);
        let mut close = |driver: &mut EmbeddedDriver, sequence| {
            write(
                &mut producer,
                Command::GuardClose {
                    sequence,
                    guard: guard.id(),
                    operation: 9,
                    operator: karyos_protocol::cnc::NO_OPERATOR,
                    parameters: 0,
                },
            );
            for _ in 0..3 {
                let _ = driver.do_work().unwrap();
            }
        };
        let mut senders = Vec::new();
        for in_flight in [0, 1] {
            let (sender, cell) = driver.register_guard_sender(guard).unwrap();
            senders.push((sender, cell, in_flight));
        }
        close(&mut driver, 1);
        for (sender, cell, in_flight) in &senders {
            cell.publish(Applied {
                epoch: 3,
                positions: [0; 4],
                in_flight: *in_flight,
            });
            driver.deregister_guard_sender(*sender).unwrap();
        }
        let ids = |driver: &mut EmbeddedDriver, epoch| -> Vec<_> {
            let ack = driver.close_guard_ack(guard, epoch).unwrap();
            ack.senders.into_iter().map(|(id, _)| id).collect()
        };
        assert_eq!(ids(&mut driver, 3), [senders[0].0, senders[1].0]);
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        close(&mut driver, 2);
        assert_eq!(ids(&mut driver, 5), [senders[1].0]);
    }

    /// Review of #207, P1-1: the control path issues no publication on a
    /// guarded stream (its binding exists only in process), for an
    /// in-process client and a remote one alike.
    /// Every message a timed lane's handle accepts leaves its entry in the
    /// lane's schedule ring, in order: the position of its first frame and
    /// its requested time; a full ring back pressures until the sender
    /// releases a slot (timed-tx.md section 2).
    #[test]
    fn timed_offers_leave_their_entries_in_the_ring() {
        let (mut driver, stream) = driver_with_timed_stream();
        let _reader = driver.subscribe(stream, Role::Required).unwrap();
        let mut publication = driver.publication(stream).unwrap();
        let mut accepted = Vec::new();
        for time in [5, 9, 9, 40] {
            let karyos_client::OfferOutcome::Accepted { position, .. } =
                publication.offer_at(b"timed", time).unwrap()
            else {
                panic!("not accepted");
            };
            accepted.push((position, time));
        }
        assert_eq!(
            publication.offer_at(b"timed", 41).unwrap(),
            karyos_client::OfferOutcome::BackPressured,
            "four entries fill a ring of four"
        );
        let ring = driver.streams[0].buffer.schedule_ring().unwrap();
        let mut sender = karyos_sys::schedule_ring::ScheduleReader::attach(ring).unwrap();
        for (position, time) in accepted {
            let entry = sender.peek(ring, 0, u64::MAX).unwrap().unwrap();
            assert_eq!((entry.position, entry.time), (position, time));
            sender.advance().unwrap();
            sender.release(ring).unwrap();
        }
        assert_eq!(sender.peek(ring, 0, u64::MAX).unwrap(), None);
        assert!(matches!(
            publication.offer_at(b"timed", 41).unwrap(),
            karyos_client::OfferOutcome::Accepted { .. }
        ));
    }

    /// The driver's uid, as admission proves every client's (Linux).
    #[cfg(target_os = "linux")]
    fn own_uid_for_tests() -> u32 {
        karyos_sys::ipc::own_uid()
    }

    /// Off Linux the audit names no uid.
    #[cfg(not(target_os = "linux"))]
    fn own_uid_for_tests() -> u32 {
        0
    }

    /// The answer to `client`'s `AddPublication` of [`KEY`] after a few
    /// duties.
    fn add_timed_publication(
        driver: &mut EmbeddedDriver,
        producer: &mut RingProducer,
    ) -> Vec<Response> {
        let mut observer = driver.broadcast.receiver();
        write(
            producer,
            Command::AddPublication {
                sequence: 1,
                stream: KEY,
                allow_unconnected: true,
                lane: Lane::ZERO,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        answers
    }

    /// T-x2 (timed-tx.md section 11): a timed lane's handle is granted over
    /// the control path to a client of the in-process command ring, its
    /// settings fixed and written into the ring's binding first, so the
    /// handle reads them and they no longer change.
    #[test]
    fn a_timed_stream_grants_cnc_publications_with_their_binding() {
        let options = karyos_client::schedule::ScheduleOptions::default()
            .with_max_horizon(5_000)
            .with_lateness_tolerance(7);
        let (mut driver, stream) = driver_with_timed_stream_scheduled(options);
        let (client, mut producer, _link) = raw_client(&mut driver);
        let answers = add_timed_publication(&mut driver, &mut producer);
        assert!(
            answers.iter().any(|answer| matches!(
                answer,
                Response::PublicationReady {
                    request: RequestId { client: c, sequence: 1 },
                    ..
                } if *c == client
            )),
            "{answers:?}"
        );
        let ring = driver.schedule_ring(stream).unwrap().unwrap();
        assert_eq!(
            karyos_sys::schedule_ring::binding(ring),
            Ok(options.binding())
        );
        // Fixed from the grant on.
        assert!(matches!(
            driver.schedule_stream(stream, karyos_client::schedule::ScheduleOptions::default()),
            Err(DriverError::InvalidConfig)
        ));
    }

    /// T-x2 (timed-tx.md section 11, TT-6a interim): a `Monotonic` lane is
    /// granted to a remote client only in the driver's time namespace; one
    /// the driver cannot prove so is refused with `InvalidPublicationMode`,
    /// the detail its namespace code, and nothing is fixed.
    #[test]
    fn a_monotonic_timed_stream_refuses_a_remote_client_outside_its_namespace() {
        let (mut driver, stream) = driver_with_timed_stream();
        let ring = |driver: &EmbeddedDriver| {
            karyos_sys::schedule_ring::binding(driver.schedule_ring(stream).unwrap().unwrap())
        };
        let before = ring(&driver);
        let (client, mut producer) = remote_client(&mut driver, 4);
        let answers = add_timed_publication(&mut driver, &mut producer);
        let unknown = TimeNamespace::Unknown.code();
        assert!(
            answers.iter().any(|answer| matches!(
                answer,
                Response::Error {
                    request: RequestId { client: c, sequence: 1 },
                    code: ErrorCode::InvalidPublicationMode,
                    detail,
                } if *c == client && *detail == unknown
            )),
            "{answers:?}"
        );
        // Nothing was written: the ring's binding is as before.
        assert_eq!(ring(&driver), before);
    }

    /// Owner item 58: a client in a time namespace proven *different*, two
    /// distinct namespace files (device and inode), is refused a
    /// `Monotonic` lane with its own code, apart from the unknown case
    /// above; the same file is granted. The process harness cannot create
    /// a time namespace unprivileged (tests/network_processes.rs), so the
    /// pair is compared here.
    #[test]
    fn a_monotonic_timed_stream_refuses_a_client_in_another_time_namespace() {
        use crate::trace_journals::compare_time_namespaces;

        let driver = (0x2a, 4_026_531_834);
        let other = (0x2a, 4_026_532_517);
        let different = compare_time_namespaces(Some(driver), Some(other));
        assert_eq!(different, TimeNamespace::Different);
        assert_eq!(
            super::monotonic_grantable(different),
            Err(TimeNamespace::Different.code())
        );
        assert_ne!(
            TimeNamespace::Different.code(),
            TimeNamespace::Unknown.code()
        );
        // The same inode on another device is another namespace too.
        assert_eq!(
            compare_time_namespaces(Some((0x2b, driver.1)), Some(driver)),
            TimeNamespace::Different
        );
        let same = compare_time_namespaces(Some(driver), Some(driver));
        assert_eq!(same, TimeNamespace::Same);
        assert_eq!(super::monotonic_grantable(same), Ok(()));
        assert_eq!(
            compare_time_namespaces(Some(driver), None),
            TimeNamespace::Unknown
        );
    }

    // T-x2 (TT-6a) granted a `Tai` lane to a remote client whatever its
    // time namespace. Since owner item 65 no `Tai` timed lane exists: a
    // local stream refuses a schedule ring, and the network route refuses
    // the `Tai` domain (`TimedNetworkUnsupported`, karyos-driver
    // tests/timed.rs `the_schedule_is_fixed_at_creation`). The grant rule
    // returns with the first `Tai` lane the network route takes.

    /// H3 (archive-host.md): a grant on an audited stream is recorded with
    /// its client, process, uid and role, for the in-process command ring
    /// and a remote client alike; a stream not audited records nothing,
    /// and a drain empties the record.
    #[test]
    fn grants_on_an_audited_stream_are_recorded() {
        use crate::grant_audit::{GrantAudit, GrantRole};

        let (mut driver, stream) = driver_with_stream();
        let mut observer = driver.broadcast.receiver();
        let (ring_client, mut ring_producer, _link) = raw_client(&mut driver);
        // Not audited yet: nothing recorded.
        write(
            &mut ring_producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                role: SubscriberRole::Optional,
                lane: Lane::ZERO,
            },
        );
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        let mut seen: Vec<GrantAudit> = Vec::new();
        driver.drain_grant_audits(|audit| seen.push(audit));
        assert!(seen.is_empty());
        driver.audit_grants(stream).unwrap();
        write(
            &mut ring_producer,
            Command::AddPublication {
                sequence: 2,
                stream: KEY,
                allow_unconnected: true,
                lane: Lane::ZERO,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let registration = answers
            .iter()
            .find_map(|answer| match answer {
                Response::PublicationReady {
                    request: RequestId { sequence: 2, .. },
                    registration,
                    ..
                } => Some(*registration),
                _ => None,
            })
            .unwrap();
        driver.drain_grant_audits(|audit| seen.push(audit));
        assert_eq!(
            seen,
            [GrantAudit {
                client: ring_client,
                pid: Some(std::process::id()),
                uid: if cfg!(target_os = "linux") {
                    Some(own_uid_for_tests())
                } else {
                    None
                },
                stream_id: KEY.stream_id,
                session_id: KEY.session_id,
                role: GrantRole::Publication,
                registration,
            }]
        );
        seen.clear();
        driver.drain_grant_audits(|audit| seen.push(audit));
        assert!(seen.is_empty());
        assert_eq!(driver.grant_audits_dropped(), 0);
    }

    /// A guarded stream issues no publication without its binding: a
    /// client of the in-process command ring has no grant to carry it, and
    /// a remote client of a driver without shared regions cannot be
    /// granted them. Nothing is reserved either way.
    #[test]
    fn a_guarded_stream_issues_no_publication_without_its_binding() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        let mut observer = driver.broadcast.receiver();
        let (ring_client, mut ring_producer, _link) = raw_client(&mut driver);
        let (client, mut producer) = remote_client(&mut driver, 4);
        let add = Command::AddPublication {
            sequence: 1,
            stream: KEY,
            allow_unconnected: true,
            lane: Lane::ZERO,
        };
        write(&mut ring_producer, add.clone());
        write(&mut producer, add);
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let refused = |who: u64, why: ErrorCode| {
            answers.iter().any(|answer| {
                matches!(
                    answer,
                    Response::Error {
                        request: RequestId { client: c, sequence: 1 },
                        code,
                        ..
                    } if *c == who && *code == why
                )
            })
        };
        assert!(
            refused(ring_client, ErrorCode::InvalidPublicationMode),
            "{answers:?}"
        );
        assert!(
            refused(client, ErrorCode::ResourcesUnavailable),
            "{answers:?}"
        );
        assert!(ledger(&driver, client).is_empty());
        assert!(driver.binding_exports.is_empty());
    }

    /// A guarded concurrent stream issues a client of the in-process
    /// command ring no handle either: it has no grant to carry the handle's
    /// slot of the shared ring (ADR-0092), so it is refused rather than
    /// handed an unguarded handle.
    #[test]
    fn a_guarded_concurrent_stream_issues_the_command_ring_no_handle() {
        let mut driver = EmbeddedDriver::new().unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 6,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 16,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Concurrent {
                        publishers: 2,
                        allow_non_lse: true,
                    },
                    schedule_capacity: 0,
                },
                allow_unconnected: true,
                on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 2, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let mut observer = driver.broadcast.receiver();
        let (ring_client, mut ring_producer, _link) = raw_client(&mut driver);
        write(
            &mut ring_producer,
            Command::AddConcurrentPublication {
                sequence: 1,
                stream: KEY,
                allow_unconnected: true,
                lane: Lane::ZERO,
            },
        );
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        assert!(
            answers.iter().any(|answer| matches!(
                answer,
                Response::Error {
                    request: RequestId { client, sequence: 1 },
                    code: ErrorCode::InvalidPublicationMode,
                    ..
                } if *client == ring_client
            )),
            "{answers:?}"
        );
    }

    /// The guard counters count what the walker did.
    #[test]
    fn the_guard_counters_count_the_walker() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        // The stream refuses unconnected offers; the walker does not
        // connect it.
        let _reader = driver
            .subscribe(stream, karyos_sys::log_buffer::Role::Required)
            .unwrap();
        let mut publication = driver.publication(stream).unwrap();
        for value in [b"a", b"b", b"c"] {
            assert!(matches!(
                publication.offer(value).unwrap(),
                karyos_client::OfferOutcome::Accepted { .. }
            ));
        }
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.counters.value(Event::GuardOutcomesWritten), 3);
        assert_eq!(driver.counters.value(Event::GuardOutcomesLost), 0);
        assert_eq!(driver.counters.value(Event::GuardWalkerBudgetExhausted), 0);
    }

    /// A replaced incarnation retires once its walker ended and its readers
    /// passed the seal; one with a reader still behind is kept.
    #[test]
    fn a_replaced_incarnation_retires() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let mut reader = driver
            .subscribe(stream, karyos_sys::log_buffer::Role::Required)
            .unwrap();
        let mut publication = driver.publication(stream).unwrap();
        assert!(matches!(
            publication.offer(b"x").unwrap(),
            karyos_client::OfferOutcome::Accepted { .. }
        ));
        let _ = driver.close_guard(guard, 2).unwrap();
        drop(publication);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        let _fresh = driver.publication(stream).unwrap();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        // The reader has not read to the seal: the old incarnation stays.
        assert_eq!(driver.streams[0].replaced.len(), 1);
        while reader
            .poll(|_, _| {}, karyos_client::MessageLimit::new(8))
            .unwrap()
            .delivered
            > 0
        {}
        let _ = reader
            .poll(|_, _| {}, karyos_client::MessageLimit::new(8))
            .unwrap();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert!(driver.streams[0].replaced.is_empty());
        assert_eq!(driver.streams[0].incarnation, 2);
    }

    /// G-d2b (guards-and-abort.md, The fresh incarnation; coordinator ACS
    /// 15247): a remote subscriber of the sealed incarnation keeps its
    /// registration there, the stream reincarnates anyway, a new CnC
    /// subscription binds the fresh incarnation, loss reports are checked
    /// per (registration, incarnation), and grants resolve their own
    /// incarnation's buffer, never another's.
    #[test]
    fn remote_subscribers_across_a_fresh_incarnation() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        let subscribe = |producer: &mut RingProducer, sequence| {
            write(
                producer,
                Command::AddSubscription {
                    sequence,
                    stream: KEY,
                    lane: Lane::ZERO,
                    role: SubscriberRole::Required,
                },
            );
        };
        subscribe(&mut producer, 1);
        let _ = driver.do_work().unwrap();
        let old = ledger(&driver, client)[0].registration;
        let _ = responses(&mut observer);
        let publication = driver.publication(stream).unwrap();
        let _ = driver.close_guard(guard, 2).unwrap();
        drop(publication);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        // The remote holder no longer blocks the fresh incarnation.
        let _fresh = driver.publication(stream).unwrap();
        assert_eq!(driver.streams[0].incarnation, 2);
        let generation = driver.streams[0].generation.get();
        // Grants resolve their own incarnation: the old one names the
        // replaced buffer, an incarnation never held names nothing.
        let old_buffer = Arc::clone(&driver.streams[0].replaced[0].buffer);
        assert!(Arc::ptr_eq(
            driver.streams[0].grant_buffer(1, generation).unwrap().0,
            &old_buffer
        ));
        assert!(!Arc::ptr_eq(
            driver.streams[0].grant_buffer(2, generation).unwrap().0,
            &old_buffer
        ));
        assert!(driver.streams[0].grant_buffer(3, generation).is_none());
        assert!(driver.streams[0].grant_conductor(0, generation).is_none());
        // The old registration pins the replaced incarnation.
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(driver.streams[0].replaced.len(), 1);
        assert!(
            driver
                .registrations
                .iter()
                .any(|r| r.id == old && r.incarnation() == 1)
        );
        // Review of #213, P2-1: a registration on the replaced incarnation
        // stands Closed, never Current, though it shares the generation.
        assert_eq!(
            driver.query_cutover(client, old),
            Some(karyos_protocol::cnc::CutoverState::Closed)
        );
        // A new subscription binds the fresh incarnation.
        subscribe(&mut producer, 2);
        let mut answers = Vec::new();
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
            answers.extend(responses(&mut observer));
        }
        let Some(Response::SubscriptionReady {
            registration: fresh,
            ..
        }) = answers
            .iter()
            .find(|answer| matches!(answer, Response::SubscriptionReady { .. }))
        else {
            panic!("{answers:?}");
        };
        assert!(
            driver
                .registrations
                .iter()
                .any(|r| r.id == *fresh && r.incarnation() == 2)
        );
        // Loss reports name the registration's own incarnation.
        let base = reported(&driver, 0);
        let report = |subscription, incarnation| ReportedLoss {
            incarnation,
            subscription,
            ..base
        };
        let old_report = report(old, 1);
        assert_eq!(driver.report_loss(client, &old_report), Ok(()));
        let fresh_report = report(*fresh, 2);
        assert_eq!(driver.report_loss(client, &fresh_report), Ok(()));
        for (subscription, incarnation) in [(old, 2), (old, 0), (*fresh, 3)] {
            let wrong = report(subscription, incarnation);
            assert!(
                driver.report_loss(client, &wrong).is_err(),
                "{subscription} at {incarnation}"
            );
        }
        let records = losses(&driver);
        assert_eq!(
            records
                .iter()
                .map(|record| record.incarnation)
                .collect::<Vec<_>>(),
            [1, 2]
        );
    }

    /// Review of #218 (L4): a grant of a replaced incarnation fetches its
    /// own base, the seal of the incarnation before it, never the current
    /// incarnation's. Incarnation 2 is replaced by 3, so neither base is 0.
    #[test]
    fn a_replaced_incarnations_grant_carries_its_own_base() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        let mut epoch = driver.reopen_guard(guard, 1, 1).unwrap();
        let mut bases = Vec::new();
        let mut readers = Vec::new();
        for value in [b"a", b"b"] {
            let mut publication = driver.publication(stream).unwrap();
            bases.push(driver.streams[0].base);
            readers.push(driver.subscribe(stream, Role::Required).unwrap());
            assert!(matches!(
                publication.offer(value).unwrap(),
                karyos_client::OfferOutcome::Accepted { .. }
            ));
            let closed = driver.close_guard(guard, epoch).unwrap();
            let karyos_sys::guard::Closed::Now { epoch: at } = closed else {
                panic!("{closed:?}");
            };
            drop(publication);
            let _ = driver.do_work().unwrap();
            epoch = driver.reopen_guard(guard, at, at).unwrap();
        }
        let _fresh = driver.publication(stream).unwrap();
        assert_eq!(driver.streams[0].incarnation, 3);
        let current = driver.streams[0].base;
        let [first, second] = bases[..] else {
            panic!("{bases:?}");
        };
        // Each incarnation starts where the one before it was sealed.
        assert!(
            first == 0 && 0 < second && second < current,
            "{bases:?} {current}"
        );
        let generation = driver.streams[0].generation.get();
        assert_eq!(
            driver.streams[0].grant_buffer(2, generation).unwrap().1,
            second
        );
        assert_eq!(
            driver.streams[0].grant_buffer(3, generation).unwrap().1,
            current
        );
    }

    /// A guarded stream with a remote required subscriber on incarnation 1,
    /// then a fresh incarnation 2.
    fn reincarnated_with_remote(
        driver: &mut EmbeddedDriver,
        stream: StreamHandle,
    ) -> (u64, RingProducer, u64) {
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let _ = responses(&mut observer);
        let old = ledger(driver, client)[0].registration;
        let publication = driver.publication(stream).unwrap();
        let _ = driver.close_guard(guard, 2).unwrap();
        drop(publication);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        drop(driver.publication(stream).unwrap());
        assert_eq!(driver.streams[0].incarnation, 2);
        (client, producer, old)
    }

    /// Review of #213 (M5): a client that times out on incarnation 1 is
    /// revoked in incarnation 1's buffer, though a fresh reader sits in the
    /// same cell of incarnation 2; the loss names incarnation 1, and the
    /// fresh reader is untouched.
    #[test]
    fn a_lost_client_is_revoked_in_its_own_incarnation() {
        let (mut driver, stream) = driver_with_stream();
        let (client, _producer, old) = reincarnated_with_remote(&mut driver, stream);
        let old_cell = driver
            .registrations
            .iter()
            .find(|r| r.id == old)
            .and_then(|r| r.subscriber)
            .unwrap()
            .0;
        let _fresh = driver
            .subscribe(stream, karyos_sys::log_buffer::Role::Required)
            .unwrap();
        assert!(
            driver.streams[0]
                .conductor
                .subscribers()
                .any(|cell| cell.cell == old_cell),
            "the same cell in both buffers"
        );
        driver.revoke_client(client);
        let records = losses(&driver);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].incarnation, 1);
        assert!(
            driver.streams[0]
                .conductor
                .cell_position(old_cell)
                .is_some()
        );
    }

    /// Coordinator decision (ACS 15320): a revoked participant's loss names
    /// an absolute stream position. A remote reader of incarnation 2, whose
    /// mapping starts at the seal of incarnation 1, is lost at that base,
    /// not at its buffer position 0.
    #[test]
    fn a_revocation_names_an_absolute_position() {
        let (mut driver, stream) = driver_with_stream();
        let guard = driver.add_guard("orders").unwrap();
        driver.guard_stream(stream, guard, 4, None).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let _reader = driver.subscribe(stream, Role::Required).unwrap();
        let mut publication = driver.publication(stream).unwrap();
        assert!(matches!(
            publication.offer(b"a").unwrap(),
            karyos_client::OfferOutcome::Accepted { .. }
        ));
        let _ = driver.close_guard(guard, 2).unwrap();
        drop(publication);
        let _ = driver.do_work().unwrap();
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        let _fresh = driver.publication(stream).unwrap();
        assert_eq!(driver.streams[0].incarnation, 2);
        let base = driver.streams[0].base;
        assert!(base > 0);
        let mut observer = driver.broadcast.receiver();
        let (client, mut producer) = remote_client(&mut driver, 4);
        write(
            &mut producer,
            Command::AddSubscription {
                sequence: 1,
                stream: KEY,
                lane: Lane::ZERO,
                role: SubscriberRole::Required,
            },
        );
        let _ = driver.do_work().unwrap();
        let _ = responses(&mut observer);
        let registration = ledger(&driver, client)[0].registration;
        let cell = driver
            .registrations
            .iter()
            .find(|r| r.id == registration)
            .and_then(|r| r.subscriber)
            .unwrap()
            .0;
        let at = driver.streams[0].conductor.cell_position(cell).unwrap();
        driver.revoke_client(client);
        let records = losses(&driver);
        let [record] = records[..] else {
            panic!("{records:?}");
        };
        assert_eq!(record.incarnation, 2);
        assert_eq!((record.from, record.to), (base + at, base + at));
    }

    /// Review of #213 (M7): a sent grant pins the replaced incarnation after
    /// its registration is removed, and releases it at the exit proof.
    #[test]
    fn a_sent_grant_pins_the_replaced_incarnation_until_the_exit_proof() {
        let (mut driver, stream) = driver_with_stream();
        let (client, mut producer, old) = reincarnated_with_remote(&mut driver, stream);
        let export = ledger(&driver, client)[0].export;
        remote_ledger(&mut driver, client).mark_sent(export);
        write(
            &mut producer,
            Command::RemoveSubscription {
                sequence: 2,
                registration: old,
            },
        );
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert!(driver.registrations.iter().all(|r| r.id != old));
        assert_eq!(
            driver.streams[0].replaced.len(),
            1,
            "the sent grant pins it"
        );
        // The exit proof: the client's close flag.
        if let Some(slot) = driver.clients.iter().find(|slot| slot.id == client) {
            slot.link.mark_closed();
        }
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        assert!(driver.streams[0].replaced.is_empty());
    }

    /// Review of #213, P3: an incarnation the driver cannot verify (no
    /// stream holds the named lane, as after a free) is a violation unless
    /// it is the first; u64::MAX is never recorded.
    #[test]
    fn a_loss_on_an_unknown_lane_names_only_the_first_incarnation() {
        let (mut driver, _stream) = driver_with_stream();
        let (client, _producer, subscription) = reporting_client(&mut driver);
        let base = reported(&driver, subscription);
        let unknown_lane = |incarnation| ReportedLoss {
            lane: 1,
            incarnation,
            ..base
        };
        for incarnation in [2, u64::MAX] {
            let report = unknown_lane(incarnation);
            assert!(
                driver.report_loss(client, &report).is_err(),
                "{incarnation}"
            );
        }
        assert!(losses(&driver).is_empty());
    }
}
