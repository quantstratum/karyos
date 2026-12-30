// SPDX-License-Identifier: Apache-2.0

//! The Cluster client's failover (quantstratum-docs: karyos/SPEC.md §9,
//! "Cluster clients follow leader changes and generation changes, and
//! resubmit with stable client identity and request sequence, relying on
//! the replicated deduplication above. Requests whose outcome is unknown
//! are reported as unknown"; owner decisions 2026-10-21, items 37 and 44;
//! karyos#720).
//!
//! [`ClusterClient`] is the client's state, transport-neutral: its caller
//! sends what it returns and feeds it what arrives, each answer named by
//! the request's [`Key`] (session epoch, sequence, attempt).
//!
//! - **Bounds.** A client registers ([`ClusterClient::registered`]) with
//!   the session the cluster opened ([`Registered`]): its epoch and the
//!   bounds the cluster advertises (sessions, window `K`, reply bytes,
//!   TTL). It never assumes them: a submit past `K` requests outstanding is
//!   refused ([`SubmitError::WindowFull`]) before anything is sent. A
//!   registration of an older epoch than the one held is refused; the same
//!   epoch again changes nothing; a newer one replaces the session, and
//!   every request still outstanding becomes unknown.
//! - **Identity.** Every request carries the client's stable identity, its
//!   session's epoch and its sequence, from 0 within the session; a resend
//!   is the same request, so the cluster's deduplication answers it with
//!   the reply it kept rather than applying it again. Each send of it is
//!   an attempt, numbered, so an answer to an older attempt cannot steer a
//!   newer one.
//! - **Leader changes.** A redirect ([`Reply::Redirect`]) to the current
//!   attempt of a request whose outcome is not unknown means it was not
//!   taken: the client follows the leader named and resends the same
//!   request there ([`Event::Resend`]), or reports it waiting for a leader
//!   ([`Event::NoLeader`]). A leader change the client learns otherwise
//!   ([`ClusterClient::leader_changed`]), or a request that times out
//!   ([`ClusterClient::timed_out`]), leaves each request still outstanding
//!   **unknown** ([`Event::Unknown`], with the client's identity and the
//!   sequence): it may have been applied. The client never resends an
//!   unknown request on its own (item 44); its caller does, by
//!   [`ClusterClient::retry`], and deduplication makes that safe. An
//!   unknown request keeps its place in the window until it has an
//!   outcome: the lowest unanswered sequence every request carries stays
//!   at it, so the cluster keeps its reply for the retry; giving it up
//!   takes a new session.
//! - **Refusals.** The cluster may refuse one log entry of a request as it
//!   applies ([`Answer::Refused`], ADR-0122). That entry ran nothing, but
//!   another entry of the same request, from an earlier send, may still
//!   apply. So the refusal reaches the caller as [`Event::Refused`] and
//!   settles nothing: the request keeps its place in the window, its
//!   caller may send it again ([`ClusterClient::retry`]), and a later
//!   outcome of any attempt completes it.
//! - **Generations.** The client keeps the highest cluster generation it
//!   has seen, raised only by an answer to one of its outstanding requests
//!   or by [`ClusterClient::leader_changed`]; an answer or an announcement
//!   of a lower one is refused ([`Event::StaleGeneration`]) and changes
//!   nothing.
//! - **Cluster identity.** The client is built with the identities it
//!   accepts ([`Accepted`]): the live cluster's and, when one exists, its
//!   standby's (quantstratum-docs: karyos/adr/0123-cluster-identity.md,
//!   decisions 4 and 6). Every registration, answer and announcement
//!   arrives with its server's identity and generation ([`Stamp`]); one
//!   of another identity is refused ([`Event::ForeignCluster`]) before
//!   anything else and changes nothing, whatever generation it claims. The
//!   generation high-water mark is one across the accepted set, so after a
//!   promoted standby's higher generation the old primary is refused as
//!   stale. Every request it sends names the identity it is for
//!   ([`Send::cluster`]), which a server checks before journalling it.
//! - **Expiry.** A session the cluster no longer holds reaches the caller
//!   as [`Event::Expired`], never as a retry: every request still
//!   outstanding is unknown, and the client registers again.
//! - **Allocation.** The outstanding requests live in a buffer reserved to
//!   the window at registration; nothing after that allocates (the
//!   Cluster's hard gate): events go to a caller's sink, not into a vector.

use crate::cluster_identity::ClusterId;
use crate::dedup::{DedupConfig, Registered, Request};
use crate::service::CoreRefusal;

/// What names one send of a request: its session's epoch, its sequence,
/// and the attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    /// The session's epoch.
    pub epoch: u64,
    /// The request's sequence.
    pub sequence: u64,
    /// The send: 0 for the first, one more for each resend or retry.
    pub attempt: u32,
}

/// A request to send: to whom, what, and the key its answer comes back
/// under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Send {
    /// The server.
    pub to: u64,
    /// The cluster the request is for: the server refuses it, unjournalled,
    /// under any other identity (ADR-0123 decision 4).
    pub cluster: ClusterId,
    /// The request.
    pub request: Request,
    /// Its key.
    pub key: Key,
    /// The client's session it belongs to: one more for each session the
    /// client opens, so a send of an earlier session is told apart from a
    /// live one even when a cluster reuses the epoch (a promoted standby,
    /// a session that expired and was opened again).
    pub incarnation: u64,
}

/// The identity and generation of the server a registration, answer or
/// announcement came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The server's cluster identity.
    pub cluster: ClusterId,
    /// The server's cluster generation.
    pub generation: u64,
}

/// The cluster identities a client accepts, configured before it
/// registers and never learnt from the wire (ADR-0123 decision 4): the
/// live cluster's and, when it has one, its standby's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    /// The live cluster.
    pub primary: ClusterId,
    /// Its standby, if any.
    pub standby: Option<ClusterId>,
}

impl Accepted {
    /// Only `primary`.
    #[must_use]
    pub const fn only(primary: ClusterId) -> Self {
        Self {
            primary,
            standby: None,
        }
    }

    /// Whether `cluster` is accepted.
    #[must_use]
    pub fn accepts(&self, cluster: ClusterId) -> bool {
        cluster == self.primary || self.standby == Some(cluster)
    }
}

/// What the cluster answered a request with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// Its outcome, as the deduplication gave it.
    Outcome(Answer),
    /// The server does not lead; `leader` is the one it knows, if any.
    Redirect {
        /// The leader.
        leader: Option<u64>,
    },
    /// The server cannot tell whether the request was applied (it stopped
    /// leading after taking it, decision D5): the request becomes unknown
    /// and is not sent again, as after a timeout. It is checked as every
    /// answer is: its cluster identity, its session and its generation,
    /// which it raises.
    Unknown,
}

/// A request's outcome from the cluster's deduplication, without its
/// reply's bytes (the caller keeps those).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// Applied now.
    Applied,
    /// Applied before: its kept reply.
    Retained,
    /// Applied before; its reply is gone.
    Duplicate,
    /// Applied, once; its reply did not fit the advertised reply bytes.
    ReplyTooLarge,
    /// The session expired.
    SessionExpired,
    /// The session's window is full: not applied, retry later.
    WindowFull,
    /// The identity applied before with another command: not applied, and
    /// not a duplicate; a client's bug.
    PayloadMismatch,
    /// Under a log written by an earlier build, whose sessions take
    /// sequences in order: the sequence is past the one the session
    /// expects; not applied, the earlier one comes first.
    OutOfOrder {
        /// The sequence the session expects.
        expected: u64,
    },
    /// The cluster refused the request's log entry as it applied: that
    /// entry ran nothing. The request stays open, since another entry of
    /// it may still apply.
    Refused(CoreRefusal),
}

/// What the client tells its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Request `sequence` has its outcome.
    Completed {
        /// The sequence.
        sequence: u64,
        /// Its outcome.
        answer: Answer,
    },
    /// Send this again: the same request, after a redirect.
    Resend(Send),
    /// Request `sequence` of `client` may or may not have been applied;
    /// it is not sent again unless the caller retries it.
    Unknown {
        /// The client's identity.
        client: u64,
        /// The sequence.
        sequence: u64,
    },
    /// The session expired: every request still outstanding is unknown,
    /// and the client must register again.
    Expired {
        /// The client's identity.
        client: u64,
        /// The epoch that expired.
        epoch: u64,
    },
    /// An answer or an announcement of a generation below one already
    /// seen: refused.
    StaleGeneration {
        /// Its generation.
        generation: u64,
        /// The highest seen.
        highest: u64,
    },
    /// A registration, answer or announcement from a cluster identity the
    /// client does not accept: refused, nothing changed (ADR-0123).
    ForeignCluster {
        /// The identity it came from.
        received: ClusterId,
    },
    /// The cluster refused `sequence` for a full window: not applied; the
    /// caller retries it later.
    Busy {
        /// The sequence.
        sequence: u64,
    },
    /// The cluster refused `sequence` for coming before `expected`: not
    /// applied; the caller retries `expected` first.
    OutOfOrder {
        /// The sequence.
        sequence: u64,
        /// The one the session expects.
        expected: u64,
    },
    /// The cluster refused the log entry of the current attempt of
    /// `sequence`, which ran nothing. The request stays outstanding: the
    /// caller may retry it, and a later outcome completes it.
    Refused {
        /// The sequence.
        sequence: u64,
        /// Why.
        refusal: CoreRefusal,
    },
    /// `sequence` was not taken, and no leader is known: the caller
    /// retries it once one is.
    NoLeader {
        /// The sequence.
        sequence: u64,
    },
}

/// Why a submit or a retry was refused, before anything was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubmitError {
    /// No session: register first.
    #[error("the client has no session")]
    NotRegistered,
    /// `window` requests are outstanding, the advertised bound.
    #[error("{window} requests are outstanding, the window the cluster advertised")]
    WindowFull {
        /// The window.
        window: u32,
    },
    /// No leader is known to send to.
    #[error("no leader is known")]
    NoLeader,
    /// The sequence is not one of the client's outstanding requests.
    #[error("request {sequence} is not outstanding")]
    NotOutstanding {
        /// The sequence.
        sequence: u64,
    },
    /// The session's sequences or a request's attempts ran out: register
    /// again.
    #[error("the session's sequences are exhausted")]
    Exhausted,
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RegisterError {
    /// The registration's generation is below the highest seen: nothing
    /// changed.
    #[error("generation {generation} is below the highest seen, {highest}")]
    StaleGeneration {
        /// Its generation.
        generation: u64,
        /// The highest seen.
        highest: u64,
    },
    /// The registration came from a cluster identity the client does not
    /// accept: no session opened.
    #[error("the registration came from a cluster the client does not accept")]
    ForeignCluster {
        /// The identity it came from.
        received: ClusterId,
    },
    /// Its epoch is below the session held: a stale answer.
    #[error("epoch {epoch} is below the session's {held}")]
    Stale {
        /// Its epoch.
        epoch: u64,
        /// The session held.
        held: u64,
    },
    /// The client has opened as many sessions as its incarnations count:
    /// another could not be told apart from an earlier one. Nothing
    /// changed; a new client is needed.
    #[error("the client's session incarnations are exhausted")]
    Exhausted,
}

/// What a queued [`Event::Resend`] becomes when its caller acts on it
/// ([`ClusterClient::resend_now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Send this: the same request and attempt, routed to the leader and
    /// the cluster identity the client follows now, which a redirect of
    /// another request or a higher generation may have moved since.
    Send(Send),
    /// The attempt is live, but no leader is known now: not sent; the
    /// caller retries it once one is, as after [`Event::NoLeader`].
    NoLeader {
        /// The sequence.
        sequence: u64,
    },
    /// Not the exact live attempt any more (another session, a newer
    /// attempt, an unknown or settled request): never sent. Its request's
    /// fate was already reported.
    Stale,
}

/// One outstanding request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slot {
    sequence: u64,
    attempt: u32,
    unknown: bool,
    /// The caller's tag ([`ClusterClient::set_tag`]).
    tag: Option<u64>,
}

/// The session the client holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session {
    epoch: u64,
    bounds: DedupConfig,
    /// Which of the client's sessions it is, counting from 1.
    incarnation: u64,
}

/// A Cluster client's failover state.
#[derive(Debug, Clone)]
pub struct ClusterClient {
    client: u64,
    session: Option<Session>,
    next_sequence: u64,
    leader: Option<u64>,
    generation: u64,
    /// The identities accepted.
    accepted: Accepted,
    /// The identity requests are sent to: the one of the latest accepted
    /// stamp, the primary's until one arrives.
    cluster: ClusterId,
    /// The sessions opened so far: the incarnation of the latest.
    incarnations: u64,
    /// The outstanding requests, oldest first (by sequence, ascending, so
    /// one is found by a binary search), at most the window.
    outstanding: Vec<Slot>,
}

impl ClusterClient {
    /// Client `client`, with no session yet, sending to `leader` if known
    /// and accepting only the `accepted` cluster identities.
    #[must_use]
    pub const fn new(client: u64, leader: Option<u64>, accepted: Accepted) -> Self {
        Self {
            client,
            session: None,
            next_sequence: 0,
            leader,
            generation: 0,
            accepted,
            cluster: accepted.primary,
            incarnations: 0,
            outstanding: Vec::new(),
        }
    }

    /// The session the cluster opened for the client, from `from`: its
    /// epoch and its advertised bounds, which the client holds to from now
    /// on. A newer session replaces the one held, every request still
    /// outstanding reported unknown to `sink`; the same one again changes
    /// nothing. The outstanding buffer is reserved to the window here, the
    /// last allocation the client makes.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Stale`] for an epoch below the session held,
    /// changing nothing.
    pub fn registered(
        &mut self,
        registered: Registered,
        from: Stamp,
        sink: &mut (impl FnMut(Event) + ?Sized),
    ) -> Result<(), RegisterError> {
        if !self.accepted.accepts(from.cluster) {
            sink(Event::ForeignCluster {
                received: from.cluster,
            });
            return Err(RegisterError::ForeignCluster {
                received: from.cluster,
            });
        }
        let generation = from.generation;
        // A registration of a generation below the highest seen is stale,
        // like any answer: it changes neither the session nor the identity
        // requests are sent to.
        if generation < self.generation {
            sink(Event::StaleGeneration {
                generation,
                highest: self.generation,
            });
            return Err(RegisterError::StaleGeneration {
                generation,
                highest: self.generation,
            });
        }
        if let Some(held) = self.session {
            if registered.epoch < held.epoch {
                return Err(RegisterError::Stale {
                    epoch: registered.epoch,
                    held: held.epoch,
                });
            }
            if registered.epoch == held.epoch {
                return Ok(());
            }
        }
        // Each session's incarnation is unique: once they are exhausted a
        // new session is refused, before anything changes or is reported.
        let incarnation = self
            .incarnations
            .checked_add(1)
            .ok_or(RegisterError::Exhausted)?;
        if self.session.is_some() {
            self.report_unknown(sink);
        }
        self.generation = self.generation.max(generation);
        self.cluster = from.cluster;
        self.incarnations = incarnation;
        self.session = Some(Session {
            epoch: registered.epoch,
            bounds: registered.config,
            incarnation,
        });
        self.next_sequence = 0;
        self.outstanding.clear();
        // `reserve` counts from the length, 0 after the clear: the whole
        // window.
        let window = usize::try_from(registered.config.window).unwrap_or(usize::MAX);
        self.outstanding.reserve(window);
        Ok(())
    }

    /// The bounds the cluster advertised, once registered.
    #[must_use]
    pub fn bounds(&self) -> Option<DedupConfig> {
        self.session.map(|session| session.bounds)
    }

    /// The leader it sends to.
    #[must_use]
    pub const fn leader(&self) -> Option<u64> {
        self.leader
    }

    /// The highest generation seen.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The lowest sequence without an outcome: every reply below it may be
    /// dropped by the cluster.
    #[must_use]
    pub fn lowest_unanswered(&self) -> u64 {
        self.outstanding
            .first()
            .map_or(self.next_sequence, |slot| slot.sequence)
    }

    fn send(&self, session: Session, to: u64, slot: Slot) -> Send {
        Send {
            to,
            cluster: self.cluster,
            request: Request::new(
                self.client,
                session.epoch,
                slot.sequence,
                self.lowest_unanswered(),
            ),
            key: Key {
                epoch: session.epoch,
                sequence: slot.sequence,
                attempt: slot.attempt,
            },
            incarnation: session.incarnation,
        }
    }

    /// Where request `sequence` is outstanding, found in `O(log K)`: the
    /// buffer is ordered by sequence.
    fn slot_at(&self, sequence: u64) -> Option<usize> {
        self.outstanding
            .binary_search_by_key(&sequence, |slot| slot.sequence)
            .ok()
    }

    /// The next request, to send to the leader.
    ///
    /// # Errors
    ///
    /// [`SubmitError`], before anything is sent.
    pub fn submit(&mut self) -> Result<Send, SubmitError> {
        let session = self.session.ok_or(SubmitError::NotRegistered)?;
        let window = session.bounds.window;
        if self.outstanding.len() >= usize::try_from(window).unwrap_or(usize::MAX) {
            return Err(SubmitError::WindowFull { window });
        }
        let leader = self.leader.ok_or(SubmitError::NoLeader)?;
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(SubmitError::Exhausted)?;
        let slot = Slot {
            sequence,
            attempt: 0,
            unknown: false,
            tag: None,
        };
        self.outstanding.push(slot);
        Ok(self.send(session, leader, slot))
    }

    /// The caller retries request `sequence`, outstanding or unknown: the
    /// same request, a new attempt, to the current leader.
    ///
    /// # Errors
    ///
    /// [`SubmitError`].
    pub fn retry(&mut self, sequence: u64) -> Result<Send, SubmitError> {
        let session = self.session.ok_or(SubmitError::NotRegistered)?;
        let leader = self.leader.ok_or(SubmitError::NoLeader)?;
        let at = self
            .slot_at(sequence)
            .ok_or(SubmitError::NotOutstanding { sequence })?;
        let slot = self
            .outstanding
            .get_mut(at)
            .ok_or(SubmitError::NotOutstanding { sequence })?;
        slot.attempt = slot.attempt.checked_add(1).ok_or(SubmitError::Exhausted)?;
        slot.unknown = false;
        let slot = *slot;
        Ok(self.send(session, leader, slot))
    }

    /// The answer to the send named `key` from the server `from`.
    pub fn replied(
        &mut self,
        key: Key,
        from: Stamp,
        reply: Reply,
        sink: &mut (impl FnMut(Event) + ?Sized),
    ) {
        if !self.accepted.accepts(from.cluster) {
            return sink(Event::ForeignCluster {
                received: from.cluster,
            });
        }
        let generation = from.generation;
        let Some(session) = self.session.filter(|session| session.epoch == key.epoch) else {
            // An answer of another session: nothing of this one changes.
            return;
        };
        let Some(at) = self.slot_at(key.sequence) else {
            // An answer to a request already settled: nothing changes.
            return;
        };
        if generation < self.generation {
            return sink(Event::StaleGeneration {
                generation,
                highest: self.generation,
            });
        }
        // The identity requests name moves only with a higher generation:
        // a late answer of the old primary in the same generation, after
        // the client moved to the standby, does not move it back.
        if generation > self.generation {
            self.cluster = from.cluster;
        }
        self.generation = generation;
        let Some(slot) = self.outstanding.get(at).copied() else {
            return;
        };
        // A refusal steers only the current attempt of a request whose
        // outcome is not unknown: an older attempt's, or one after the
        // request became unknown, may answer for a send another attempt
        // overtook.
        let current = slot.attempt == key.attempt && !slot.unknown;
        match reply {
            Reply::Redirect { .. }
            | Reply::Unknown
            | Reply::Outcome(Answer::WindowFull | Answer::OutOfOrder { .. } | Answer::Refused(_))
                if !current => {}
            Reply::Unknown => {
                if let Some(slot) = self.outstanding.get_mut(at) {
                    slot.unknown = true;
                }
                sink(Event::Unknown {
                    client: self.client,
                    sequence: key.sequence,
                });
            }
            Reply::Redirect { leader } => {
                self.leader = leader;
                match leader {
                    Some(to) => {
                        let Some(slot) = self.outstanding.get_mut(at) else {
                            return;
                        };
                        match slot.attempt.checked_add(1) {
                            Some(attempt) => {
                                slot.attempt = attempt;
                                let slot = *slot;
                                let send = self.send(session, to, slot);
                                sink(Event::Resend(send));
                            }
                            // The attempts ran out: the request cannot be
                            // sent again under a new attempt, so it is not
                            // resent; it is reported unknown, and the
                            // caller's retry is refused as exhausted
                            // (register again).
                            None => {
                                slot.unknown = true;
                                sink(Event::Unknown {
                                    client: self.client,
                                    sequence: key.sequence,
                                });
                            }
                        }
                    }
                    None => sink(Event::NoLeader {
                        sequence: key.sequence,
                    }),
                }
            }
            Reply::Outcome(Answer::WindowFull) => sink(Event::Busy {
                sequence: key.sequence,
            }),
            Reply::Outcome(Answer::OutOfOrder { expected }) => sink(Event::OutOfOrder {
                sequence: key.sequence,
                expected,
            }),
            Reply::Outcome(Answer::Refused(refusal)) => sink(Event::Refused {
                sequence: key.sequence,
                refusal,
            }),
            Reply::Outcome(Answer::SessionExpired) => self.expire(session, sink),
            Reply::Outcome(answer) => {
                let _ = self.outstanding.remove(at);
                sink(Event::Completed {
                    sequence: key.sequence,
                    answer,
                });
            }
        }
    }

    /// Every outstanding request not yet reported unknown, reported now.
    fn report_unknown(&mut self, sink: &mut (impl FnMut(Event) + ?Sized)) {
        for slot in &mut self.outstanding {
            if !slot.unknown {
                slot.unknown = true;
                sink(Event::Unknown {
                    client: self.client,
                    sequence: slot.sequence,
                });
            }
        }
    }

    /// The session expired: every outstanding request is unknown, and the
    /// client has no session until it registers again.
    fn expire(&mut self, session: Session, sink: &mut (impl FnMut(Event) + ?Sized)) {
        self.report_unknown(sink);
        self.outstanding.clear();
        self.session = None;
        sink(Event::Expired {
            client: self.client,
            epoch: session.epoch,
        });
    }

    /// The leader changed to `leader`, announced by `from`, as the client
    /// learned other than by a redirect (a new leader's announcement, a
    /// promoted standby): every request still outstanding may have been
    /// applied by the old one, so each is unknown, and none is resent.
    pub fn leader_changed(
        &mut self,
        leader: Option<u64>,
        from: Stamp,
        sink: &mut (impl FnMut(Event) + ?Sized),
    ) {
        if !self.accepted.accepts(from.cluster) {
            return sink(Event::ForeignCluster {
                received: from.cluster,
            });
        }
        let generation = from.generation;
        if generation < self.generation {
            return sink(Event::StaleGeneration {
                generation,
                highest: self.generation,
            });
        }
        // The identity requests name moves only with a higher generation:
        // a late answer of the old primary in the same generation, after
        // the client moved to the standby, does not move it back.
        if generation > self.generation {
            self.cluster = from.cluster;
        }
        self.generation = generation;
        self.leader = leader;
        self.report_unknown(sink);
    }

    /// Whether `send` is still the one to make, the exact live attempt:
    /// its session is the one held (the same incarnation, not only the
    /// same epoch, which a promoted standby or a session opened again
    /// after an expiry may reuse), and its request is outstanding at that
    /// attempt and not unknown. A resend instruction the caller has not
    /// acted on yet is stale once this is false (a leader change, an
    /// expiry, a new session or a retry since). `O(log K)`.
    #[must_use]
    pub fn sends_now(&self, send: &Send) -> bool {
        let key = send.key;
        self.session.is_some_and(|session| {
            session.incarnation == send.incarnation && session.epoch == key.epoch
        }) && self
            .slot_at(key.sequence)
            .and_then(|at| self.outstanding.get(at))
            .is_some_and(|slot| slot.attempt == key.attempt && !slot.unknown)
    }

    /// The tag the caller set on request `sequence`, while it is
    /// outstanding. `O(log K)`, no hashing: what lets a caller find its own
    /// state for a request (the C ABI's queued resend) from the request.
    #[must_use]
    pub fn tag(&self, sequence: u64) -> Option<u64> {
        self.slot_at(sequence)
            .and_then(|at| self.outstanding.get(at))
            .and_then(|slot| slot.tag)
    }

    /// Sets the caller's tag on request `sequence`, or clears it; false,
    /// changing nothing, when the request is not outstanding. The tag
    /// leaves with the request and is never sent. `O(log K)`.
    pub fn set_tag(&mut self, sequence: u64, tag: Option<u64>) -> bool {
        match self
            .slot_at(sequence)
            .and_then(|at| self.outstanding.get_mut(at))
        {
            Some(slot) => {
                slot.tag = tag;
                true
            }
            None => false,
        }
    }

    /// What the queued resend `send` becomes now: the exact live attempt
    /// ([`ClusterClient::sends_now`]) is sent to the current leader and
    /// cluster identity, never to a destination a later redirect or
    /// generation replaced; with no leader it waits, reported; anything
    /// else is stale. `O(log K)`.
    #[must_use]
    pub fn resend_now(&self, send: &Send) -> Delivery {
        if !self.sends_now(send) {
            return Delivery::Stale;
        }
        let (Some(session), Some(slot)) = (
            self.session,
            self.slot_at(send.key.sequence)
                .and_then(|at| self.outstanding.get(at))
                .copied(),
        ) else {
            return Delivery::Stale;
        };
        match self.leader {
            Some(to) => Delivery::Send(self.send(session, to, slot)),
            None => Delivery::NoLeader {
                sequence: send.key.sequence,
            },
        }
    }

    /// The send named `key` got no answer in time: its request's outcome is
    /// unknown, and it is not resent. A timer of an older attempt, or of
    /// another session, changes nothing.
    pub fn timed_out(&mut self, key: Key, sink: &mut (impl FnMut(Event) + ?Sized)) {
        if self
            .session
            .is_none_or(|session| session.epoch != key.epoch)
        {
            return;
        }
        if let Some(slot) = self
            .slot_at(key.sequence)
            .and_then(|at| self.outstanding.get_mut(at))
            .filter(|slot| slot.attempt == key.attempt && !slot.unknown)
        {
            slot.unknown = true;
            sink(Event::Unknown {
                client: self.client,
                sequence: key.sequence,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codex review of #1309 (round 3): a redirect of a request at the last
    /// attempt does not resend it under the same attempt again; it is
    /// reported unknown, and its retry is refused as exhausted.
    #[test]
    fn a_redirect_at_the_last_attempt_resends_nothing() {
        let id = ClusterId([0x11; 32]);
        let stamp = Stamp {
            cluster: id,
            generation: 1,
        };
        let mut client = ClusterClient::new(9, Some(1), Accepted::only(id));
        let mut events = Vec::new();
        let registered = client.registered(
            Registered::new(1, DedupConfig::default().with_window(2)),
            stamp,
            &mut |event| events.push(event),
        );
        assert_eq!(registered, Ok(()));
        let sent = client.submit();
        assert!(sent.is_ok());
        if let Some(slot) = client.outstanding.first_mut() {
            slot.attempt = u32::MAX;
        }
        let key = Key {
            epoch: 1,
            sequence: 0,
            attempt: u32::MAX,
        };
        let redirect = Reply::Redirect { leader: Some(2) };
        client.replied(key, stamp, redirect, &mut |event| events.push(event));
        client.replied(key, stamp, redirect, &mut |event| events.push(event));
        assert_eq!(
            events,
            vec![Event::Unknown {
                client: 9,
                sequence: 0
            }]
        );
        assert_eq!(client.retry(0), Err(SubmitError::Exhausted));
    }

    /// Codex review of #1309: once the incarnations are exhausted a new
    /// session is refused before anything changes or is reported, so no
    /// two sessions ever share one.
    #[test]
    fn a_session_past_the_last_incarnation_is_refused_unchanged() {
        let id = ClusterId([0x11; 32]);
        let stamp = Stamp {
            cluster: id,
            generation: 1,
        };
        let config = DedupConfig::default().with_window(2);
        let mut client = ClusterClient::new(9, Some(1), Accepted::only(id));
        client.incarnations = u64::MAX - 1;
        let seen = core::cell::Cell::new(0u32);
        let mut sink = |_: Event| seen.set(seen.get().saturating_add(1));
        assert_eq!(
            client.registered(Registered::new(1, config), stamp, &mut sink),
            Ok(())
        );
        let held = client.submit();
        assert!(held.is_ok());
        let before = client.clone();
        assert_eq!(
            client.registered(Registered::new(2, config), stamp, &mut sink),
            Err(RegisterError::Exhausted)
        );
        assert_eq!(seen.get(), 0);
        assert_eq!(client.session, before.session);
        assert_eq!(client.outstanding, before.outstanding);
        assert_eq!(client.incarnations, u64::MAX);
    }
}
