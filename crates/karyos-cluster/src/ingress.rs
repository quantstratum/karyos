// SPDX-License-Identifier: Apache-2.0

//! The ingress session and its admission callback, the first half of
//! R-CORE-6 (quantstratum-docs: karyos/design/product-requirements-on-core.md,
//! R-CORE-6; plan issue 112; karyos#743). The deduplication identity, the
//! retained outcomes, the epoch rule and resubmission are the other half
//! (karyos#750), in [`crate::dedup`] and [`crate::client`].
//!
//! - **Sessions over a publication.** A gateway reaches the leader over a
//!   guarded publication the application provides ([`Publication`]),
//!   which SPEC.md §20.1 asks to be one per (gateway instance, member,
//!   destination), so a guard close aborts exactly that member's traffic.
//!   Several ingress sessions share one publication, each named by a
//!   [`Route`] (publication, session) and owning its own lanes. An
//!   [`Ingress`] holds at most [`IngressConfig::sessions`] of them, all
//!   allocated when it is made.
//! - **Authorisation.** A session is opened for one Cluster client. A
//!   request arriving on a route is taken only from that client and on
//!   one of the session's lanes; anything else is refused before the
//!   admission callback runs and before anything is appended.
//! - **Admission before append.** On the leader, every request a session
//!   takes goes through the application's [`Admission`] callback before
//!   it is proposed. A rejection is never appended: it returns a
//!   [`Rejection`] naming the leader that decided it ([`DecidedBy`]) and
//!   the request as the client named it (its route, lane, client and
//!   sequence), and **no event identity**: the request got no log index
//!   and no term of its own, so a gateway can never later ask about an
//!   event that does not exist. A follower never runs the callback: it
//!   refuses with the leader it knows. Whether this node leads is the
//!   host's answer ([`Role`]), not a guess from [`Propose::leads`].
//! - **Retained outcomes first.** A request whose identity the session
//!   table has already answered ([`crate::SessionTable::answered`]) skips
//!   the callback and is proposed as is: deduplication answers it with
//!   its retained outcome, or a payload mismatch, even when admission
//!   would now reject it. A rejection is final for that transmission only:
//!   a copy another leader appended but has not applied is answered when
//!   it applies (Sequencer SPEC §7.2).
//! - **Responses.** A response is sent only to the route that authorised
//!   its request: [`Ingress::route_response`] refuses a response for a
//!   client on another publication or session ([`Misrouted`]).
//!
//! - **Killing a member.** The guard on the ingress publication is the
//!   application's. Made a managed guard paired with a replicated one
//!   (karyos#683), a close the Cluster decides reaches the member's driver
//!   through the agent's delivery loop and gates that publication, the one
//!   every session on it shares, while other members' publications still carry their
//!   traffic (karyos-agent's `replicated_guards` test
//!   `a_replicated_close_on_the_ingress_publication_cuts_the_members_traffic`).

#[cfg(test)]
mod tests;

use crate::dedup::Request;
use crate::service::{
    ClusteredService, Envelope, NotLeader, Propose, ProposeRefused, REQUEST, ServiceContainer,
};

/// An application-provided guarded publication, by the identity the
/// application gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Publication(pub u64);

/// Where an ingress session lives: its publication and its session
/// within that publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// The publication.
    pub publication: Publication,
    /// The session, unique within its publication.
    pub session: u64,
}

/// The bounds of an [`Ingress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressConfig {
    /// Sessions open at once, across every publication.
    pub sessions: u32,
    /// The most lanes one session may have.
    pub lanes: u16,
}

/// An [`IngressConfig`] that cannot hold a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an ingress needs at least one session of at least one lane")]
#[non_exhaustive]
pub struct IngressConfigError;

/// What the admission callback sees of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate<'a> {
    /// Its route.
    pub route: Route,
    /// Its lane within the session.
    pub lane: u16,
    /// The client, its epoch and its sequence.
    pub request: Request,
    /// The command.
    pub command: &'a [u8],
}

/// The admission callback's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Append it.
    Admit,
    /// Do not append it; `reason` is the application's code, returned to
    /// the client as is.
    Reject {
        /// The application's reason.
        reason: u32,
    },
}

/// The leader admission callback, the application's, run before append.
///
/// It may only reject, and only on a condition that no entry appended but
/// not yet applied could turn into an admission (Sequencer ADR-0012, stage
/// 3): a condition an uncommitted entry could relax belongs to apply. The
/// core cannot check this; the application owns it. Recording rejections
/// for audit (the leader's admission journal) is the application's too.
pub trait Admission {
    /// Decides whether `candidate` is appended.
    fn admit(&mut self, candidate: &Candidate<'_>) -> Verdict;
}

impl<F: FnMut(&Candidate<'_>) -> Verdict> Admission for F {
    fn admit(&mut self, candidate: &Candidate<'_>) -> Verdict {
        self(candidate)
    }
}

/// Who decided a rejection: the leader that ran the admission callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecidedBy {
    /// The leader's admission callback, by the leader's node, term and
    /// generation.
    Leader {
        /// The leader's node.
        node: u64,
        /// The term it led in when it decided.
        term: u64,
        /// The cluster generation it led in (Sequencer SPEC §7.2).
        generation: u64,
    },
}

/// What this node is, as its host knows it from its consensus core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// It leads.
    Leader(Leader),
    /// It follows; `leader` is the one it knows, if any.
    Follower {
        /// The leader's node.
        leader: Option<u64>,
    },
}

/// The leader running an admission: its node, term and cluster
/// generation, which a [`Rejection`] names as [`DecidedBy::Leader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leader {
    /// The node.
    pub node: u64,
    /// Its term.
    pub term: u64,
    /// Its cluster generation.
    pub generation: u64,
}

/// A request the admission callback rejected. It carries the request as
/// the client named it and who decided, and nothing the log would have
/// given it: no index, no term of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejection {
    /// The route it came on, and its response goes to.
    pub route: Route,
    /// Its lane.
    pub lane: u16,
    /// Its client.
    pub client: u64,
    /// Its session's epoch: request identity, not event identity, so a
    /// late rejection under an older epoch is told apart.
    pub epoch: u64,
    /// Its sequence.
    pub sequence: u64,
    /// Who decided.
    pub decided_by: DecidedBy,
    /// The application's reason.
    pub reason: u32,
}

/// What became of a request an ingress session took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    /// Admitted and proposed: its outcome comes when it applies.
    Proposed,
    /// Rejected before append.
    Rejected(Rejection),
}

/// Why a session was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OpenError {
    /// The route already has a session.
    #[error("the route already has a session")]
    Exists,
    /// Every session slot is in use.
    #[error("every ingress session slot is in use")]
    Full,
    /// A session of no lanes, or of more than the configured bound.
    #[error("{lanes} lanes, outside 1 to {bound}")]
    Lanes {
        /// The lanes asked for.
        lanes: u16,
        /// The bound.
        bound: u16,
    },
    /// A client of 0.
    #[error("a client of 0")]
    Client,
}

/// Why a request was refused before admission: nothing was appended and
/// the callback did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubmitError {
    /// No session on the route.
    #[error("no ingress session on the route")]
    UnknownRoute,
    /// The route's session belongs to another client.
    #[error("the route's session is not this client's")]
    NotAuthorised,
    /// The lane is not one of the session's.
    #[error("lane {lane} is not one of the session's {lanes}")]
    NoSuchLane {
        /// The lane.
        lane: u16,
        /// The session's lanes.
        lanes: u16,
    },
    /// This node does not lead.
    #[error(transparent)]
    NotLeader(#[from] NotLeader),
    /// The container refused the admitted request.
    #[error(transparent)]
    Refused(ProposeRefused),
}

/// A response addressed to a route that did not authorise its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a response for client {client} addressed to a route not authorised for it")]
#[non_exhaustive]
pub struct Misrouted {
    /// The client.
    pub client: u64,
    /// The route it was addressed to.
    pub to: Route,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session {
    route: Route,
    client: u64,
    lanes: u16,
}

/// The ingress sessions of one leader, and its admission callback.
#[derive(Debug)]
pub struct Ingress<A> {
    config: IngressConfig,
    /// Sorted by route.
    sessions: Vec<Session>,
    admission: A,
    buf: Vec<u8>,
}

impl<A: Admission> Ingress<A> {
    /// An ingress of `config`'s bounds, deciding admission by `admission`.
    ///
    /// # Errors
    ///
    /// [`IngressConfigError`] for no sessions or no lanes.
    pub fn new(config: IngressConfig, admission: A) -> Result<Self, IngressConfigError> {
        if config.sessions == 0 || config.lanes == 0 {
            return Err(IngressConfigError);
        }
        Ok(Self {
            config,
            sessions: Vec::with_capacity(usize::try_from(config.sessions).unwrap_or(usize::MAX)),
            admission,
            buf: Vec::with_capacity(usize::try_from(REQUEST.max_length).unwrap_or(0)),
        })
    }

    /// The admission callback.
    #[must_use]
    pub fn admission(&self) -> &A {
        &self.admission
    }

    fn find(&self, route: Route) -> Result<usize, usize> {
        self.sessions.binary_search_by_key(&route, |s| s.route)
    }

    fn session(&self, route: Route) -> Option<Session> {
        self.find(route)
            .ok()
            .and_then(|slot| self.sessions.get(slot).copied())
    }

    /// Opens a session on `route` for `client`, with `lanes` lanes.
    ///
    /// # Errors
    ///
    /// [`OpenError`].
    pub fn open(&mut self, route: Route, client: u64, lanes: u16) -> Result<(), OpenError> {
        if client == 0 {
            return Err(OpenError::Client);
        }
        if lanes == 0 || lanes > self.config.lanes {
            return Err(OpenError::Lanes {
                lanes,
                bound: self.config.lanes,
            });
        }
        let slot = match self.find(route) {
            Ok(_) => return Err(OpenError::Exists),
            Err(slot) => slot,
        };
        if self.sessions.len() >= usize::try_from(self.config.sessions).unwrap_or(usize::MAX) {
            return Err(OpenError::Full);
        }
        self.sessions.insert(
            slot,
            Session {
                route,
                client,
                lanes,
            },
        );
        Ok(())
    }

    /// Closes the session on `route`; whether there was one.
    pub fn close(&mut self, route: Route) -> bool {
        match self.find(route) {
            Ok(slot) => {
                let _ = self.sessions.remove(slot);
                true
            }
            Err(_) => false,
        }
    }

    /// The sessions on `publication`, by session.
    pub fn sessions(&self, publication: Publication) -> impl Iterator<Item = u64> + '_ {
        self.sessions
            .iter()
            .filter(move |s| s.route.publication == publication)
            .map(|s| s.route.session)
    }

    /// Takes `request` with `command` on `route` and `lane`: checks the
    /// session, then, on the leader only, runs the admission callback
    /// and proposes the request through `container` and `core` when it
    /// is admitted. `role` is the host's answer to whether this node leads,
    /// and names the leader for [`DecidedBy`].
    ///
    /// # Errors
    ///
    /// [`SubmitError`]: the route, client or lane refused, or this node
    /// does not lead (the callback did not run; the hint is the leader
    /// `role` names), or the container
    /// refused the admitted request.
    #[expect(
        clippy::too_many_arguments,
        reason = "a request, its route and lane, the leader, and the container and core it is proposed through"
    )]
    pub fn submit<S: ClusteredService, P: Propose>(
        &mut self,
        route: Route,
        lane: u16,
        request: Request,
        command: &[u8],
        role: Role,
        container: &ServiceContainer<S>,
        core: &mut P,
    ) -> Result<Admitted, SubmitError> {
        let Some(session) = self.session(route) else {
            return Err(SubmitError::UnknownRoute);
        };
        if session.client != request.client {
            return Err(SubmitError::NotAuthorised);
        }
        if lane >= session.lanes {
            return Err(SubmitError::NoSuchLane {
                lane,
                lanes: session.lanes,
            });
        }
        let leader = match role {
            Role::Leader(leader) => leader,
            Role::Follower { leader } => {
                return Err(SubmitError::NotLeader(NotLeader::new(leader)));
            }
        };
        let candidate = Candidate {
            route,
            lane,
            request,
            command,
        };
        let verdict = if container.sessions().answered(request) {
            Verdict::Admit
        } else {
            self.admission.admit(&candidate)
        };
        if let Verdict::Reject { reason } = verdict {
            return Ok(Admitted::Rejected(Rejection {
                route,
                lane,
                client: request.client,
                epoch: request.epoch,
                sequence: request.sequence,
                decided_by: DecidedBy::Leader {
                    node: leader.node,
                    term: leader.term,
                    generation: leader.generation,
                },
                reason,
            }));
        }
        match container.propose_with(&Envelope::Request { request, command }, core, &mut self.buf) {
            Ok(()) => Ok(Admitted::Proposed),
            Err(ProposeRefused::NotLeader(not)) => Err(SubmitError::NotLeader(not)),
            Err(refused) => Err(SubmitError::Refused(refused)),
        }
    }

    /// Checks that a response for `client` may go to `to`: only to the
    /// route whose session is `client`'s.
    ///
    /// # Errors
    ///
    /// [`Misrouted`] for a route with no session, or one of another
    /// client.
    pub fn route_response(&self, client: u64, to: Route) -> Result<Route, Misrouted> {
        match self.session(to) {
            Some(session) if session.client == client => Ok(to),
            _ => Err(Misrouted { client, to }),
        }
    }
}
