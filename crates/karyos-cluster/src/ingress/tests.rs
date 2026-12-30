// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use super::*;
use crate::dedup::DedupConfig;
use std::cell::Cell;
use std::rc::Rc;

use crate::log::Entry;
use crate::service::{Applied, ContainerConfig, Context, CoreRefused};

/// A service that replies nothing: the ingress never reaches it.
#[derive(Debug, Default)]
struct Quiet;

impl ClusteredService for Quiet {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }
    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}
    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

fn container() -> ServiceContainer<Quiet> {
    let dedup = DedupConfig::default()
        .with_sessions(4)
        .with_window(4)
        .with_response_bytes(16)
        .with_ttl(1000);
    ServiceContainer::new(Quiet, ContainerConfig::default().with_dedup(dedup)).unwrap()
}

/// A core that records what it is asked to propose.
#[derive(Debug, Default)]
struct Recorder {
    follower: bool,
    proposed: Vec<Vec<u8>>,
}

impl Propose for Recorder {
    fn propose(&mut self, payload: Vec<u8>) -> Result<(), CoreRefused> {
        if self.follower {
            return Err(NotLeader::new(Some(2)).into());
        }
        self.proposed.push(payload);
        Ok(())
    }

    fn leads(&self) -> bool {
        !self.follower
    }
}

/// Rejects every command starting with 0xFF with reason 9, and counts
/// its calls.
#[derive(Debug, Default)]
struct Risk {
    calls: u32,
}

impl Admission for Risk {
    fn admit(&mut self, candidate: &Candidate<'_>) -> Verdict {
        self.calls += 1;
        if candidate.command.first() == Some(&0xFF) {
            Verdict::Reject { reason: 9 }
        } else {
            Verdict::Admit
        }
    }
}

const CONFIG: IngressConfig = IngressConfig {
    sessions: 4,
    lanes: 4,
};
const LEADER: Role = Role::Leader(Leader {
    node: 1,
    term: 5,
    generation: 2,
});

fn route(publication: u64, session: u64) -> Route {
    Route {
        publication: Publication(publication),
        session,
    }
}

fn ingress() -> Ingress<Risk> {
    Ingress::new(CONFIG, Risk::default()).unwrap()
}

#[test]
fn a_rejected_admission_appends_nothing_and_returns_no_event_identity() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 2).unwrap();
    let request = Request::new(7, 3, 4, 4);
    let admitted = ingress
        .submit(
            route(1, 1),
            1,
            request,
            &[0xFF, 1],
            LEADER,
            &container,
            &mut core,
        )
        .unwrap();
    // The rejection is the request as the client named it and who
    // decided; the type has no index or term of the event's own.
    assert_eq!(
        admitted,
        Admitted::Rejected(Rejection {
            route: route(1, 1),
            lane: 1,
            client: 7,
            epoch: 3,
            sequence: 4,
            decided_by: DecidedBy::Leader {
                node: 1,
                term: 5,
                generation: 2,
            },
            reason: 9,
        })
    );
    assert!(core.proposed.is_empty(), "a rejection is never appended");
    assert_eq!(ingress.admission().calls, 1);
}

#[test]
fn an_admitted_request_is_proposed_as_the_client_sent_it() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    let request = Request::new(7, 3, 0, 0);
    let admitted = ingress
        .submit(
            route(1, 1),
            0,
            request,
            &[1, 2],
            LEADER,
            &container,
            &mut core,
        )
        .unwrap();
    assert_eq!(admitted, Admitted::Proposed);
    assert_eq!(core.proposed.len(), 1);
    assert_eq!(
        Envelope::decode(&core.proposed[0]).unwrap(),
        Envelope::Request {
            request,
            command: &[1, 2]
        }
    );
}

#[test]
fn several_sessions_share_one_publication_each_with_its_own_lanes() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    ingress.open(route(1, 2), 8, 3).unwrap();
    ingress.open(route(2, 1), 9, 2).unwrap();
    assert_eq!(ingress.sessions(Publication(1)).collect::<Vec<_>>(), [1, 2]);

    // Lane 2 is the second session's, not the first's.
    let ok = ingress.submit(
        route(1, 2),
        2,
        Request::new(8, 1, 0, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert_eq!(ok, Ok(Admitted::Proposed));
    let refused = ingress.submit(
        route(1, 1),
        2,
        Request::new(7, 1, 0, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert_eq!(refused, Err(SubmitError::NoSuchLane { lane: 2, lanes: 1 }));
    assert_eq!(core.proposed.len(), 1);

    // Closing one leaves the other.
    assert!(ingress.close(route(1, 1)));
    assert!(!ingress.close(route(1, 1)));
    assert_eq!(ingress.sessions(Publication(1)).collect::<Vec<_>>(), [2]);
}

#[test]
fn a_request_from_another_client_or_route_is_refused_before_admission() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    let foreign = ingress.submit(
        route(1, 1),
        0,
        Request::new(8, 1, 0, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert_eq!(foreign, Err(SubmitError::NotAuthorised));
    let unknown = ingress.submit(
        route(1, 2),
        0,
        Request::new(7, 1, 0, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert_eq!(unknown, Err(SubmitError::UnknownRoute));
    assert_eq!(ingress.admission().calls, 0);
    assert!(core.proposed.is_empty());
}

/// A core that implements only `propose`: its `leads` keeps the default
/// `true`, so the ingress must not trust it.
#[derive(Debug, Default)]
struct Plain;

impl Propose for Plain {
    fn propose(&mut self, _: Vec<u8>) -> Result<(), CoreRefused> {
        Err(NotLeader::new(Some(2)).into())
    }
}

#[test]
fn a_follower_never_runs_the_admission_callback_and_names_the_leader() {
    let container = container();
    let mut core = Plain;
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    let follower = Role::Follower { leader: Some(2) };
    let refused = ingress.submit(
        route(1, 1),
        0,
        Request::new(7, 1, 0, 0),
        &[0xFF],
        follower,
        &container,
        &mut core,
    );
    assert_eq!(
        refused,
        Err(SubmitError::NotLeader(NotLeader::new(Some(2))))
    );
    assert_eq!(ingress.admission().calls, 0);
}

#[test]
fn rejections_of_two_epochs_are_told_apart() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    let old = ingress.submit(
        route(1, 1),
        0,
        Request::new(7, 3, 0, 0),
        &[0xFF],
        LEADER,
        &container,
        &mut core,
    );
    let new = ingress.submit(
        route(1, 1),
        0,
        Request::new(7, 4, 0, 0),
        &[0xFF],
        LEADER,
        &container,
        &mut core,
    );
    let epoch = |admitted: Result<Admitted, SubmitError>| match admitted {
        Ok(Admitted::Rejected(rejection)) => rejection.epoch,
        other => panic!("{other:?}"),
    };
    assert_eq!((epoch(old), epoch(new)), (3, 4));
}

/// Applies `payload` at `index` to `container`.
fn apply(container: &mut ServiceContainer<Quiet>, index: u64, payload: Vec<u8>) {
    let entry = Entry {
        index,
        term: 1,
        event_time: index,
        payload,
    };
    let _ = container.apply(&entry).unwrap();
}

#[test]
fn a_retry_of_an_applied_request_keeps_its_outcome_when_admission_would_now_reject() {
    let mut container = container();
    let registered = container
        .apply(&Entry {
            index: 1,
            term: 1,
            event_time: 1,
            payload: Envelope::Register { client: 7 }.to_vec().unwrap(),
        })
        .unwrap();
    assert!(matches!(registered, Applied::Registered(Ok(r)) if r.epoch == 1));
    let mut core = Recorder::default();
    let closed = Rc::new(Cell::new(false));
    let calls = Rc::new(Cell::new(0_u32));
    let (policy, counted) = (Rc::clone(&closed), Rc::clone(&calls));
    let mut ingress = Ingress::new(CONFIG, move |_: &Candidate<'_>| {
        counted.set(counted.get() + 1);
        if policy.get() {
            Verdict::Reject { reason: 1 }
        } else {
            Verdict::Admit
        }
    })
    .unwrap();
    ingress.open(route(1, 1), 7, 1).unwrap();
    let request = Request::new(7, 1, 0, 0);
    let first = ingress.submit(route(1, 1), 0, request, &[1], LEADER, &container, &mut core);
    assert_eq!(first, Ok(Admitted::Proposed));
    let payload = core.proposed.pop().unwrap();
    apply(&mut container, 2, payload);

    // The member is closed: a new request is rejected, but the retry of
    // the applied one, and a mismatched copy of it, go to deduplication.
    closed.set(true);
    let retry = ingress.submit(route(1, 1), 0, request, &[1], LEADER, &container, &mut core);
    assert_eq!(retry, Ok(Admitted::Proposed));
    let mismatch = ingress.submit(route(1, 1), 0, request, &[2], LEADER, &container, &mut core);
    assert_eq!(mismatch, Ok(Admitted::Proposed));
    assert_eq!(
        calls.get(),
        1,
        "the callback decided only the first transmission"
    );
    let fresh = ingress.submit(
        route(1, 1),
        0,
        Request::new(7, 1, 1, 0),
        &[1],
        LEADER,
        &container,
        &mut core,
    );
    assert!(matches!(fresh, Ok(Admitted::Rejected(_))));
    assert_eq!(calls.get(), 2);

    // The retry applies as its retained outcome, not a second run, and
    // the mismatched copy as a payload mismatch: deduplication decided
    // both. (A command the active version cannot run is refused before
    // deduplication at propose and at apply alike, ADR-0122 decision 3.)
    let mismatched = core.proposed.remove(1);
    let retried = core.proposed.remove(0);
    let entry = |index: u64, payload: Vec<u8>| Entry {
        index,
        term: 1,
        event_time: index,
        payload,
    };
    let outcome = container.apply(&entry(3, retried)).unwrap();
    assert!(
        matches!(
            outcome,
            Applied::Answered {
                outcome: crate::Outcome::Retained(_),
                ..
            }
        ),
        "{outcome:?}"
    );
    let outcome = container.apply(&entry(4, mismatched)).unwrap();
    assert!(
        matches!(
            outcome,
            Applied::Answered {
                outcome: crate::Outcome::PayloadMismatch,
                ..
            }
        ),
        "{outcome:?}"
    );
}

#[test]
fn a_response_goes_only_to_the_route_that_authorised_its_client() {
    let mut ingress = ingress();
    ingress.open(route(1, 1), 7, 1).unwrap();
    ingress.open(route(1, 2), 8, 1).unwrap();
    assert_eq!(ingress.route_response(7, route(1, 1)), Ok(route(1, 1)));
    // Another session on the same publication.
    assert_eq!(
        ingress.route_response(7, route(1, 2)),
        Err(Misrouted {
            client: 7,
            to: route(1, 2)
        })
    );
    // The same session number on another publication.
    assert_eq!(
        ingress.route_response(7, route(2, 1)),
        Err(Misrouted {
            client: 7,
            to: route(2, 1)
        })
    );
}

#[test]
fn opening_is_bounded_and_checked() {
    assert_eq!(
        Ingress::new(
            IngressConfig {
                sessions: 0,
                lanes: 1
            },
            Risk::default()
        )
        .err(),
        Some(IngressConfigError)
    );
    let mut ingress = Ingress::new(
        IngressConfig {
            sessions: 1,
            lanes: 2,
        },
        Risk::default(),
    )
    .unwrap();
    assert_eq!(ingress.open(route(1, 1), 0, 1), Err(OpenError::Client));
    assert_eq!(
        ingress.open(route(1, 1), 7, 0),
        Err(OpenError::Lanes { lanes: 0, bound: 2 })
    );
    assert_eq!(
        ingress.open(route(1, 1), 7, 3),
        Err(OpenError::Lanes { lanes: 3, bound: 2 })
    );
    ingress.open(route(1, 1), 7, 2).unwrap();
    assert_eq!(ingress.open(route(1, 1), 8, 1), Err(OpenError::Exists));
    assert_eq!(ingress.open(route(1, 2), 8, 1), Err(OpenError::Full));
}

#[test]
fn a_closure_is_an_admission_callback() {
    let container = container();
    let mut core = Recorder::default();
    let mut ingress = Ingress::new(CONFIG, |c: &Candidate<'_>| {
        if c.lane == 0 {
            Verdict::Reject { reason: 1 }
        } else {
            Verdict::Admit
        }
    })
    .unwrap();
    ingress.open(route(1, 1), 7, 2).unwrap();
    let rejected = ingress.submit(
        route(1, 1),
        0,
        Request::new(7, 1, 0, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert!(matches!(
        rejected,
        Ok(Admitted::Rejected(Rejection { reason: 1, .. }))
    ));
    let admitted = ingress.submit(
        route(1, 1),
        1,
        Request::new(7, 1, 1, 0),
        &[0],
        LEADER,
        &container,
        &mut core,
    );
    assert_eq!(admitted, Ok(Admitted::Proposed));
}
