// SPDX-License-Identifier: Apache-2.0

//! The `cluster.*` ops over `karyos_cluster::client`, the Rust API the
//! `karyos` facade re-exports as `karyos::cluster` and a binding over the
//! Rust crates wraps (`conformance/FORMAT.md`, Cluster client;
//! karyos#1475). It shows that a scenario can feed that client what a
//! cluster would answer through public calls alone, with no hook
//! (ADR-0139, Open points), and that the scenarios tell a broken client
//! from a sound one: a [`Fault`] breaks one behaviour of the adapter.
//!
//! The Rust client reports its events to a sink and queues nothing, so the
//! adapter keeps them until `cluster.poll`, as FORMAT.md says a binding
//! whose calls return their events does.

use std::collections::{BTreeMap, VecDeque};

use karyos_cluster::client::{
    Accepted, Answer as Outcome, ClusterClient, Delivery, Event, Key, RegisterError, Reply, Send,
    Stamp, SubmitError,
};
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::dedup::{DedupConfig, Registered};

use super::semantic::{Answer, Args, ClusterEvent, cluster_events};
use crate::{Scenario, Value, bind_step_arguments, check_answer, check_step_results};

/// A behaviour the adapter breaks, for the negative controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// A second close answers `closed`, as the raw C ABI does.
    CloseAnswersClosed,
    /// Every refusal is `invalid_argument`.
    RefusalsLoseTheirName,
    /// Every completed request is reported as applied.
    OutcomesLoseTheirType,
    /// A request that became unknown is sent again on its own.
    UnknownIsResent,
    /// Generation changes are not reported.
    GenerationIsHidden,
    /// A resend polled late keeps the route it was queued with.
    ResendKeepsItsRoute,
}

/// An event kept until the poll that hands it over.
enum Queued {
    Event(ClusterEvent),
    Resend(Send),
}

/// One Cluster client and the events not yet polled.
struct Client {
    client: ClusterClient,
    events: VecDeque<Queued>,
    closed: bool,
}

/// The Cluster clients of one scenario.
pub struct Adapter {
    clients: Vec<Client>,
    fault: Option<Fault>,
}

/// Runs every step of `scenario`, whose ops are all `cluster.*`, over the
/// Rust client. It panics where a step fails, naming its file and line.
pub fn run_scenario(scenario: &Scenario, fault: Option<Fault>) {
    let mut adapter = Adapter {
        clients: Vec::new(),
        fault,
    };
    let mut variables = BTreeMap::new();
    for step in &scenario.steps {
        let at = format!("{}:{}", scenario.file.display(), step.line);
        let bound = bind_step_arguments(step, &variables, &at);
        let args = Args {
            arguments: &bound.arguments,
            at: &at,
        };
        let results = check_answer(adapter.op(&step.function, &args), step, &at);
        check_step_results(step, &results, &mut variables, &at);
    }
}

fn integer(value: impl Into<i128>) -> Value {
    Value::Integer(value.into())
}

fn named<const N: usize>(pairs: [(&str, Value); N]) -> Answer {
    Answer::Ok(
        pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn stamp(args: &Args<'_>) -> Stamp {
    Stamp {
        cluster: ClusterId(args.identity("identity")),
        generation: args.narrow("generation", Some(1)),
    }
}

fn key(args: &Args<'_>) -> Key {
    Key {
        epoch: args.narrow("epoch", None),
        sequence: args.narrow("sequence", None),
        attempt: args.narrow("attempt", None),
    }
}

/// The reply a scenario names, with its `value`.
fn reply(args: &Args<'_>) -> Reply {
    match args.text("reply").as_deref() {
        Some("applied") => Reply::Outcome(Outcome::Applied),
        Some("retained") => Reply::Outcome(Outcome::Retained),
        Some("duplicate") => Reply::Outcome(Outcome::Duplicate),
        Some("reply_too_large") => Reply::Outcome(Outcome::ReplyTooLarge),
        Some("session_expired") => Reply::Outcome(Outcome::SessionExpired),
        Some("window_full") => Reply::Outcome(Outcome::WindowFull),
        Some("payload_mismatch") => Reply::Outcome(Outcome::PayloadMismatch),
        Some("out_of_order") => Reply::Outcome(Outcome::OutOfOrder {
            expected: args.narrow("value", Some(0)),
        }),
        Some("redirect") => Reply::Redirect {
            leader: Some(args.narrow("value", Some(0))),
        },
        Some("redirect_no_leader") => Reply::Redirect { leader: None },
        Some("unknown") => Reply::Unknown,
        other => panic!("{}: no reply {other:?}", args.at),
    }
}

/// An event of `kind` and `status` with nothing else.
fn event(kind: &'static str, status: &str) -> ClusterEvent {
    ClusterEvent {
        kind,
        status: status.to_owned(),
        sequence: 0,
        value: 0,
        generation: 0,
        to: None,
        attempt: 0,
        reply: None,
        identity: 0,
    }
}

impl Adapter {
    fn op(&mut self, op: &str, args: &Args<'_>) -> Answer {
        if op == "cluster.open" {
            let accepted = Accepted {
                primary: ClusterId(args.identity("primary")),
                standby: args
                    .arguments
                    .contains_key("standby")
                    .then(|| ClusterId(args.identity("standby"))),
            };
            self.clients.push(Client {
                client: ClusterClient::new(
                    args.narrow("client_id", Some(9)),
                    args.given("leader"),
                    accepted,
                ),
                events: VecDeque::new(),
                closed: false,
            });
            return named([("cluster", Value::Object(self.clients.len() - 1))]);
        }
        let fault = self.fault;
        let held = &mut self.clients[args.object("cluster")];
        if op == "cluster.close" {
            if held.closed && fault == Some(Fault::CloseAnswersClosed) {
                return Answer::Status("closed".to_owned());
            }
            held.closed = true;
            return named([]);
        }
        if held.closed {
            return Answer::Status("closed".to_owned());
        }
        match op {
            "cluster.registered" => {
                let config = DedupConfig::default()
                    .with_sessions(args.narrow("sessions", Some(4)))
                    .with_window(args.narrow("window", Some(4)))
                    .with_response_bytes(args.narrow("response_bytes", Some(64)))
                    .with_ttl(args.narrow("ttl_ns", Some(1_000_000)));
                let registered = Registered::new(args.narrow("epoch", None), config);
                let mut refused = None;
                held.feed(fault, |client, sink| {
                    refused = client.registered(registered, stamp(args), sink).err();
                });
                match refused {
                    None => named([]),
                    Some(error) => refusal(
                        fault,
                        match error {
                            RegisterError::StaleGeneration { .. } => "stale_generation",
                            RegisterError::ForeignCluster { .. } => "foreign_cluster",
                            RegisterError::Stale { .. } => "stale_session",
                            other => panic!("{}: {other}", args.at),
                        },
                    ),
                }
            }
            "cluster.submit" => sent(fault, held.client.submit(), args.at),
            "cluster.retry" => {
                let sequence = args.narrow("sequence", None);
                sent(fault, held.client.retry(sequence), args.at)
            }
            "cluster.replied" => {
                held.feed(fault, |client, sink| {
                    client.replied(key(args), stamp(args), reply(args), sink);
                });
                named([])
            }
            "cluster.leader_changed" => {
                held.feed(fault, |client, sink| {
                    client.leader_changed(args.given("leader"), stamp(args), sink);
                });
                named([])
            }
            "cluster.timed_out" => {
                held.feed(fault, |client, sink| client.timed_out(key(args), sink));
                named([])
            }
            "cluster.generation" => named([("generation", integer(held.client.generation()))]),
            "cluster.poll" => Answer::Ok(cluster_events(
                &held.poll(args.narrow("limit", Some(16)), fault),
            )),
            other => panic!("{}: `{other}` is no Cluster op", args.at),
        }
    }
}

/// A refusal by its name.
fn refusal(fault: Option<Fault>, name: &str) -> Answer {
    Answer::Status(if fault == Some(Fault::RefusalsLoseTheirName) {
        "invalid_argument".to_owned()
    } else {
        name.to_owned()
    })
}

/// A submit's or a retry's answer.
fn sent(fault: Option<Fault>, sent: Result<Send, SubmitError>, at: &str) -> Answer {
    match sent {
        Ok(send) => named([
            ("to", integer(send.to)),
            ("epoch", integer(send.key.epoch)),
            ("sequence", integer(send.key.sequence)),
            ("attempt", integer(send.key.attempt)),
            ("lowest_unanswered", integer(send.request.lowest_unanswered)),
        ]),
        Err(error) => refusal(
            fault,
            match error {
                SubmitError::NotRegistered => "not_registered",
                SubmitError::WindowFull { .. } => "window_full",
                SubmitError::NoLeader => "no_leader",
                SubmitError::NotOutstanding { .. } => "not_outstanding",
                other => panic!("{at}: {other}"),
            },
        ),
    }
}

impl Client {
    /// Runs one public call and keeps the events it reports, then the
    /// generation and the leader when the call changed them, both read
    /// through the client's public getters.
    fn feed(
        &mut self,
        fault: Option<Fault>,
        call: impl FnOnce(&mut ClusterClient, &mut dyn FnMut(Event)),
    ) {
        let (generation, leader) = (self.client.generation(), self.client.leader());
        let bounds = self.client.bounds();
        let mut reported = Vec::new();
        call(&mut self.client, &mut |event| reported.push(event));
        for reported in reported {
            let kept = match reported {
                Event::Resend(send) => Queued::Resend(send),
                other => {
                    let unknown = match other {
                        Event::Unknown { sequence, .. } => Some(sequence),
                        _ => None,
                    };
                    self.events
                        .push_back(Queued::Event(typed(other, bounds, fault)));
                    match unknown {
                        Some(sequence) if fault == Some(Fault::UnknownIsResent) => {
                            match self.client.retry(sequence) {
                                Ok(send) => Queued::Resend(send),
                                Err(_) => continue,
                            }
                        }
                        _ => continue,
                    }
                }
            };
            self.events.push_back(kept);
        }
        let now = self.client.generation();
        if now > generation && fault != Some(Fault::GenerationIsHidden) {
            let mut changed = event("generation_changed", "ok");
            changed.generation = now;
            changed.value = generation;
            self.events.push_back(Queued::Event(changed));
        }
        let leader_now = self.client.leader();
        if leader_now != leader {
            let status = if leader_now.is_some() {
                "ok"
            } else {
                "no_leader"
            };
            let mut changed = event("leader_changed", status);
            changed.to = leader_now;
            self.events.push_back(Queued::Event(changed));
        }
    }

    /// Hands over at most `limit` events. A resend is routed at this
    /// moment by the client's public `resend_now`; one no longer live is
    /// dropped and not counted.
    fn poll(&mut self, limit: usize, fault: Option<Fault>) -> Vec<ClusterEvent> {
        let mut delivered = Vec::new();
        while delivered.len() < limit {
            let Some(queued) = self.events.pop_front() else {
                break;
            };
            let send = match queued {
                Queued::Event(event) => {
                    delivered.push(event);
                    continue;
                }
                Queued::Resend(send) => send,
            };
            let routed = if fault == Some(Fault::ResendKeepsItsRoute) {
                Delivery::Send(send)
            } else {
                self.client.resend_now(&send)
            };
            match routed {
                Delivery::Send(send) => {
                    let mut resend = event("resend", "ok");
                    resend.sequence = send.key.sequence;
                    resend.attempt = send.key.attempt;
                    resend.to = Some(send.to);
                    resend.identity = send.cluster.0[0];
                    delivered.push(resend);
                }
                Delivery::NoLeader { sequence } => {
                    let mut waiting = event("no_leader", "no_leader");
                    waiting.sequence = sequence;
                    delivered.push(waiting);
                }
                Delivery::Stale => {}
            }
        }
        delivered
    }
}

/// An event of the Rust client, but a resend, under the `bounds` the
/// session advertised.
fn typed(reported: Event, bounds: Option<DedupConfig>, fault: Option<Fault>) -> ClusterEvent {
    match reported {
        Event::Completed { sequence, answer } => {
            let (name, status) = match answer {
                _ if fault == Some(Fault::OutcomesLoseTheirType) => ("applied", "ok"),
                Outcome::Applied => ("applied", "ok"),
                Outcome::Retained => ("retained", "ok"),
                Outcome::Duplicate => ("duplicate", "duplicate"),
                Outcome::ReplyTooLarge => ("reply_too_large", "reply_too_large"),
                Outcome::PayloadMismatch => ("payload_mismatch", "payload_mismatch"),
                other => panic!("{other:?} completes no request"),
            };
            let mut completed = event("completed", status);
            completed.sequence = sequence;
            completed.reply = Some(name);
            completed.value = bounds.map_or(0, |bounds| u64::from(bounds.response_bytes));
            completed
        }
        Event::Unknown { sequence, .. } => {
            let mut unknown = event("unknown", "outcome_unknown");
            unknown.sequence = sequence;
            unknown
        }
        Event::Expired { .. } => {
            let mut expired = event("expired", "session_expired");
            expired.value = bounds.map_or(0, |bounds| bounds.ttl);
            expired
        }
        Event::StaleGeneration {
            generation,
            highest,
        } => {
            let mut stale = event("stale_generation", "stale_generation");
            stale.generation = generation;
            stale.value = highest;
            stale
        }
        Event::ForeignCluster { received } => {
            let mut foreign = event("foreign_cluster", "foreign_cluster");
            foreign.identity = received.0[0];
            foreign
        }
        Event::Busy { sequence } => {
            let mut busy = event("busy", "window_full");
            busy.sequence = sequence;
            busy.value = bounds.map_or(0, |bounds| u64::from(bounds.window));
            busy
        }
        Event::OutOfOrder { sequence, expected } => {
            let mut early = event("out_of_order", "out_of_order");
            early.sequence = sequence;
            early.value = expected;
            early
        }
        // The C ABI names no refusal of an entry: an unknown outcome.
        Event::Refused { sequence, .. } => {
            let mut refused = event("unknown", "outcome_unknown");
            refused.sequence = sequence;
            refused
        }
        Event::NoLeader { sequence } => {
            let mut waiting = event("no_leader", "no_leader");
            waiting.sequence = sequence;
            waiting
        }
        Event::Resend(_) => panic!("a resend is routed at its poll"),
    }
}
