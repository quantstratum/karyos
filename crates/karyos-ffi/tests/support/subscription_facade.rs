// SPDX-License-Identifier: Apache-2.0

//! The subscription's poll with a handler over the Rust client, the API the
//! `karyos` facade re-exports and a binding over the Rust crates wraps
//! (`conformance/FORMAT.md`, Poll handlers; karyos#1475).
//!
//! It runs what that API can say: a handler that keeps its messages and one
//! that fails. A handler that polls its own subscription cannot be written:
//! `Subscription::poll` takes `&mut self` for as long as the handler runs,
//! so the borrow checker refuses the inner poll and there is no answer to
//! check. The C ABI, whose handles are integers, runs that scenario.
//!
//! The Rust Cluster client has no counterpart here. It has no poll and takes
//! no handler of one (`cluster_facade`): a handler over the events that
//! adapter keeps would test the adapter alone.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use karyos_client::{
    Client, ClientConductor, Context, MessageLimit, Publication, StreamId, Subscription,
};
use karyos_driver::{EmbeddedDriver, LossPolicy, StreamConfig};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{DEFAULT_CLAIM_DEADLINE, LogBufferConfig, PublicationMode};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;
use karyos_sys::term_bytes::HeapTerms;

use super::handler::{self, Action, Fault};
use super::semantic::{Answer, Args};
use crate::{Scenario, Value, bind_step_arguments, check_answer, check_step_results};

/// The objects of a scenario, one of each kind, by their number.
const DRIVER: usize = 0;
const CLIENT: usize = 1;
const SUBSCRIPTION: usize = 2;
const PUBLICATION: usize = 3;

struct Adapter<'a> {
    driver: &'a Mutex<EmbeddedDriver>,
    client: Option<Client<ClientConductor>>,
    subscription: Option<Subscription<HeapTerms>>,
    publication: Option<Publication<HeapTerms>>,
    fault: Option<Fault>,
    repeated: Option<Vec<u8>>,
}

/// Ends the driver's thread, also when a step fails.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Runs every step of `scenario` over the Rust client and an embedded driver
/// of its own. It panics where a step fails, naming its file and line.
pub fn run_scenario(scenario: &Scenario, fault: Option<Fault>) {
    let driver = Mutex::new(EmbeddedDriver::new().unwrap());
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Acquire) {
                let mut driver = driver.lock().unwrap_or_else(PoisonError::into_inner);
                driver.do_work().unwrap();
                drop(driver);
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
        });
        let _stop = Stop(&stop);
        let mut adapter = Adapter {
            driver: &driver,
            client: None,
            subscription: None,
            publication: None,
            fault,
            repeated: None,
        };
        let mut variables = BTreeMap::from([("driver".to_owned(), Value::Object(DRIVER))]);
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
    });
}

fn named<const N: usize>(pairs: [(&str, Value); N]) -> Answer {
    Answer::Ok(
        pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

/// A default stream of the C ABI, but for its smaller mappings.
fn stream(stream_id: i32) -> StreamConfig {
    StreamConfig {
        buffer: LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 2,
            max_subscribers: 2,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(0),
            lane: Lane::ZERO,
            session_id: 1,
            stream_id,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            publication: PublicationMode::Exclusive,
            schedule_capacity: 0,
        },
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

impl Adapter<'_> {
    fn op(&mut self, op: &str, args: &Args<'_>) -> Answer {
        let at = args.at;
        match op {
            "client.connect" => {
                let conductor = self.driver.lock().unwrap().connect().unwrap();
                let context = Context::builder().build().unwrap();
                self.client = Some(Client::with_conductor(conductor, context));
                named([("client", Value::Object(CLIENT))])
            }
            "subscription.add" => {
                let stream_id: i32 = args.narrow("stream_id", None);
                self.driver
                    .lock()
                    .unwrap()
                    .add_stream(stream(stream_id))
                    .unwrap();
                let client = self.client.as_mut().unwrap();
                let added = client.add_subscription("karyos:ipc", StreamId::new(stream_id));
                self.subscription = Some(added.unwrap());
                named([("subscription", Value::Object(SUBSCRIPTION))])
            }
            "publication.add" => {
                let stream_id = StreamId::new(args.narrow("stream_id", None));
                let client = self.client.as_mut().unwrap();
                let added = client.add_exclusive_publication("karyos:ipc", stream_id);
                self.publication = Some(added.unwrap());
                named([("publication", Value::Object(PUBLICATION))])
            }
            "publication.offer" => {
                let payload = args.text("payload").unwrap();
                let publication = self.publication.as_mut().unwrap();
                let accepted = publication.offer(payload.as_bytes()).unwrap();
                let lane = i128::from(accepted.lane().get());
                named([("lane", Value::Integer(lane))])
            }
            "subscription.poll" => {
                let mut messages: Vec<Vec<u8>> = Vec::new();
                let limit = MessageLimit::new(args.narrow("limit", Some(1)));
                let subscription = self.subscription.as_mut().unwrap();
                let polled = subscription.poll(|bytes, _| messages.push(bytes.to_vec()), limit);
                named([(
                    "delivered",
                    Value::Integer(i128::from(polled.unwrap().delivered)),
                )])
            }
            "subscription.poll_handler" => self.poll_handler(args),
            "client.close" => {
                self.publication = None;
                self.subscription = None;
                self.client = None;
                named([])
            }
            other => panic!("{at}: this adapter does not know op `{other}`"),
        }
    }

    fn poll_handler(&mut self, args: &Args<'_>) -> Answer {
        let at = args.at;
        let action = Action::of(args);
        assert_ne!(
            action,
            Action::Reenter,
            "{at}: `Subscription::poll` borrows the subscription mutably while its handler \
             runs, so a handler that polls it does not compile"
        );
        let subscription = self.subscription.as_mut().unwrap();
        let handled = handler::poll(
            action,
            args.narrow("limit", Some(1)),
            self.fault,
            &mut self.repeated,
            &mut |limit, hand| {
                subscription
                    .poll(|bytes, _| hand(bytes.to_vec()), MessageLimit::new(limit))
                    .map(|polled| polled.delivered)
                    .map_err(Box::new)
            },
            &|| unreachable!("only a reentering handler polls again"),
        )
        .unwrap_or_else(|error| panic!("{at}: {error}"));
        Answer::Ok(handler::message_results(&handled, at, |status| {
            unreachable!("no inner poll answered {status}")
        }))
    }
}
