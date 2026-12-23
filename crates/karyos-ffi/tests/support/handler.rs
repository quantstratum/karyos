// SPDX-License-Identifier: Apache-2.0

//! The poll with a handler of the semantic layer (`conformance/FORMAT.md`,
//! Poll handlers; karyos#1475), in its two halves. [`bounded_poll`] is what
//! a minimal binding does: core polls with a limit of 1, and no further one
//! after its handler failed (ADR-0067). [`poll`] is the runner that calls
//! it: the named handler, and what the scenario checks of it. A [`Fault`]
//! breaks one behaviour of the binding, for the negative controls.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use super::semantic::Args;
use crate::Value;

/// The handlers a scenario names.
pub const ACTIONS: [&str; 3] = ["keep", "reenter", "fail"];

/// What a handler does besides keeping its items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing more.
    Keep,
    /// Polls its own object once, given its first item.
    Reenter,
    /// Fails, given the item of this number in its poll, counted from 1.
    Fail(usize),
}

impl Action {
    pub fn of(args: &Args<'_>) -> Self {
        match args.text("handler").as_deref() {
            Some("keep") => Self::Keep,
            Some("reenter") => Self::Reenter,
            Some("fail") => Self::Fail(args.narrow("fail_at", Some(1))),
            other => panic!(
                "{}: `handler` is one of {ACTIONS:?}, not {other:?}",
                args.at
            ),
        }
    }
}

/// A behaviour the binding breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The handler's poll of its own object waits for the outer one to
    /// return, so nothing refuses it.
    InnerPollIsDeferred,
    /// The poll stops and tells its caller nothing.
    FailureIsSwallowed,
    /// The same, but only once an item was handled in the same poll.
    LaterFailureIsSwallowed,
    /// The poll raises an error of its own in place of the handler's.
    FailureIsReplaced,
    /// One core poll of the whole limit, whose items after the failure are
    /// dropped.
    ItemsAfterItAreLost,
    /// The same, but for the first item, which has a core poll of its own.
    ItemsAfterALaterOneAreLost,
    /// The next poll hands over the failed item again.
    FailedItemIsRepeated,
    /// Each item is handed to a thread of the binding's own.
    HandlerOnAnotherThread,
}

/// A handler's own error, each one told apart from every other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HandlerError(u64);

impl HandlerError {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Why a poll ended before its limit or an empty core poll.
enum Stopped<E> {
    Core(E),
    Handler(HandlerError),
}

/// A core poll of at most the limit given, which hands each item to the
/// function given: the count delivered, or its error.
pub type CorePoll<'a, T, E> = dyn FnMut(u32, &mut dyn FnMut(T)) -> Result<u32, E> + 'a;

/// A minimal binding's poll of at most `limit` items. The failure of
/// `handler` stops it and reaches its caller; the core has the failed item
/// acknowledged and keeps the ones after it. `repeated` serves
/// [`Fault::FailedItemIsRepeated`] alone.
fn bounded_poll<T: Clone + Send, E>(
    limit: u32,
    fault: Option<Fault>,
    repeated: &mut Option<T>,
    core: &mut CorePoll<'_, T, E>,
    handler: &mut (dyn FnMut(T) -> Result<(), HandlerError> + Send),
) -> Result<(), Stopped<E>> {
    let mut handed = 0;
    while handed < limit {
        let step = match fault {
            Some(Fault::ItemsAfterItAreLost) => limit,
            Some(Fault::ItemsAfterALaterOneAreLost) if handed > 0 => limit - handed,
            _ => 1,
        };
        let mut failed = None;
        let mut hand = |item: T| {
            // Only a fault polls for more than one.
            if failed.is_some() {
                return;
            }
            let again = item.clone();
            let handled = if fault == Some(Fault::HandlerOnAnotherThread) {
                std::thread::scope(|scope| scope.spawn(|| handler(item)).join().unwrap())
            } else {
                handler(item)
            };
            failed = handled.err().map(|error| (error, again));
        };
        let delivered = match repeated.take() {
            Some(item) => {
                hand(item);
                Ok(1)
            }
            None => core(step, &mut hand),
        };
        if let Some((error, item)) = failed {
            return match fault {
                Some(Fault::FailureIsSwallowed) => Ok(()),
                Some(Fault::LaterFailureIsSwallowed) if handed > 0 => Ok(()),
                Some(Fault::FailureIsReplaced) => Err(Stopped::Handler(HandlerError::new())),
                _ => {
                    if fault == Some(Fault::FailedItemIsRepeated) {
                        *repeated = Some(item);
                    }
                    Err(Stopped::Handler(error))
                }
            };
        }
        match delivered.map_err(Stopped::Core)? {
            0 => break,
            count => handed += count,
        }
    }
    Ok(())
}

/// What a poll with a handler showed.
pub struct Handled<T> {
    /// The items the handler was given, the one it failed on included.
    pub items: Vec<T>,
    /// What the handler's own poll answered, when it made one.
    pub reentered: Option<i32>,
    /// Whether the handler's failure reached the caller, when it failed.
    failed: Option<bool>,
    /// Whether every item came on the thread that called the poll.
    on_caller: bool,
}

/// Polls at most `limit` items with the handler `action` names. `inner` is
/// that handler's poll of its own object, which only
/// [`Action::Reenter`] calls.
pub fn poll<T: Clone + Send, E>(
    action: Action,
    limit: u32,
    fault: Option<Fault>,
    repeated: &mut Option<T>,
    core: &mut CorePoll<'_, T, E>,
    inner: &(dyn Fn() -> i32 + Sync),
) -> Result<Handled<T>, E> {
    let caller = std::thread::current().id();
    let deferred = fault == Some(Fault::InnerPollIsDeferred);
    let mut handled = Handled {
        items: Vec::new(),
        reentered: None,
        failed: None,
        on_caller: true,
    };
    let mut raised = None;
    let outcome = bounded_poll(limit, fault, repeated, core, &mut |item| {
        handled.on_caller &= std::thread::current().id() == caller;
        handled.items.push(item);
        let number = handled.items.len();
        match action {
            Action::Reenter if number == 1 && !deferred => handled.reentered = Some(inner()),
            Action::Fail(at) if number == at => {
                let error = HandlerError::new();
                raised = Some(error);
                return Err(error);
            }
            _ => {}
        }
        Ok(())
    });
    let caught = match outcome {
        Ok(()) => None,
        Err(Stopped::Handler(error)) => Some(error),
        Err(Stopped::Core(error)) => return Err(error),
    };
    handled.failed = raised.map(|raised| caught == Some(raised));
    if deferred && action == Action::Reenter && !handled.items.is_empty() {
        handled.reentered = Some(inner());
    }
    Ok(handled)
}

impl<T> Handled<T> {
    /// Adds the results that say what became of the handler to an op's
    /// `answer`, `status` naming what its own poll answered.
    pub fn describe(
        &self,
        answer: &mut BTreeMap<String, Value>,
        status: impl FnOnce(i32) -> String,
    ) {
        if let Some(code) = self.reentered {
            answer.insert("reentered".to_owned(), Value::Text(status(code)));
        }
        if let Some(reached) = self.failed {
            answer.insert("failed".to_owned(), Value::Integer(i128::from(reached)));
        }
        if !self.items.is_empty() {
            let thread = if self.on_caller { "caller" } else { "other" };
            answer.insert("thread".to_owned(), Value::Text(thread.to_owned()));
        }
    }
}

/// The results of `subscription.poll_handler` over the messages' bytes.
pub fn message_results(
    handled: &Handled<Vec<u8>>,
    at: &str,
    status: impl FnOnce(i32) -> String,
) -> BTreeMap<String, Value> {
    let messages: Vec<&str> = handled
        .items
        .iter()
        .map(|message| {
            std::str::from_utf8(message)
                .unwrap_or_else(|_| panic!("{at}: a message that is not UTF-8"))
        })
        .collect();
    let mut answer = BTreeMap::from([
        (
            "delivered".to_owned(),
            Value::Integer(i128::try_from(messages.len()).unwrap()),
        ),
        ("messages".to_owned(), Value::Text(messages.join(","))),
    ]);
    handled.describe(&mut answer, status);
    answer
}
