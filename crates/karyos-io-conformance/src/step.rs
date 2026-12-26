// SPDX-License-Identifier: Apache-2.0

//! What a case is doing now, for the thread that watches it: each wait of a
//! case is a step, and so is a stop of a driver, which nothing can end.

use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// The step of a case and when it began.
#[derive(Debug, Clone)]
pub(crate) struct Step(Arc<Mutex<(Instant, String)>>);

std::thread_local!(static MINE: RefCell<Option<Step>> = const { RefCell::new(None) });

impl Step {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new((
            Instant::now(),
            "the start of the case".to_owned(),
        ))))
    }

    fn lock(&self) -> MutexGuard<'_, (Instant, String)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> (Instant, String) {
        self.lock().clone()
    }

    /// The steps of the calling thread go here from now on.
    pub(crate) fn follow(self) {
        MINE.set(Some(self));
    }
}

/// Says that the case on this thread begins a step.
pub(crate) fn step(what: &str) {
    MINE.with(|mine| {
        if let Ok(Some(step)) = mine.try_borrow().as_deref() {
            *step.lock() = (Instant::now(), what.to_owned());
        }
    });
}
