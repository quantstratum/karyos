// SPDX-License-Identifier: Apache-2.0

//! The list of cases, how one runs, and the report.

use std::fmt;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};

use karyos_driver::agents::ThreadingMode;

use crate::ends;
use crate::harness::{Fault, Harness};

/// How a case ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The backend did what the contract asks.
    Passed,
    /// The case says nothing about the backend: the harness cannot cause
    /// `lacks`.
    NotRun {
        /// The fault that the case needs.
        lacks: Fault,
        /// The harness's reason.
        reason: String,
    },
    /// What went wrong.
    Failed(String),
}

/// A case and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    /// The name, as in [`Suite::names`].
    pub name: String,
    /// How it ended.
    pub outcome: Outcome,
}

/// The cases of a run, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Every case of the run.
    pub results: Vec<CaseResult>,
}

impl Report {
    /// How many cases passed.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.count(|outcome| matches!(outcome, Outcome::Passed))
    }

    /// How many cases failed.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.count(|outcome| matches!(outcome, Outcome::Failed(_)))
    }

    /// How many cases were not run.
    #[must_use]
    pub fn not_run(&self) -> usize {
        self.count(|outcome| matches!(outcome, Outcome::NotRun { .. }))
    }

    /// Whether at least one case passed and none failed. Cases that were not
    /// run do not count against it, so a user who relies on this also looks
    /// at [`not_run`](Self::not_run).
    #[must_use]
    pub fn is_good(&self) -> bool {
        self.passed() > 0 && self.failed() == 0
    }

    fn count(&self, wanted: impl Fn(&Outcome) -> bool) -> usize {
        self.results
            .iter()
            .filter(|result| wanted(&result.outcome))
            .count()
    }
}

/// One line for each case, and the counts at the end.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for CaseResult { name, outcome } in &self.results {
            match outcome {
                Outcome::Passed => writeln!(f, "passed   {name}")?,
                Outcome::NotRun { lacks, reason } => {
                    writeln!(f, "NOT RUN  {name}: needs \"{lacks}\": {reason}")?;
                }
                Outcome::Failed(error) => writeln!(f, "FAILED   {name}: {error}")?,
            }
        }
        write!(
            f,
            "{} cases: {} passed, {} failed, {} not run",
            self.results.len(),
            self.passed(),
            self.failed(),
            self.not_run()
        )?;
        if self.passed() == 0 {
            f.write_str("; NOTHING PASSED")?;
        }
        Ok(())
    }
}

/// [`Suite::run_one`] got a name that no case has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the suite has no case {0:?}")]
pub struct UnknownCase(pub String);

/// One case over the harness `H`.
pub(crate) struct Case<H> {
    /// What it shows and the threading mode, with a slash between them.
    pub(crate) name: String,
    pub(crate) mode: ThreadingMode,
    /// What it causes: the harness is asked for each one first.
    pub(crate) faults: Vec<Fault>,
    pub(crate) run: Body<H>,
}

pub(crate) type Body<H> = fn(&mut H, ThreadingMode) -> Result<(), String>;

/// The suite over the harnesses that `make` gives, one for each case.
pub struct Suite<H, F> {
    cases: Vec<Case<H>>,
    make: F,
}

impl<H, F> fmt::Debug for Suite<H, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suite")
            .field("cases", &self.cases.len())
            .finish_non_exhaustive()
    }
}

impl<H: Harness, F: FnMut() -> H> Suite<H, F> {
    /// Every case, over what `make` gives.
    #[must_use]
    pub fn new(make: F) -> Self {
        Self {
            cases: ends::cases(),
            make,
        }
    }

    /// The names of the cases, in the order in which [`run`](Self::run)
    /// takes them.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.cases.iter().map(|case| case.name.as_str())
    }

    /// Runs every case in this process, one after the other.
    ///
    /// A case that is still running at its limit fails, and its thread stays
    /// behind with its backend: nothing can end it from outside.
    #[must_use]
    pub fn run(&mut self) -> Report {
        let results = self
            .cases
            .iter()
            .map(|case| CaseResult {
                name: case.name.clone(),
                outcome: watched(case, (self.make)()),
            })
            .collect();
        Report { results }
    }

    /// Runs the case `name` alone.
    ///
    /// # Errors
    ///
    /// [`UnknownCase`]; nothing ran then.
    pub fn run_one(&mut self, name: &str) -> Result<CaseResult, UnknownCase> {
        let case = self
            .cases
            .iter()
            .find(|case| case.name == name)
            .ok_or_else(|| UnknownCase(name.to_owned()))?;
        Ok(CaseResult {
            name: case.name.clone(),
            outcome: watched(case, (self.make)()),
        })
    }
}

/// Runs `case` on a thread of its own, since a stop of a driver over a
/// backend that never ends blocks its thread.
fn watched<H: Harness>(case: &Case<H>, mut harness: H) -> Outcome {
    for fault in &case.faults {
        if let Err(reason) = harness.can_cause(*fault) {
            return Outcome::NotRun {
                lacks: *fault,
                reason,
            };
        }
    }
    // The waits inside a case end at one limit each, and it has a few.
    let limit = harness.limit().saturating_mul(4);
    let (run, mode) = (case.run, case.mode);
    let (tell, told) = sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name(case.name.clone())
        .spawn(move || {
            let result = run(&mut harness, mode);
            let _ = tell.send(result);
        });
    if let Err(error) = spawned {
        return Outcome::Failed(format!("no thread for the case: {error}"));
    }
    match told.recv_timeout(limit) {
        Ok(Ok(())) => Outcome::Passed,
        Ok(Err(error)) => Outcome::Failed(error),
        Err(RecvTimeoutError::Timeout) => Outcome::Failed(format!(
            "did not end within {limit:?}; its thread still runs"
        )),
        Err(RecvTimeoutError::Disconnected) => Outcome::Failed("panicked".to_owned()),
    }
}
