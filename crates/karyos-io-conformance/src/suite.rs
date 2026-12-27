// SPDX-License-Identifier: Apache-2.0

//! The list of cases, how one runs, and the report.

use std::fmt;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};

use karyos_driver::agents::ThreadingMode;
use karyos_io::backend::driver::{Backend, ContractCheck, ContractVersion, SERVED_CONTRACT};

use crate::harness::{Harness, Need};
use crate::step::Step;
use crate::{carry, ends, halves, late};

/// How a case ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The backend did what the contract asks.
    Passed,
    /// The case says nothing about the backend: the harness does not have
    /// `lacks`.
    NotRun {
        /// What the case needs.
        lacks: Need,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The version of the contract that the suite tests.
    pub suite: ContractVersion,
    /// The version that the backend under test is written for.
    pub backend: ContractVersion,
    /// Every case of the run.
    pub results: Vec<CaseResult>,
}

impl Report {
    /// The report of `results` over the harness `H`, for a caller that runs
    /// each case by itself ([`Suite::run_one`]).
    #[must_use]
    pub fn new<H: Harness>(results: Vec<CaseResult>) -> Self {
        Self {
            suite: SERVED_CONTRACT,
            backend: H::Backend::CONTRACT,
            results,
        }
    }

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

/// The two versions, one line for each case, and the counts at the end.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "contract {} over a backend for contract {}",
            self.suite, self.backend
        )?;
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
    /// What it shows, and the threading mode after a slash when it has one.
    pub(crate) name: String,
    /// The harness is asked for each one first.
    pub(crate) needs: Vec<Need>,
    pub(crate) run: Body<H>,
}

/// What a case does.
pub(crate) enum Body<H> {
    /// On the halves of an endpoint, without a driver.
    Halves(fn(&mut H) -> Result<(), String>),
    /// With a driver in a threading mode.
    Driver(ThreadingMode, InMode<H>),
}

pub(crate) type InMode<H> = fn(&mut H, ThreadingMode) -> Result<(), String>;

impl<H> Clone for Body<H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<H> Copy for Body<H> {}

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
    ///
    /// The build fails when the suite does not serve the contract version of
    /// the backend under test or of its peer ([`Backend::CONTRACT`]).
    #[must_use]
    pub fn new(make: F) -> Self {
        const { ContractCheck::<H::Backend>::FITS };
        const { ContractCheck::<H::Peer>::FITS };
        Self {
            cases: halves::cases()
                .into_iter()
                .chain(carry::cases())
                .chain(ends::cases())
                .chain(late::cases())
                .collect(),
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
    /// A case that stands still past the limit fails, and its thread stays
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
        Report::new::<H>(results)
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
    for lacks in &case.needs {
        let has = match lacks {
            Need::Peer => harness.reaches_peer(),
            Need::TwoEndpoints => harness.opens_two(),
            Need::Fault(fault) => harness.can_cause(*fault),
        };
        if let Err(reason) = has {
            return Outcome::NotRun {
                lacks: *lacks,
                reason,
            };
        }
    }
    // A wait of a case ends itself at the limit, so a step past half as much
    // again is a call that does not come back.
    let limit = harness.limit();
    let limit = limit.saturating_add(limit / 2);
    let run = case.run;
    let step = Step::new();
    let mine = step.clone();
    let (tell, told) = sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name(case.name.clone())
        .spawn(move || {
            mine.follow();
            let result = match run {
                Body::Halves(run) => run(&mut harness),
                Body::Driver(mode, run) => run(&mut harness, mode),
            };
            let _ = tell.send(result);
        });
    if let Err(error) = spawned {
        return Outcome::Failed(format!("no thread for the case: {error}"));
    }
    loop {
        let (began, what) = step.now();
        let left = limit.saturating_sub(began.elapsed());
        match told.recv_timeout(left) {
            Ok(Ok(())) => return Outcome::Passed,
            Ok(Err(error)) => return Outcome::Failed(error),
            Err(RecvTimeoutError::Timeout) if step.now().0 == began => {
                return Outcome::Failed(format!(
                    "stands still for {limit:?}, and its thread stays behind; the last step: {what}"
                ));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Outcome::Failed("panicked".to_owned()),
        }
    }
}
