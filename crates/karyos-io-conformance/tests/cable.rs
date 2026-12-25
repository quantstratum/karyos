// SPDX-License-Identifier: Apache-2.0

//! The suite over [`Cable`]: every case passes, and for each case there is a
//! defect that makes that case fail and no other.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::cell::Cell;
use std::net::IpAddr;
use std::time::Duration;

use karyos_io_conformance::cable::{Cable, Defect, End, Handle};
use karyos_io_conformance::{Fault, Harness, Need, Outcome, Report, Suite, UnknownCase};

/// Long enough for an agent to fail meanwhile, on a loaded host too.
const BOUND: Duration = Duration::from_millis(500);

/// One end of a cable, and the other one as the peer.
struct Bench {
    defect: Option<Defect>,
    lacks: Option<Fault>,
    limit: Duration,
    handle: Option<Handle>,
    other: Option<Cable>,
    alone: bool,
}

impl Bench {
    fn new() -> Self {
        Self {
            defect: None,
            lacks: None,
            limit: Duration::from_secs(30),
            handle: None,
            other: None,
            alone: false,
        }
    }

    fn with(defect: Defect) -> Self {
        Self {
            defect: Some(defect),
            ..Self::new()
        }
    }
}

impl Harness for Bench {
    type Backend = Cable;
    type Peer = Cable;

    fn backend(&mut self) -> Result<Cable, String> {
        let (cable, other) = Cable::pair(BOUND);
        self.other = Some(other);
        self.handle = Some(cable.handle());
        Ok(match self.defect {
            Some(defect) => cable.with(defect),
            None => cable,
        })
    }

    fn peer(&mut self) -> Result<Cable, String> {
        self.other.take().ok_or_else(|| "no other end".to_owned())
    }

    fn reaches_peer(&self) -> Result<(), String> {
        if self.alone {
            return Err("nobody at the other end".to_owned());
        }
        Ok(())
    }

    fn peer_address(&self) -> IpAddr {
        Cable::address()
    }

    fn address(&self) -> IpAddr {
        Cable::address()
    }

    fn limit(&self) -> Duration {
        self.limit
    }

    fn can_cause(&self, fault: Fault) -> Result<(), String> {
        if self.lacks == Some(fault) {
            return Err("not on this bench".to_owned());
        }
        Ok(())
    }

    fn cause(&mut self, fault: Fault) -> Result<(), String> {
        let handle = self.handle.as_ref().ok_or("no backend yet")?;
        match fault {
            Fault::AgentFails(agent) => {
                handle.trap(agent, || panic!("the trap of the test"));
                Ok(())
            }
            other => handle.cause(other),
        }
    }
}

#[test]
fn every_case_passes_over_the_cable() {
    let report = Suite::new(Bench::new).run();
    assert!(report.is_good(), "{report}");
    assert_eq!(report.passed(), report.results.len(), "{report}");
}

/// Each defect, and the case that it breaks, in every threading mode.
const DEFECTS: [(Defect, &str); 19] = [
    (
        Defect::SharedAddress,
        "halves_have_the_identity_and_the_address",
    ),
    (Defect::SlotLost, "halves_refuse_bad_claims_and_commits"),
    (Defect::LostInReport, "halves_return_what_they_did_not_send"),
    (Defect::LastFirst, "halves_carry_in_order"),
    (Defect::BrokenGate, "halves_expose_what_the_gate_permits"),
    (Defect::PollsOn, "halves_stay_within_their_budgets"),
    (Defect::ForgetsUnsent, "halves_open_again_after_a_reset"),
    (Defect::AsksWithoutLink, "halves_wait_for_the_link"),
    (Defect::Tires, "driver_exchanges_in_both_directions"),
    (
        Defect::EndlessWait,
        "driver_goes_on_after_a_reset_that_waits",
    ),
    (
        Defect::FailsWithLink,
        "driver_waits_for_the_link_without_a_reset",
    ),
    (Defect::SilentEnd(End::Unused), "end_without_an_endpoint"),
    (Defect::SilentEnd(End::Used), "end_while_receiving"),
    (Defect::SilentEnd(End::Open), "end_with_a_failed_open"),
    (
        Defect::SilentEnd(End::Reset),
        "end_with_a_reset_past_its_bound",
    ),
    (
        Defect::SilentEnd(End::Retirement),
        "end_with_a_retirement_past_its_bound",
    ),
    (
        Defect::SilentEnd(End::AfterAgent),
        "end_after_an_agent_failed",
    ),
    (
        Defect::SilentEnd(End::ResetAfterAgent),
        "end_with_a_reset_that_an_agent_left",
    ),
    (
        Defect::ClockOfTheHalves,
        "stop_over_a_backend_that_never_finishes",
    ),
];

/// The name of a case without its threading mode.
fn case_of(name: &str) -> &str {
    name.split('/').next().unwrap()
}

/// Whether `defect` can break the case `name` beside its own: a driver drops
/// claims too, so its streams can run out of slots.
fn can_break(defect: Defect, name: &str) -> bool {
    defect == Defect::SlotLost && name.starts_with("driver_")
}

/// Every case over an end with `defect`. Some defects show only at the limit, so
/// it is short for the case that `defect` breaks. The others have to pass on a
/// loaded host too.
fn run_with(defect: Defect, broken: &str) -> Report {
    let limit = Cell::new(Duration::ZERO);
    let mut suite = Suite::new(|| Bench {
        limit: limit.get(),
        ..Bench::with(defect)
    });
    let names: Vec<_> = suite.names().map(str::to_owned).collect();
    let run = |name: &String| {
        let short = case_of(name) == broken || can_break(defect, name);
        limit.set(Duration::from_secs(if short { 5 } else { 60 }));
        suite.run_one(name).unwrap()
    };
    Report {
        results: names.iter().map(run).collect(),
    }
}

#[test]
fn each_defect_fails_its_case_and_no_other() {
    // At the same time: most of it is waiting.
    let reports = std::thread::scope(|scope| {
        DEFECTS
            .map(|(defect, broken)| {
                let run = scope.spawn(move || run_with(defect, broken));
                (defect, broken, run)
            })
            .map(|(defect, broken, run)| (defect, broken, run.join().unwrap()))
    });
    for (defect, broken, report) in reports {
        for result in &report.results {
            let case = case_of(&result.name);
            let failed = matches!(result.outcome, Outcome::Failed(_));
            if !can_break(defect, case) {
                assert_eq!(failed, case == broken, "{defect:?}\n{report}");
            }
        }
    }
}

/// Every case has a defect of its own in [`DEFECTS`].
#[test]
fn every_case_can_fail() {
    let suite = Suite::new(Bench::new);
    for name in suite.names() {
        let case = case_of(name);
        assert!(DEFECTS.iter().any(|(_, broken)| *broken == case), "{name}");
    }
}

/// A case that needs what the harness does not have is not run, and says why. A
/// run in which nothing passed is not good.
#[test]
fn a_result_says_what_was_missing() {
    let without = |fault| {
        move || Bench {
            lacks: Some(fault),
            ..Bench::new()
        }
    };
    let mut suite = Suite::new(without(Fault::PortEnds));
    let result = suite.run_one("end_while_receiving/shared").unwrap();
    let lacks = Need::Fault(Fault::PortEnds);
    let reason = "not on this bench".to_owned();
    assert_eq!(result.outcome, Outcome::NotRun { lacks, reason });

    let mut suite = Suite::new(|| Bench {
        alone: true,
        ..Bench::new()
    });
    let alone = suite.run_one("halves_carry_in_order").unwrap();
    let (lacks, reason) = (Need::Peer, "nobody at the other end".to_owned());
    assert_eq!(alone.outcome, Outcome::NotRun { lacks, reason });

    let report = Report {
        results: vec![result],
    };
    assert!(!report.is_good());
    assert_eq!(
        report.to_string(),
        "NOT RUN  end_while_receiving/shared: needs \"the last port ends\": not on this bench\n\
         1 cases: 0 passed, 0 failed, 1 not run; NOTHING PASSED"
    );
    assert!(!Report::default().is_good());

    // A stop that does not come back is a failure that names its step.
    let mut suite = Suite::new(|| Bench {
        limit: Duration::from_secs(5),
        ..Bench::with(Defect::ClockOfTheHalves)
    });
    let name = "stop_over_a_backend_that_never_finishes/shared";
    let Outcome::Failed(error) = suite.run_one(name).unwrap().outcome else {
        panic!("the defect is not seen");
    };
    assert!(
        error.ends_with("the last step: the stop of the driver"),
        "{error}"
    );

    let unknown = suite.run_one("no_such_case").unwrap_err();
    assert_eq!(unknown, UnknownCase("no_such_case".to_owned()));
}
