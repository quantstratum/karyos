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
use std::sync::mpsc;
use std::time::Duration;

use karyos_driver::agents::AgentKind;
use karyos_io_conformance::cable::{Cable, Defect, End, Fall, Gone, Handle, Untrue};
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
    /// Has room for one endpoint only.
    single: bool,
    /// Both ends are like a port.
    port: bool,
    /// Both ends release the memory of a datagram after its flush.
    later: bool,
    /// Holds the memory of the last datagrams until more follow.
    rarely: bool,
    /// Both ends lose the interface for sends to groups at a reset.
    losing_groups: bool,
    /// The ring of the backend under test is often full.
    often_full: bool,
    /// The backend under test offers one datagram for each flush.
    one_by_one: bool,
    /// Later endpoints of the backend under test begin with one free slot.
    narrow: bool,
    /// The ring and the link of the backend under test fail for a moment.
    faltering: bool,
    /// The backend under test loses the evidence of some datagrams.
    unsure: bool,
    /// Says that it causes the faults of the link, and does nothing.
    idle: bool,
    /// How long a reset or a retirement may wait.
    bound: Duration,
    /// The thread of the sender stands still for longer than the bound before a
    /// half fails. In Shared mode that is the thread of the driver.
    late: bool,
    /// The thread of the receiver, which is not that of the driver, stands still for two
    /// seconds from when the idle TX half has done its work.
    slow: bool,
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
            single: false,
            port: false,
            later: false,
            rarely: false,
            losing_groups: false,
            often_full: false,
            one_by_one: false,
            narrow: false,
            faltering: false,
            unsure: false,
            idle: false,
            bound: BOUND,
            late: false,
            slow: false,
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
        let (mut cable, mut other) = Cable::pair(self.bound);
        if self.port {
            (cable, other) = (cable.like_a_port(), other.like_a_port());
        }
        if self.later {
            (cable, other) = (cable.releasing_later(), other.releasing_later());
        }
        if self.rarely {
            (cable, other) = (cable.releasing_rarely(), other.releasing_rarely());
        }
        if self.losing_groups {
            (cable, other) = (cable.losing_groups(), other.losing_groups());
        }
        if self.often_full {
            cable = cable.often_full();
        }
        if self.one_by_one {
            cable = cable.one_by_one();
        }
        if self.narrow {
            cable = cable.narrow();
        }
        if self.faltering {
            cable = cable.faltering();
        }
        if self.unsure {
            cable = cable.unsure();
        }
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

    fn opens_two(&self) -> Result<(), String> {
        if self.single {
            return Err("one endpoint at a time".to_owned());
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
            Fault::LinkDown | Fault::LinkUp if self.idle => Ok(()),
            Fault::HalfFails(agent) if self.late => {
                let pause = self.bound + Duration::from_millis(100);
                handle.trap(agent, move || std::thread::sleep(pause));
                handle.cause(fault)
            }
            other => handle.cause(other),
        }
    }

    fn work_done(&self) -> bool {
        let handle = self.handle.as_ref();
        let done = handle.is_some_and(Handle::work_done);
        if let Some(handle) = handle.filter(|_| done && self.slow) {
            let (stands, still) = mpsc::channel();
            handle.trap(AgentKind::Receiver, move || {
                stands.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(2));
            });
            still.recv_timeout(self.limit).unwrap();
        }
        done
    }
}

#[test]
fn every_case_passes_over_the_cable() {
    let report = Suite::new(Bench::new).run();
    assert!(report.is_good(), "{report}");
    assert_eq!(report.not_run(), 0, "{report}");
}

/// A right backend of another kind passes too.
#[test]
fn a_device_like_a_port_passes() {
    let report = Suite::new(|| Bench {
        port: true,
        ..Bench::new()
    })
    .run();
    assert!(report.is_good() && report.not_run() == 0, "{report}");
}

/// So does one that releases the memory of a datagram with a later event.
#[test]
fn a_device_that_releases_later_passes() {
    let report = Suite::new(|| Bench {
        later: true,
        ..Bench::new()
    })
    .run();
    assert!(report.is_good() && report.not_run() == 0, "{report}");
}

/// An address can leave every interface before a reopen, which is then refused.
#[test]
fn a_device_that_loses_its_groups_at_a_reset_passes() {
    let report = Suite::new(|| Bench {
        losing_groups: true,
        ..Bench::new()
    })
    .run();
    assert!(report.is_good() && report.not_run() == 0, "{report}");
}

/// One that holds the last datagrams reports them all as unknown at a reset, also
/// those of a gate that measures.
#[test]
fn a_device_that_releases_rarely_passes() {
    let report = Suite::new(|| Bench {
        rarely: true,
        ..Bench::new()
    })
    .run();
    assert!(report.is_good() && report.not_run() == 0, "{report}");
}

/// A permit is no exposure: a device without room keeps the datagrams and need not
/// tell the gate, and one that takes a part of them tells it of the whole permit.
#[test]
fn a_device_without_room_tells_the_gate_of_what_it_exposes() {
    learns_of_each_handoff(|| Bench {
        often_full: true,
        ..Bench::new()
    });
}

/// A permit is then never less than the offer.
#[test]
fn a_device_that_offers_one_datagram_tells_the_gate_of_it() {
    learns_of_each_handoff(|| Bench {
        one_by_one: true,
        ..Bench::new()
    });
}

/// A claim that is refused for a moment, a flush that returns its items and one that
/// finds no room are no failure, for the last datagram neither.
#[test]
fn a_device_that_falters_tells_the_gate_of_what_it_exposes() {
    learns_of_each_handoff(|| Bench {
        faltering: true,
        ..Bench::new()
    });
}

/// An entry that is unknown may stand anywhere in a report.
#[test]
fn a_device_that_is_unsure_tells_the_gate_of_what_it_exposes() {
    learns_of_each_handoff(|| Bench {
        unsure: true,
        ..Bench::new()
    });
}

/// An endpoint that begins with room for one item is dropped with that one.
#[test]
fn a_device_with_one_free_slot_drops_its_endpoints() {
    let name = "halves_send_nothing_once_their_endpoint_is_gone";
    for (defect, passes) in [
        (None, true),
        (Some(Defect::SendsWhenGone(Gone::Half)), false),
        (Some(Defect::SendsWhenGone(Gone::Back)), false),
        (Some(Defect::SendsWhenGone(Gone::Joined)), false),
    ] {
        let mut suite = Suite::new(|| Bench {
            narrow: true,
            defect,
            ..Bench::new()
        });
        let outcome = suite.run_one(name).unwrap().outcome;
        let found = matches!(outcome, Outcome::Passed);
        assert_eq!(found, passes, "{defect:?}: {outcome:?}");
    }
}

/// The other cases ask these devices for more than the contract has them give.
fn learns_of_each_handoff(make: impl FnMut() -> Bench) {
    let name = "managed_guards_learn_of_each_handoff";
    let outcome = Suite::new(make).run_one(name).unwrap().outcome;
    assert!(matches!(outcome, Outcome::Passed), "{outcome:?}");
}

/// A second release of an item is seen, and the failure names the item.
#[test]
fn a_second_release_is_named() {
    let mut suite = Suite::new(|| Bench::with(Defect::ReleasesAgain));
    let name = "halves_release_what_they_sent_once";
    let Outcome::Failed(error) = suite.run_one(name).unwrap().outcome else {
        panic!("the defect is not seen");
    };
    assert!(error.starts_with("item 1 was released"), "{error}");
}

/// A last datagram that left has the stop of one that left, in every case that sends
/// one.
#[test]
fn a_wrong_stop_of_the_last_flush_is_seen() {
    let mut suite = Suite::new(|| Bench::with(Defect::FullAtOnce));
    let name = "halves_do_not_send_what_came_back";
    let Outcome::Failed(error) = suite.run_one(name).unwrap().outcome else {
        panic!("the defect is not seen");
    };
    let why = "the stop of the last flush: WouldBlock, not Exposed";
    assert!(error.contains(why), "{error}");
}

/// A total that falls is named, with the step and both values.
#[test]
fn a_total_that_falls_is_named() {
    let (ends, now, later) = (
        "when_an_endpoint_ends",
        Defect::TotalFalls,
        Defect::TotalFallsLater,
    );
    let (refused, dropped) = ("after_a_refused_join", "when_halves_are_dropped");
    for (defect, name, step) in [
        (now(Fall::Join), ends, "over a join"),
        (now(Fall::Reset), ends, "over a reset"),
        (now(Fall::Retirement), ends, "over a retirement"),
        (now(Fall::RefusedJoin), refused, "over a refused join"),
        (now(Fall::Drop), dropped, "over the drop of a TX half"),
        // The read after the step is right, and the next one is not.
        (later(Fall::Join), ends, "before a reset"),
        (
            later(Fall::Retirement),
            ends,
            "before the drop of an endpoint",
        ),
        (later(Fall::Drop), dropped, "before the drop of an RX half"),
    ] {
        let mut suite = Suite::new(|| Bench::with(defect));
        let name = format!("counters_keep_their_totals_{name}");
        let Outcome::Failed(error) = suite.run_one(&name).unwrap().outcome else {
            panic!("{defect:?} is not seen");
        };
        assert!(
            error.starts_with("the total \"datagrams sent\" fell from ")
                && error.ends_with(&format!(" {step}")),
            "{error}"
        );
    }
}

/// No driver starts over a set that it refuses, so the case says why.
#[test]
fn a_set_that_no_driver_takes_is_seen() {
    let mut suite = Suite::new(|| Bench::with(Defect::SameName));
    let name = "counters_stay_the_set_that_they_were";
    let outcome = suite.run_one(name).unwrap().outcome;
    let why = "a driver refuses the counters: counter 1 has the name of an earlier one";
    assert_eq!(outcome, Outcome::Failed(why.to_owned()));
}

/// The order of the commits is also held over a device that always takes its lowest
/// free slot.
#[test]
fn a_port_that_returns_by_slot_is_seen() {
    let mut suite = Suite::new(|| Bench {
        port: true,
        ..Bench::with(Defect::BySlot)
    });
    let name = "halves_return_in_the_order_of_the_commits";
    let outcome = suite.run_one(name).unwrap().outcome;
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
}

/// Each defect, and the cases that it breaks, in every threading mode.
const DEFECTS: [(Defect, &[&str]); 114] = [
    (
        Defect::TakesAnyGroup,
        &["halves_refuse_a_group_without_its_settings"],
    ),
    (
        Defect::TakesTwoWays,
        &["halves_refuse_two_ways_to_send_to_groups"],
    ),
    (Defect::HidesGroupTx, &["halves_send_to_groups_or_say_so"]),
    (Defect::ForgetsGroupTx, &["halves_send_to_groups_or_say_so"]),
    (
        Defect::HidesGroupTxLater,
        &["halves_send_to_groups_or_say_so"],
    ),
    (Defect::HidesInterface, &["halves_send_to_groups_or_say_so"]),
    (
        Defect::NamesNoInterface,
        &["halves_send_to_groups_or_say_so"],
    ),
    (Defect::LosesInterface, &["halves_send_to_groups_or_say_so"]),
    (Defect::NumbersTwice, &["halves_send_to_groups_or_say_so"]),
    (
        Defect::HidesDevice,
        &[
            "halves_bind_to_their_interface_or_say_so",
            "halves_send_to_groups_or_say_so",
        ],
    ),
    (
        Defect::ClaimsDevice,
        &["halves_bind_to_their_interface_or_say_so"],
    ),
    (
        Defect::ForgetsDevice,
        &["halves_bind_to_their_interface_or_say_so"],
    ),
    (
        Defect::DisownsAddress,
        &["halves_are_at_an_address_of_the_backend"],
    ),
    (
        Defect::DeniesInterface,
        &["halves_send_to_groups_or_say_so"],
    ),
    (Defect::LosesAddress, &["halves_send_to_groups_or_say_so"]),
    (
        Defect::DeniesAddress,
        &["halves_bind_to_their_interface_or_say_so"],
    ),
    (
        Defect::CountsFromZero,
        &[
            "halves_are_at_an_address_of_the_backend",
            "halves_send_to_groups_or_say_so",
        ],
    ),
    (
        Defect::RoutesToZero,
        &["halves_are_at_an_address_of_the_backend"],
    ),
    (
        Defect::WrongLimit,
        &["halves_have_the_identity_and_the_address"],
    ),
    (
        Defect::SharedAddress,
        &[
            "halves_go_on_while_another_endpoint_ends",
            "halves_refuse_an_address_in_use",
            "halves_outlive_their_endpoint",
            "late_half_keeps_its_address",
            "late_seat_keeps_its_address",
            // The second endpoint takes the address of the peer.
            "halves_do_not_send_what_a_retirement_returned",
            "halves_go_on_while_another_endpoint_waits",
            "halves_send_nothing_once_their_endpoint_is_gone",
        ],
    ),
    (Defect::SlotLost, &["halves_refuse_bad_claims_and_commits"]),
    (
        Defect::OpensTimed,
        &["halves_refuse_a_send_time_without_the_timed_route"],
    ),
    (
        Defect::ForgetsSendTime,
        &["halves_refuse_a_send_time_without_the_timed_route"],
    ),
    (
        Defect::NoDropsToTell,
        &["halves_refuse_a_send_time_without_the_timed_route"],
    ),
    (
        Defect::NamesNoWay,
        &["halves_get_slots_back_without_a_reset"],
    ),
    (
        Defect::SameGeneration,
        &["halves_get_slots_back_without_a_reset"],
    ),
    (
        Defect::LateDischarge,
        &["halves_keep_a_new_queue_from_late_completions"],
    ),
    (Defect::StaysDry, &["halves_get_slots_back_without_a_reset"]),
    (
        Defect::ServesWhileClosing,
        &["halves_return_what_they_did_not_send"],
    ),
    (
        Defect::LostInReport,
        &["halves_return_what_they_did_not_send"],
    ),
    (
        Defect::LastFirst,
        &[
            "halves_keep_a_new_queue_from_late_completions",
            "halves_carry_in_order",
            "halves_return_in_the_order_of_the_commits",
            "halves_stay_within_their_budgets",
            "halves_go_on_while_another_endpoint_ends",
            "halves_go_on_while_another_endpoint_waits",
        ],
    ),
    (
        Defect::BySlot,
        &["halves_return_in_the_order_of_the_commits"],
    ),
    (Defect::BrokenGate, &["halves_expose_what_the_gate_permits"]),
    (
        Defect::SendsDenied,
        &[
            "halves_expose_what_the_gate_permits",
            "managed_guards_learn_of_each_handoff",
            "halves_send_nothing_once_their_endpoint_is_gone",
        ],
    ),
    (
        Defect::SendsAll,
        &[
            "halves_expose_what_the_gate_permits",
            // It sends the queue in several flushes.
            "halves_return_in_the_order_of_the_commits",
            "managed_guards_learn_of_each_handoff",
        ],
    ),
    (
        Defect::WrongTokens,
        &[
            "halves_expose_what_the_gate_permits",
            "managed_guards_learn_of_each_handoff",
        ],
    ),
    (
        Defect::WrongAuthority,
        &["halves_expose_what_the_gate_permits"],
    ),
    (Defect::PollsOn, &["halves_stay_within_their_budgets"]),
    (Defect::IgnoresBytes, &["halves_stay_within_their_budgets"]),
    (Defect::SpendsNothing, &["halves_stay_within_their_budgets"]),
    (
        Defect::ReleasesAgain,
        &["halves_release_what_they_sent_once"],
    ),
    (
        Defect::CountsOffered,
        &[
            "halves_expose_what_the_gate_permits",
            "halves_wait_for_the_link",
        ],
    ),
    (
        Defect::CountsOneMore,
        &[
            "halves_stay_within_their_budgets",
            "halves_expose_what_the_gate_permits",
        ],
    ),
    (
        Defect::SpendsOneMore,
        &[
            "halves_stay_within_their_budgets",
            "halves_expose_what_the_gate_permits",
        ],
    ),
    (
        Defect::IgnoresCount,
        &[
            "halves_stay_within_their_budgets",
            "halves_wait_for_the_link",
        ],
    ),
    (
        Defect::SendsCancelled,
        &[
            "halves_do_not_send_what_came_back",
            "halves_wait_for_the_link",
            "managed_guards_learn_of_each_handoff",
        ],
    ),
    (
        Defect::ForgetsUnsent,
        &[
            "halves_open_again_after_a_reset",
            "halves_return_in_the_order_of_the_commits",
            "halves_wait_for_their_memory",
            "halves_return_what_a_retirement_finds",
            "halves_do_not_send_what_a_retirement_returned",
        ],
    ),
    (
        Defect::SendsOnClose,
        &[
            "halves_open_again_after_a_reset",
            "halves_do_not_send_what_a_retirement_returned",
            "halves_send_nothing_once_their_endpoint_is_gone",
        ],
    ),
    (
        Defect::OldEpoch,
        &[
            "halves_open_again_after_a_reset",
            "halves_go_on_while_another_endpoint_ends",
        ],
    ),
    (
        Defect::ReopensAtOnce,
        &[
            "halves_bind_to_their_interface_or_say_so",
            "halves_send_to_groups_or_say_so",
            "halves_open_again_without_room_for_another",
            "halves_open_again_after_a_reset",
            "counters_stay_the_set_that_they_were",
            "managed_guards_get_one_answer",
            "managed_guards_learn_of_each_handoff",
            "halves_wait_for_their_memory",
            "halves_go_on_while_another_endpoint_ends",
        ],
    ),
    (
        Defect::RetireLoses,
        &[
            "halves_return_what_a_retirement_finds",
            "halves_do_not_send_what_a_retirement_returned",
        ],
    ),
    (
        Defect::RetireSends,
        &[
            "halves_do_not_send_what_a_retirement_returned",
            "halves_send_nothing_once_their_endpoint_is_gone",
        ],
    ),
    (
        Defect::SendsWhenGone(Gone::Half),
        &["halves_send_nothing_once_their_endpoint_is_gone"],
    ),
    (
        Defect::SendsWhenGone(Gone::Back),
        &["halves_send_nothing_once_their_endpoint_is_gone"],
    ),
    (
        Defect::SendsWhenGone(Gone::Joined),
        &["halves_send_nothing_once_their_endpoint_is_gone"],
    ),
    (
        Defect::StopsOthers(End::Reset),
        &[
            "halves_go_on_while_another_endpoint_ends",
            "halves_go_on_while_another_endpoint_waits",
        ],
    ),
    (
        Defect::StopsOthers(End::Retirement),
        &[
            "halves_go_on_while_another_endpoint_ends",
            // The new endpoint sends nothing either.
            "halves_do_not_send_what_a_retirement_returned",
        ],
    ),
    (
        Defect::EmptiesOthers(End::Reset),
        &["halves_go_on_while_another_endpoint_ends"],
    ),
    (
        Defect::EmptiesOthers(End::Retirement),
        &["halves_go_on_while_another_endpoint_ends"],
    ),
    (
        Defect::ThrowsAway,
        &["halves_go_on_while_another_endpoint_ends"],
    ),
    (
        Defect::FreesOthers,
        &["halves_go_on_while_another_endpoint_ends"],
    ),
    (
        Defect::LosesItsShare,
        &["halves_open_again_without_room_for_another"],
    ),
    (
        Defect::JoinsAny,
        &[
            "halves_join_only_their_own_endpoint",
            "counters_keep_their_totals_after_a_refused_join",
        ],
    ),
    (Defect::JoinsAnyTx, &["halves_join_only_their_own_endpoint"]),
    (
        Defect::RxForgetsAddress,
        &[
            "halves_outlive_their_endpoint",
            "halves_go_on_while_another_endpoint_ends",
        ],
    ),
    (Defect::LateHalfForgets, &["halves_outlive_their_endpoint"]),
    (
        Defect::ForgetsOldHalves,
        &[
            "halves_outlive_their_endpoint",
            "late_half_keeps_its_address",
            "late_seat_keeps_its_address",
        ],
    ),
    (
        Defect::AddressWaits,
        &[
            "halves_join_only_their_own_endpoint",
            "halves_return_what_a_retirement_finds",
            "halves_do_not_send_what_a_retirement_returned",
            "halves_outlive_their_endpoint",
        ],
    ),
    (
        Defect::RefusedJoinKeeps,
        &["halves_join_only_their_own_endpoint"],
    ),
    (
        Defect::LaterEpochForgets,
        &["halves_outlive_their_endpoint"],
    ),
    (Defect::SeatForgets, &["halves_outlive_their_endpoint"]),
    (
        Defect::StopsWhileHeld,
        &["halves_go_on_while_another_endpoint_waits"],
    ),
    (
        Defect::AbandonStops,
        &[
            "halves_go_on_while_another_endpoint_ends",
            "halves_send_nothing_once_their_endpoint_is_gone",
        ],
    ),
    (
        Defect::ReopenTakesEpoch,
        &["halves_open_again_after_an_address_in_use"],
    ),
    (
        Defect::HidesInUse,
        &["halves_open_again_after_an_address_in_use"],
    ),
    (
        Defect::MuteAfterReset,
        &["halves_go_on_while_another_endpoint_ends"],
    ),
    (Defect::NeedsTheBackend, &["seats_outlive_the_backend"]),
    (Defect::AsksWithoutLink, &["halves_wait_for_the_link"]),
    (Defect::LeavesLate, &["halves_wait_for_the_link"]),
    (Defect::Tires, &["driver_exchanges_in_both_directions"]),
    (
        Defect::EndlessWait,
        &[
            "driver_goes_on_after_a_reset_that_waits",
            "halves_wait_for_their_memory",
            "halves_go_on_while_another_endpoint_waits",
        ],
    ),
    (
        Defect::FailsWithLink,
        &["driver_waits_for_the_link_without_a_reset"],
    ),
    (
        Defect::HidesNoRoom,
        &[
            "driver_goes_on_without_room_for_another_endpoint",
            "halves_open_again_without_room_for_another",
        ],
    ),
    (
        Defect::Impatient,
        &[
            "halves_wait_for_their_memory",
            "driver_goes_on_after_a_reset_that_waits",
            "end_with_a_reset_past_its_bound",
            "end_with_a_retirement_past_its_bound",
            "end_with_a_reset_that_an_agent_left",
            "stop_over_a_backend_that_never_finishes",
            "halves_go_on_while_another_endpoint_waits",
        ],
    ),
    (Defect::SilentEnd(End::Unused), &["end_without_an_endpoint"]),
    (Defect::SilentEnd(End::Used), &["end_while_receiving"]),
    (Defect::SilentEnd(End::Open), &["end_with_a_failed_open"]),
    (
        Defect::SilentEnd(End::Reset),
        &["end_with_a_reset_past_its_bound"],
    ),
    (
        Defect::SilentEnd(End::Retirement),
        &["end_with_a_retirement_past_its_bound"],
    ),
    (
        Defect::SilentEnd(End::AfterAgent),
        &["end_after_an_agent_failed"],
    ),
    (
        Defect::SilentEnd(End::ResetAfterAgent),
        &["end_with_a_reset_that_an_agent_left"],
    ),
    (
        Defect::ClockOfTheHalves,
        &["stop_over_a_backend_that_never_finishes"],
    ),
    (Defect::LeavesWork, &["driver_lets_an_idle_half_work"]),
    (
        Defect::OtherOrder,
        &["counters_stay_the_set_that_they_were"],
    ),
    (
        Defect::TotalFalls(Fall::Join),
        &["counters_keep_their_totals_when_an_endpoint_ends"],
    ),
    (
        Defect::TotalFalls(Fall::RefusedJoin),
        &["counters_keep_their_totals_after_a_refused_join"],
    ),
    (
        Defect::TotalFalls(Fall::Reset),
        &["counters_keep_their_totals_when_an_endpoint_ends"],
    ),
    (
        Defect::TotalFalls(Fall::Retirement),
        &["counters_keep_their_totals_when_an_endpoint_ends"],
    ),
    (
        Defect::TotalFalls(Fall::Drop),
        &["counters_keep_their_totals_when_halves_are_dropped"],
    ),
    (
        Defect::TotalFallsLater(Fall::Join),
        &["counters_keep_their_totals_when_an_endpoint_ends"],
    ),
    (Defect::TakesPromiseBack, &["managed_guards_get_one_answer"]),
    (
        Defect::Handoff(Untrue::Unsaid),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::UnsaidLater),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::UnsaidInFull),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Unasked),
        &[
            "managed_guards_learn_of_each_handoff",
            "halves_expose_what_the_gate_permits",
            "halves_stay_within_their_budgets",
            "halves_return_in_the_order_of_the_commits",
        ],
    ),
    (
        Defect::EndlessCancel,
        &[
            "halves_return_what_they_did_not_send",
            "managed_guards_learn_of_each_handoff",
            "halves_do_not_send_what_came_back",
            "halves_wait_for_the_link",
        ],
    ),
    (
        Defect::Handoff(Untrue::Twice),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Denied),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Timeless),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::OtherClock),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Backwards),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Offered),
        &["managed_guards_learn_of_each_handoff"],
    ),
    (
        Defect::Handoff(Untrue::Stayed),
        &[
            "halves_expose_what_the_gate_permits",
            "halves_return_in_the_order_of_the_commits",
            "managed_guards_learn_of_each_handoff",
        ],
    ),
    (
        Defect::Handoff(Untrue::Lost),
        &[
            "halves_expose_what_the_gate_permits",
            "halves_return_in_the_order_of_the_commits",
            "managed_guards_learn_of_each_handoff",
        ],
    ),
];

/// The name of a case without its threading mode.
fn case_of(name: &str) -> &str {
    name.split('/').next().unwrap()
}

/// Whether `defect` can break the case `name` beside its own: a driver drops
/// claims too, so its streams can run out of slots, and the agent whose seat is not
/// late can close its half before or after the driver gives the endpoint up.
fn can_break(defect: Defect, name: &str) -> bool {
    match defect {
        Defect::SlotLost => name.starts_with("driver_"),
        Defect::SeatForgets => name.starts_with("late_seat"),
        _ => false,
    }
}

/// Every case over an end with `defect`. Some defects show only at the limit, so
/// it is short for the cases that must fail. It is long for those that must
/// pass, on a loaded host too: they end long before it.
fn run_with(defect: Defect, broken: &[&str]) -> Report {
    let limit = Cell::new(Duration::ZERO);
    let mut suite = Suite::new(|| Bench {
        limit: limit.get(),
        ..Bench::with(defect)
    });
    let names: Vec<_> = suite.names().map(str::to_owned).collect();
    let run = |name: &String| {
        let short = broken.contains(&case_of(name)) || can_break(defect, name);
        limit.set(Duration::from_secs(if short { 5 } else { 60 }));
        suite.run_one(name).unwrap()
    };
    Report::new::<Bench>(names.iter().map(run).collect())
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
    let mut wrong = Vec::new();
    for (defect, broken, report) in reports {
        for result in &report.results {
            let case = case_of(&result.name);
            let failed = matches!(result.outcome, Outcome::Failed(_));
            if !can_break(defect, case) && failed != broken.contains(&case) {
                wrong.push(format!("{defect:?}: {result:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every case has a defect of its own in [`DEFECTS`].
#[test]
fn every_case_can_fail() {
    let suite = Suite::new(Bench::new);
    for name in suite.names() {
        let case = case_of(name);
        let breaks = DEFECTS.iter().any(|(_, broken)| broken.contains(&case));
        assert!(breaks, "{name}");
    }
}

/// A driver that stands still for longer than the bound of the device, just before
/// the first call of a reset, finds the device as it was.
#[test]
fn a_late_driver_does_not_use_up_the_bound() {
    let mut suite = Suite::new(|| Bench {
        late: true,
        limit: Duration::from_secs(60),
        ..Bench::new()
    });
    for name in [
        "driver_goes_on_after_a_reset_that_waits/shared",
        "end_with_a_reset_past_its_bound/shared",
    ] {
        let outcome = suite.run_one(name).unwrap().outcome;
        assert!(matches!(outcome, Outcome::Passed), "{name}: {outcome:?}");
    }
}

/// An agent whose thread stands still when the driver stops is waited for, as on a
/// loaded host: the backend did nothing wrong (karyos#1715).
#[test]
fn a_slow_agent_is_no_fault_of_the_backend() {
    let mut suite = Suite::new(|| Bench {
        slow: true,
        limit: Duration::from_secs(60),
        ..Bench::new()
    });
    for mode in ["dedicated", "shared_network"] {
        let name = format!("driver_lets_an_idle_half_work/{mode}");
        let outcome = suite.run_one(&name).unwrap().outcome;
        assert!(matches!(outcome, Outcome::Passed), "{name}: {outcome:?}");
    }
}

/// The backend ends in the cycle of the first reset, for which the case waits. The
/// driver says so once, and the case fails with that, not at its limit.
#[test]
fn an_end_beside_a_reset_is_not_lost() {
    let mut suite = Suite::new(|| Bench {
        bound: Duration::ZERO,
        limit: Duration::from_secs(60),
        ..Bench::new()
    });
    for mode in ["shared", "dedicated", "shared_network"] {
        for (case, why) in [
            (
                "driver_goes_on_after_a_reset_that_waits",
                "nothing left to serve\" came before this",
            ),
            ("end_with_a_reset_past_its_bound", "without a wait"),
        ] {
            let name = format!("{case}/{mode}");
            let outcome = suite.run_one(&name).unwrap().outcome;
            let told = matches!(&outcome, Outcome::Failed(error) if error.contains(why));
            assert!(told, "{name}: {outcome:?}");
        }
    }
}

/// A harness that causes nothing is seen, and does not pass: the link was never
/// down.
#[test]
fn a_link_that_stays_up_is_seen() {
    let mut suite = Suite::new(|| Bench {
        idle: true,
        limit: Duration::from_secs(5),
        ..Bench::new()
    });
    let names: Vec<_> = suite.names().map(str::to_owned).collect();
    for name in names.iter().filter(|name| name.contains("the_link")) {
        let outcome = suite.run_one(name).unwrap().outcome;
        assert!(matches!(outcome, Outcome::Failed(_)), "{name}: {outcome:?}");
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

    let mut suite = Suite::new(|| Bench {
        single: true,
        ..Bench::new()
    });
    let single = suite.run_one("halves_refuse_an_address_in_use").unwrap();
    let (lacks, reason) = (Need::TwoEndpoints, "one endpoint at a time".to_owned());
    assert_eq!(single.outcome, Outcome::NotRun { lacks, reason });

    let report = Report::new::<Bench>(vec![result]);
    assert!(!report.is_good());
    assert_eq!(
        report.to_string(),
        "contract 1.1 over a backend for contract 1.1\n\
         NOT RUN  end_while_receiving/shared: needs \"the last port ends\": not on this bench\n\
         1 cases: 0 passed, 0 failed, 1 not run; NOTHING PASSED"
    );
    assert!(!Report::new::<Bench>(Vec::new()).is_good());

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
