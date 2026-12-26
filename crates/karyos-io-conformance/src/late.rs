// SPDX-License-Identifier: Apache-2.0

//! An agent that stays in a call for longer than the detach bound: the driver
//! gives the endpoint up while the agent still has its half (ADR-0145 rule 6),
//! so the backend has to keep its address from the next one.
//!
//! The bound is the backend's own, or a short one of the suite. Not in Shared
//! mode, where the agent that hangs is on the thread of the driver.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use karyos_driver::DriverError;
use karyos_driver::agents::ThreadingMode;
use karyos_driver::diagnostics::ErrorCode;
use karyos_io::backend::driver::Backend;

use crate::harness::{Harness, Need};
use crate::rig::{Rig, STREAM, each_mode, failed};
use crate::step::step;
use crate::suite::{Body, Case};
use crate::watched::At;

/// The detach bound of a backend that has none.
const BOUND: Duration = Duration::from_millis(50);

pub(crate) fn cases<H: Harness>() -> Vec<Case<H>> {
    each_mode("late_half_keeps_its_address", &[Need::TwoEndpoints], half)
        .chain(each_mode(
            "late_seat_keeps_its_address",
            &[Need::TwoEndpoints],
            seat,
        ))
        .filter(|case| !matches!(case.run, Body::Driver(ThreadingMode::Shared, _)))
        .collect()
}

/// The stream of an endpoint that stays open: a backend can find out that the
/// device has nothing more of the one that was given up only in calls of another.
const OTHER: i32 = STREAM + 1;

fn late_rig<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<Rig<H::Backend>, String> {
    let backend = harness.backend()?;
    let mut rig = Rig::new(
        backend,
        harness.address(),
        harness.limit(),
        mode,
        Some(BOUND),
    )?;
    let _ = rig
        .subscribe(OTHER, 0)
        .map_err(|error| format!("no endpoint: {error}"))?;
    rig.halves(2)?;
    Ok(rig)
}

fn address<B: Backend>(rig: &Rig<B>) -> Result<SocketAddr, String> {
    rig.driver
        .network_subscription_address(STREAM)
        .ok_or_else(|| "the endpoint has no address".to_owned())
}

/// The driver gives the endpoint up, and never asks the backend to retire it.
fn given_up<B: Backend>(rig: &mut Rig<B>) -> Result<(), String> {
    rig.until("the endpoint fails at the detach bound", |rig, _| {
        rig.records(ErrorCode::EndpointFailed) > 0
    })?;
    if rig.seen.retirements() > 0 {
        return Err("an endpoint retired while a half of it was out".to_owned());
    }
    Ok(())
}

/// Whether a new endpoint opens at `port`.
fn opens<B: Backend>(rig: &mut Rig<B>, port: u16) -> Result<bool, String> {
    match rig.subscribe(STREAM, port) {
        Ok(_) => Ok(true),
        Err(DriverError::NetworkBusy | DriverError::NetworkEndpoint) => Ok(false),
        Err(error) => Err(format!("a new endpoint is refused as \"{error}\"")),
    }
}

/// Opens an endpoint at `port` once the late agent has closed what it had.
fn opens_at_last<B: Backend>(rig: &mut Rig<B>, port: u16) -> Result<(), String> {
    let what = "the address of the endpoint that was given up opens again";
    step(what);
    let began = Instant::now();
    while !opens(rig, port)? {
        let _ = rig
            .driver
            .do_work()
            .map_err(|error| format!("a duty cycle failed: {error}"))?;
        if began.elapsed() >= rig.limit() {
            return failed(format!("it did not come to this: {what}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn half<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut rig = late_rig(harness, mode)?;
    let subscription = rig.beside(OTHER, STREAM)?;
    rig.halves(4)?;
    let port = address(&rig)?.port();
    let hold = rig.seen.hold(At::Half);
    rig.until("the agent is held in a call", |_, _| hold.holds())?;
    rig.unsubscribe(subscription)?;
    given_up(&mut rig)?;
    if opens(&mut rig, port)? {
        return Err("an address opened again while a half of the old endpoint was open".to_owned());
    }
    drop(hold);
    opens_at_last(&mut rig, port)?;
    rig.halves(6)?;
    rig.retires()
}

/// The same for a seat that is not open yet. A backend may give the address
/// away at once when the old seat does not open any more.
fn seat<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut rig = late_rig(harness, mode)?;
    let hold = rig.seen.hold(At::Seat);
    let subscription = rig.beside(OTHER, STREAM)?;
    let port = address(&rig)?.port();
    rig.until("the agent is held in a call", |_, _| hold.holds())?;
    rig.unsubscribe(subscription)?;
    given_up(&mut rig)?;
    let early = opens(&mut rig, port)?;
    drop(hold);
    if !early {
        opens_at_last(&mut rig, port)?;
    }
    rig.until("the agents take every seat", |rig, _| rig.seen.seats() >= 6)?;
    if early && rig.seen.halves() > 5 {
        return Err("a late seat opened at an address that a new endpoint has".to_owned());
    }
    rig.retires()
}
