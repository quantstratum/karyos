// SPDX-License-Identifier: Apache-2.0

//! The end of the last port, which ends the driver, and a stop over a backend
//! that never finishes (ADR-0145, Validation).

use karyos_driver::DriverError;
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::diagnostics::ErrorCode;

use crate::harness::{Fault, Harness};
use crate::rig::{Rig, STREAM, each_mode};
use crate::suite::Case;

pub(crate) fn cases<H: Harness>() -> Vec<Case<H>> {
    use Fault::{MemoryHeld, OpenFails, PortEnds};
    const HALF: Fault = Fault::HalfFails(AgentKind::Sender);
    const AGENT: Fault = Fault::AgentFails(AgentKind::Receiver);
    each_mode("end_without_an_endpoint", &[PortEnds], without_an_endpoint)
        .chain(each_mode("end_while_receiving", &[PortEnds], receiving))
        .chain(each_mode(
            "end_with_a_failed_open",
            &[OpenFails],
            failed_open,
        ))
        .chain(each_mode(
            "end_with_a_reset_past_its_bound",
            &[MemoryHeld, HALF],
            reset_past_its_bound,
        ))
        .chain(each_mode(
            "end_with_a_retirement_past_its_bound",
            &[MemoryHeld],
            retirement_past_its_bound,
        ))
        .chain(each_mode(
            "end_after_an_agent_failed",
            &[AGENT, PortEnds],
            after_an_agent_failed,
        ))
        .chain(each_mode(
            "end_with_a_reset_that_an_agent_left",
            &[MemoryHeld, HALF, AGENT],
            reset_that_an_agent_left,
        ))
        .chain(each_mode(
            "stop_over_a_backend_that_never_finishes",
            &[MemoryHeld],
            stop_that_waits,
        ))
        .collect()
}

fn without_an_endpoint<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut rig = Rig::new(harness, mode)?;
    rig.cause(Fault::PortEnds)?;
    rig.ends()?;
    rig.close().map(|_| ())
}

fn receiving<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let (mut rig, _) = Rig::receiver(harness, mode)?;
    rig.cause(Fault::PortEnds)?;
    rig.ends()?;
    rig.close().map(|_| ())
}

fn failed_open<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut rig = Rig::new(harness, mode)?;
    rig.cause(Fault::OpenFails)?;
    match rig.subscribe(STREAM, 0) {
        Err(DriverError::NetworkEndpoint) => {}
        Err(error) => return Err(format!("the open failed as \"{error}\"")),
        Ok(_) => return Err("the open did not fail".to_owned()),
    }
    rig.ends()?;
    rig.close().map(|_| ())
}

fn reset_past_its_bound<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let (mut rig, _) = Rig::receiver(harness, mode)?;
    rig.second_endpoint()?;
    rig.cause(Fault::MemoryHeld)?;
    rig.fail_a_half()?;
    ends_with_its_endpoint(rig)
}

fn retirement_past_its_bound<H: Harness>(
    harness: &mut H,
    mode: ThreadingMode,
) -> Result<(), String> {
    let (mut rig, subscription) = Rig::receiver(harness, mode)?;
    rig.second_endpoint()?;
    rig.cause(Fault::MemoryHeld)?;
    rig.unsubscribe(subscription)?;
    ends_with_its_endpoint(rig)
}

/// The driver ends although another endpoint still works, and the error log names the endpoint that failed for good.
fn ends_with_its_endpoint<H: Harness>(mut rig: Rig<'_, H>) -> Result<(), String> {
    rig.ends()?;
    rig.until("the endpoint fails for good", |rig, _| {
        rig.records(ErrorCode::EndpointFailed) > 0
    })?;
    rig.close().map(|_| ())
}

fn after_an_agent_failed<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let (mut rig, _) = Rig::receiver(harness, mode)?;
    rig.fail_the_receiver()?;
    rig.cause(Fault::PortEnds)?;
    rig.ends()?;
    rig.close().map(|_| ())
}

/// The reset stands still when the agent fails, so only
/// [`Backend::poll`](karyos_io::backend::driver::Backend::poll) can find
/// that its bound has passed. The bound has to leave time for the failure.
fn reset_that_an_agent_left<H: Harness>(
    harness: &mut H,
    mode: ThreadingMode,
) -> Result<(), String> {
    let (mut rig, _) = Rig::receiver(harness, mode)?;
    // The agent that fails still needs an open half, to call the backend.
    rig.second_endpoint()?;
    rig.cause(Fault::MemoryHeld)?;
    rig.fail_a_half()?;
    rig.fail_the_receiver()?;
    rig.ends()?;
    rig.close().map(|_| ())
}

fn stop_that_waits<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let (mut rig, _) = Rig::receiver(harness, mode)?;
    rig.cause(Fault::MemoryHeld)?;
    let (shutdown, seen) = rig.close()?;
    if seen.retirements() == 0 {
        return Err("the stop did not ask the backend to retire its endpoint".to_owned());
    }
    match (shutdown.endpoints_retired, shutdown.endpoints_dropped) {
        (0, 1) if shutdown.agents_stopped => Ok(()),
        _ => Err(format!(
            "the stop did not give the endpoint up: {shutdown:?}"
        )),
    }
}
