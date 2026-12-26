// SPDX-License-Identifier: Apache-2.0

//! Two drivers, one over the backend under test and one over the peer.

use std::time::{Duration, Instant};

use karyos_client::aggregate::AggregateSubscription;
use karyos_client::{ClientPublication, HeapTerms, OfferOutcome};
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::diagnostics::ErrorCode;
use karyos_driver::{AggregateConfig, DriverError, LossPolicy, StreamConfig};
use karyos_io::backend::driver::Backend;
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode, Role};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

use crate::harness::{Fault, Harness, Need};
use crate::rig::{Rig, STREAM, cause, channel, each_mode, failed, peer, receiver, rig};
use crate::step::step;
use crate::suite::Case;

const SESSION: i32 = 3;
/// Messages of [`exchanges`] in each direction, of [`MESSAGE`] bytes: more
/// than one term, and more than the slots of an endpoint.
const MANY: u32 = 2_000;
/// Messages around a fault.
const FEW: u32 = 64;
const MESSAGE: usize = 1_000;

pub(crate) fn cases<H: Harness>() -> Vec<Case<H>> {
    const HALF: Need = Need::Fault(Fault::HalfFails(AgentKind::Sender));
    const HELD: Need = Need::Fault(Fault::MemoryHeld);
    const BACK: Need = Need::Fault(Fault::MemoryBack);
    const DOWN: Need = Need::Fault(Fault::LinkDown);
    const UP: Need = Need::Fault(Fault::LinkUp);
    each_mode(
        "driver_exchanges_in_both_directions",
        &[Need::Peer, Need::TwoEndpoints],
        exchanges,
    )
    .chain(each_mode(
        "driver_goes_on_after_a_reset_that_waits",
        &[Need::Peer, HELD, HALF, BACK],
        goes_on_after_a_reset,
    ))
    .chain(each_mode(
        "driver_waits_for_the_link_without_a_reset",
        &[Need::Peer, DOWN, UP],
        waits_for_the_link,
    ))
    .chain(each_mode(
        "driver_goes_on_without_room_for_another_endpoint",
        &[Need::Peer, Need::Fault(Fault::NoRoom)],
        goes_on_without_room,
    ))
    .chain(each_mode(
        "driver_lets_an_idle_half_work",
        &[Need::Issue(1588), Need::Fault(Fault::WorkWaits)],
        idle_half_works,
    ))
    .collect()
}

/// A stream from one driver to another, with its ends.
struct Flow {
    lane: ClientPublication<HeapTerms>,
    reader: AggregateSubscription<HeapTerms>,
    /// Messages that were accepted, which number the next one.
    sent: u32,
    /// Messages that arrived.
    seen: u32,
}

/// One duty cycle of both drivers, which has to go well.
fn cycle<S: Backend, R: Backend>(from: &mut Rig<S>, to: &mut Rig<R>) -> Result<(), String> {
    let failed = |error| format!("a duty cycle failed: {error}");
    let _ = from.driver.do_work().map_err(failed)?;
    let _ = to.driver.do_work().map_err(failed)?;
    Ok(())
}

impl Flow {
    /// A subscription on `to` and a publication on `from` to its address.
    fn new<S: Backend, R: Backend>(
        from: &mut Rig<S>,
        to: &mut Rig<R>,
        stream: i32,
    ) -> Result<Self, String> {
        let _ = to
            .subscribe(stream, 0)
            .map_err(|error| format!("no subscription: {error}"))?;
        let address = to
            .driver
            .network_subscription_address(stream)
            .ok_or("the subscription has no address")?;
        let publication = from
            .driver
            .add_network_publication(config(stream)?, &channel(from.address(), address))
            .map_err(|error| format!("no publication: {error}"))?;
        step("the receiver gets an image");
        let began = Instant::now();
        let image = loop {
            cycle(from, to)?;
            if let Some(image) = to.driver.network_image(stream, SESSION) {
                break image;
            }
            pause(began, from.limit(), "the receiver has an image")?;
        };
        let reader = to
            .driver
            .subscribe_aggregate(&image, Role::Required)
            .map_err(|error| format!("no reader: {error}"))?;
        let lane = publication
            .lane(Lane::ZERO)
            .ok_or("the publication has no lane")?;
        let lane = from
            .driver
            .publication(lane)
            .map_err(|error| format!("no lane: {error}"))?;
        Ok(Self {
            lane,
            reader,
            sent: 0,
            seen: 0,
        })
    }

    /// Offers messages up to the number `last`, as many as there is room for.
    fn offer(&mut self, last: u32) -> Result<(), String> {
        while self.sent < last {
            match self.lane.offer(&message(self.sent)) {
                Ok(OfferOutcome::Accepted { .. }) => self.sent = self.sent.saturating_add(1),
                Ok(_) => break,
                Err(error) => return Err(format!("message {} is refused: {error}", self.sent)),
            }
        }
        Ok(())
    }

    /// Nothing more has arrived.
    fn stands(&mut self) -> Result<(), String> {
        let mut came = false;
        let budget = Budget {
            work: 1,
            bytes: 1 << 22,
        };
        let _ = self.reader.poll(|_, _, _| came = true, budget);
        if came {
            return Err("a message arrived without a link".to_owned());
        }
        Ok(())
    }

    /// Carries `count` more messages, with those already offered; each arrives once, whole and in order.
    fn carry<S: Backend, R: Backend>(
        &mut self,
        from: &mut Rig<S>,
        to: &mut Rig<R>,
        count: u32,
    ) -> Result<(), String> {
        let last = self.seen.saturating_add(count);
        let mut wrong = None;
        step("messages arrive");
        let began = Instant::now();
        while self.seen < last {
            cycle(from, to)?;
            self.offer(last)?;
            let seen = &mut self.seen;
            let _ = self.reader.poll(
                |bytes, _, _| {
                    if wrong.is_none() && bytes != message(*seen) {
                        wrong = Some(*seen);
                    }
                    *seen = seen.saturating_add(1);
                },
                Budget {
                    work: 256,
                    bytes: 1 << 22,
                },
            );
            if let Some(at) = wrong {
                return Err(format!("message {at} is not what arrived in its place"));
            }
            let what = format!("message {last} arrives, after {}", self.seen);
            pause(began, from.limit(), &what)?;
        }
        Ok(())
    }
}

/// Lets the agents run, or ends a wait that is past its limit.
fn pause(began: Instant, limit: Duration, what: &str) -> Result<(), String> {
    if began.elapsed() >= limit {
        return failed(format!("it did not come to this within {limit:?}: {what}"));
    }
    std::thread::sleep(Duration::from_micros(100));
    Ok(())
}

/// The message `number`: every byte depends on it.
fn message(number: u32) -> [u8; MESSAGE] {
    let mut bytes = [number.to_le_bytes()[0]; MESSAGE];
    for (byte, of) in bytes.iter_mut().zip(number.to_le_bytes()) {
        *byte = of;
    }
    bytes
}

fn config(stream_id: i32) -> Result<AggregateConfig, String> {
    let term_length =
        TermLength::try_new(MIN_TERM_LENGTH).map_err(|error| format!("no term: {error}"))?;
    Ok(AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length,
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: SESSION,
                stream_id,
                claim_deadline: 100,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU).saturating_mul(4)],
    })
}

fn exchanges<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut here = rig(harness, mode)?;
    let mut there = peer(harness, mode)?;
    let mut out = Flow::new(&mut here, &mut there, STREAM)?;
    out.carry(&mut here, &mut there, MANY)
        .map_err(|error| format!("to the peer: {error}"))?;
    let mut back = Flow::new(&mut there, &mut here, STREAM + 1)?;
    back.carry(&mut there, &mut here, MANY)
        .map_err(|error| format!("from the peer: {error}"))?;
    drop((out, back));
    here.retires()
}

fn goes_on_after_a_reset<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut here = rig(harness, mode)?;
    let mut there = peer(harness, mode)?;
    let mut flow = Flow::new(&mut here, &mut there, STREAM)?;
    flow.carry(&mut here, &mut there, FEW)?;

    cause(harness, Fault::MemoryHeld)?;
    here.fail_a_half(harness)?;
    let asked = here.seen.resets();
    here.until("the driver asks again for a reset that waits", |rig, _| {
        rig.seen.resets() > asked.saturating_add(2)
    })?;
    if here.seen.reopens() > 0 {
        return Err("the driver reopened an endpoint before its reset was done".to_owned());
    }
    cause(harness, Fault::MemoryBack)?;
    here.until("the endpoint opens again", |rig, _| rig.seen.reopens() > 0)?;
    flow.carry(&mut here, &mut there, FEW)
        .map_err(|error| format!("after the reset: {error}"))?;
    drop(flow);
    here.retires()
}

/// The driver asks for no reset while the backend waits for its link, and what
/// was lost meanwhile is sent again.
fn waits_for_the_link<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut here = rig(harness, mode)?;
    let mut there = peer(harness, mode)?;
    let mut flow = Flow::new(&mut here, &mut there, STREAM)?;
    flow.carry(&mut here, &mut there, FEW)?;

    cause(harness, Fault::LinkDown)?;
    // Datagrams for the backend to refuse. Everything before them has arrived,
    // so one that comes now was sent without a link.
    flow.offer(flow.seen.saturating_add(FEW))?;
    step("the backend refuses to send without a link");
    let began = Instant::now();
    while here.seen.refused() == 0 {
        cycle(&mut here, &mut there)?;
        flow.stands()?;
        pause(
            began,
            here.limit(),
            "the backend refuses to send without a link",
        )?;
    }
    let polls = here.seen.polls();
    here.until("the driver runs without a link", |rig, _| {
        rig.seen.polls() > polls.saturating_add(100)
    })?;
    let _ = there
        .driver
        .do_work()
        .map_err(|error| format!("a duty cycle failed: {error}"))?;
    flow.stands()?;
    cause(harness, Fault::LinkUp)?;
    flow.carry(&mut here, &mut there, FEW)
        .map_err(|error| format!("after the link came back: {error}"))?;
    if here.seen.resets() > 0 || here.records(ErrorCode::EndpointHalfFailed) > 0 {
        return Err("the driver reset an endpoint that only waited for its link".to_owned());
    }
    drop(flow);
    here.retires()
}

/// An add that finds no free queue fails for good, and says so. The endpoint
/// that is open works on.
fn goes_on_without_room<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let mut here = rig(harness, mode)?;
    let mut there = peer(harness, mode)?;
    let mut flow = Flow::new(&mut here, &mut there, STREAM)?;
    flow.carry(&mut here, &mut there, FEW)?;

    // Without a port the add would share the endpoint that is open.
    let port = there
        .driver
        .network_subscription_address(STREAM)
        .ok_or("the peer has no address")?
        .port();
    let port = port.checked_add(1).unwrap_or(port - 1);
    cause(harness, Fault::NoRoom)?;
    match here.subscribe(STREAM + 1, port) {
        Err(DriverError::NetworkEndpoint) if here.seen.full() > 0 => {}
        Err(error) => {
            return Err(format!(
                "an open without a free queue is not NoCapacity: the add failed as \"{error}\""
            ));
        }
        Ok(_) => return Err("an endpoint opened without a free queue".to_owned()),
    }
    flow.carry(&mut here, &mut there, FEW)
        .map_err(|error| format!("after an add without a free queue: {error}"))?;
    drop(flow);
    here.retires()
}

/// The driver asks a TX half for its completions also when it has nothing to
/// send: the endpoint of a subscription without a publisher sends nothing.
fn idle_half_works<H: Harness>(harness: &mut H, mode: ThreadingMode) -> Result<(), String> {
    let (mut rig, _) = receiver(harness, mode)?;
    cause(harness, Fault::WorkWaits)?;
    rig.until("an idle TX half does its work", |_, _| harness.work_done())?;
    rig.retires()
}
