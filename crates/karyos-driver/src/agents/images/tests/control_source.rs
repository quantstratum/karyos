// SPDX-License-Identifier: Apache-2.0

//! Where the SMs, NAKs and RTTM REQUESTs of an image leave from (ADR-0154), as
//! its publisher sees it. The endpoints are loopback unicast: S stands for the
//! driver's control endpoint, B and B2 for the receive endpoints of two paths.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use karyos_protocol::network::{Control, NakReply, NakReplyReason, Rttm, RttmKind};
use karyos_sys::log_buffer::AppendOptions;

/// A subscription whose SOLICITs and CHALLENGEs leave from S.
fn plain() -> Setup {
    Setup {
        reliable: true,
        multicast: true,
        nak_delay: Some(0),
        solicit: true,
        ..Setup::default()
    }
}

/// The same for a channel with two or more entries in `paths`.
fn declared() -> Setup {
    Setup {
        declared: true,
        ..plain()
    }
}

fn at(rig: &Rig, endpoint: EndpointId) -> SocketAddr {
    rig.endpoints.local_address(endpoint).unwrap()
}

/// The sources of the bindings at the publisher, once all are confirmed.
fn sources(rig: &mut Rig) -> Vec<SocketAddr> {
    let held = |rig: &Rig| rig.agents.sender.role.sm_sources();
    rig.until(true, |rig| held(rig).iter().all(Option::is_some));
    held(rig).into_iter().flatten().collect()
}

fn sorted(mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addresses.sort();
    addresses
}

/// Runs `rig` until each of the first `paths` paths of `slot` has a sample.
fn sampled(rig: &mut Rig, slot: SlotRef, paths: usize) {
    rig.until(true, |rig| {
        let samples = rig.agents.receiver.role.path_samples(Some(slot));
        samples.iter().take(paths).all(|samples| *samples > 0)
    });
}

/// The publisher took every control of the receiver for a binding it has, and
/// adopted none.
fn nothing_astray(rig: &Rig) {
    let counters = rig.agents.sender.counters();
    assert_eq!(
        (counters.bindings_adopted, counters.sm_unbound),
        (0, 0),
        "{counters:?}"
    );
}

/// Loses the second of four messages once: a NAK repairs it.
fn repairs_a_loss(rig: &mut Rig, slot: SlotRef) {
    rig.agents.receiver.role.drop_data(&[1]);
    for i in 0..4u8 {
        let log = rig.log.as_mut().unwrap();
        let _ = log.publications[0]
            .append(&[i; 900], AppendOptions::default())
            .unwrap();
    }
    rig.until(true, |rig| rig.agents.receiver.counters().naks >= 1);
    rig.until(true, |rig| {
        let loss = rig.agents.receiver.role.loss_counters(slot).unwrap();
        rig.agents.receiver.counters().data_committed >= 4 && loss.submitted > 0
    });
}

/// The three frames of an image leave from the endpoint of its CHALLENGE, and
/// from its receive endpoint without a control endpoint or with declared paths.
#[test]
fn an_image_sends_from_the_endpoint_that_established_it() {
    for (setup, from_control) in [
        (plain(), true),
        (declared(), false),
        (
            Setup {
                solicit: false,
                ..plain()
            },
            false,
        ),
    ] {
        let (mut rig, b) = Rig::new(setup);
        let slot = established(&mut rig);
        sampled(&mut rig, slot, 1);
        repairs_a_loss(&mut rig, slot);
        let from = if from_control {
            rig.solicit.unwrap()
        } else {
            b
        };
        assert_eq!(sources(&mut rig), [at(&rig, from)]);
        nothing_astray(&rig);
    }
}

/// A second subscription without declared paths adds a path that sends from the
/// control endpoint too: one binding, and both paths are measured. Without the
/// first subscription the image goes on from there.
#[test]
fn every_path_of_an_image_sends_from_its_control_endpoint() {
    for first_goes in [true, false] {
        let (mut rig, b) = Rig::new(plain());
        let slot = established(&mut rig);
        let b2 = rig.second_path(&plain(), announce(65_536), None);
        rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
        sampled(&mut rig, slot, 2);
        let control = at(&rig, rig.solicit.unwrap());
        assert_eq!(sources(&mut rig), [control]);
        rig.unsubscribe(if first_goes { b } else { b2 });
        for _ in 0..200 {
            rig.round(true);
        }
        assert!(rig.agents.receiver.role.has_image(slot));
        repairs_a_loss(&mut rig, slot);
        assert_eq!(sources(&mut rig), [control]);
        nothing_astray(&rig);
    }
}

/// A declared path that joins an image with a control endpoint has an exchange
/// and a binding of its own, from its receive endpoint.
#[test]
fn a_declared_path_sends_from_its_receive_endpoint_on_any_image() {
    let (mut rig, _b) = Rig::new(plain());
    let slot = established(&mut rig);
    let b2 = rig.second_path(&declared(), announce(65_536), None);
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
    assert_eq!(challenge_endpoints(&rig).last(), Some(&b2));
    sampled(&mut rig, slot, 2);
    let control = rig.solicit.unwrap();
    assert_eq!(
        sources(&mut rig),
        sorted(vec![at(&rig, control), at(&rig, b2)])
    );
    nothing_astray(&rig);
}

/// An image that a channel with declared paths established has no control
/// endpoint: a path of another subscription sends from its receive endpoint too.
#[test]
fn a_path_that_joins_a_declared_image_sends_from_its_receive_endpoint() {
    let (mut rig, b) = Rig::new(declared());
    let slot = established(&mut rig);
    let b2 = rig.second_path(&plain(), announce(65_536), None);
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
    sampled(&mut rig, slot, 2);
    assert_eq!(sources(&mut rig), sorted(vec![at(&rig, b), at(&rig, b2)]));
}

/// A reply comes to the endpoint that asked. One that comes to the receive
/// endpoint of an image with a control endpoint changes nothing and is counted.
#[test]
fn a_reply_to_the_receive_endpoint_is_refused() {
    let (mut rig, b) = Rig::new(Setup {
        repairs: false,
        multicast: false,
        ..plain()
    });
    let slot = established(&mut rig);
    rig.agents.receiver.role.drop_data_at(&[960]);
    for i in 0..4u8 {
        let log = rig.log.as_mut().unwrap();
        let _ = log.publications[0]
            .append(&[i; 900], AppendOptions::default())
            .unwrap();
    }
    rig.until(true, |rig| rig.agents.receiver.counters().naks >= 1);
    for _ in 0..5 {
        rig.round(true);
    }
    rig.sender_stopped = true;
    let nak = rig.agents.receiver.role.posted_naks()[0];
    let refusal = Control::NakReply(NakReply::answering(
        &nak,
        NakReplyReason::RangeUnavailable {
            lowest_retained: nak.range.start + u64::from(nak.range.length),
        },
    ));
    let source = at(&rig, rig.publisher);
    let role = &mut rig.agents.receiver.role;
    let (probe_id, _send) = role.sending_probe_on(slot, 0, rig.now, rig.now).unwrap();
    let measured = Control::Rttm(Rttm {
        alias: alias(),
        identity: identity(),
        receiver: role.receiver_of(slot),
        probe_id,
        kind: RttmKind::Reply {
            service_delay_ns: 0,
        },
    });
    rig.now += MS;
    VIRTUAL_NOW.with(|now| now.set(rig.now));
    let samples = |rig: &Rig| rig.agents.receiver.role.path_samples(Some(slot))[0];
    let inject = |rig: &mut Rig, endpoint, control| {
        let receiver = &mut rig.agents.receiver;
        receiver.role.inject_datagram(
            &receiver.sessions,
            endpoint,
            source,
            &encoded(control),
            rig.now,
        );
    };
    let before = (rig.agents.receiver.counters(), samples(&rig));
    inject(&mut rig, b, measured);
    inject(&mut rig, b, refusal);
    let after = (rig.agents.receiver.counters(), samples(&rig));
    assert_eq!(after.1, before.1);
    assert_eq!(
        after.0.nak_replies_unbound,
        before.0.nak_replies_unbound + 1
    );
    assert_eq!(
        after.0.rttm_replies_ignored,
        before.0.rttm_replies_ignored + 1
    );
    for _ in 0..5 {
        rig.round(true);
    }
    assert!(rig.agents.receiver.role.has_image(slot));
    let control = rig.solicit.unwrap();
    inject(&mut rig, control, measured);
    assert_eq!(samples(&rig), before.1 + 1);
    inject(&mut rig, control, refusal);
    rig.until(true, |rig| !rig.agents.receiver.role.has_image(slot));
}

/// A second uncertain NAK resets the endpoint that it left from, and the NAKs go
/// on with its new epoch.
#[test]
fn a_nak_route_fault_resets_the_control_endpoint() {
    let (mut rig, b) = Rig::new(Setup {
        repairs: false,
        ..plain()
    });
    let slot = established(&mut rig);
    rig.agents.receiver.role.drop_data(&[1]);
    for i in 0..4u8 {
        let log = rig.log.as_mut().unwrap();
        let _ = log.publications[0]
            .append(&[i; 900], AppendOptions::default())
            .unwrap();
    }
    rig.until(true, |rig| rig.agents.receiver.counters().naks >= 1);
    for _ in 0..5 {
        rig.round(true);
    }
    let epoch = |rig: &Rig, at| rig.agents.receiver.role.held_epoch(at).unwrap().0;
    let control = rig.solicit.unwrap();
    let before = (epoch(&rig, b), epoch(&rig, control));
    let nak = rig.agents.receiver.role.posted_naks()[0];
    rig.agents.receiver.role.fault_naks(slot, &nak);
    let naks = rig.agents.receiver.counters().naks;
    rig.until(true, |rig| rig.endpoints.counters().resets >= 1);
    rig.until(true, |rig| rig.agents.receiver.counters().naks > naks);
    assert_eq!(epoch(&rig, b), before.0);
    assert_ne!(epoch(&rig, control), before.1);
}
