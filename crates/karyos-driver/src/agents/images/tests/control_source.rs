// SPDX-License-Identifier: Apache-2.0

//! Where the SMs, NAKs and RTTM REQUESTs of an image leave from (ADR-0154, ADR-0158), as
//! its publisher sees it. The endpoints are loopback unicast: S stands for the
//! driver's control endpoint, or that of the first declared path, S2 for that of the
//! second one, B and B2 for the receive endpoints of two paths.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::agents::ControlNews;
use karyos_protocol::network::{Control, NakReply, NakReplyReason, Rttm, RttmKind, SetupAnswer};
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

/// Opens one more control endpoint.
fn control(rig: &mut Rig) -> EndpointId {
    let request = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let new = rig.endpoints.open(&rig.links, request).unwrap();
    rig.until(true, |rig| rig.endpoints.is_active(new));
    new
}

/// Runs `f` with `control` as the control endpoint of what `f` subscribes, fails or
/// replaces, and returns the one it leaves in its place.
fn with_control<R>(
    rig: &mut Rig,
    control: Option<EndpointId>,
    f: impl FnOnce(&mut Rig) -> R,
) -> (R, Option<EndpointId>) {
    let held = std::mem::replace(&mut rig.solicit, control);
    let result = f(rig);
    (result, std::mem::replace(&mut rig.solicit, held))
}

/// Adds a path of `setup` with a control endpoint of its own to the image `slot`.
/// Returns its receive endpoint and its control endpoint.
fn second_apart(rig: &mut Rig, slot: SlotRef, setup: &Setup) -> (EndpointId, EndpointId) {
    let s2 = control(rig);
    let live = rig.agents.receiver.role.live_paths(slot);
    let (b2, _) = with_control(rig, Some(s2), |rig| {
        rig.second_path(setup, announce(65_536), None)
    });
    rig.until(true, |rig| {
        rig.agents.receiver.role.live_paths(slot) == live + 1
    });
    (b2, s2)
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
pub(super) fn sampled(rig: &mut Rig, slot: SlotRef, paths: usize) {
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

/// The three frames of an image leave from the endpoint of its CHALLENGE, with
/// declared paths too, and from its receive endpoint without a control endpoint.
#[test]
fn an_image_sends_from_the_endpoint_that_established_it() {
    for (setup, from_control) in [
        (plain(), true),
        (declared(), true),
        (
            Setup {
                solicit: false,
                ..plain()
            },
            false,
        ),
        (
            Setup {
                solicit: false,
                ..declared()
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

/// Each path of an image sends from its own control endpoint if one of the two is a
/// declared path, whichever came first: the publisher has a binding for each.
#[test]
fn a_declared_path_and_its_image_send_from_their_own_control_endpoints() {
    for (first, second) in [
        (plain(), declared()),
        (declared(), plain()),
        (declared(), declared()),
    ] {
        let (mut rig, _b) = Rig::new(first);
        let slot = established(&mut rig);
        let (_, s2) = second_apart(&mut rig, slot, &second);
        assert_eq!(challenge_endpoints(&rig).last(), Some(&s2));
        sampled(&mut rig, slot, 2);
        let s = rig.solicit.unwrap();
        assert_eq!(sources(&mut rig), sorted(vec![at(&rig, s), at(&rig, s2)]));
        repairs_a_loss(&mut rig, slot);
        nothing_astray(&rig);
    }
}

/// A declared path without a control endpoint sends all its frames from its receive
/// endpoint, whatever the other path of the image does.
#[test]
fn a_declared_path_without_a_control_endpoint_sends_from_its_receive_endpoint() {
    for first in [plain(), declared()] {
        let (mut rig, _b) = Rig::new(first);
        let slot = established(&mut rig);
        let (b2, _) = with_control(&mut rig, None, |rig| {
            rig.second_path(&declared(), announce(65_536), None)
        });
        rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
        assert_eq!(challenge_endpoints(&rig).last(), Some(&b2));
        sampled(&mut rig, slot, 2);
        let s = rig.solicit.unwrap();
        assert_eq!(sources(&mut rig), sorted(vec![at(&rig, s), at(&rig, b2)]));
        nothing_astray(&rig);
    }
}

/// The conductor gives a declared path another control endpoint. A path that is bound
/// keeps its source until it is established again. One whose receive endpoint moved to
/// another interface ends, and is established again from the new endpoint; the image goes
/// on over its other path meanwhile.
#[test]
fn a_new_control_endpoint_is_for_the_next_exchange() {
    for ends in [false, true] {
        let (mut rig, _b) = Rig::new(declared());
        let slot = established(&mut rig);
        let (b2, s2) = second_apart(&mut rig, slot, &declared());
        sampled(&mut rig, slot, 2);
        let new = control(&mut rig);
        let stream_id = announce(65_536).alias.stream_id;
        let post = |reply| AgentCommand::PathControl {
            reply,
            endpoint: b2,
            stream_id,
            control: Some(new),
            ends,
            waits: false,
        };
        rig.links.receiver.post(post).unwrap();
        rig.until(true, |rig| {
            let live = rig.agents.receiver.role.live_paths(slot);
            live == if ends { 1 } else { 2 }
        });
        for _ in 0..200 {
            rig.round(true);
        }
        if ends {
            // The publisher announces to the path again.
            let _ = with_control(&mut rig, Some(new), |rig| {
                rig.reannounce(b2, announce(65_536));
            });
        }
        rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
        let last = if ends { new } else { s2 };
        assert_eq!(challenge_endpoints(&rig).last(), Some(&last));
        assert_eq!(rig.agents.receiver.counters().images_retired, 0);
        assert!(sources(&mut rig).contains(&at(&rig, last)), "ends: {ends}");
        nothing_astray(&rig);
    }
}

/// A path that has to wait for a control endpoint ends, and answers no ANNOUNCE from its
/// receive endpoint. It is established when it has one.
#[test]
fn a_path_that_waits_for_a_control_endpoint_is_quiet() {
    let (mut rig, _b) = Rig::new(declared());
    let slot = established(&mut rig);
    let (b2, _) = second_apart(&mut rig, slot, &declared());
    let new = control(&mut rig);
    let stream_id = announce(65_536).alias.stream_id;
    let tell = |rig: &mut Rig, control: Option<EndpointId>| {
        let post = |reply| AgentCommand::PathControl {
            reply,
            endpoint: b2,
            stream_id,
            control,
            ends: control.is_none(),
            waits: control.is_none(),
        };
        rig.links.receiver.post(post).unwrap();
        rig.round(true);
    };
    tell(&mut rig, None);
    assert_eq!(rig.agents.receiver.role.live_paths(slot), 1);
    let before = challenge_endpoints(&rig).len();
    for _ in 0..3 {
        rig.reannounce(b2, announce(65_536));
        rig.round(true);
    }
    assert_eq!(challenge_endpoints(&rig).len(), before);
    assert!(rig.agents.receiver.counters().setups_deferred >= 3);

    tell(&mut rig, Some(new));
    let _ = with_control(&mut rig, Some(new), |rig| {
        rig.reannounce(b2, announce(65_536));
    });
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
    assert_eq!(challenge_endpoints(&rig).last(), Some(&new));
}

/// The path moves to another interface while an image is being created from its ANSWER:
/// the image does not go on from the control endpoint that is released.
#[test]
fn an_image_created_before_a_path_moved_does_not_use_the_old_endpoint() {
    let (mut rig, b) = Rig::new(declared());
    rig.until(false, |rig| rig.agents.receiver.role.installing() == 1);
    let old = rig.solicit.unwrap();
    // Without the image table: the image is still being created.
    let request = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let new = rig.endpoints.open(&rig.links, request).unwrap();
    rig.until(false, |rig| rig.endpoints.is_active(new));
    assert_eq!(rig.agents.receiver.role.installing(), 1);
    let stream_id = announce(65_536).alias.stream_id;
    let post = |reply| AgentCommand::PathControl {
        reply,
        endpoint: b,
        stream_id,
        control: Some(new),
        ends: true,
        waits: false,
    };
    rig.links.receiver.post(post).unwrap();
    rig.round(false);
    let old = at(&rig, old);
    rig.until(true, |rig| rig.agents.receiver.role.installing() == 0);
    for _ in 0..200 {
        rig.round(true);
    }
    let held = rig.agents.sender.role.sm_sources();
    assert!(!held.contains(&Some(old)), "{held:?}");
    assert_eq!(rig.agents.receiver.counters().images_closed_control_lost, 1);
}

/// The conductor reads of each declared path when it had its last RTTM REPLY and how many
/// REQUESTs went without one since. A path that gets data and no reply for the liveness
/// timeout is silent until it has a reply again. One whose SMs leave from its receive
/// endpoint says so.
#[test]
fn a_declared_path_says_whether_it_has_replies() {
    const LIVENESS: u64 = 1_000_000_000;
    let (mut rig, b) = Rig::new(Setup {
        tune: Some(|config| {
            config.image_liveness_timeout = LIVENESS;
            config.rtt.rtt_probe_interval = 100_000_000;
            config.rtt.rtt_probe_timeout = 100_000_000;
        }),
        ..declared()
    });
    let slot = established(&mut rig);
    let (b2, _) = with_control(&mut rig, None, |rig| {
        rig.second_path(&declared(), announce(65_536), None)
    });
    sampled(&mut rig, slot, 2);
    let told = |rig: &Rig, endpoint| {
        let role = &rig.agents.receiver.role;
        role.told_of((endpoint, announce(65_536).alias.stream_id))
    };
    rig.until(true, |rig| {
        [b, b2]
            .iter()
            .all(|path| told(rig, *path).last_reply.is_some())
    });
    for (path, on_receive) in [(b, false), (b2, true)] {
        let read = told(&rig, path);
        assert_eq!((read.silent, read.on_receive), (false, on_receive));
    }

    rig.agents.receiver.role.lose_replies(true);
    let begin = rig.now;
    rig.until(true, |rig| told(rig, b).silent && told(rig, b2).silent);
    let took = rig.now - begin;
    assert!(took >= LIVENESS - 100_000_000, "{took}");
    let read = told(&rig, b);
    assert!(read.unanswered >= 5, "{read:?}");
    assert!(read.last_reply.is_some_and(|last| last <= begin));
    assert_eq!(rig.agents.receiver.role.live_paths(slot), 2, "it gets data");

    rig.agents.receiver.role.lose_replies(false);
    rig.until(true, |rig| !told(rig, b).silent && !told(rig, b2).silent);
    assert!(told(&rig, b).last_reply.is_some_and(|last| last > begin));
}

/// While the control endpoint of one declared path is being opened again, the other
/// path sends the SMs and the NAKs, and the first one is quiet. Then both send, and the
/// publisher has the two bindings it had.
#[test]
fn a_declared_path_waits_for_its_control_endpoint_alone() {
    for founding in [true, false] {
        let (mut rig, _b) = Rig::new(declared());
        let slot = established(&mut rig);
        let (_, s2) = second_apart(&mut rig, slot, &declared());
        sampled(&mut rig, slot, 2);
        let before = sources(&mut rig);
        let fails = if founding { rig.solicit.unwrap() } else { s2 };
        let (address, _) = with_control(&mut rig, Some(fails), fail_control);
        let quiet = usize::from(!founding);
        let samples = |rig: &Rig| rig.agents.receiver.role.path_samples(Some(slot));
        let (sent, taken) = (rig.agents.receiver.counters().sm_sent, samples(&rig));
        rig.until(true, |rig| {
            rig.agents.receiver.counters().sm_sent > sent + 2
                && samples(rig)[1 - quiet] > taken[1 - quiet] + 1
        });
        assert_eq!(samples(&rig)[quiet], taken[quiet], "{founding}");
        repairs_a_loss(&mut rig, slot);

        let (_, new) = with_control(&mut rig, Some(fails), |rig| replace_control(rig, address));
        assert_ne!(new, Some(fails));
        rig.until(true, |rig| samples(rig)[quiet] > taken[quiet]);
        assert_eq!(rig.agents.receiver.role.live_paths(slot), 2);
        assert_eq!(sources(&mut rig), before);
        nothing_astray(&rig);
    }
}

/// A declared path that lost its control endpoint for good leaves the image to the
/// other one, and comes back over the next endpoint, the founding path too. The image
/// ends when both are lost.
#[test]
fn an_image_ends_with_the_last_of_its_declared_paths() {
    for founding in [true, false] {
        let (mut rig, b) = Rig::new(declared());
        let slot = established(&mut rig);
        let (b2, s2) = second_apart(&mut rig, slot, &declared());
        sampled(&mut rig, slot, 2);
        let s = rig.solicit.unwrap();
        let (fails, stays, at_b) = if founding { (s, s2, b) } else { (s2, s, b2) };
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (_, new) = with_control(&mut rig, Some(fails), |rig| {
            let _ = fail_control(rig);
            tell(rig, fails, ControlNews::Lost);
            assert_eq!(rig.agents.receiver.role.live_paths(slot), 1);
            for _ in 0..50 {
                rig.round(true);
            }
            assert!(rig.agents.receiver.role.has_image(slot), "{founding}");
            replace_control(rig, any)
        });
        let new = new.unwrap();
        let _ = with_control(&mut rig, Some(new), |rig| {
            rig.reannounce(at_b, announce(65_536));
        });
        rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
        assert_eq!(last_exchange(&rig), new);
        sampled(&mut rig, slot, 2);
        assert!(sources(&mut rig).contains(&at(&rig, new)), "{founding}");

        // The other one goes, and the image stays on the path that came back.
        for (control, stands) in [(stays, true), (new, false)] {
            let _ = with_control(&mut rig, Some(control), |rig| {
                let _ = fail_control(rig);
                tell(rig, control, ControlNews::Lost);
            });
            for _ in 0..3 {
                rig.round(true);
            }
            assert_eq!(rig.agents.receiver.role.has_image(slot), stands);
        }
        assert_eq!(rig.agents.receiver.counters().images_closed_control_lost, 1);
    }
}

/// Two declared paths that share a control endpoint wait and end with it together.
#[test]
fn declared_paths_on_one_control_endpoint_are_lost_together() {
    let (mut rig, _b) = Rig::new(declared());
    let slot = established(&mut rig);
    let _ = rig.second_path(&declared(), announce(65_536), None);
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
    sampled(&mut rig, slot, 2);
    let control = at(&rig, rig.solicit.unwrap());
    assert_eq!(sources(&mut rig), [control]);
    let _ = fail_control(&mut rig);
    let sent = rig.agents.receiver.counters().sm_sent;
    for _ in 0..200 {
        rig.round(true);
    }
    assert_eq!(rig.agents.receiver.counters().sm_sent, sent);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    rig.until(true, |rig| !rig.agents.receiver.role.has_image(slot));
}

/// ADR-0158 decision 3: a round trip reply counts at the control endpoint of the path
/// that asked alone, a `NAK_REPLY` at that of any path of the image to this publisher,
/// and neither at a receive endpoint.
#[test]
fn a_reply_is_taken_at_the_control_endpoints_of_the_paths() {
    let (mut rig, b) = Rig::new(Setup {
        repairs: false,
        multicast: false,
        ..declared()
    });
    let slot = established(&mut rig);
    let (b2, s2) = second_apart(&mut rig, slot, &declared());
    let s = rig.solicit.unwrap();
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
    let (probe_id, _send) = role.sending_probe_on(slot, 1, rig.now, rig.now).unwrap();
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
    let samples = |rig: &Rig| rig.agents.receiver.role.path_samples(Some(slot))[1];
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
    for wrong in [s, b, b2] {
        inject(&mut rig, wrong, measured);
    }
    for wrong in [b, b2] {
        inject(&mut rig, wrong, refusal);
    }
    let after = rig.agents.receiver.counters();
    assert_eq!(samples(&rig), before.1);
    assert_eq!(
        after.rttm_replies_ignored,
        before.0.rttm_replies_ignored + 3
    );
    assert_eq!(after.nak_replies_unbound, before.0.nak_replies_unbound + 2);
    inject(&mut rig, s2, measured);
    assert_eq!(samples(&rig), before.1 + 1);
    // That of the path that did not lead the NAK.
    inject(&mut rig, s2, refusal);
    rig.until(true, |rig| !rig.agents.receiver.role.has_image(slot));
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

/// Closes the control endpoint of `rig` for good and tells the receiver, as the
/// driver does. Returns the address it had.
pub(super) fn fail_control(rig: &mut Rig) -> SocketAddr {
    let failed = rig.solicit.unwrap();
    let address = at(rig, failed);
    rig.endpoints.retire(&rig.links, failed).unwrap();
    rig.until(true, |rig| rig.endpoints.local_address(failed).is_none());
    tell(rig, failed, ControlNews::Failed);
    address
}

/// The endpoint that the last CHALLENGE or SOLICIT left from.
fn last_exchange(rig: &Rig) -> EndpointId {
    let sent = rig.agents.receiver.role.posted_challenges();
    sent.last().unwrap().0
}

/// The images installed so far.
fn installed(rig: &Rig) -> usize {
    let installed = |event: &&ImageEvent| matches!(event, ImageEvent::Installed { .. });
    rig.events.iter().filter(installed).count()
}

pub(super) fn tell(rig: &mut Rig, failed: EndpointId, news: ControlNews) {
    rig.links
        .receiver
        .post(|reply| AgentCommand::ControlEndpoint {
            reply,
            failed,
            news,
        })
        .unwrap();
    rig.round(true);
}

/// Opens an endpoint at `address` and gives it to the receiver in place of the
/// one that failed.
pub(super) fn replace_control(rig: &mut Rig, address: SocketAddr) -> EndpointId {
    let failed = rig.solicit.unwrap();
    let request = EndpointRequest::new(address);
    let new = rig.endpoints.open(&rig.links, request).unwrap();
    rig.until(true, |rig| rig.endpoints.is_active(new));
    rig.solicit = Some(new);
    tell(rig, failed, ControlNews::Replaced(new));
    new
}

/// While its control endpoint is being opened again an image sends nothing, and
/// a new path waits. Then the image goes on with an SM at once, from the same
/// address: the publisher sees the binding it had.
#[test]
fn an_image_goes_on_from_the_recovered_control_endpoint() {
    let (mut rig, _b) = Rig::new(plain());
    let slot = established(&mut rig);
    sampled(&mut rig, slot, 1);
    let address = fail_control(&mut rig);
    let before = rig.agents.receiver.counters();
    let challenges = challenge_endpoints(&rig).len();
    let b2 = rig.second_path(&plain(), announce(65_536), None);
    for _ in 0..300 {
        rig.round(true);
    }
    let during = rig.agents.receiver.counters();
    assert_eq!(
        (during.sm_sent, during.rttm_requests),
        (before.sm_sent, before.rttm_requests)
    );
    assert!(during.setups_deferred > 0, "{during:?}");
    assert_eq!(challenge_endpoints(&rig).len(), challenges);
    assert!(rig.agents.receiver.role.has_image(slot));

    let new = replace_control(&mut rig, address);
    assert_eq!(rig.agents.receiver.counters().sm_sent, during.sm_sent + 1);
    rig.reannounce(b2, announce(65_536));
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
    assert_eq!(challenge_endpoints(&rig).last(), Some(&new));
    sampled(&mut rig, slot, 2);
    repairs_a_loss(&mut rig, slot);
    assert_eq!(sources(&mut rig), [address]);
    nothing_astray(&rig);
}

/// The image ends with its control endpoint if that does not come back. Then the
/// next one is established from the new endpoint.
#[test]
fn an_image_ends_with_its_lost_control_endpoint() {
    let (mut rig, _b) = Rig::new(Setup {
        alias_quarantine: Some(50 * MS),
        ..plain()
    });
    let slot = established(&mut rig);
    let _ = fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    rig.until(true, |rig| !rig.agents.receiver.role.has_image(slot));
    assert_eq!(rig.agents.receiver.counters().images_closed_control_lost, 1);
    let sent = |rig: &Rig| rig.agents.receiver.role.posted_challenges().len();
    let challenges = sent(&rig);
    for _ in 0..200 {
        rig.round(true);
    }
    assert_eq!(sent(&rig), challenges, "it waits");
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let new = replace_control(&mut rig, any);
    rig.until(true, |rig| installed(rig) == 2);
    assert_eq!(last_exchange(&rig), new);
}

/// If no control endpoint can be opened, a new image uses its receive endpoint.
#[test]
fn a_new_image_falls_back_to_the_receive_endpoint() {
    let (mut rig, b) = Rig::new(Setup {
        alias_quarantine: Some(50 * MS),
        ..plain()
    });
    let _ = established(&mut rig);
    let _ = fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    tell(&mut rig, failed, ControlNews::Unavailable);
    rig.until(true, |rig| installed(rig) == 2);
    assert_eq!(last_exchange(&rig), b);
}

/// A declared path keeps the image when the control endpoint is lost. The other
/// path does not come back to it.
#[test]
fn a_declared_path_keeps_the_image_of_a_lost_control_endpoint() {
    let (mut rig, _b) = Rig::new(plain());
    let slot = established(&mut rig);
    let (_, s2) = second_apart(&mut rig, slot, &declared());
    let _ = sources(&mut rig);
    let _ = fail_control(&mut rig);
    let sms = |rig: &Rig| rig.agents.receiver.counters().sm_sent;
    let before = sms(&rig);
    rig.until(true, |rig| sms(rig) > before + 1);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    let _ = replace_control(&mut rig, SocketAddr::from(([127, 0, 0, 1], 0)));
    let before = sms(&rig);
    let checks = rig.agents.receiver.role.path_checks;
    for _ in 0..500 {
        rig.round(true);
    }
    // While no path ends, no cycle asks again whether one is left.
    assert_eq!(rig.agents.receiver.role.path_checks, checks);
    assert!(rig.agents.receiver.role.has_image(slot));
    assert_eq!(rig.agents.receiver.role.live_paths(slot), 1);
    assert!(sms(&rig) > before);
    let counters = rig.agents.receiver.counters();
    assert_eq!(counters.images_closed_control_lost, 0);
    assert!(counters.setups_control_lost > 0, "{counters:?}");
    assert!(sources(&mut rig).contains(&at(&rig, s2)));
}

/// Once the subscription of that declared path is gone too, before the loss or after
/// it, the image ends at once, and the subscription that stays gets a new one.
#[test]
fn an_unsubscribed_declared_path_keeps_no_image_of_a_lost_control_endpoint() {
    for goes_first in [true, false] {
        let (mut rig, _b) = Rig::new(Setup {
            alias_quarantine: Some(50 * MS),
            ..plain()
        });
        let slot = established(&mut rig);
        let (b2, _) = second_apart(&mut rig, slot, &declared());
        let _ = sources(&mut rig);
        let _ = fail_control(&mut rig);
        let failed = rig.solicit.unwrap();
        if goes_first {
            rig.unsubscribe(b2);
            rig.round(true);
            assert!(rig.agents.receiver.role.has_image(slot), "it can recover");
            tell(&mut rig, failed, ControlNews::Lost);
        } else {
            tell(&mut rig, failed, ControlNews::Lost);
            assert!(rig.agents.receiver.role.has_image(slot), "it has a path");
            rig.unsubscribe(b2);
        }
        for _ in 0..3 {
            rig.round(true);
        }
        let counters = rig.agents.receiver.counters();
        assert_eq!(counters.images_closed_control_lost, 1, "{goes_first}");
        let before = installed(&rig);
        let _ = replace_control(&mut rig, SocketAddr::from(([127, 0, 0, 1], 0)));
        rig.until(true, |rig| installed(rig) > before);
    }
}

/// The same if that declared path expires: no PATH_HB comes for
/// `path_liveness_timeout`, which is far less than the image's own here.
#[test]
fn an_expired_declared_path_keeps_no_image_of_a_lost_control_endpoint() {
    let (mut rig, _b) = Rig::new(Setup {
        alias_quarantine: Some(50 * MS),
        tune: Some(|config| {
            config.image_liveness_timeout = 100_000_000_000;
            config.idle_image_timeout = 100_000_000_000;
            config.path_heartbeat_interval = 50_000_000_000;
        }),
        ..plain()
    });
    let slot = established(&mut rig);
    let _ = second_apart(&mut rig, slot, &declared());
    let _ = sources(&mut rig);
    let _ = fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    let closed = |rig: &Rig| rig.agents.receiver.counters().images_closed_control_lost;
    for second in 1..=11 {
        assert_eq!(closed(&rig), u64::from(second > 10), "after {second} s");
        rig.now += 1_000_000_000;
        rig.round(true);
    }
    assert_eq!(closed(&rig), 1);
    let before = installed(&rig);
    let _ = replace_control(&mut rig, SocketAddr::from(([127, 0, 0, 1], 0)));
    rig.until(true, |rig| installed(rig) > before);
}

/// DATA names no publication, so the SOLICIT it causes goes out, and the ANSWER
/// decides: that of the image whose control endpoint is lost is refused, once per
/// holdoff, and that of another publisher on the alias gets its image.
#[test]
fn another_publisher_on_the_alias_of_a_lost_control_endpoint_gets_its_image() {
    let (mut rig, b) = Rig::new(plain());
    let slot = established(&mut rig);
    let _ = second_apart(&mut rig, slot, &declared());
    let _ = fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    let new = replace_control(&mut rig, SocketAddr::from(([127, 0, 0, 1], 0)));
    let data = |rig: &mut Rig, source| {
        let receiver = &mut rig.agents.receiver;
        receiver.role.inject_datagram(
            &receiver.sessions,
            b,
            source,
            &stale_frame(9, 0, 32),
            rig.now,
        );
    };
    let solicits = |rig: &Rig| rig.agents.receiver.role.session_counters().solicits;
    let refused = |rig: &Rig| rig.agents.receiver.counters().setups_control_lost;

    let first = at(&rig, rig.publisher);
    let before = (solicits(&rig), refused(&rig));
    for _ in 0..20 {
        data(&mut rig, first);
        rig.round(true);
    }
    assert_eq!(
        (solicits(&rig), refused(&rig)),
        (before.0 + 1, before.1 + 1)
    );
    assert_eq!(last_exchange(&rig), new);
    assert_eq!(installed(&rig), 1);

    let another = SocketAddr::from(([127, 0, 0, 1], 9));
    data(&mut rig, another);
    let sent = rig.agents.receiver.role.posted_challenges();
    let Some((_, Control::Solicit(solicit))) = sent.last() else {
        panic!("{sent:?}");
    };
    let answer = Control::SetupAnswer(SetupAnswer {
        alias: alias(),
        identity: Identity {
            registration_id: identity().registration_id + 1,
            ..identity()
        },
        term: term(65_536),
        challenge: solicit.challenge,
        joins: Lanes::new(&[0, 0]).unwrap(),
    });
    let receiver = &mut rig.agents.receiver;
    receiver
        .role
        .inject_datagram(&receiver.sessions, b, another, &encoded(answer), rig.now);
    rig.until(true, |rig| installed(rig) == 2);
    assert_eq!(refused(&rig), before.1 + 1);
    assert!(rig.agents.receiver.role.has_image(slot));
}

/// A NAK that was under way when the control endpoint failed is lost: a late
/// refusal of it does not close the image, and the hole is asked for again.
#[test]
fn a_late_refusal_from_before_a_recovery_changes_nothing() {
    let (mut rig, _b) = Rig::new(Setup {
        repairs: false,
        // The longest delay that a cycle can draw.
        nak_delay: Some(u64::MAX),
        ..plain()
    });
    let slot = established(&mut rig);
    let request = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let new = rig.endpoints.open(&rig.links, request).unwrap();
    rig.until(true, |rig| rig.endpoints.is_active(new));
    rig.agents.receiver.role.drop_data_at(&[960]);
    for i in 0..4u8 {
        let log = rig.log.as_mut().unwrap();
        let _ = log.publications[0]
            .append(&[i; 900], AppendOptions::default())
            .unwrap();
    }
    let submitted = |rig: &Rig| {
        let loss = rig.agents.receiver.role.loss_counters(slot).unwrap();
        loss.submitted
    };
    rig.until(true, |rig| submitted(rig) == 1);
    let nak = rig.agents.receiver.role.posted_naks()[0];
    let refusal = Control::NakReply(NakReply::answering(
        &nak,
        NakReplyReason::RangeUnavailable {
            lowest_retained: nak.range.start + u64::from(nak.range.length),
        },
    ));
    // At once, while the window of the NAK is still open.
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Failed);
    tell(&mut rig, failed, ControlNews::Replaced(new));
    assert_eq!(submitted(&rig), 1, "the new cycle still waits");
    let source = at(&rig, rig.publisher);
    let receiver = &mut rig.agents.receiver;
    receiver
        .role
        .inject_datagram(&receiver.sessions, new, source, &encoded(refusal), rig.now);
    rig.until(true, |rig| submitted(rig) == 2);
    assert!(rig.agents.receiver.role.has_image(slot));
    let counters = rig.agents.receiver.counters();
    assert_eq!(counters.images_closed_unrecoverable, 0, "{counters:?}");
}

/// An image that is being created when its control endpoint is lost ends as soon
/// as it is there.
#[test]
fn an_image_created_from_a_lost_control_endpoint_ends() {
    let (mut rig, _b) = Rig::new(plain());
    rig.until(false, |rig| {
        rig.agents.receiver.counters().create_image == 1
    });
    let failed = rig.solicit.unwrap();
    for news in [ControlNews::Failed, ControlNews::Lost] {
        rig.links
            .receiver
            .post(|reply| AgentCommand::ControlEndpoint {
                reply,
                failed,
                news,
            })
            .unwrap();
        rig.round(false);
    }
    rig.until(true, |rig| {
        rig.agents.receiver.counters().images_closed_control_lost == 1
    });
}

/// An exchange without an ANSWER ends with the endpoint it left from, without a
/// holdoff, and the next one leaves from the recovered endpoint.
#[test]
fn an_exchange_is_cancelled_with_its_control_endpoint() {
    let (mut rig, _b) = Rig::new(plain());
    rig.until(true, |rig| !challenge_endpoints(rig).is_empty());
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Failed);
    let sessions = rig.agents.receiver.role.session_counters();
    assert_eq!(sessions.exchanges_cancelled, 1);
    let new = replace_control(&mut rig, SocketAddr::from(([127, 0, 0, 1], 0)));
    let _ = established(&mut rig);
    assert_eq!(challenge_endpoints(&rig).last(), Some(&new));
    nothing_astray(&rig);
}

/// A reset of the control endpoint leaves an exchange as it is: the image comes
/// from the one CHALLENGE, or from a resend that left from the same endpoint.
#[test]
fn an_exchange_goes_on_over_a_reset_of_its_control_endpoint() {
    let (mut rig, _b) = Rig::new(plain());
    rig.until(true, |rig| !challenge_endpoints(rig).is_empty());
    let control = rig.solicit.unwrap();
    rig.endpoints.reset(&rig.links, control).unwrap();
    let _ = established(&mut rig);
    let sessions = rig.agents.receiver.role.session_counters();
    assert_eq!(sessions.exchanges_cancelled, 0);
    assert!(
        challenge_endpoints(&rig)
            .iter()
            .all(|from| *from == control)
    );
    let address = at(&rig, control);
    assert_eq!(sources(&mut rig), [address]);
    nothing_astray(&rig);
}

/// The same for an exchange that a SOLICIT began: it is cancelled, and the next
/// image comes from the endpoint that asked for it.
#[test]
fn a_solicited_exchange_is_cancelled_with_its_control_endpoint() {
    let (mut rig, _b) = Rig::new(Setup {
        alias_quarantine: Some(50 * MS),
        ..plain()
    });
    let slot = established(&mut rig);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let _ = fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Lost);
    rig.until(true, |rig| !rig.agents.receiver.role.has_image(slot));
    let _ = replace_control(&mut rig, any);
    let sessions = |rig: &Rig| rig.agents.receiver.role.session_counters();
    let solicits = sessions(&rig).solicits;
    rig.until(true, |rig| sessions(rig).solicits > solicits);
    assert_eq!(installed(&rig), 1);
    let failed = rig.solicit.unwrap();
    tell(&mut rig, failed, ControlNews::Failed);
    assert_eq!(sessions(&rig).exchanges_cancelled, 1);
    let new = replace_control(&mut rig, any);
    rig.until(true, |rig| installed(rig) == 2);
    assert_eq!(last_exchange(&rig), new);
}
