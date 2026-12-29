// SPDX-License-Identifier: Apache-2.0

//! The replies of a publisher that come to another data endpoint than the one
//! that asked (karyos#1728). They are injected at the receiver's intake, on
//! endpoints that stand for groups on one port: the rig's own are loopback
//! unicast.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::agents::control::ReportGuard;
use crate::agents::roles::ReceiverCounters;
use crate::wire_auth::Sealer;
use karyos_protocol::network::{Control, Nak, NakReply, NakReplyReason, Receiver, Rttm, RttmKind};

const PORT: u16 = 40_123;
/// A data endpoint of another subscription, which has no image of the stream.
const THIRD: EndpointId = EndpointId(4_000);
/// The first frame of 900 bytes ends here in the log.
const FRAME: u64 = 960;

fn group(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([239, 255, 17, last], port))
}

/// An image whose paths come from one source, on data endpoints of one port.
struct Paths {
    rig: Rig,
    slot: SlotRef,
    source: SocketAddr,
    /// The endpoint of each path.
    own: Vec<EndpointId>,
}

impl Paths {
    fn new(paths: usize) -> Self {
        let setup = Setup {
            reliable: true,
            repairs: false,
            ..Setup::default()
        };
        let (mut rig, b) = Rig::new(setup.again());
        let slot = established(&mut rig);
        let mut own = vec![b];
        if paths == 2 {
            own.push(rig.second_path(&setup, announce(setup.term_length), None));
            rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);
        }
        let source = rig.endpoints.local_address(rig.publisher).unwrap();
        Self {
            rig,
            slot,
            source,
            own,
        }
    }

    /// Loses the second of four messages for good: the NAK that asks for it,
    /// submitted and unanswered. The rounds are over.
    fn lose_one(&mut self) -> Nak {
        use karyos_sys::log_buffer::AppendOptions;

        self.rig.agents.receiver.role.drop_data(&[1]);
        for i in 0..4u8 {
            let log = self.rig.log.as_mut().unwrap();
            let _ = log.publications[0]
                .append(&[i; 900], AppendOptions::default())
                .unwrap();
        }
        self.rig
            .until(true, |rig| rig.agents.receiver.counters().naks >= 1);
        for _ in 0..5 {
            self.rig.round(true);
        }
        self.rig.sender_stopped = true;
        let nak = self.rig.agents.receiver.role.posted_naks()[0];
        assert_eq!(nak.range.start, FRAME);
        nak
    }

    /// The real endpoints and [`THIRD`] as data endpoints of groups.
    fn on_groups(&mut self) {
        let mut all: Vec<_> = (1..)
            .zip(&self.own)
            .map(|(last, endpoint)| (*endpoint, group(last, PORT)))
            .collect();
        all.push((THIRD, group(9, PORT)));
        self.rig.agents.receiver.role.receives_groups(&all);
    }

    fn inject(&mut self, at: EndpointId, source: SocketAddr, bytes: &[u8]) {
        let receiver = &mut self.rig.agents.receiver;
        receiver
            .role
            .inject_datagram(&receiver.sessions, at, source, bytes, self.rig.now);
    }

    fn reply(&mut self, at: EndpointId, control: Control) {
        self.inject(at, self.source, &encoded(control));
    }

    fn counters(&self) -> ReceiverCounters {
        self.rig.agents.receiver.counters()
    }

    /// Whether the image is there after the next duties.
    fn stays(&mut self) -> bool {
        for _ in 0..50 {
            self.rig.round(true);
        }
        self.rig.agents.receiver.role.has_image(self.slot)
    }

    /// A probe on `path` in its backend call, and the clock 1 ms later.
    fn probe(&mut self, path: usize) -> (Rttm, ReportGuard) {
        let role = &mut self.rig.agents.receiver.role;
        let (probe_id, guard) = role
            .sending_probe_on(self.slot, path, self.rig.now, self.rig.now)
            .unwrap();
        let receiver = role.receiver_of(self.slot);
        self.rig.now += MS;
        VIRTUAL_NOW.with(|now| now.set(self.rig.now));
        let reply = Rttm {
            alias: alias(),
            identity: identity(),
            receiver,
            probe_id,
            kind: RttmKind::Reply {
                service_delay_ns: 0,
            },
        };
        (reply, guard)
    }

    fn samples(&self) -> Vec<usize> {
        let role = &self.rig.agents.receiver.role;
        role.path_samples(Some(self.slot))[..self.own.len()].to_vec()
    }
}

fn unavailable(nak: &Nak) -> NakReply {
    NakReply::answering(
        nak,
        NakReplyReason::RangeUnavailable {
            lowest_retained: nak.range.start + u64::from(nak.range.length),
        },
    )
}

/// The round trip of each path is measured from its own reply, whichever
/// endpoint that comes to: its own, that of the other path, whose source is
/// the same, or that of another subscription. A second copy measures nothing.
#[test]
fn a_round_trip_reply_belongs_to_the_path_that_asked() {
    for at in 0..3 {
        let mut paths = Paths::new(2);
        paths.on_groups();
        for path in [1, 0] {
            let endpoint = [paths.own[0], paths.own[1], THIRD][at];
            let before = paths.samples();
            let (reply, _send) = paths.probe(path);
            paths.reply(endpoint, Control::Rttm(reply));
            let mut expected = before;
            expected[path] = 1;
            assert_eq!(paths.samples(), expected, "path {path} at {at}");
            let counted = paths.counters().rttm_samples;
            for again in [paths.own[0], paths.own[1], THIRD] {
                paths.reply(again, Control::Rttm(reply));
            }
            assert_eq!(paths.samples()[path], 1, "path {path} at {at}");
            assert_eq!(paths.counters().rttm_samples, counted);
        }
    }
}

/// The reply that a range can no longer be repaired closes the image from any
/// data endpoint on the port, and only for the range that is asked for.
#[test]
fn a_nak_reply_belongs_to_the_image() {
    for paths in [1, 2] {
        let mut paths = Paths::new(paths);
        let nak = paths.lose_one();
        let mut other = nak;
        other.range.length -= 32;
        paths.on_groups();
        paths.reply(THIRD, Control::NakReply(unavailable(&other)));
        assert!(paths.stays(), "a range that is not asked for");
        paths.on_groups();
        paths.reply(THIRD, Control::NakReply(unavailable(&nak)));
        assert!(!paths.stays());
        assert_eq!(paths.counters().images_closed_unrecoverable, 1);
        // The image is gone, and its slot with it.
        paths.on_groups();
        let before = paths.counters().nak_replies_unbound;
        paths.reply(THIRD, Control::NakReply(unavailable(&nak)));
        assert_eq!(paths.counters().nak_replies_unbound, before + 1);
    }
}

/// A repair that waits in the queue of one path wins over a reply handled
/// after it, on whichever endpoint the reply comes.
#[test]
fn a_queued_repair_wins_over_a_later_nak_reply() {
    for at in 0..3 {
        for queued in 0..2 {
            let mut paths = Paths::new(2);
            let nak = paths.lose_one();
            paths.on_groups();
            let before = paths.counters();
            let repair = stale_frame(9, u32::try_from(FRAME).unwrap(), 900);
            paths.inject(paths.own[queued], paths.source, &repair);
            assert_eq!(paths.counters().path_queued, before.path_queued + 1);
            let endpoint = [paths.own[0], paths.own[1], THIRD][at];
            paths.reply(endpoint, Control::NakReply(unavailable(&nak)));
            assert_eq!(paths.counters().data_committed, before.data_committed + 1);
            assert!(paths.stays(), "queued on {queued}, reply at {at}");
        }
    }
}

/// A reply is taken from no other place and for no other image: each case
/// changes one thing of a reply that would be taken, for a lost range and for
/// a round trip.
#[test]
fn a_reply_that_names_something_else_is_not_taken() {
    type Change = fn(&mut EndpointId, &mut SocketAddr, &mut NakReply);
    let cases: [(&str, Change); 9] = [
        ("another port", |at, _, _| *at = EndpointId(4_001)),
        ("another family", |at, _, _| *at = EndpointId(4_002)),
        ("a unicast endpoint", |at, _, _| *at = EndpointId(4_003)),
        ("another source port", |_, from, _| from.set_port(9)),
        ("another source address", |_, from, _| {
            from.set_ip([127, 0, 0, 9].into())
        }),
        ("another publication", |_, _, reply| {
            reply.identity.incarnation += 1
        }),
        ("another receiver", |_, _, reply| {
            reply.receiver.receiver_id += 1
        }),
        ("another boot", |_, _, reply| {
            reply.receiver.receiver_boot_id[0] ^= 1
        }),
        ("another stream", |_, _, reply| reply.alias.stream_id += 1),
    ];
    let mut paths = Paths::new(1);
    let nak = paths.lose_one();
    paths.on_groups();
    paths.rig.agents.receiver.role.receives_groups(&[
        (EndpointId(4_001), group(9, PORT + 1)),
        (
            EndpointId(4_002),
            format!("[ff15::9]:{PORT}").parse().unwrap(),
        ),
    ]);
    let (rttm, _send) = paths.probe(0);
    for (case, change) in cases {
        let (mut at, mut from, mut reply) = (THIRD, paths.source, unavailable(&nak));
        change(&mut at, &mut from, &mut reply);
        let before = paths.counters();
        paths.inject(at, from, &encoded(Control::NakReply(reply)));
        let measured = Rttm {
            alias: reply.alias,
            identity: reply.identity,
            receiver: reply.receiver,
            ..rttm
        };
        paths.inject(at, from, &encoded(Control::Rttm(measured)));
        let after = paths.counters();
        assert_eq!(
            (after.nak_replies_unbound, after.rttm_replies_unbound),
            (
                before.nak_replies_unbound + 1,
                before.rttm_replies_unbound + 1
            ),
            "{case}"
        );
    }
    assert_eq!(paths.samples(), [0]);
    // Unchanged, both are taken.
    paths.reply(THIRD, Control::Rttm(rttm));
    assert_eq!(paths.samples(), [1]);
    paths.reply(THIRD, Control::NakReply(unavailable(&nak)));
    assert!(!paths.stays());
}

/// The probe of a path that is no longer bound is answered on no endpoint.
#[test]
fn a_lost_path_takes_no_reply() {
    use karyos_sys::log_buffer::AppendOptions;

    let mut paths = Paths::new(2);
    // Data comes on the first path only: the other one runs out.
    for i in 0..15u8 {
        paths.rig.now += 1_000_000_000;
        let _ = paths.rig.log.as_mut().unwrap().publications[0]
            .append(&[i; 100], AppendOptions::default())
            .unwrap();
        for _ in 0..5 {
            paths.rig.round(true);
        }
    }
    assert_eq!(paths.rig.agents.receiver.role.live_paths(paths.slot), 1);
    paths.on_groups();
    let (reply, _send) = paths.probe(1);
    let before = paths.samples();
    for at in [paths.own[0], paths.own[1], THIRD] {
        paths.reply(at, Control::Rttm(reply));
    }
    assert_eq!(paths.samples(), before);
}

/// An authenticated image on a group, and a sealer of its publisher.
fn authenticated() -> (AuthRig, Sealer) {
    let mut auth = auth_rig();
    auth.rig
        .agents
        .receiver
        .role
        .receives_groups(&[(auth.b, group(1, PORT)), (THIRD, group(9, PORT))]);
    let sealer = Sealer::new(&auth.channel, auth.sender, alias()).unwrap();
    (auth, sealer)
}

fn at_third(auth: &mut AuthRig, bytes: &[u8]) {
    let receiver = &mut auth.rig.agents.receiver;
    receiver
        .role
        .inject_datagram(&receiver.sessions, THIRD, auth.source, bytes, auth.rig.now);
}

/// An answer to the NAK for the start of the lane, whose DATA is lost, that
/// keeps the range asked for. The DATA after it is the first envelope.
fn invalid(auth: &mut AuthRig, sealer: &mut Sealer) -> Vec<u8> {
    let after = sealed(sealer, &stale_frame(9, 64, 32));
    auth.inject(&after);
    let role = &mut auth.rig.agents.receiver.role;
    let nak = role.awaited_nak(auth.slot, 0, 64, auth.rig.now).unwrap();
    encoded(Control::NakReply(NakReply::answering(
        &nak,
        NakReplyReason::RangeInvalid,
    )))
}

/// The sealed reply for an authenticated image is taken from another data
/// endpoint of the port once, and a bare one from none.
#[test]
fn an_authenticated_image_takes_only_sealed_replies() {
    let (mut auth, mut sealer) = authenticated();
    let reply = invalid(&mut auth, &mut sealer);
    let before = auth.counters();
    at_third(&mut auth, &reply);
    only_changed(before, auth.counters(), |c| &mut c.auth_bare, 1);
    let heard = |auth: &AuthRig| {
        let role = &auth.rig.agents.receiver.role;
        role.loss_counters(auth.slot).unwrap().range_invalid
    };
    assert_eq!(heard(&auth), 0);
    let sealed_reply = sealed(&mut sealer, &reply);
    at_third(&mut auth, &sealed_reply);
    assert_eq!(heard(&auth), 1);
    let before = auth.counters();
    at_third(&mut auth, &sealed_reply);
    only_changed(before, auth.counters(), |c| &mut c.auth_rejected, 1);
    assert_eq!(heard(&auth), 1);
}

/// What is no reply to the image uses up no sequence and moves no epoch when
/// it comes to another data endpoint: the datagram that has the sequence is
/// still delivered, under the epoch of before and under the next.
#[test]
fn a_misdirected_envelope_leaves_the_sequences_as_they_were() {
    for epoch in [0, 1] {
        let (mut auth, mut first) = authenticated();
        let reply = invalid(&mut auth, &mut first);
        let mut stranger = Receiver {
            receiver_boot_id: [1, 2],
            receiver_id: 3,
        };
        let role = &mut auth.rig.agents.receiver.role;
        stranger.receiver_boot_id = role.receiver_of(auth.slot).receiver_boot_id;
        let foreign = encoded(Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: stranger,
            probe_id: 5,
            kind: RttmKind::Reply {
                service_delay_ns: 0,
            },
        }));
        let sealed_as = |file: &crate::wire_keys::KeyFile, frames: &[u8]| {
            let mut sealer = Sealer::new(file, auth.sender, alias()).unwrap();
            sealer.jump_to(epoch, 1);
            sealed(&mut sealer, frames)
        };
        let misdirected = [
            sealed_as(&auth.channel, &stale_frame(9, 0, 32)),
            sealed_as(&auth.channel, &stale_frame(9, 0, 0)),
            sealed_as(&auth.channel, &foreign),
        ];
        let (mut forged, _) = auth_keys(1);
        if let crate::wire_keys::Material::Secret(secret) = &mut forged.material {
            secret[0] ^= 0xff;
        }
        let forged = sealed_as(&forged, &reply);
        let genuine = sealed_as(&auth.channel, &reply);
        for datagram in &misdirected {
            let before = auth.counters();
            at_third(&mut auth, datagram);
            only_changed(before, auth.counters(), |c| &mut c.auth_unbound, 1);
        }
        let before = auth.counters();
        at_third(&mut auth, &forged);
        only_changed(before, auth.counters(), |c| &mut c.auth_rejected, 1);
        // The epoch of before still delivers, on the image's own endpoint.
        first.jump_to(0, 2);
        let before = auth.counters().data_committed;
        auth.inject(&sealed(&mut first, &stale_frame(9, 128, 32)));
        assert_eq!(auth.counters().data_committed, before + 1, "epoch {epoch}");
        // And the sequence they all had is free.
        at_third(&mut auth, &genuine);
        let role = &auth.rig.agents.receiver.role;
        let loss = role.loss_counters(auth.slot).unwrap();
        assert_eq!(loss.range_invalid, 1, "epoch {epoch}");
    }
}
