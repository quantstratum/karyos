// SPDX-License-Identifier: Apache-2.0

//! Authenticated multicast on the production receive and publish paths
//! (ADR-0129; review of #1339): datagrams are injected at the agents'
//! intake from a chosen source, so the order of the checks in `sealed`,
//! `sealed_setup` and the publisher's envelope path is what is tested.
//! The rig runs the group keys over loopback unicast: what makes an
//! establishment multicast is its `group` key.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::agents::roles::publish_auth::PublicationAuth;
use crate::agents::roles::receive_auth::SubscriptionAuth;
use crate::sessions::receive::SessionConfig;
use crate::wire_auth::{ENVELOPE_LEN, Party, Proof, ProofKind, Sealer};
use crate::wire_keys::KeyFile;
use karyos_protocol::network::auth_multicast::{AuthMcAnswer, MAX_AUTH_MC_ANSWER_LENGTH};
use karyos_protocol::network::{ChallengeBlock, Control, SetupAnnounce, SetupAnswer};

fn key(name: &str, text: &str) -> KeyFile {
    crate::wire_keys::parse(name, text.as_bytes()).unwrap()
}

/// The `group` file of `publisher_id` under `key_id`, stream 6.
fn group(key_id: u32, publisher_id: u64) -> KeyFile {
    key(
        &format!("{key_id}-1.key"),
        &format!(
            "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{}\nchannel_id=7\nstream_id=6\npublisher_id={publisher_id}\n",
            key_id % 256,
            "77".repeat(31)
        ),
    )
}

/// Receiver 77's pairwise file `key_id` toward `publisher_id`.
fn pairwise(key_id: u32, publisher_id: u64) -> KeyFile {
    pairwise_of(77, key_id, publisher_id)
}

fn pairwise_of(receiver_id: u64, key_id: u32, publisher_id: u64) -> KeyFile {
    key(
        &format!("{key_id}-1.key"),
        &format!(
            "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{}\nreceiver_id={receiver_id}\npublisher_id={publisher_id}\n",
            key_id % 256,
            "88".repeat(31)
        ),
    )
}

/// A rig whose publication on A sends under `group` key 21 (publisher 5)
/// to receiver 77, and whose subscription on B follows two senders: 21
/// (publisher 5) and 22 (publisher 6), each with its own pairwise key.
fn group_rig() -> (Rig, EndpointId) {
    group_rig_of(Setup::default())
}

/// The same with the rest of `setup`.
fn group_rig_of(setup: Setup) -> (Rig, EndpointId) {
    let (mut rig, b) = Rig::new(Setup {
        auth: true,
        reliable: true,
        identity: Some(identity_77(0)),
        ..setup
    });
    let a = rig.publisher;
    let receiver = &mut rig.agents.receiver.role;
    receiver.authenticate_published(a, alias());
    receiver.authenticate_subscription(
        SubscriptionAuth::new(b, alias(), &group(21, 5), &pairwise(9, 5), 77).unwrap(),
    );
    receiver.authenticate_subscription(
        SubscriptionAuth::new(b, alias(), &group(22, 6), &pairwise(10, 6), 77).unwrap(),
    );
    rig.agents.sender.role.authenticate_publication(
        PublicationAuth::new(
            a,
            alias(),
            identity(),
            2,
            &group(21, 5),
            &[&[&pairwise(9, 5)]],
        )
        .unwrap(),
    );
    (rig, b)
}

/// `control` sealed under the SETUP proof of `file` (domain 5).
fn setup_sealed(file: &KeyFile, frames: &[u8]) -> Vec<u8> {
    let proof = Proof::new(ProofKind::GroupSetup, alias(), Some(file), [file], 1).unwrap();
    let mut bytes = vec![0u8; frames.len() + ENVELOPE_LEN];
    bytes[..frames.len()].copy_from_slice(frames);
    let length = proof.seal(&mut bytes, frames.len()).unwrap();
    bytes.truncate(length);
    bytes
}

fn announce() -> Vec<u8> {
    announce_as(identity())
}

/// An ANNOUNCE of `who` on the test alias.
fn announce_as(who: Identity) -> Vec<u8> {
    let mut out = [0u8; 128];
    let length = Control::SetupAnnounce(SetupAnnounce {
        alias: alias(),
        identity: who,
        term: term(65_536),
        lane_count: 2,
    })
    .encode(&mut out)
    .unwrap();
    out[..length].to_vec()
}

fn auth_mc_answer(challenge: ChallengeBlock, seq_floor: u64) -> Vec<u8> {
    mc_answer_of(identity(), challenge, seq_floor)
}

/// The AUTH MC ANSWER of `who` on the test alias.
fn mc_answer_of(who: Identity, challenge: ChallengeBlock, seq_floor: u64) -> Vec<u8> {
    let mut out = [0u8; MAX_AUTH_MC_ANSWER_LENGTH];
    let length = AuthMcAnswer {
        answer: SetupAnswer {
            alias: alias(),
            identity: who,
            term: term(65_536),
            challenge,
            joins: Lanes::new(&[0, 0]).unwrap(),
        },
        file_epoch: 1,
        party_epoch: 0,
        seq_floor,
    }
    .encode(&mut out)
    .unwrap();
    out[..length].to_vec()
}

fn inject(rig: &mut Rig, endpoint: EndpointId, source: SocketAddr, datagram: &[u8]) {
    let now = rig.now;
    let receiver = &mut rig.agents.receiver;
    receiver
        .role
        .inject_datagram(&receiver.sessions, endpoint, source, datagram, now);
}

/// The last CHALLENGE the receiver sent.
fn last_challenge(rig: &Rig) -> Option<ChallengeBlock> {
    rig.agents
        .receiver
        .role
        .posted_challenges()
        .iter()
        .rev()
        .find_map(|(_, control)| match control {
            Control::Challenge(challenge) => Some(challenge.challenge),
            _ => None,
        })
}

/// Review of #1339, impl-b5's High: sender B (key 22) cannot answer the
/// CHALLENGE the receiver sent toward A's source for A's key 21. Its AUTH
/// MC ANSWER, valid under B's own key and echoing the live challenge, is
/// refused before it binds anything (`auth_wrong_sender`), and the image
/// stays unbound; A's own answer to the same challenge binds it.
#[test]
fn another_sender_cannot_answer_a_challenge_meant_for_the_first() {
    let (mut rig, b) = group_rig();
    rig.sender_stopped = true;
    // The subscription is in place, the publisher silent.
    for _ in 0..20 {
        rig.round(true);
    }
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    inject(
        &mut rig,
        b,
        source,
        &setup_sealed(&group(21, 5), &announce()),
    );
    for _ in 0..20 {
        rig.round(true);
    }
    let challenge = last_challenge(&rig).unwrap_or_else(|| {
        panic!(
            "A's ANNOUNCE is not challenged: {:?}; posted {:?}; auth {:?}",
            rig.agents.receiver.counters(),
            rig.agents.receiver.role.posted_challenges(),
            rig.agents.receiver.role.auth_state()
        )
    });
    let before = rig.agents.receiver.counters();

    // B answers A's challenge under its own key, from A's source.
    let forged = setup_sealed(&group(22, 6), &auth_mc_answer(challenge, 0));
    inject(&mut rig, b, source, &forged);
    for _ in 0..20 {
        rig.round(true);
    }
    let after = rig.agents.receiver.counters();
    assert_eq!(
        rig.agents.receiver.role.auth_state().1,
        0,
        "no image bound to B's key"
    );
    assert_eq!(
        after.auth_wrong_sender,
        before.auth_wrong_sender + 1,
        "{after:?}"
    );
    assert_eq!(after.create_image, before.create_image);

    // A's own answer to the same challenge binds the image to key 21.
    inject(
        &mut rig,
        b,
        source,
        &setup_sealed(&group(21, 5), &auth_mc_answer(challenge, 0)),
    );
    for _ in 0..50 {
        rig.round(true);
    }
    assert_eq!(rig.agents.receiver.role.auth_state().1, 1);
    let floors = rig.agents.receiver.role.image_floors();
    assert_eq!(floors.len(), 1);
    assert_eq!(floors[0].key_id, 21);
}

/// Review of #1339, impl-b5's first Medium, on the production path: after
/// traffic, a receiver-side restart re-establishes the image with a floor
/// above the sender's earlier sequences. A DATA and a heartbeat sealed
/// before that floor, each with a valid MAC, and a DATA under the other
/// sender's key, are dropped at intake before their MAC
/// (`auth_before_floor`, `auth_wrong_sender`): nothing is committed and
/// nothing is rejected by the MAC.
#[test]
fn the_production_path_drops_below_the_floor_and_another_senders_key_first() {
    use karyos_sys::log_buffer::AppendOptions;
    let (mut rig, b) = group_rig();
    let _slot = established(&mut rig);
    for i in 0..8u8 {
        let _ = rig.log.as_mut().unwrap().publications[0]
            .append(&[i; 200], AppendOptions::default())
            .unwrap();
        for _ in 0..20 {
            rig.round(true);
        }
    }
    let now = rig.now;
    let receiver = &mut rig.agents.receiver;
    receiver.role.restart_receive_side(&receiver.sessions, now);
    let mut floor = None;
    // The publisher re-announces once it loses the receiver's liveness.
    for _ in 0..20_000 {
        rig.round(true);
        floor = rig.agents.receiver.role.image_floors().first().copied();
        if floor.is_some() {
            break;
        }
    }
    let floor = floor.unwrap_or_else(|| {
        panic!(
            "not re-established after the restart: {:?}; sender {:?}; posted {:?}; auth {:?}",
            rig.agents.receiver.counters(),
            rig.agents.sender.counters(),
            rig.agents.receiver.role.posted_challenges().len(),
            rig.agents.receiver.role.auth_state()
        )
    });
    assert!(
        floor.seq_floor > 1,
        "the floor follows the sender's traffic: {floor:?}"
    );
    rig.sender_stopped = true;
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    let party = Party::GroupSender {
        identity: identity(),
        lane_count: 2,
    };
    let mut old = Sealer::new(&group(21, 5), party, alias()).unwrap();
    old.jump_to(floor.party_epoch, 1);
    let stale_data = sealed(&mut old, &stale_frame(9, 64, 32));
    let stale_heartbeat = sealed(&mut old, &stale_frame(9, 0, 0));
    let mut other = Sealer::new(&group(22, 6), party, alias()).unwrap();
    other.jump_to(0, floor.seq_floor + 100);
    let other_data = sealed(&mut other, &stale_frame(9, 128, 32));

    let before = rig.agents.receiver.counters();
    for datagram in [&stale_data, &stale_heartbeat, &other_data] {
        inject(&mut rig, b, source, datagram);
    }
    for _ in 0..20 {
        rig.round(true);
    }
    let after = rig.agents.receiver.counters();
    assert_eq!(
        after.auth_before_floor,
        before.auth_before_floor + 2,
        "{after:?}"
    );
    assert_eq!(
        after.auth_wrong_sender,
        before.auth_wrong_sender + 1,
        "{after:?}"
    );
    assert_eq!(
        after.auth_rejected, before.auth_rejected,
        "no MAC was the judge"
    );
    assert_eq!(after.data_committed, before.data_committed);
}

/// Review of #1339, impl-b5's first Medium (decision 7) on the production
/// path: a flood of sealed controls under the roster receiver's key, from
/// one source, is cut at the source's rate before any MAC.
#[test]
fn a_flood_of_receiver_controls_is_rate_limited_before_its_mac() {
    use crate::agents::roles::publish_auth::GROUP_SOURCE_RATE;
    let (mut rig, _b) = group_rig();
    let _slot = established(&mut rig);
    let a = rig.publisher;
    let flooder: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut forged = Sealer::new(
        &pairwise(9, 5),
        Party::Receiver {
            identity: identity(),
            receiver_boot_id: [9, 9],
            receiver_id: 77,
        },
        alias(),
    )
    .unwrap();
    let before = rig.agents.sender.counters();
    // In batches within one round each: the rig's clock does not move
    // between the datagrams of a batch, so the bucket is not refilled.
    for _ in 0..40 {
        for _ in 0..GROUP_SOURCE_RATE / 8 {
            let datagram = sealed(&mut forged, &[0u8; 32]);
            inject(&mut rig, a, flooder, &datagram);
        }
        rig.round(true);
    }
    let after = rig.agents.sender.counters();
    assert!(
        after.auth_rate_limited >= before.auth_rate_limited + GROUP_SOURCE_RATE / 2,
        "{after:?}"
    );
}

/// Review of #1339 (impl-b5, re-review), production path: a hostile sender
/// B cannot lock real senders out by pinning spoofed addresses. Its key
/// pins one source at a time, so after B's verified ANNOUNCEs from two
/// spoofed addresses, sender A's ANNOUNCE from its own address is still
/// pinned and challenged. At fc2bcdee B's two pins fill the stream's table
/// and A is refused.
#[test]
fn a_sender_pinning_spoofed_addresses_cannot_lock_out_another() {
    let (mut rig, b) = group_rig();
    rig.sender_stopped = true;
    for _ in 0..20 {
        rig.round(true);
    }
    let spoofed: [SocketAddr; 2] = [
        "127.0.0.1:41001".parse().unwrap(),
        "127.0.0.1:41002".parse().unwrap(),
    ];
    // B's own publication, a distinct incarnation from A's.
    let b_identity = Identity {
        driver_id: [0xB, 0xB],
        ..identity()
    };
    for source in spoofed {
        inject(
            &mut rig,
            b,
            source,
            &setup_sealed(&group(22, 6), &announce_as(b_identity)),
        );
        for _ in 0..5 {
            rig.round(true);
        }
    }
    let challenges = rig.agents.receiver.role.posted_challenges().len();
    let before = rig.agents.receiver.counters();
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    inject(
        &mut rig,
        b,
        source,
        &setup_sealed(&group(21, 5), &announce()),
    );
    for _ in 0..20 {
        rig.round(true);
    }
    let after = rig.agents.receiver.counters();
    assert_eq!(
        after.auth_wrong_sender, before.auth_wrong_sender,
        "A is not locked out: {after:?}"
    );
    assert!(
        rig.agents.receiver.role.posted_challenges().len() > challenges,
        "A's ANNOUNCE is not challenged: before {before:?} after {after:?} posted {:?}",
        rig.agents.receiver.role.posted_challenges()
    );
}

/// Review of #1339 (impl-b5 and impl-b6, joint), production path: sender B
/// announces A's session first, from A's own address, and binds an image
/// under its key 22. That image is credited to B's publisher 6, the one its
/// key names, never to A; A's own DATA from that address, under A's key 21,
/// is refused for it and credited to nobody.
#[test]
fn a_session_claimed_first_by_another_sender_is_credited_to_that_sender() {
    let (mut rig, b) = group_rig();
    rig.sender_stopped = true;
    for _ in 0..20 {
        rig.round(true);
    }
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    inject(
        &mut rig,
        b,
        source,
        &setup_sealed(&group(22, 6), &announce()),
    );
    for _ in 0..20 {
        rig.round(true);
    }
    let challenge = last_challenge(&rig).expect("B's ANNOUNCE is challenged");
    inject(
        &mut rig,
        b,
        source,
        &setup_sealed(&group(22, 6), &auth_mc_answer(challenge, 0)),
    );
    for _ in 0..50 {
        rig.round(true);
    }
    let installed: Vec<_> = rig
        .events
        .iter()
        .filter_map(|event| match event {
            ImageEvent::Installed {
                alias: arrived,
                sender,
                ..
            } => Some((*arrived, *sender)),
            _ => None,
        })
        .collect();
    assert_eq!(
        installed,
        [(alias(), Some(6))],
        "A's session, credited to B's publisher"
    );
    let before = rig.agents.receiver.counters();
    let mut a = Sealer::new(
        &group(21, 5),
        Party::GroupSender {
            identity: identity(),
            lane_count: 2,
        },
        alias(),
    )
    .unwrap();
    for _ in 0..3 {
        let datagram = sealed(&mut a, &stale_frame(9, 64, 32));
        inject(&mut rig, b, source, &datagram);
    }
    for _ in 0..20 {
        rig.round(true);
    }
    let after = rig.agents.receiver.counters();
    assert_eq!(
        after.auth_wrong_sender,
        before.auth_wrong_sender + 3,
        "{after:?}"
    );
    assert_eq!(
        after.data_committed, before.data_committed,
        "nothing of A's credited to B"
    );
}

/// A reply that comes to another data endpoint of the port (karyos#1728) meets
/// the floor of its image first: under another sender's key, or from before the
/// floor, it is dropped there and uses up nothing.
#[test]
fn a_reply_on_another_endpoint_meets_the_floor_of_its_image() {
    use karyos_protocol::network::{Rttm, RttmKind};

    let (mut rig, b) = group_rig();
    let slot = established(&mut rig);
    rig.sender_stopped = true;
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    rig.agents.receiver.role.raise_floor(slot, 50);
    let floor = rig.agents.receiver.role.image_floors()[0];
    let third = EndpointId(4_000);
    let role = &mut rig.agents.receiver.role;
    role.receives_groups(&[
        (b, "239.255.17.1:40123".parse().unwrap()),
        (third, "239.255.17.9:40123".parse().unwrap()),
    ]);
    let (probe_id, _send) = role.sending_probe(slot, rig.now, rig.now).unwrap();
    let mut reply = [0u8; 128];
    let length = Control::Rttm(Rttm {
        alias: alias(),
        identity: identity(),
        receiver: role.receiver_of(slot),
        probe_id,
        kind: RttmKind::Reply {
            service_delay_ns: 0,
        },
    })
    .encode(&mut reply)
    .unwrap();
    rig.now += MS;
    VIRTUAL_NOW.with(|now| now.set(rig.now));
    let party = Party::GroupSender {
        identity: identity(),
        lane_count: 2,
    };
    let under = |file: &KeyFile, seq: u64| {
        let mut sealer = Sealer::new(file, party, alias()).unwrap();
        sealer.jump_to(floor.party_epoch, seq);
        sealed(&mut sealer, &reply[..length])
    };
    let next = 150;
    let before = rig.agents.receiver.counters();
    inject(&mut rig, third, source, &under(&group(22, 6), next));
    let after = rig.agents.receiver.counters();
    only_changed(before, after, |c| &mut c.auth_wrong_sender, 1);
    let before = rig.agents.receiver.counters();
    inject(&mut rig, third, source, &under(&group(21, 5), 49));
    let after = rig.agents.receiver.counters();
    only_changed(before, after, |c| &mut c.auth_before_floor, 1);
    let before = rig.agents.receiver.counters().rttm_samples;
    inject(&mut rig, third, source, &under(&group(21, 5), next));
    assert_eq!(rig.agents.receiver.counters().rttm_samples, before + 1);
}

/// A reply at an endpoint that did not ask records no sequence: the same reply is
/// taken at the control endpoint afterwards (ADR-0154 decision 5).
#[test]
fn a_misplaced_authenticated_reply_leaves_the_window_as_it_is() {
    use karyos_protocol::network::{Rttm, RttmKind};

    let (mut rig, b) = group_rig_of(Setup {
        multicast: true,
        solicit: true,
        ..Setup::default()
    });
    let slot = established(&mut rig);
    rig.sender_stopped = true;
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    let floor = rig.agents.receiver.role.image_floors()[0];
    let role = &mut rig.agents.receiver.role;
    let (probe_id, _send) = role.sending_probe_on(slot, 0, rig.now, rig.now).unwrap();
    let reply = encoded(Control::Rttm(Rttm {
        alias: alias(),
        identity: identity(),
        receiver: role.receiver_of(slot),
        probe_id,
        kind: RttmKind::Reply {
            service_delay_ns: 0,
        },
    }));
    rig.now += MS;
    VIRTUAL_NOW.with(|now| now.set(rig.now));
    let party = Party::GroupSender {
        identity: identity(),
        lane_count: 2,
    };
    let mut sealer = Sealer::new(&group(21, 5), party, alias()).unwrap();
    sealer.jump_to(floor.party_epoch, floor.seq_floor + 1_000);
    let datagram = sealed(&mut sealer, &reply);

    let before = rig.agents.receiver.counters();
    inject(&mut rig, b, source, &datagram);
    let after = rig.agents.receiver.counters();
    only_changed(before, after, |c| &mut c.rttm_replies_ignored, 1);
    let control = rig.solicit.unwrap();
    inject(&mut rig, control, source, &datagram);
    let taken = rig.agents.receiver.counters();
    assert_eq!(taken.rttm_samples, after.rttm_samples + 1, "{taken:?}");
    assert_eq!(taken.auth_rejected, after.auth_rejected);
}

/// The REQUESTs of an authenticated image name the boot id that it was
/// established with, from the control endpoint too: the publisher answers them.
#[test]
fn an_authenticated_image_is_measured_from_its_control_endpoint() {
    let (mut rig, _b) = group_rig_of(Setup {
        multicast: true,
        solicit: true,
        ..Setup::default()
    });
    let slot = established(&mut rig);
    let role = &rig.agents.receiver.role;
    assert_ne!(role.receiver_of(slot).receiver_boot_id, role.boot_id());
    control_source::sampled(&mut rig, slot, 1);
    assert_eq!(rig.agents.sender.counters().rttm_unbound, 0);
}

/// The ANSWER of an authenticated publication whose image has lost its control
/// endpoint ends the request for it: no retry, and no other within the holdoff.
#[test]
fn an_authenticated_answer_for_a_lost_control_endpoint_ends_its_request() {
    use crate::agents::ControlNews;

    let solicited = Setup {
        multicast: true,
        solicit: true,
        ..Setup::default()
    };
    let (mut rig, b) = group_rig_of(solicited);
    let slot = established(&mut rig);
    let declared = Setup {
        reliable: true,
        identity: Some(identity_77(0)),
        declared: true,
        ..Setup::default()
    };
    // Of a stream nobody subscribed: only the endpoint and its subscription.
    let nothing = SetupAnnounce {
        alias: Alias {
            stream_id: 99,
            ..alias()
        },
        identity: identity(),
        term: term(65_536),
        lane_count: 2,
    };
    let control = rig.solicit.take();
    let second = rig.second_path(&declared, nothing, None);
    rig.solicit = control;
    rig.agents.receiver.role.authenticate_subscription(
        SubscriptionAuth::new(second, alias(), &group(21, 5), &pairwise(9, 5), 77).unwrap(),
    );
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    inject(
        &mut rig,
        second,
        source,
        &setup_sealed(&group(21, 5), &announce()),
    );
    let challenge = last_challenge(&rig).unwrap();
    let answer = setup_sealed(&group(21, 5), &auth_mc_answer(challenge, 0));
    inject(&mut rig, second, source, &answer);
    rig.until(true, |rig| rig.agents.receiver.role.live_paths(slot) == 2);

    let _ = control_source::fail_control(&mut rig);
    let failed = rig.solicit.unwrap();
    control_source::tell(&mut rig, failed, ControlNews::Lost);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let new = control_source::replace_control(&mut rig, any);
    assert_eq!(rig.agents.receiver.role.live_paths(slot), 1);
    rig.sender_stopped = true;
    let data = data_of(&group(21, 5), identity());
    inject(&mut rig, b, source, &data);
    let asked = solicits(&rig, new);
    let asked = *asked.last().unwrap();
    assert_ne!(asked.receiver_boot_id, rig.agents.receiver.role.boot_id());
    let seen = |rig: &Rig| {
        let role = &rig.agents.receiver.role;
        let lost = rig.agents.receiver.counters().setups_control_lost;
        (
            lost,
            solicits(rig, new).len(),
            role.session_counters().solicit_retries,
        )
    };
    let before = seen(&rig);
    let answer = setup_sealed(&group(21, 5), &auth_mc_answer(asked, 0));
    inject(&mut rig, b, source, &answer);
    inject(&mut rig, b, source, &data);
    for _ in 0..100 {
        rig.now += MS;
        rig.round(true);
    }
    assert_eq!(seen(&rig), (before.0 + 1, before.1, before.2));
    assert!(rig.agents.receiver.role.has_image(slot));
}

/// DATA that is not verified asks for a setup within bounds, however much
/// of it comes: one SOLICIT for a channel, and as many open ones for a
/// source and for the driver as the configuration allows. None goes out
/// unsealed, nothing is delivered, no image is made and no state is kept.
#[test]
fn unverified_data_asks_for_a_setup_within_bounds() {
    use crate::agents::control::ControlItem;

    let (mut rig, b) = group_rig();
    rig.sender_stopped = true;
    for _ in 0..20 {
        rig.round(true);
    }
    let limits = SessionConfig::default();
    let mut forged = Sealer::new(
        &group(21, 5),
        Party::GroupSender {
            identity: identity(),
            lane_count: 2,
        },
        alias(),
    )
    .unwrap();
    let data = sealed(&mut forged, &stale_frame(9, 0, 32));
    let on_session = |session: i32| {
        let mut bytes = data.clone();
        bytes[12..16].copy_from_slice(&session.to_le_bytes());
        assert_eq!(
            crate::agents::roles::receive_auth::envelope_alias(&bytes),
            Some(Alias {
                session_id: session,
                ..alias()
            })
        );
        bytes
    };
    let asked = |rig: &Rig| rig.agents.receiver.role.pairs_sent().len();
    let from = |host: u8, port: u16| SocketAddr::from(([127, 0, 1, host], port));
    for _ in 0..100 {
        inject(&mut rig, b, from(1, 4_000), &on_session(1));
    }
    assert_eq!(asked(&rig), 1, "one for a channel");
    for session in 2..100 {
        inject(&mut rig, b, from(1, 4_000), &on_session(session));
    }
    let one = asked(&rig);
    assert!(one <= limits.max_pending_per_source, "{one}");
    for host in 2..100 {
        inject(&mut rig, b, from(host, 4_000), &on_session(1));
    }
    let all = asked(&rig);
    assert!(all > one, "another source may ask");
    assert!(all <= limits.max_pending_challenges, "{all}");
    let counters = rig.agents.receiver.counters();
    assert_eq!(counters.data_committed, 0);
    assert_eq!(counters.create_image, 0);
    assert!(rig.agents.receiver.role.groups_kept().is_empty());
    // The retries go to sources whose key may be forgotten by now.
    for _ in 0..200 {
        rig.now += 10_000_000;
        let receiver = &mut rig.agents.receiver;
        receiver.role.retry_solicits(&receiver.sessions, rig.now);
    }
    while let Ok(Some(item)) = rig.agents.sender.role.from_receiver.try_take() {
        if let ControlItem::Outgoing { control, seal, .. } = item {
            assert!(seal.is_some(), "{control:?}");
        }
    }
}

/// [`group_rig`] with its publisher silent, and a second endpoint of the
/// process that follows both senders as receiver 78.
fn two_receiver_ids() -> (Rig, EndpointId, EndpointId) {
    let (mut rig, b) = group_rig();
    rig.sender_stopped = true;
    // Of a stream nobody subscribed: only the endpoint and its subscription.
    let nothing = SetupAnnounce {
        alias: Alias {
            stream_id: 99,
            ..alias()
        },
        identity: identity(),
        term: term(65_536),
        lane_count: 2,
    };
    let other = Setup {
        identity: Some(crate::membership::ReceiverIdentity {
            receiver_id: core::num::NonZeroU64::new(78).unwrap(),
            group_tag: 0,
        }),
        reliable: true,
        ..Setup::default()
    };
    let second = rig.second_path(&other, nothing, None);
    for (sender, publisher_id, key_id) in [(21, 5, 12), (22, 6, 13)] {
        let auth = SubscriptionAuth::new(
            second,
            alias(),
            &group(sender, publisher_id),
            &pairwise_of(78, key_id, publisher_id),
            78,
        );
        let role = &mut rig.agents.receiver.role;
        role.authenticate_subscription(auth.unwrap());
    }
    (rig, b, second)
}

/// A DATA of `who` on the test alias, under the `group` key of `file`.
fn data_of(file: &KeyFile, who: Identity) -> Vec<u8> {
    let party = Party::GroupSender {
        identity: who,
        lane_count: 2,
    };
    let mut sealer = Sealer::new(file, party, alias()).unwrap();
    sealed(&mut sealer, &stale_frame(9, 0, 32))
}

/// The SOLICITs sent for `endpoint`.
fn solicits(rig: &Rig, endpoint: EndpointId) -> Vec<ChallengeBlock> {
    let posted = rig.agents.receiver.role.posted_challenges().iter();
    posted
        .filter_map(|(at, control)| match control {
            Control::Solicit(solicit) if *at == endpoint => Some(solicit.challenge),
            _ => None,
        })
        .collect()
}

/// The first receiver id has its image of the publication of key 21.
fn first_image(rig: &mut Rig, b: EndpointId, source: SocketAddr) {
    inject(rig, b, source, &setup_sealed(&group(21, 5), &announce()));
    let challenge = last_challenge(rig).unwrap();
    let answer = setup_sealed(&group(21, 5), &auth_mc_answer(challenge, 0));
    inject(rig, b, source, &answer);
    rig.until(true, |rig| {
        rig.agents.receiver.role.image_receiver_ids() == [77]
    });
}

/// A request that was open before another receiver id of the process had its
/// image of the publication ends with its answer (karyos#1776): the answer is
/// refused and binds nothing, the request is not sent again, and later data,
/// which is counted, asks for no other. An answer to another challenge ends
/// nothing.
#[test]
fn an_open_request_ends_with_its_answer_once_another_receiver_id_has_the_image() {
    let (mut rig, b, second) = two_receiver_ids();
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    let data = data_of(&group(21, 5), identity());
    inject(&mut rig, second, source, &data);
    let asked = solicits(&rig, second);
    assert_eq!(asked.len(), 1);

    first_image(&mut rig, b, source);
    let withdrawn = |rig: &Rig| {
        let sessions = rig.agents.receiver.role.session_counters();
        sessions.solicits_withdrawn
    };
    let refused = |rig: &Rig| rig.agents.receiver.counters().setup_other_receiver;
    assert_eq!((refused(&rig), withdrawn(&rig)), (0, 0), "it goes on");
    let answer = |challenge| setup_sealed(&group(21, 5), &auth_mc_answer(challenge, 0));
    let other = ChallengeBlock {
        nonce: [3, 4],
        ..asked[0]
    };
    inject(&mut rig, second, source, &answer(other));
    assert_eq!((refused(&rig), withdrawn(&rig)), (1, 0), "not its answer");
    inject(&mut rig, second, source, &answer(asked[0]));
    assert_eq!((refused(&rig), withdrawn(&rig)), (2, 1));
    let sent = solicits(&rig, second);
    for _ in 0..3_000 {
        rig.round(true);
    }
    inject(&mut rig, second, source, &data);
    assert_eq!(refused(&rig), 3);
    assert_eq!(solicits(&rig, second), sent);
    assert_eq!(rig.agents.receiver.role.image_receiver_ids(), [77]);
}

/// The image of an authenticated unicast channel has one path, whatever is
/// subscribed at another endpoint (karyos#1776): at one of a multicast group,
/// of the same receiver id, the publication's announcement and its answer to
/// an open request are refused and counted.
#[test]
fn a_unicast_image_has_no_path_at_an_endpoint_of_a_group() {
    let (mut rig, _b, _channel) = authenticated_rig();
    rig.agents.receiver.role.hold_setup(true);
    let nothing = SetupAnnounce {
        alias: Alias {
            stream_id: 99,
            ..alias()
        },
        identity: identity(),
        term: term(65_536),
        lane_count: 2,
    };
    let setup = Setup {
        identity: Some(identity_77(0)),
        reliable: true,
        ..Setup::default()
    };
    let second = rig.second_path(&setup, nothing, None);
    let sender = group(22, 6);
    let auth = SubscriptionAuth::new(second, alias(), &sender, &pairwise(10, 6), 77);
    let role = &mut rig.agents.receiver.role;
    role.authenticate_subscription(auth.unwrap());
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    inject(&mut rig, second, source, &data_of(&sender, identity()));
    let asked = solicits(&rig, second);
    assert_eq!(asked.len(), 1);

    rig.agents.receiver.role.hold_setup(false);
    let slot = established(&mut rig);
    let refused = |rig: &Rig| rig.agents.receiver.counters().setup_second_path;
    let posted = |rig: &Rig| rig.agents.receiver.role.posted_challenges().len();
    let before = posted(&rig);
    inject(
        &mut rig,
        second,
        source,
        &setup_sealed(&sender, &announce()),
    );
    assert_eq!((refused(&rig), posted(&rig)), (1, before));
    let answer = setup_sealed(&sender, &auth_mc_answer(asked[0], 0));
    inject(&mut rig, second, source, &answer);
    assert_eq!((refused(&rig), posted(&rig)), (2, before));
    assert_eq!(rig.agents.receiver.role.live_paths(slot), 1);
    assert_eq!(rig.agents.receiver.counters().paths_bound, 0);
}

/// An authenticated unicast channel, and an endpoint of a group with the same
/// pairwise key or with another one. Nothing is being set up yet, and the
/// publisher is silent.
fn beside_a_group(same: bool) -> (Rig, EndpointId, Vec<u8>) {
    let (mut rig, _b, _channel) = authenticated_rig();
    rig.agents.receiver.role.hold_setup(true);
    rig.sender_stopped = true;
    let nothing = SetupAnnounce {
        alias: Alias {
            stream_id: 99,
            ..alias()
        },
        identity: identity(),
        term: term(65_536),
        lane_count: 2,
    };
    let setup = Setup {
        identity: Some(identity_77(0)),
        reliable: true,
        ..Setup::default()
    };
    let second = rig.second_path(&setup, nothing, None);
    // A challenge from before is over.
    for _ in 0..1_500 {
        rig.round(true);
    }
    let (sender, pairwise) = if same {
        (group(21, 5), auth_keys(77).1)
    } else {
        (group(22, 6), pairwise(10, 6))
    };
    let auth = SubscriptionAuth::new(second, alias(), &sender, &pairwise, 77);
    let role = &mut rig.agents.receiver.role;
    role.authenticate_subscription(auth.unwrap());
    (rig, second, data_of(&sender, identity()))
}

/// The SOLICITs counted as held back or refused beside an image with one
/// path.
fn held_back(rig: &Rig) -> u64 {
    rig.agents.receiver.counters().setup_second_path
}

const ELSEWHERE: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 9, 9)),
    40_001,
);

/// While a unicast image lives, an endpoint of a group with the same pairwise
/// key asks for no setup on that alias (karyos#1776): neither for data that
/// comes, counted once in a holdoff, nor again for a request that was open
/// before. Once the image has ended it asks. With another pairwise key it
/// asks as before.
#[test]
fn an_endpoint_of_a_group_asks_for_no_setup_beside_a_unicast_image() {
    for same in [true, false] {
        let (mut rig, second, data) = beside_a_group(same);
        inject(&mut rig, second, ELSEWHERE, &data);
        assert_eq!(solicits(&rig, second).len(), 1, "no image yet");

        rig.agents.receiver.role.hold_setup(false);
        rig.sender_stopped = false;
        let slot = established(&mut rig);
        let open = solicits(&rig, second).len();
        for _ in 0..3_000 {
            rig.round(true);
        }
        let retried = solicits(&rig, second).len();
        assert_eq!(retried > open, !same, "{open} and {retried}");
        let before = held_back(&rig);
        for _ in 0..100 {
            inject(&mut rig, second, ELSEWHERE, &data);
        }
        assert_eq!(solicits(&rig, second).len() > retried, !same);
        assert_eq!(held_back(&rig) - before, u64::from(same));
        assert!(rig.agents.receiver.role.has_image(slot));

        rig.sender_stopped = true;
        let mut rounds = 0;
        while rig.agents.receiver.role.has_image(slot) {
            rig.round(true);
            rounds += 1;
            assert!(rounds < 20_000, "the image never ended");
        }
        let ended = solicits(&rig, second).len();
        for _ in 0..30 {
            if solicits(&rig, second).len() > ended {
                break;
            }
            for _ in 0..1_000 {
                rig.round(true);
            }
            inject(&mut rig, second, ELSEWHERE, &data);
        }
        assert!(solicits(&rig, second).len() > ended, "it asks again");
    }
}

/// Data that comes while a unicast image is being set up asks for no setup at
/// an endpoint of a group (karyos#1776), and the next that comes once that
/// setup is over does, however soon.
#[test]
fn an_endpoint_of_a_group_asks_as_soon_as_a_unicast_setup_is_over() {
    let (mut rig, second, data) = beside_a_group(true);
    let posted = rig.agents.receiver.role.posted_challenges().len();
    rig.sender_stopped = false;
    rig.until(true, |rig| {
        rig.agents.receiver.role.posted_challenges().len() > posted
    });
    rig.sender_stopped = true;
    for _ in 0..800 {
        rig.round(true);
    }
    let before = held_back(&rig);
    for _ in 0..10 {
        inject(&mut rig, second, ELSEWHERE, &data);
    }
    assert_eq!(solicits(&rig, second).len(), 0, "it is held back");
    assert_eq!(held_back(&rig) - before, 1);
    for _ in 0..300 {
        rig.round(true);
    }
    inject(&mut rig, second, ELSEWHERE, &data);
    assert_eq!(solicits(&rig, second).len(), 1, "the setup is over");
}

/// While a unicast image is only being set up, a request that was open before
/// waits (karyos#1776), and is sent again once that setup is over without an
/// image.
#[test]
fn a_request_of_a_group_waits_for_a_unicast_setup() {
    let (mut rig, second, data) = beside_a_group(true);
    inject(&mut rig, second, ELSEWHERE, &data);
    assert_eq!(solicits(&rig, second).len(), 1);
    // The unicast channel is challenged, and the answer never comes.
    let posted = rig.agents.receiver.role.posted_challenges().len();
    rig.sender_stopped = false;
    rig.until(true, |rig| {
        rig.agents.receiver.role.posted_challenges().len() > posted
    });
    rig.sender_stopped = true;
    for _ in 0..800 {
        rig.round(true);
    }
    assert_eq!(solicits(&rig, second).len(), 1, "it waits");
    assert!(held_back(&rig) > 0);
    for _ in 0..1_000 {
        rig.round(true);
    }
    assert!(solicits(&rig, second).len() > 1, "it goes on");
    let sessions = rig.agents.receiver.role.session_counters();
    assert_eq!(sessions.solicits_withdrawn, 0);
}

/// A request for a new incarnation of a publisher goes on while another
/// receiver id has its image of the old one, on the same alias and under the
/// same key (karyos#1776): the answer names the new one, and is accepted.
#[test]
fn an_open_request_goes_on_beside_an_image_of_the_old_incarnation() {
    let (mut rig, b, second) = two_receiver_ids();
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    let next = Identity {
        incarnation: identity().incarnation + 1,
        ..identity()
    };
    inject(&mut rig, second, source, &data_of(&group(21, 5), next));
    assert_eq!(solicits(&rig, second).len(), 1);
    first_image(&mut rig, b, source);
    // Longer than the wait of a retry.
    let sent = |rig: &Rig| {
        let sessions = rig.agents.receiver.role.session_counters();
        sessions.solicit_retries
    };
    rig.until(true, |rig| sent(rig) > 0);
    let asked = solicits(&rig, second);
    let answer = mc_answer_of(next, *asked.last().unwrap(), 0);
    let answer = setup_sealed(&group(21, 5), &answer);
    inject(&mut rig, second, source, &answer);
    rig.until(true, |rig| {
        rig.agents.receiver.role.image_receiver_ids() == [77, 78]
    });
    assert_eq!(rig.agents.receiver.counters().setup_other_receiver, 0);
}

/// Another publisher with the same stream and session id is another
/// publication (karyos#1776): its data asks for a setup while the first one's
/// image lives, and each receiver id has its own image.
#[test]
fn another_publisher_on_the_alias_is_asked_for_its_setup() {
    let (mut rig, b, second) = two_receiver_ids();
    let source = rig.endpoints.local_address(rig.publisher).unwrap();
    first_image(&mut rig, b, source);
    let who = Identity {
        driver_id: [0xB, 0xB],
        ..identity()
    };
    let elsewhere: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    inject(&mut rig, second, elsewhere, &data_of(&group(22, 6), who));
    assert_eq!(rig.agents.receiver.counters().setup_other_receiver, 0);
    let asked = solicits(&rig, second);
    assert_eq!(asked.len(), 1);
    let answer = mc_answer_of(who, asked[0], 0);
    let answer = setup_sealed(&group(22, 6), &answer);
    inject(&mut rig, second, elsewhere, &answer);
    rig.until(true, |rig| {
        rig.agents.receiver.role.image_receiver_ids() == [77, 78]
    });
}
