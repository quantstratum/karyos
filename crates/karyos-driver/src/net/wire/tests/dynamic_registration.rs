// SPDX-License-Identifier: Apache-2.0

//! Authenticated dynamic registration (ADR-0130; karyos#649): a dynamic
//! publication names a roster of pairwise keys, each registrant sends its
//! REGISTER sealed in domain 7 under its own key, and only a verified,
//! fresh REGISTER reaches the pending table. An unauthenticated or
//! unverifiable one occupies no entry and gets no reply (SPEC.md §13,
//! "Multi-destination isolation").

use super::*;

use std::net::UdpSocket;

use karyos_client::OfferOutcome;
use karyos_protocol::lanes::drr::Budget;
use karyos_protocol::network::{Alias, Control, Receiver, RspRegister};
use karyos_sys::log_buffer::Role;

use crate::sessions::register::{AddressRange, RegistrationAllowlist, RegistrationCounters};
use crate::wire_auth::{Proof, ProofKind};
use crate::wire_keys::{KeyFile, Scope, parse};

/// The second registrant of the roster.
const SECOND: u64 = 78;

/// A pairwise key file of `receiver_id` under `key_id`, its secret filled
/// with `fill`.
fn pairwise_key(key_id: u32, receiver_id: u64, fill: &str) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={}\nreceiver_id={receiver_id}\npublisher_id=5\n",
        fill.repeat(32)
    )
}

fn loopback() -> RegistrationAllowlist {
    let network = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0));
    RegistrationAllowlist::new(&[AddressRange::new(network, 8).unwrap()]).unwrap()
}

/// The dynamic publication of `STREAM` at `control`, its roster the
/// pairwise keys 9 (receiver 77) and 29 (receiver 78).
fn publication_uri(control: SocketAddr) -> String {
    format!(
        "karyos:udp?control={control}|control-mode=dynamic|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9;29|receiver-id={RECEIVER};{SECOND}"
    )
}

fn publisher_roster() -> Vec<(&'static str, String)> {
    vec![
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
        ("29-1.key", pairwise_key(29, SECOND, "55")),
    ]
}

fn sender(driver: &EmbeddedDriver) -> crate::agents::roles::SenderCounters {
    driver.net.as_ref().unwrap().sender_counters().unwrap()
}

fn registrations(driver: &EmbeddedDriver) -> RegistrationCounters {
    driver
        .net
        .as_ref()
        .unwrap()
        .registration_counters()
        .unwrap()
}

/// Two Karyos receivers register to an authenticated dynamic publication,
/// each under its own roster key in domain 7, establish, take a slot at
/// their first SM and receive every message in order, sealed toward each
/// under its own establishment; nothing is refused on the way.
#[test]
fn an_authenticated_dynamic_publication_registers_its_roster_and_serves_each_registrant() {
    const COUNT: u32 = 48;

    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let mut subscribers = Vec::new();
    for (key_id, receiver_id, name, file) in [
        (9, RECEIVER, "9-1.key", PAIRWISE.to_owned()),
        (29, SECOND, "29-1.key", pairwise_key(29, SECOND, "55")),
    ] {
        let files = [("3-1.key", channel_key(3, STREAM)), (name, file)];
        let (mut subscriber, keys) = keyed(&borrowed(&files));
        let channel = parsed(&format!(
            "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key={key_id}|receiver-id={receiver_id}"
        ));
        subscriber
            .add_dynamic_network_subscription(STREAM, &channel, identity(receiver_id))
            .unwrap();
        subscribers.push((subscriber, keys));
    }
    let [(first, _), (second, _)] = &mut subscribers[..] else {
        unreachable!()
    };
    let mut images = [None, None];
    assert!(
        pump(&mut [&mut publisher, first, second], |drivers| {
            images[0] = drivers[1].network_image(STREAM, 1);
            images[1] = drivers[2].network_image(STREAM, 1);
            images.iter().all(Option::is_some)
        }),
        "a registrant never established: {images:?}\nsender {:?}\nregistrations {:?}",
        sender(&publisher),
        registrations(&publisher)
    );
    let mut readers = [
        first
            .subscribe_aggregate(&images[0].unwrap(), Role::Required)
            .unwrap(),
        second
            .subscribe_aggregate(&images[1].unwrap(), Role::Required)
            .unwrap(),
    ];
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0_u32, [0_u32; 2]);
    let budget = Budget {
        work: 256,
        bytes: 1 << 22,
    };
    let delivered = pump(&mut [&mut publisher, first, second], |_| {
        while sent < COUNT {
            let mut payload = [0_u8; 160];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        for (reader, seen) in readers.iter_mut().zip(seen.iter_mut()) {
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *seen, "in order, exactly once");
                    *seen += 1;
                },
                budget,
            );
        }
        seen == [COUNT; 2]
    });
    let counters = sender(&publisher);
    assert!(
        delivered,
        "{seen:?} of {COUNT} delivered\nsender {counters:?}\nregistrations {:?}",
        registrations(&publisher)
    );
    assert_eq!(counters.registrants_joined, 2, "{counters:?}");
    assert!(counters.auth_sealers_installed >= 2, "{counters:?}");
    assert_eq!(
        (
            counters.reg_unauthenticated,
            counters.reg_off_roster,
            counters.reg_rejected,
            counters.reg_wrong_receiver,
            counters.reg_replay,
        ),
        (0, 0, 0, 0, 0),
        "{counters:?}"
    );
    assert!(registrations(&publisher).registered >= 2);
    // Only a registration adds a receiver (karyos#1752).
    let address = SocketAddr::new(LOOPBACK, 40_001);
    assert_eq!(
        publisher.add_network_destination(&handle, address),
        Err(DriverError::DestinationReceiverRequired)
    );
    assert_eq!(
        super::multi_destination::posted_addition(&mut publisher, &handle, address),
        crate::agents::data::DestinationChange::ReceiverRequired
    );
}

/// A `profile_id=16` channel key file of `stream_id` under `key_id`.
fn enc_channel_key(key_id: u32, stream_id: i32) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=channel\nprofile_id=16\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={}\nchannel_id=7\nstream_id={stream_id}\n",
        "33".repeat(32)
    )
}

/// A `profile_id=16` pairwise key file of `receiver_id` under `key_id`.
fn enc_pairwise(key_id: u32, receiver_id: u64, fill: &str) -> String {
    pairwise_key(key_id, receiver_id, fill).replace("profile_id=1\n", "profile_id=16\n")
}

/// The encrypted dynamic publication of `STREAM` at `control`, its roster
/// the pairwise keys 19 (receiver 77) and 39 (receiver 78).
fn enc_publication_uri(control: SocketAddr) -> String {
    format!(
        "karyos:udp?control={control}|control-mode=dynamic|security=encrypted|channel-key=13|channel-id=7|publisher-id=5|pairwise-key=19;39|receiver-id={RECEIVER};{SECOND}"
    )
}

fn enc_roster() -> Vec<(&'static str, String)> {
    vec![
        ("13-1.key", enc_channel_key(13, STREAM)),
        ("19-1.key", enc_pairwise(19, RECEIVER, "44")),
        ("39-1.key", enc_pairwise(39, SECOND, "66")),
    ]
}

/// The encrypted class (ADR-0130 decision 2): two Karyos receivers register
/// to an encrypted dynamic publication, each in domain 7 under its own
/// `preg` trailer, establish, take a slot at
/// their first SM and receive every message in order, sealed toward each
/// under its own establishment; nothing is refused on the way.
#[test]
fn an_encrypted_dynamic_publication_registers_its_roster_and_serves_each_registrant() {
    const COUNT: u32 = 48;

    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = enc_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&enc_publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let mut subscribers = Vec::new();
    for (key_id, receiver_id, name, file) in [
        (19, RECEIVER, "19-1.key", enc_pairwise(19, RECEIVER, "44")),
        (39, SECOND, "39-1.key", enc_pairwise(39, SECOND, "66")),
    ] {
        let files = [("13-1.key", enc_channel_key(13, STREAM)), (name, file)];
        let (mut subscriber, keys) = keyed(&borrowed(&files));
        let channel = parsed(&format!(
            "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=encrypted|channel-key=13|channel-id=7|publisher-id=5|pairwise-key={key_id}|receiver-id={receiver_id}"
        ));
        subscriber
            .add_dynamic_network_subscription(STREAM, &channel, identity(receiver_id))
            .unwrap();
        subscribers.push((subscriber, keys));
    }
    let [(first, _), (second, _)] = &mut subscribers[..] else {
        unreachable!()
    };
    let mut images = [None, None];
    assert!(
        pump(&mut [&mut publisher, first, second], |drivers| {
            images[0] = drivers[1].network_image(STREAM, 1);
            images[1] = drivers[2].network_image(STREAM, 1);
            images.iter().all(Option::is_some)
        }),
        "a registrant never established: {images:?}\nsender {:?}\nregistrations {:?}",
        sender(&publisher),
        registrations(&publisher)
    );
    let mut readers = [
        first
            .subscribe_aggregate(&images[0].unwrap(), Role::Required)
            .unwrap(),
        second
            .subscribe_aggregate(&images[1].unwrap(), Role::Required)
            .unwrap(),
    ];
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0_u32, [0_u32; 2]);
    let budget = Budget {
        work: 256,
        bytes: 1 << 22,
    };
    let delivered = pump(&mut [&mut publisher, first, second], |_| {
        while sent < COUNT {
            let mut payload = [0_u8; 160];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        for (reader, seen) in readers.iter_mut().zip(seen.iter_mut()) {
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *seen, "in order, exactly once");
                    *seen += 1;
                },
                budget,
            );
        }
        seen == [COUNT; 2]
    });
    let counters = sender(&publisher);
    assert!(
        delivered,
        "{seen:?} of {COUNT} delivered\nsender {counters:?}\nregistrations {:?}",
        registrations(&publisher)
    );
    assert_eq!(counters.registrants_joined, 2, "{counters:?}");
    assert!(counters.auth_sealers_installed >= 2, "{counters:?}");
    assert_eq!(
        (
            counters.reg_unauthenticated,
            counters.reg_off_roster,
            counters.reg_rejected,
            counters.reg_wrong_receiver,
            counters.reg_replay,
        ),
        (0, 0, 0, 0, 0),
        "{counters:?}"
    );
    assert!(registrations(&publisher).registered >= 2);
    // Only a registration adds a receiver (karyos#1752).
    let address = SocketAddr::new(LOOPBACK, 40_001);
    assert_eq!(
        publisher.add_network_destination(&handle, address),
        Err(DriverError::DestinationReceiverRequired)
    );
    assert_eq!(
        super::multi_destination::posted_addition(&mut publisher, &handle, address),
        crate::agents::data::DestinationChange::ReceiverRequired
    );
}

/// `file`'s REGISTER of `receiver` sealed in domain 7 with sequence `seq`,
/// as a registrant seals it.
fn sealed_register(file: &KeyFile, receiver: Receiver, seq: u64) -> Vec<u8> {
    let Scope::Pairwise { receiver_id, .. } = file.scope else {
        panic!("a pairwise file");
    };
    let proof = Proof::new(
        ProofKind::Register { receiver_id },
        Alias {
            session_id: 0,
            stream_id: STREAM,
        },
        Some(file),
        [file],
        file.file_epoch,
    )
    .unwrap();
    let mut out = [0_u8; 256];
    let frames = Control::Register(RspRegister {
        stream_id: STREAM,
        receiver,
    })
    .encode(&mut out)
    .unwrap();
    let length = proof.seal_at(&mut out, frames, seq).unwrap();
    out[..length].to_vec()
}

/// Every datagram `socket` holds now.
fn replies(socket: &UdpSocket) -> usize {
    let mut buf = [0_u8; 2048];
    let mut count = 0;
    while socket.recv_from(&mut buf).is_ok() {
        count += 1;
    }
    count
}

/// ADR-0130 decisions 2 to 4 at the publisher, from a raw socket: a bare
/// REGISTER, one under a key off the roster, one with a wrong tag and one
/// whose receiver block names another receiver than its key each occupy
/// no entry, get no reply and are counted under their reason. A fresh
/// verified REGISTER gets one SETUP ANNOUNCE; replayed, nothing. A
/// restart's REGISTER under a new boot id retires the old boot at once:
/// a REGISTER of the old boot is then a replay, and the new boot's
/// pending entry stays.
#[test]
fn only_a_verified_fresh_register_takes_an_entry_or_gets_a_reply() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let off = parse("99-1.key", pairwise_key(99, 79, "66").as_bytes()).unwrap();
    let boot = |word: u64| Receiver {
        receiver_boot_id: [word, word],
        receiver_id: RECEIVER,
    };
    // Sends `datagram` until `counted` reads it at the publisher.
    let send = |publisher: &mut EmbeddedDriver,
                datagram: &[u8],
                counted: &dyn Fn(&EmbeddedDriver) -> bool| {
        let mut polls = 0_u32;
        assert!(pump(&mut [publisher], |drivers| {
            if polls.is_multiple_of(2000) {
                socket.send_to(datagram, control).unwrap();
            }
            polls += 1;
            counted(drivers[0])
        }));
    };

    let mut bare = [0_u8; 256];
    let length = Control::Register(RspRegister {
        stream_id: STREAM,
        receiver: boot(1),
    })
    .encode(&mut bare)
    .unwrap();
    send(&mut publisher, &bare[..length], &|d| {
        sender(d).reg_unauthenticated >= 1
    });
    send(
        &mut publisher,
        &sealed_register(
            &off,
            Receiver {
                receiver_boot_id: [1, 1],
                receiver_id: 79,
            },
            0,
        ),
        &|d| sender(d).reg_off_roster >= 1,
    );
    let mut forged = sealed_register(&own, boot(1), 0);
    *forged.last_mut().unwrap() ^= 1;
    send(&mut publisher, &forged, &|d| sender(d).reg_rejected >= 1);
    send(
        &mut publisher,
        &sealed_register(
            &own,
            Receiver {
                receiver_boot_id: [1, 1],
                receiver_id: SECOND,
            },
            0,
        ),
        &|d| sender(d).reg_wrong_receiver >= 1,
    );
    // None of them took an entry or got a reply.
    assert_eq!(registrations(&publisher).registered, 0);
    assert_eq!(replies(&socket), 0);

    // Boot 1, verified and fresh: one ANNOUNCE.
    let first = sealed_register(&own, boot(1), 0);
    send(&mut publisher, &first, &|d| {
        registrations(d).registered >= 1
    });
    // Replayed: nothing more.
    send(&mut publisher, &first, &|d| sender(d).reg_replay >= 1);
    // A restart under boot 2: accepted, and boot 1 is retired at once.
    send(&mut publisher, &sealed_register(&own, boot(2), 0), &|d| {
        registrations(d).registered >= 2
    });
    // Boot 1 again, even under a fresh sequence: a replay.
    send(&mut publisher, &sealed_register(&own, boot(1), 7), &|d| {
        sender(d).reg_replay >= 2
    });
    let counters = sender(&publisher);
    assert_eq!(
        (
            counters.reg_unauthenticated,
            counters.reg_off_roster,
            counters.reg_rejected,
            counters.reg_wrong_receiver,
        ),
        (1, 1, 1, 1),
        "{counters:?}"
    );
    assert_eq!(registrations(&publisher).registered, 2);
    // Boot 2's pending entry stayed: its REGISTER retries its ANNOUNCE.
    let retried = registrations(&publisher).retried;
    send(&mut publisher, &sealed_register(&own, boot(2), 1), &|d| {
        registrations(d).retried > retried
    });
    // One ANNOUNCE per accepted REGISTER and per retry, nothing else.
    std::thread::sleep(Duration::from_millis(50));
    let _ = publisher.do_work().unwrap();
    assert_eq!(replies(&socket), 3);
}

/// #1335 review M1 for registrants (ADR-0130 decision 3): a registrant
/// takes a slot only at the endpoint its verified establishment was
/// answered at. A relay between a registrant and the publication copies
/// the registrant's first CHALLENGE and first SM, both verified under its
/// own key, from a second socket, ahead of the originals: the copies get
/// an answer at the second socket but take no slot there, and the
/// registrant still joins at its own endpoint and receives.
#[test]
fn a_registrants_status_from_another_endpoint_takes_no_slot() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    // The relay: the registrant talks to `front`; `back` carries its
    // traffic to the publication; `spoof` sends the copies.
    let bind = || {
        let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    };
    let (front, back, spoof) = (bind(), bind(), bind());
    let files = [
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
    ];
    let (mut registrant, _sub_keys) = keyed(&borrowed(&files));
    let channel = parsed(&format!(
        "karyos:udp?control={}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}",
        front.local_addr().unwrap()
    ));
    registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    let mut client = None;
    let mut copied = [false; 2];
    let mut buf = [0_u8; 4096];
    let mut relay = |copied: &mut [bool; 2], client: &mut Option<SocketAddr>| {
        while let Ok((length, from)) = front.recv_from(&mut buf) {
            *client = Some(from);
            let datagram = &buf[..length];
            let envelope = datagram.get(6..8) == Some(&[0x20, 0x00][..]);
            // Domain 6 (the CHALLENGE), then domain 4 (the first SM).
            for (slot, domain) in [(0, 6_u8), (1, 4_u8)] {
                if envelope && datagram.get(10) == Some(&domain) && !copied[slot] {
                    copied[slot] = true;
                    spoof.send_to(datagram, control).unwrap();
                }
            }
            back.send_to(datagram, control).unwrap();
        }
        while let Ok((length, _)) = back.recv_from(&mut buf) {
            if let Some(client) = *client {
                front.send_to(&buf[..length], client).unwrap();
            }
        }
        while spoof.recv_from(&mut buf).is_ok() {}
    };
    let mut image = None;
    assert!(
        pump(&mut [&mut publisher, &mut registrant], |drivers| {
            relay(&mut copied, &mut client);
            image = drivers[1].network_image(STREAM, 1);
            image.is_some() && sender(drivers[0]).registrants_joined >= 1
        }),
        "never joined\nsender {:?}",
        sender(&publisher)
    );
    let mut reader = registrant
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let budget = Budget {
        work: 256,
        bytes: 1 << 22,
    };
    let (mut sent, mut seen) = (0_u32, 0_u32);
    assert!(pump(&mut [&mut publisher, &mut registrant], |_| {
        relay(&mut copied, &mut client);
        while sent < 16 {
            match lane.offer(&sent.to_le_bytes()).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(|_, _, _| seen += 1, budget);
        seen == 16
    }));
    let counters = sender(&publisher);
    assert_eq!(copied, [true, true]);
    assert_eq!(counters.registrants_joined, 1, "{counters:?}");
    // The copied SM took no slot: refused at the second socket, as the
    // control of a receiver whose establishment was answered elsewhere,
    // dropped there unbound, or refused at its join.
    assert!(
        counters.auth_rejected + counters.sm_unbound + counters.registrants_refused >= 1,
        "{counters:?}"
    );
}

/// The endpoint check itself (ADR-0130 decision 3; #1335 review M1): a
/// verified registrant with a pending entry and an answered CHALLENGE at
/// two endpoints acts, and takes its slot, only at the one its
/// establishment was first answered at. A relay sends the registrant's
/// first REGISTER from `back` and its retry from `side`, holding the
/// ANNOUNCE back until both are pending; its CHALLENGE from `back` and
/// then from `side`, so both are answered; and its first SM from `side`
/// only. That SM verifies under the registrant's key at an endpoint with a
/// binding, and is refused there: no DATA ever goes to `side`, and every
/// message reaches the registrant through `back`.
#[test]
fn a_registrant_acts_only_at_its_first_answered_endpoint() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let bind = || {
        let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    };
    let (front, back, side) = (bind(), bind(), bind());
    let files = [
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
    ];
    let (mut registrant, _sub_keys) = keyed(&borrowed(&files));
    let channel = parsed(&format!(
        "karyos:udp?control={}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}",
        front.local_addr().unwrap()
    ));
    registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    // (client, REGISTERs seen, CHALLENGE copied, SM diverted, DATA at side)
    let mut state = (None::<SocketAddr>, 0_u32, false, false, 0_u32);
    let mut buf = [0_u8; 4096];
    let mut relay = |state: &mut (Option<SocketAddr>, u32, bool, bool, u32)| {
        let (client, registers, challenged, diverted, side_data) = state;
        while let Ok((length, from)) = front.recv_from(&mut buf) {
            *client = Some(from);
            let datagram = &buf[..length];
            let domain = (datagram.get(6..8) == Some(&[0x20, 0x00][..]))
                .then(|| datagram.get(10).copied())
                .flatten();
            match domain {
                Some(7) => {
                    *registers += 1;
                    let via = if *registers == 2 { &side } else { &back };
                    via.send_to(datagram, control).unwrap();
                }
                Some(6) if !*challenged && *registers >= 2 => {
                    *challenged = true;
                    back.send_to(datagram, control).unwrap();
                    side.send_to(datagram, control).unwrap();
                }
                Some(4) if !*diverted && *challenged => {
                    *diverted = true;
                    side.send_to(datagram, control).unwrap();
                }
                _ => {
                    back.send_to(datagram, control).unwrap();
                }
            }
        }
        while let Ok((length, _)) = back.recv_from(&mut buf) {
            // The ANNOUNCE waits until both REGISTERs are pending.
            if *registers >= 2
                && let Some(client) = *client
            {
                front.send_to(&buf[..length], client).unwrap();
            }
        }
        while let Ok((length, _)) = side.recv_from(&mut buf) {
            if buf[..length].get(10) == Some(&1) {
                *side_data += 1;
            }
        }
    };
    let mut image = None;
    assert!(
        pump(&mut [&mut publisher, &mut registrant], |drivers| {
            relay(&mut state);
            image = drivers[1].network_image(STREAM, 1);
            state.3 && image.is_some() && sender(drivers[0]).registrants_joined >= 1
        }),
        "{:?}\nsender {:?}\nregistrations {:?}",
        (state.1, state.2, state.3),
        sender(&publisher),
        registrations(&publisher)
    );
    let mut reader = registrant
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let budget = Budget {
        work: 256,
        bytes: 1 << 22,
    };
    let (mut sent, mut seen) = (0_u32, 0_u32);
    assert!(pump(&mut [&mut publisher, &mut registrant], |_| {
        relay(&mut state);
        while sent < 16 {
            match lane.offer(&sent.to_le_bytes()).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(|_, _, _| seen += 1, budget);
        seen == 16
    }));
    let counters = sender(&publisher);
    assert!(
        registrations(&publisher).registered >= 2,
        "{:?}",
        registrations(&publisher)
    );
    assert_eq!(counters.registrants_joined, 1, "{counters:?}");
    assert_eq!(
        state.4, 0,
        "DATA went to the diverted endpoint: {counters:?}"
    );
}

/// ADR-0130 decision 4, the file epoch overlap: a REGISTER that verifies
/// only under the previous file epoch's key creates no pending entry and
/// gets no reply (as ADR-0086 section 7 rules for RSP_SETUP), while one
/// under the current epoch registers.
#[test]
fn a_register_under_the_previous_file_epoch_creates_nothing() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let previous = PAIRWISE.to_owned();
    // Epoch 2 valid from a minute before the test clock: epoch 1 still
    // verifies, in its overlap (ADR-0086 section 7).
    let current = PAIRWISE
        .replace("file_epoch=1", "file_epoch=2")
        .replace(
            "not_before=2026-11-01T00:00:00Z",
            "not_before=2026-11-18T11:05:40Z",
        )
        .replace(&"22".repeat(32), &"23".repeat(32));
    let files = vec![
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", previous.clone()),
        ("9-2.key", current.clone()),
        ("29-1.key", pairwise_key(29, SECOND, "55")),
    ];
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let receiver = Receiver {
        receiver_boot_id: [5, 5],
        receiver_id: RECEIVER,
    };
    let old = parse("9-1.key", previous.as_bytes()).unwrap();
    let new = parse("9-2.key", current.as_bytes()).unwrap();
    let send = |publisher: &mut EmbeddedDriver,
                datagram: &[u8],
                counted: &dyn Fn(&EmbeddedDriver) -> bool| {
        let mut polls = 0_u32;
        let done = pump(&mut [&mut *publisher], |drivers| {
            if polls.is_multiple_of(2000) {
                socket.send_to(datagram, control).unwrap();
            }
            polls += 1;
            counted(drivers[0])
        });
        assert!(
            done,
            "sender {:?}\nregistrations {:?}",
            sender(publisher),
            registrations(publisher)
        );
    };
    send(&mut publisher, &sealed_register(&old, receiver, 0), &|d| {
        sender(d).reg_previous_epoch >= 1
    });
    assert_eq!(registrations(&publisher).registered, 0);
    assert_eq!(replies(&socket), 0);
    send(&mut publisher, &sealed_register(&new, receiver, 1), &|d| {
        registrations(d).registered >= 1
    });
}

/// ADR-0130 decision 6 with ADR-0082 decision 2: a required receiver id
/// registers into its reserved slot, and an optional one into the optional
/// quota; once the required one has joined, a verified REGISTER of its id
/// under a new boot id (a restart) is refused, never moved or readmitted in
/// place.
#[test]
fn a_required_registrant_takes_its_reserved_slot_and_is_never_restarted() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let roles = crate::membership::PublicationRoles {
        strategy: karyos_protocol::roles::Strategy::Min,
        required: vec![RECEIVER],
        tags: Vec::new(),
    };
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            Some(roles),
        )
        .unwrap();
    let mut subscribers = Vec::new();
    for (key_id, receiver_id, name, file) in [
        (9, RECEIVER, "9-1.key", PAIRWISE.to_owned()),
        (29, SECOND, "29-1.key", pairwise_key(29, SECOND, "55")),
    ] {
        let files = [("3-1.key", channel_key(3, STREAM)), (name, file)];
        let (mut subscriber, keys) = keyed(&borrowed(&files));
        let channel = parsed(&format!(
            "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key={key_id}|receiver-id={receiver_id}"
        ));
        subscriber
            .add_dynamic_network_subscription(STREAM, &channel, identity(receiver_id))
            .unwrap();
        subscribers.push((subscriber, keys));
    }
    let [(first, _), (second, _)] = &mut subscribers[..] else {
        unreachable!()
    };
    assert!(
        pump(&mut [&mut publisher, first, second], |drivers| {
            sender(drivers[0]).registrants_joined >= 2
        }),
        "sender {:?}\nregistrations {:?}",
        sender(&publisher),
        registrations(&publisher)
    );
    // The required id restarts: its REGISTER verifies and is refused.
    let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let restart = sealed_register(
        &own,
        Receiver {
            receiver_boot_id: [0x77, 0x77],
            receiver_id: RECEIVER,
        },
        0,
    );
    let mut polls = 0_u32;
    assert!(
        pump(&mut [&mut publisher, first, second], |drivers| {
            if polls.is_multiple_of(2000) {
                socket.send_to(&restart, control).unwrap();
            }
            polls += 1;
            let counters = registrations(drivers[0]);
            counters.dropped_boot_changed + counters.duplicate_receiver >= 1
        }),
        "{:?}",
        registrations(&publisher)
    );
    assert_eq!(sender(&publisher).registrants_joined, 2);
}

/// ADR-0130 threat model, the off-path attacker inside the allowlist: a
/// stream of forged REGISTERs from the registrant's own address, inside
/// that address's rate (20 a second, design 3.2 step 3) so the bucket
/// they share is never empty, is charged, verified and refused, and takes
/// nothing; a legitimate registrant still registers, establishes and
/// receives. (A flood above the address's rate empties its bucket for the
/// registrant too: the rates bound it, as ADR-0056 requires.) Loopback
/// only: portable to hosts with no other loopback address.
#[test]
fn a_forged_register_flood_does_not_keep_a_registrant_out() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let flood = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    flood.set_nonblocking(true).unwrap();
    // The first forged REGISTER goes at once, the next ones paced.
    let mut last: Option<std::time::Instant> = None;
    // Under the registrant's own key id, its tag forged.
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let mut forged = sealed_register(
        &own,
        Receiver {
            receiver_boot_id: [9, 9],
            receiver_id: RECEIVER,
        },
        0,
    );
    *forged.last_mut().unwrap() ^= 1;
    let files = [
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
    ];
    let (mut registrant, _sub_keys) = keyed(&borrowed(&files));
    let channel = parsed(&format!(
        "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}"
    ));
    registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    let mut image = None;
    assert!(
        pump(&mut [&mut publisher, &mut registrant], |drivers| {
            // Ten a second: half the address's rate.
            if last.is_none_or(|at| at.elapsed() >= Duration::from_millis(100)) {
                let _ = flood.send_to(&forged, control);
                last = Some(std::time::Instant::now());
            }
            image = drivers[1].network_image(STREAM, 1);
            // Until the registrant joined and a forged REGISTER was refused.
            image.is_some()
                && sender(drivers[0]).registrants_joined >= 1
                && sender(drivers[0]).reg_rejected >= 1
        }),
        "sender {:?}\nregistrations {:?}",
        sender(&publisher),
        registrations(&publisher)
    );
    let counters = sender(&publisher);
    let registrations = registrations(&publisher);
    // The forged REGISTERs were charged, verified and refused; none took
    // an entry.
    assert!(counters.reg_rejected >= 1, "{counters:?} {registrations:?}");
    assert_eq!(counters.registrants_joined, 1);
}

/// ADR-0130 threat model, the off-path attacker inside the allowlist,
/// flooding from another address: forged REGISTERs from 127.0.0.2 as fast
/// as the pump goes are charged to that address's rate and the driver's,
/// refused or rate limited, and take nothing; a legitimate registrant on
/// 127.0.0.1 still registers, establishes and receives. Linux only: other
/// hosts route no second loopback address; the variant above runs on all.
#[cfg(target_os = "linux")]
#[test]
fn a_forged_register_flood_from_another_address_does_not_keep_a_registrant_out() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, _keys) = keyed(&borrowed(&files));
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let flood = UdpSocket::bind(SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
        0,
    ))
    .unwrap();
    flood.set_nonblocking(true).unwrap();
    // Under the registrant's own key id, its tag forged.
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let mut forged = sealed_register(
        &own,
        Receiver {
            receiver_boot_id: [9, 9],
            receiver_id: RECEIVER,
        },
        0,
    );
    *forged.last_mut().unwrap() ^= 1;
    let files = [
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
    ];
    let (mut registrant, _sub_keys) = keyed(&borrowed(&files));
    let channel = parsed(&format!(
        "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}"
    ));
    registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    let mut image = None;
    assert!(
        pump(&mut [&mut publisher, &mut registrant], |drivers| {
            for _ in 0..64 {
                let _ = flood.send_to(&forged, control);
            }
            image = drivers[1].network_image(STREAM, 1);
            image.is_some() && sender(drivers[0]).registrants_joined >= 1
        }),
        "sender {:?}\nregistrations {:?}",
        sender(&publisher),
        registrations(&publisher)
    );
    let counters = sender(&publisher);
    let registrations = registrations(&publisher);
    // The flood was charged, then refused or rate limited; none of it
    // took an entry.
    assert!(
        counters.reg_rejected + registrations.dropped_source_rate + registrations.dropped_rate >= 1,
        "{counters:?} {registrations:?}"
    );
    assert_eq!(counters.registrants_joined, 1);
}

/// #1338 review M2 (ADR-0130 decisions 2 and 4; ADR-0114 section 4): a
/// registrant's domain 7 sequence, and on `encrypted` its sealer, belong
/// to its boot, not to its subscription. A receiver registering to a
/// control endpoint that never answers drops its subscription and
/// subscribes again in the same boot: its REGISTERs, under the one key of
/// its boot, stream and receiver, never repeat a sequence, so the
/// publisher never sees its own replays and, encrypted, no key and nonce
/// pair repeats.
fn a_resubscribe_in_the_same_boot_never_repeats_a_sequence(class: &str) {
    let silent = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    silent.set_nonblocking(true).unwrap();
    let control = silent.local_addr().unwrap();
    let (key_id, name, file, channel_file, channel_key_id) = if class == "encrypted" {
        (
            19,
            "19-1.key",
            enc_pairwise(19, RECEIVER, "44"),
            ("13-1.key", enc_channel_key(13, STREAM)),
            13,
        )
    } else {
        (
            9,
            "9-1.key",
            PAIRWISE.to_owned(),
            ("3-1.key", channel_key(3, STREAM)),
            3,
        )
    };
    let files = [channel_file, (name, file)];
    let (mut registrant, _sub_keys) = keyed(&borrowed(&files));
    let channel = parsed(&format!(
        "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security={class}|channel-key={channel_key_id}|channel-id=7|publisher-id=5|pairwise-key={key_id}|receiver-id={RECEIVER}"
    ));
    // The envelope sequence of each REGISTER the silent endpoint takes.
    let offset = if class == "encrypted" { 28 } else { 24 };
    let mut seqs: Vec<u64> = Vec::new();
    let mut buf = [0_u8; 2048];
    let mut take = |seqs: &mut Vec<u64>| {
        while let Ok((length, _)) = silent.recv_from(&mut buf) {
            assert_eq!(buf.get(10), Some(&7), "{class}: a REGISTER in domain 7");
            seqs.push(u64::from_le_bytes(
                buf[offset..offset + 8].try_into().unwrap(),
            ));
            assert!(length > offset + 8);
        }
    };
    let subscription = registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    assert!(pump(&mut [&mut registrant], |_| {
        take(&mut seqs);
        seqs.len() >= 2
    }));
    let first = seqs.len();
    assert!(
        registrant
            .remove_network_subscription(subscription)
            .unwrap()
    );
    let _again = registrant
        .add_dynamic_network_subscription(STREAM, &channel, identity(RECEIVER))
        .unwrap();
    assert!(pump(&mut [&mut registrant], |_| {
        take(&mut seqs);
        seqs.len() >= first + 2
    }));
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        seqs.len(),
        "{class}: a sequence repeated: {seqs:?}"
    );
    assert!(
        seqs.windows(2).all(|pair| pair[0] < pair[1]),
        "{class}: the sequence went back: {seqs:?}"
    );
}

#[test]
fn an_authenticated_resubscribe_in_the_same_boot_never_repeats_a_sequence() {
    a_resubscribe_in_the_same_boot_never_repeats_a_sequence("authenticated");
}

#[test]
fn an_encrypted_resubscribe_in_the_same_boot_never_repeats_a_sequence() {
    a_resubscribe_in_the_same_boot_never_repeats_a_sequence("encrypted");
}

/// #1338 review Low (ADR-0130 decision 3): a verified REGISTER whose old
/// boot cannot be retired (the receiver's retired table full for this file
/// epoch) is refused before it takes a pending entry, never after. A
/// receiver restarting through ten boots in one file epoch: each new boot
/// is accepted and retires the one before until eight are retired; the
/// next is refused as `reg_full` and registers nothing, until its key has
/// the next file epoch.
#[test]
fn a_register_that_cannot_retire_its_old_boot_takes_no_entry() {
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let files = publisher_roster();
    let (mut publisher, keys) = keyed(&borrowed(&files));
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            loopback(),
            None,
        )
        .unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let retired = crate::wire_auth::MAX_RETIRED_BOOTS as u64;
    for boot in 1..=retired + 2 {
        let datagram = sealed_register(
            &own,
            Receiver {
                receiver_boot_id: [boot, boot],
                receiver_id: RECEIVER,
            },
            0,
        );
        let (registered, full) = (
            registrations(&publisher).registered,
            sender(&publisher).reg_full,
        );
        let mut polls = 0_u32;
        assert!(pump(&mut [&mut publisher], |drivers| {
            if polls.is_multiple_of(2000) {
                socket.send_to(&datagram, control).unwrap();
            }
            polls += 1;
            registrations(drivers[0]).registered > registered || sender(drivers[0]).reg_full > full
        }));
    }
    // Boots 1 to 9 registered, retiring 1 to 8; boot 10 could not retire
    // boot 9 and took nothing.
    assert_eq!(registrations(&publisher).registered, retired + 1);
    assert_eq!(sender(&publisher).reg_full, 1);

    // Under the next file epoch of its key it registers.
    let next = PAIRWISE
        .replace("file_epoch=1", "file_epoch=2")
        .replace(&"22".repeat(32), &"66".repeat(32));
    keys.put("9-2.key", &next);
    let applied = |driver: &EmbeddedDriver| driver.wire_key_counters().unwrap().applied;
    let before = applied(&publisher);
    advance(RELOAD_INTERVAL_S);
    assert!(pump(&mut [&mut publisher], |drivers| {
        applied(drivers[0]) > before
    }));
    let datagram = sealed_register(
        &parse("9-2.key", next.as_bytes()).unwrap(),
        Receiver {
            receiver_boot_id: [retired + 2; 2],
            receiver_id: RECEIVER,
        },
        0,
    );
    socket.send_to(&datagram, control).unwrap();
    let registered = pump(&mut [&mut publisher], |drivers| {
        registrations(drivers[0]).registered == retired + 2
    });
    assert!(registered, "{:?}", sender(&publisher));
    assert_eq!(sender(&publisher).reg_full, 1);
}

/// A dynamic publisher whose driver's registration rate is `rate` a second.
fn rated_publisher(
    control: SocketAddr,
    rate: u64,
    allowlist: RegistrationAllowlist,
) -> EmbeddedDriver {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.subscriptions = 64;
    network.agents.registration.rate = rate;
    // The sizing rule: `pending` at most `rate * join_timeout` (5 s).
    network.agents.registration.pending = network
        .agents
        .registration
        .pending
        .min(usize::try_from(rate * 5).unwrap());
    let mut publisher = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let files = publisher_roster();
    let (keys, state) = dirs(&borrowed(&files));
    let report = publisher
        .start_wire_keys_at(Box::new(keys) as Dir, Box::new(state) as Dir, wall)
        .unwrap();
    assert!(!report.alarm(), "{report:?}");
    let _handle = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&publication_uri(control)),
            allowlist,
            None,
        )
        .unwrap();
    publisher
}

/// A REGISTER of receiver 77 under its own key with its tag forged.
fn forged() -> Vec<u8> {
    let own = parse("9-1.key", PAIRWISE.as_bytes()).unwrap();
    let mut datagram = sealed_register(
        &own,
        Receiver {
            receiver_boot_id: [3, 3],
            receiver_id: RECEIVER,
        },
        0,
    );
    *datagram.last_mut().unwrap() ^= 1;
    datagram
}

/// Sends `count` copies of `datagram` to `control` at once, then pumps
/// `publisher` until `settled` reads all of them.
fn burst(
    publisher: &mut EmbeddedDriver,
    control: SocketAddr,
    datagram: &[u8],
    count: u64,
    settled: impl Fn(&EmbeddedDriver) -> u64,
) {
    let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    for _ in 0..count {
        socket.send_to(datagram, control).unwrap();
    }
    assert!(pump(&mut [publisher], |drivers| settled(drivers[0]) >= count));
}

/// #1338 review Low (ADR-0130 decision 3, steps 1 to 4 before step 6):
/// the allowlist, the per-source rate and the per-driver rate each refuse a
/// forged REGISTER before its MAC is computed. Outside the allowlist it is
/// `dropped_not_allowed`, never `reg_rejected`; a burst above the source's
/// rate (20) or the driver's (here 4) verifies only what the rate admitted.
#[test]
fn the_allowlist_and_both_rates_refuse_before_any_mac() {
    // Outside the allowlist: loopback is not 10/8.
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let elsewhere = RegistrationAllowlist::new(&[AddressRange::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)),
        8,
    )
    .unwrap()])
    .unwrap();
    let mut publisher = rated_publisher(control, 256, elsewhere);
    burst(&mut publisher, control, &forged(), 3, |d| {
        registrations(d).dropped_not_allowed
    });
    assert_eq!(sender(&publisher).reg_rejected, 0);

    // Above the source's rate: 40 at once from one address.
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let mut publisher = rated_publisher(control, 256, loopback());
    burst(&mut publisher, control, &forged(), 40, |d| {
        sender(d).reg_rejected
            + registrations(d).dropped_source_rate
            + registrations(d).dropped_rate
    });
    let (rejected, limited) = (
        sender(&publisher).reg_rejected,
        registrations(&publisher).dropped_source_rate,
    );
    assert!(
        rejected <= 20 && limited >= 20,
        "{rejected} verified, {limited} rate limited"
    );

    // Above the driver's rate: 4 a second, 10 at once.
    let control = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let mut publisher = rated_publisher(control, 4, loopback());
    burst(&mut publisher, control, &forged(), 10, |d| {
        sender(d).reg_rejected
            + registrations(d).dropped_source_rate
            + registrations(d).dropped_rate
    });
    let (rejected, limited) = (
        sender(&publisher).reg_rejected,
        registrations(&publisher).dropped_rate,
    );
    assert!(
        rejected <= 4 && limited >= 6,
        "{rejected} verified, {limited} rate limited"
    );
}
