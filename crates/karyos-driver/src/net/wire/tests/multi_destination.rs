// SPDX-License-Identifier: Apache-2.0

//! Protected multi-destination publications (karyos#649; SPEC.md section
//! 6, ADR-0114 section 5): a manual list whose destinations are each a
//! receiver with its own pairwise key, its own establishment and its own
//! domain 1 sealer, salted by its own challenge.

use super::*;

use karyos_client::OfferOutcome;
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::log_buffer::Role;

/// The second receiver of the list.
const SECOND: u64 = 78;

/// A pairwise key file of `receiver_id` under `key_id` and `profile_id`,
/// its secret filled with `fill`.
fn pairwise_key(key_id: u32, receiver_id: u64, profile_id: u8, fill: &str) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=pairwise\nprofile_id={profile_id}\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={}\nreceiver_id={receiver_id}\npublisher_id=5\n",
        fill.repeat(32)
    )
}

/// A `profile_id=16` channel key file of `stream_id` under `key_id`.
fn enc_channel_key(key_id: u32, stream_id: i32) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=channel\nprofile_id=16\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={}\nchannel_id=7\nstream_id={stream_id}\n",
        "33".repeat(32)
    )
}

/// One class's key layout: the channel key file, and each receiver's
/// pairwise key id and file.
struct Layout {
    class: &'static str,
    channel_key_id: u32,
    channel: String,
    receivers: [(u32, u64, &'static str, String); 2],
}

fn authenticated() -> Layout {
    Layout {
        class: "authenticated",
        channel_key_id: 3,
        channel: channel_key(3, STREAM),
        receivers: [
            (9, RECEIVER, "9-1.key", PAIRWISE.to_owned()),
            (29, SECOND, "29-1.key", pairwise_key(29, SECOND, 1, "55")),
        ],
    }
}

fn encrypted() -> Layout {
    Layout {
        class: "encrypted",
        channel_key_id: 13,
        channel: enc_channel_key(13, STREAM),
        receivers: [
            (
                19,
                RECEIVER,
                "19-1.key",
                pairwise_key(19, RECEIVER, 16, "44"),
            ),
            (39, SECOND, "39-1.key", pairwise_key(39, SECOND, 16, "66")),
        ],
    }
}

/// Two receivers, each subscribed on its own unicast channel with its own
/// pairwise key, and one publisher listing both, in that order, with each
/// destination's key: every message reaches both, in order, exactly once,
/// sealed toward each under its own establishment.
fn both_receivers_get_every_message(layout: &Layout) {
    const COUNT: u32 = 48;

    let mut subscribers = Vec::new();
    let mut addresses = Vec::new();
    for (key_id, receiver_id, name, file) in &layout.receivers {
        let files = [
            (
                if layout.class == "encrypted" {
                    "13-1.key"
                } else {
                    "3-1.key"
                },
                layout.channel.as_str(),
            ),
            (*name, file.as_str()),
        ];
        let (mut subscriber, keys) = keyed(&files);
        let channel = parsed(&format!(
            "karyos:udp?endpoint=127.0.0.1:0|interface=127.0.0.1|security={}|channel-key={}|channel-id=7|publisher-id=5|pairwise-key={key_id}|receiver-id={receiver_id}",
            layout.class, layout.channel_key_id
        ));
        subscriber
            .add_network_subscription_as(STREAM, &channel, identity(*receiver_id))
            .unwrap();
        addresses.push(subscriber.network_subscription_address(STREAM).unwrap());
        subscribers.push((subscriber, keys));
    }
    let [(first_key, ..), (second_key, ..)] = &layout.receivers;
    let channel = parsed(&format!(
        "karyos:udp?destinations={};{}|interface=127.0.0.1|security={}|channel-key={}|channel-id=7|publisher-id=5|pairwise-key={first_key};{second_key}|receiver-id={RECEIVER};{SECOND}",
        addresses[0], addresses[1], layout.class, layout.channel_key_id
    ));
    let mut publisher_files = vec![(
        if layout.class == "encrypted" {
            "13-1.key"
        } else {
            "3-1.key"
        },
        layout.channel.as_str(),
    )];
    for (_, _, name, file) in &layout.receivers {
        publisher_files.push((*name, file.as_str()));
    }
    let (mut publisher, _pub_keys) = keyed(&publisher_files);
    let handle = publisher
        .add_network_publication(aggregate(STREAM), &channel)
        .unwrap();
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
        "{}: a destination never established: {images:?}\nsender {:?}\nr1 {:?}\nr2 {:?}\nagents {}",
        layout.class,
        publisher.net.as_ref().unwrap().sender_counters(),
        first.net.as_ref().unwrap().receiver_counters(),
        second.net.as_ref().unwrap().receiver_counters(),
        publisher.net.as_ref().unwrap().agent_counters()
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
    assert!(
        delivered,
        "{}: {seen:?} of {COUNT} delivered\nsender {:?}\nr1 {:?}\nr2 {:?}\nagents {}",
        layout.class,
        publisher.net.as_ref().unwrap().sender_counters(),
        first.net.as_ref().unwrap().receiver_counters(),
        second.net.as_ref().unwrap().receiver_counters(),
        publisher.net.as_ref().unwrap().agent_counters()
    );
}

#[test]
fn an_authenticated_manual_list_seals_toward_each_destination_under_its_own_key() {
    both_receivers_get_every_message(&authenticated());
}

#[test]
fn an_encrypted_manual_list_seals_toward_each_destination_under_its_own_key() {
    both_receivers_get_every_message(&encrypted());
}

/// The forms still refused, typed, before anything exists: a dynamic
/// list under a guard authority (ADR-0130 serves one without), a manual list under
/// a guard authority (an abort names one bound receiver), and a
/// subscription naming a list.
#[test]
fn a_dynamic_or_guarded_list_and_a_subscription_to_a_list_are_refused() {
    let to = SocketAddr::new(LOOPBACK, 40_123);
    let other = SocketAddr::new(LOOPBACK, 40_124);
    let mut security = auth(Some(authority(control())));
    security.receivers = karyos_protocol::channel::ChannelReceivers::from_slice(&[
        karyos_protocol::channel::ChannelReceiver {
            pairwise_key_id: 9,
            receiver_id: RECEIVER,
        },
        karyos_protocol::channel::ChannelReceiver {
            pairwise_key_id: 29,
            receiver_id: SECOND,
        },
    ])
    .unwrap();
    let files = [
        ("3-1.key", channel_key(3, STREAM)),
        ("9-1.key", PAIRWISE.to_owned()),
        ("29-1.key", pairwise_key(29, SECOND, 1, "55")),
        ("10-1.key", SIGNING.to_owned()),
    ];
    let (mut publisher, _) = keyed(&borrowed(&files));
    let list = Destination::MultiDestination {
        destinations: vec![to, other],
        control: None,
        mode: karyos_protocol::channel::ControlMode::Manual,
    };
    let guarded = publisher.add_network_publication(
        aggregate(STREAM),
        &udp(list.clone(), Security::Authenticated(security)),
    );
    assert_eq!(
        guarded.err(),
        Some(refused(AuthRefusal::Unsupported {
            operation: AuthUnsupported::MultiDestination
        }))
    );
    let dynamic = Destination::MultiDestination {
        destinations: Vec::new(),
        control: Some(control()),
        mode: karyos_protocol::channel::ControlMode::Dynamic,
    };
    // Under a guard authority: an abort names one bound receiver.
    assert_eq!(
        publisher
            .add_network_publication(
                aggregate(STREAM),
                &udp(dynamic, Security::Authenticated(security))
            )
            .err(),
        Some(refused(AuthRefusal::Unsupported {
            operation: AuthUnsupported::Dynamic
        }))
    );
    let (mut subscriber, _) = keyed(&borrowed(&subscriber_files()));
    assert_eq!(
        subscriber
            .add_network_subscription_as(
                STREAM,
                &udp(list, Security::Authenticated(security)),
                identity(RECEIVER),
            )
            .err(),
        Some(refused(AuthRefusal::Unsupported {
            operation: AuthUnsupported::MultiDestination
        }))
    );
}
