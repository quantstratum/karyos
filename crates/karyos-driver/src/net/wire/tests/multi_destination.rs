// SPDX-License-Identifier: Apache-2.0

//! Protected multi-destination publications (karyos#649; SPEC.md section
//! 6, ADR-0114 section 5): a manual list whose destinations are each a
//! receiver with its own pairwise key, its own establishment and its own
//! domain 1 sealer, salted by its own challenge.

use super::*;

use karyos_client::OfferOutcome;
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::log_buffer::Role;

use crate::agents::data::DestinationChange;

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

/// The authenticated files, on a channel that does not name them.
fn trusted() -> Layout {
    Layout {
        class: "trusted",
        ..authenticated()
    }
}

impl Layout {
    /// The channel at `destinations` (its URI parameter), protected with the
    /// pairwise keys and receiver identities of `receivers`.
    fn channel(
        &self,
        destinations: &str,
        receivers: &[(u32, u64, &'static str, String)],
    ) -> UdpConfig {
        let base = format!("karyos:udp?{destinations}|interface=127.0.0.1");
        if self.class == "trusted" {
            return parsed(&base);
        }
        let joined = |values: Vec<String>| values.join(";");
        let keys = joined(receivers.iter().map(|(key, ..)| key.to_string()).collect());
        let ids = joined(receivers.iter().map(|(_, id, ..)| id.to_string()).collect());
        parsed(&format!(
            "{base}|security={}|channel-key={}|channel-id=7|publisher-id=5|pairwise-key={keys}|receiver-id={ids}",
            self.class, self.channel_key_id
        ))
    }

    /// The channel key file and those of `receivers`.
    fn files<'a>(
        &'a self,
        receivers: &'a [(u32, u64, &'static str, String)],
    ) -> Vec<(&'a str, &'a str)> {
        let channel = if self.class == "encrypted" {
            "13-1.key"
        } else {
            "3-1.key"
        };
        std::iter::once((channel, self.channel.as_str()))
            .chain(
                receivers
                    .iter()
                    .map(|(_, _, name, file)| (*name, file.as_str())),
            )
            .collect()
    }
}

/// How a publication names its receivers.
#[derive(Debug, Clone, Copy)]
enum Shape {
    /// One destination, not in a list.
    Unicast,
    /// A manual list of the first so many receivers.
    List(usize),
}

/// The receivers of `shape`, each subscribed on its own unicast channel with
/// its own pairwise key, and one publisher toward them, in that order, with
/// each destination's key: each of `count` messages reaches every one, in
/// order, exactly once, sealed toward each under its own establishment. At
/// most `ahead` messages are on their way at a time. Returns the publication's
/// `network frames sent` and `network bytes sent`.
fn every_receiver_gets_every_message(
    layout: &Layout,
    shape: Shape,
    count: u32,
    ahead: u32,
) -> [u64; 2] {
    let receivers = match shape {
        Shape::Unicast => &layout.receivers[..1],
        Shape::List(len) => &layout.receivers[..len],
    };
    let class = layout.class;
    let mut subscribers = Vec::new();
    let mut addresses = Vec::new();
    for receiver in receivers {
        let one = std::slice::from_ref(receiver);
        let (mut subscriber, _keys) = keyed(&layout.files(one));
        subscriber
            .add_network_subscription_as(
                STREAM,
                &layout.channel("endpoint=127.0.0.1:0", one),
                identity(receiver.1),
            )
            .unwrap();
        let address = subscriber.network_subscription_address(STREAM).unwrap();
        addresses.push(address.to_string());
        subscribers.push(subscriber);
    }
    let destinations = match shape {
        Shape::Unicast => format!("endpoint={}", addresses[0]),
        Shape::List(_) => format!("destinations={}", addresses.join(";")),
    };
    let (mut publisher, _keys) = keyed(&layout.files(receivers));
    let handle = publisher
        .add_network_publication(aggregate(STREAM), &layout.channel(&destinations, receivers))
        .unwrap();
    let state = |drivers: &[&mut EmbeddedDriver]| {
        let publisher = drivers[0].net.as_ref().unwrap();
        let receivers: Vec<_> = drivers[1..]
            .iter()
            .map(|driver| driver.net.as_ref().unwrap().receiver_counters())
            .collect();
        format!(
            "sender {:?}\nreceivers {receivers:?}\nagents {}",
            publisher.sender_counters(),
            publisher.agent_counters()
        )
    };
    let mut drivers: Vec<&mut EmbeddedDriver> = std::iter::once(&mut publisher)
        .chain(&mut subscribers)
        .collect();
    let mut images = Vec::new();
    assert!(
        pump(&mut drivers, |drivers| {
            images = drivers[1..]
                .iter()
                .filter_map(|driver| driver.network_image(STREAM, 1))
                .collect();
            images.len() == receivers.len()
        }),
        "{class}, {shape:?}: a destination never established: {images:?}\n{}",
        state(&drivers)
    );
    let mut readers: Vec<_> = drivers[1..]
        .iter_mut()
        .zip(&images)
        .map(|(driver, image)| driver.subscribe_aggregate(image, Role::Required).unwrap())
        .collect();
    let mut lane = drivers[0]
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0_u32, vec![0_u32; receivers.len()]);
    let budget = Budget {
        work: 256,
        bytes: 1 << 22,
    };
    let delivered = pump(&mut drivers, |_| {
        let slowest = seen.iter().copied().min().unwrap();
        while sent < count.min(slowest.saturating_add(ahead)) {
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
        seen.iter().all(|seen| *seen == count)
    });
    assert!(
        delivered,
        "{class}, {shape:?}: {seen:?} of {count} delivered\n{}",
        state(&drivers)
    );
    // The sender stores its cells at the end of its cycle.
    let _ = drivers[0].do_work().unwrap();
    ["network frames sent", "network bytes sent"].map(|label| {
        let cells = crate::net::e2e::cells(drivers[0], label);
        assert_eq!(cells.len(), 1, "{label}");
        cells[0].0
    })
}

#[test]
fn an_authenticated_manual_list_seals_toward_each_destination_under_its_own_key() {
    every_receiver_gets_every_message(&authenticated(), Shape::List(2), 48, 48);
}

#[test]
fn an_encrypted_manual_list_seals_toward_each_destination_under_its_own_key() {
    every_receiver_gets_every_message(&encrypted(), Shape::List(2), 48, 48);
}

/// The first receiver of a protected list goes, and its guard closes and opens
/// again: the second one keeps its own key, not that of the first place
/// (ADR-0151, 5.3). A new subscriber has it at the same address.
fn a_reopened_list_keeps_each_key(layout: &Layout) {
    use karyos_sys::guard::Closed;

    let class = layout.class;
    let subscribe = |receiver: &(u32, u64, &'static str, String), at: &str| {
        let one = std::slice::from_ref(receiver);
        let (mut subscriber, keys) = keyed(&layout.files(one));
        subscriber
            .add_network_subscription_as(
                STREAM,
                &layout.channel(&format!("endpoint={at}"), one),
                identity(receiver.1),
            )
            .unwrap();
        let address = subscriber.network_subscription_address(STREAM).unwrap();
        (subscriber, keys, address)
    };
    let [first, second] = &layout.receivers;
    let (mut one, _one_keys, gone) = subscribe(first, "127.0.0.1:0");
    let (mut two, two_keys, kept) = subscribe(second, "127.0.0.1:0");

    let (mut publisher, _keys) = keyed(&layout.files(&layout.receivers));
    publisher.guarded_destinations = true;
    publisher.net.as_mut().unwrap().alias_quarantine = 20_000_000;
    let guard = publisher.add_guard("protected").unwrap();
    assert_eq!(publisher.reopen_guard(guard, 1, 1), Ok(2));
    let mut config = aggregate(STREAM);
    config.stream.buffer.spare_slots = 4;
    let handle = publisher
        .add_guarded_network_publication(
            config,
            &layout.channel(&format!("destinations={gone};{kept}"), &layout.receivers),
            crate::net::NetworkGuard {
                guard,
                messages: 4,
                rate: None,
            },
        )
        .unwrap();
    let joined = pump(&mut [&mut publisher, &mut one, &mut two], |drivers| {
        drivers[1..]
            .iter()
            .all(|driver| driver.network_image(STREAM, 1).is_some())
    });
    assert!(joined, "{class}: both establish");
    publisher.remove_network_destination(&handle, gone).unwrap();
    assert!(pump(&mut [&mut publisher], |drivers| {
        !drivers[0].network_removed_destinations(&handle).is_empty()
    }));
    let lane = handle.lane(Lane::ZERO).unwrap();
    let Closed::Now { epoch } = publisher.close_guard(guard, 2).unwrap() else {
        panic!("not closed");
    };
    assert!(pump(&mut [&mut publisher], |drivers| {
        drivers[0].seal_reason(lane) == Ok(Some(karyos_sys::log_buffer::SealReason::GuardClosed))
    }));
    let _ = publisher.reopen_guard(guard, epoch, epoch).unwrap();
    let mut next = None;
    assert!(pump(&mut [&mut publisher], |drivers| {
        match drivers[0].publication(lane) {
            Err(DriverError::GuardSealed { .. } | DriverError::QuarantinedAlias { .. }) => false,
            other => {
                next = Some(other.unwrap());
                true
            }
        }
    }));
    let mut next = next.unwrap();

    // Its old image would keep the new incarnation out until its liveness.
    drop((one, two, two_keys));
    let (mut two, _two_keys, _) = subscribe(second, &kept.to_string());
    let mut image = None;
    let established = pump(&mut [&mut publisher, &mut two], |drivers| {
        image = drivers[1].network_image(STREAM, 1);
        image.is_some()
    });
    assert!(established, "{class}: the second one has another key");
    let mut reader = two
        .subscribe_aggregate(image.as_ref().unwrap(), Role::Required)
        .unwrap();
    let (mut sent, mut seen) = (0_u32, 0_u32);
    let delivered = pump(&mut [&mut publisher, &mut two], |_| {
        while sent < 4 {
            match next.offer(&sent.to_le_bytes()).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let budget = Budget {
            work: 256,
            bytes: 1 << 22,
        };
        let _ = reader.poll(|_, _, _| seen += 1, budget);
        seen == 4
    });
    assert!(delivered, "{class}: {seen} of {sent}");

    // Without its last destination, and opened again with none, it is still a
    // protected list: it takes no address without its receiver (karyos#1752).
    publisher.remove_network_destination(&handle, kept).unwrap();
    assert!(pump(&mut [&mut publisher], |drivers| {
        drivers[0]
            .network_removed_destinations(&handle)
            .iter()
            .any(|removal| removal.destination == kept)
    }));
    drop(next);
    let Closed::Now { epoch } = publisher.close_guard(guard, 3).unwrap() else {
        panic!("not closed");
    };
    assert!(pump(&mut [&mut publisher], |drivers| {
        drivers[0].seal_reason(lane) == Ok(Some(karyos_sys::log_buffer::SealReason::GuardClosed))
    }));
    let _ = publisher.reopen_guard(guard, epoch, epoch).unwrap();
    assert!(pump(&mut [&mut publisher], |drivers| {
        match drivers[0].publication(lane) {
            Err(DriverError::GuardSealed { .. } | DriverError::QuarantinedAlias { .. }) => false,
            other => other.map(|_| true).unwrap(),
        }
    }));
    assert!(pump(&mut [&mut publisher], |drivers| {
        drivers[0].network_publication_state(&handle)
            == Some(crate::net::NetworkPublicationState::Active)
    }));
    // The answers of the two removals, which the reopen kept.
    assert_eq!(publisher.take_network_destination_changes(&handle).len(), 2);
    for address in [gone, kept] {
        assert_eq!(
            publisher.add_network_destination(&handle, address),
            Err(DriverError::DestinationReceiverRequired),
            "{class}"
        );
        assert_eq!(
            posted_addition(&mut publisher, &handle, address),
            DestinationChange::ReceiverRequired,
            "{class}"
        );
    }
}

#[test]
fn an_authenticated_list_keeps_each_key_over_a_reopen() {
    a_reopened_list_keeps_each_key(&authenticated());
}

#[test]
fn an_encrypted_list_keeps_each_key_over_a_reopen() {
    a_reopened_list_keeps_each_key(&encrypted());
}

/// Asks the sender itself to add `destination` to `handle`, past the check of
/// the driver, and returns its answer.
pub(super) fn posted_addition(
    publisher: &mut EmbeddedDriver,
    handle: &crate::embedded::AggregateHandle,
    destination: SocketAddr,
) -> DestinationChange {
    let registration = handle.registration();
    let net = publisher.net.as_ref().unwrap();
    let (endpoint, alias) = net.publication_route(registration).unwrap();
    net.links()
        .sender
        .post(|reply| crate::agents::AgentCommand::ChangeDestination {
            reply,
            endpoint,
            alias,
            registration,
            destination,
            add: true,
        })
        .unwrap();
    let mut answers = Vec::new();
    assert!(pump(&mut [publisher], |drivers| {
        answers = drivers[0].take_network_destination_changes(handle);
        !answers.is_empty()
    }));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].0, destination);
    answers[0].1
}

/// Removes `address` from a trusted list of its own on `publisher` and waits
/// until that list takes it back: every quarantine that began before is over.
fn wait_out_a_quarantine(publisher: &mut EmbeddedDriver, address: SocketAddr) {
    let channel = parsed(&format!(
        "karyos:udp?destinations={address}|interface=127.0.0.1"
    ));
    let trusted = publisher
        .add_network_publication(aggregate(STREAM + 1), &channel)
        .unwrap();
    assert!(pump(&mut [&mut *publisher], |drivers| {
        drivers[0].network_publication_state(&trusted)
            == Some(crate::net::NetworkPublicationState::Active)
    }));
    publisher
        .remove_network_destination(&trusted, address)
        .unwrap();
    let mut answers = Vec::new();
    assert!(pump(&mut [&mut *publisher], |drivers| {
        answers.extend(drivers[0].take_network_destination_changes(&trusted));
        match answers.last() {
            Some((_, DestinationChange::Added)) => true,
            // One question at a time.
            Some(_) => {
                answers.clear();
                drivers[0]
                    .add_network_destination(&trusted, address)
                    .unwrap();
                false
            }
            None => false,
        }
    }));
}

/// karyos#1752: a protected list takes no address without its receiver, be it a
/// new one, one it serves, a required one or one that was removed. The call is
/// refused and leaves nothing behind, and the sender refuses it too.
#[test]
fn a_protected_list_takes_no_address_without_its_receiver() {
    for layout in [authenticated(), encrypted()] {
        let class = layout.class;
        let [served, required, new] =
            [1, 2, 3].map(|port| SocketAddr::new(LOOPBACK, 40_000 + port));
        // A quarantine of a second.
        let mut network = NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        };
        network.agents.image_liveness_timeout = 1_000_000_000;
        let driver = EmbeddedDriver::with_config(DriverConfig {
            network: Some(network),
            ..DriverConfig::default()
        })
        .unwrap();
        let (mut publisher, _keys) = keyed_on(driver, &layout.files(&layout.receivers));
        let handle = publisher
            .add_network_publication_with_destinations(
                aggregate(STREAM),
                &layout.channel(
                    &format!("destinations={served};{required}"),
                    &layout.receivers,
                ),
                None,
                &[required],
            )
            .unwrap();
        assert!(pump(&mut [&mut publisher], |drivers| {
            drivers[0].network_publication_state(&handle)
                == Some(crate::net::NetworkPublicationState::Active)
        }));
        let refused = Err(DriverError::DestinationReceiverRequired);
        // More than may wait for an answer: none does.
        for _ in 0..crate::agents::data::DEFAULT_MAX_DESTINATIONS + 1 {
            for address in [new, served, required] {
                assert_eq!(
                    publisher.add_network_destination(&handle, address),
                    refused,
                    "{class}"
                );
            }
        }
        // A group is refused for what it is, as on any list.
        assert_eq!(
            publisher.add_network_destination(&handle, SocketAddr::from(([239, 1, 1, 1], 4_000))),
            Err(DriverError::UnsupportedChannel),
            "{class}"
        );
        for address in [new, served, required] {
            assert_eq!(
                posted_addition(&mut publisher, &handle, address),
                DestinationChange::ReceiverRequired,
                "{class}"
            );
        }

        publisher
            .remove_network_destination(&handle, served)
            .unwrap();
        let mut answers = Vec::new();
        assert!(pump(&mut [&mut publisher], |drivers| {
            answers = drivers[0].take_network_destination_changes(&handle);
            !answers.is_empty()
        }));
        assert_eq!(answers, [(served, DestinationChange::Removed)], "{class}");
        for quarantined in [true, false] {
            if !quarantined {
                wait_out_a_quarantine(&mut publisher, served);
            }
            assert_eq!(
                publisher.add_network_destination(&handle, served),
                refused,
                "{class}, quarantined {quarantined}"
            );
            assert_eq!(
                posted_addition(&mut publisher, &handle, served),
                DestinationChange::ReceiverRequired,
                "{class}, quarantined {quarantined}"
            );
        }
    }
}

/// karyos#1724: `network bytes sent` counts the datagrams as they are sent,
/// with their envelope, whether the publication has a list of destinations or
/// not, and once whatever the number of destinations. One message at a time,
/// so each is a datagram of its own in every run.
#[test]
fn the_bytes_sent_include_the_envelope_with_and_without_a_list() {
    use karyos_protocol::protection::aes_gcm_siv;

    const COUNT: u32 = 8;
    /// A 32 byte header and the payload.
    const FRAME: usize = 32 + 160;
    for (layout, envelope) in [
        (trusted(), 0),
        (authenticated(), crate::wire_auth::ENVELOPE_LEN),
        (encrypted(), aes_gcm_siv::ENVELOPE_LEN),
    ] {
        let bytes = u64::from(COUNT) * u64::try_from(FRAME + envelope).unwrap();
        for shape in [Shape::Unicast, Shape::List(1), Shape::List(2)] {
            assert_eq!(
                every_receiver_gets_every_message(&layout, shape, COUNT, 1),
                [u64::from(COUNT), bytes],
                "{}, {shape:?}",
                layout.class
            );
        }
    }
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
