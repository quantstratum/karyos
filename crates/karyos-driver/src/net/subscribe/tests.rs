// SPDX-License-Identifier: Apache-2.0

//! Two embedded drivers over loopback: one publishes on the network (W2),
//! the other subscribes and reads the image as a stream (W3).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use karyos_client::OfferOutcome;
use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, LossPolicy, PublicationMode, Role};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

use crate::agents::ThreadingMode;
use crate::embedded::{AggregateConfig, DriverConfig, EmbeddedDriver, StreamConfig};
use crate::net::NetworkConfig;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn driver(threading: ThreadingMode) -> EmbeddedDriver {
    EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap()
}

fn aggregate(stream_id: i32, session_id: i32, lanes: usize) -> AggregateConfig {
    AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id,
                stream_id,
                claim_deadline: 100,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU) * 4; lanes],
    }
}

fn channel(address: SocketAddr) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(address),
        interface: Some(Interface::Address(LOOPBACK)),
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

/// A loopback address for a subscription to bind on any port: the kernel
/// picks it at the bind, and [`bound`] reads it back, so no other process
/// can take it in between.
const ANY_PORT: SocketAddr = SocketAddr::new(LOOPBACK, 0);

/// The address `driver`'s network subscription of `stream_id` is bound
/// to.
fn bound(driver: &EmbeddedDriver, stream_id: i32) -> SocketAddr {
    driver.network_subscription_address(stream_id).unwrap()
}

/// Runs both drivers until `done`.
fn pump(
    a: &mut EmbeddedDriver,
    b: &mut EmbeddedDriver,
    mut done: impl FnMut(&mut EmbeddedDriver, &mut EmbeddedDriver) -> bool,
) {
    for _ in 0..20_000 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        if done(a, b) {
            return;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    panic!("not reached");
}

const BUDGET: Budget = Budget {
    work: 256,
    bytes: 1 << 22,
};

/// W3: a publication of driver A reaches a subscriber of driver B through
/// B's image, on both lanes, over more terms than one (so B drives the
/// image's term preparation), in order, in every threading mode.
#[test]
fn messages_reach_a_subscriber_of_the_image() {
    for mode in [ThreadingMode::Shared, ThreadingMode::Dedicated] {
        let mut a = driver(mode);
        let mut b = driver(mode);
        let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
        let address = bound(&b, 10);
        let publication = a
            .add_network_publication(aggregate(10, 3, 2), &channel(address))
            .unwrap();
        let mut image = None;
        pump(&mut a, &mut b, |_, b| {
            image = b.network_image(10, 3);
            image.is_some()
        });
        let image = image.unwrap();
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lanes = [
            a.publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap(),
            a.publication(publication.lane(Lane::try_new(1).unwrap()).unwrap())
                .unwrap(),
        ];
        // About four 64 KiB terms on lane 0.
        let messages: u32 = 256;
        let mut sent = [0u32; 2];
        let mut seen = [0u32; 2];
        pump(&mut a, &mut b, |_, _| {
            for (lane, publication) in lanes.iter_mut().enumerate() {
                let count = if lane == 0 { messages } else { 16 };
                while sent[lane] < count {
                    let mut payload = [0u8; 1000];
                    payload[..4].copy_from_slice(&sent[lane].to_le_bytes());
                    match publication.offer(&payload).unwrap() {
                        OfferOutcome::Accepted { .. } => sent[lane] += 1,
                        _ => break,
                    }
                }
            }
            let _ = reader.poll(
                |bytes, lane, _| {
                    let lane = usize::from(lane.get());
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, seen[lane], "{mode:?}: lane {lane} in order");
                    seen[lane] += 1;
                },
                BUDGET,
            );
            seen == [messages, 16]
        });
        drop(reader);
        drop(lanes);
        let _ = (a.close_network(), b.close_network());
    }
}

/// Removing the subscription retires its image: the image's streams are
/// sealed and leave, and the image table reclaims the image once its
/// subscriber is gone.
#[test]
fn a_removed_subscription_retires_and_reclaims_its_image() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let mut image = None;
    pump(&mut a, &mut b, |_, b| {
        image = b.network_image(10, 3);
        image.is_some()
    });
    let mut reader = b
        .subscribe_aggregate(&image.unwrap(), Role::Optional)
        .unwrap();
    assert!(b.remove_network_subscription(subscription).unwrap());
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_none());
    // The subscriber sees the image's seal, not a local removal, and no
    // clean end.
    let mut ended = None;
    pump(&mut a, &mut b, |_, _| {
        let poll = reader.poll(|_, _, _| {}, BUDGET);
        ended = poll
            .terminal
            .zip(poll.lanes.first().and_then(|lane| lane.end));
        ended.is_some()
    });
    let (terminal, end) = ended.unwrap();
    assert!(
        matches!(
            end,
            karyos_client::aggregate::LaneEnd::Closed {
                reason: karyos_sys::log_buffer::SealReason::ImageRetired,
                ..
            }
        ),
        "{end:?}"
    );
    assert!(!terminal.clean);
    // The subscriber still holds the image's lanes: not reclaimed yet.
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.net.as_ref().unwrap().image_count(), 1);
    drop(reader);
    pump(&mut a, &mut b, |_, b| {
        b.net.as_ref().unwrap().image_count() == 0
    });
}

/// Two publishers of one alias on different sources (`quantstratum-docs:
/// karyos/design/per-source-images.md`, D2-1): both images are exposed,
/// each named by its registration with its own source; the alias resolves
/// to the oldest; each image's reader gets only its publisher's messages,
/// in order; removing the subscription retires and reclaims both.
#[test]
fn two_images_of_one_alias_are_both_exposed_and_read() {
    let mut a = driver(ThreadingMode::Shared);
    let mut c = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let publications = [
        a.add_network_publication(aggregate(10, 3, 1), &channel(address))
            .unwrap(),
        c.add_network_publication(aggregate(10, 3, 1), &channel(address))
            .unwrap(),
    ];
    pump(&mut a, &mut b, |_, b| {
        let _ = c.do_work().unwrap();
        b.network_images(10).len() == 2
    });
    assert_eq!(b.network_images_unexposed(), 0);
    let images = b.network_images(10);
    assert_ne!(images[0].1, images[1].1, "two sources");
    assert!(images[0].0.registration() < images[1].0.registration());
    assert_eq!(b.network_image(10, 3), Some(images[0].0), "the oldest");
    let mut readers = [images[0].0, images[1].0]
        .map(|image| b.subscribe_aggregate(&image, Role::Required).unwrap());
    // Which publisher an image is from is learnt from its first message.
    let mut lanes = [
        a.publication(publications[0].lane(Lane::ZERO).unwrap())
            .unwrap(),
        c.publication(publications[1].lane(Lane::ZERO).unwrap())
            .unwrap(),
    ];
    let messages = 64u32;
    let mut sent = [0u32; 2];
    let mut seen: [Vec<(u8, u32)>; 2] = [Vec::new(), Vec::new()];
    pump(&mut a, &mut b, |_, _| {
        let _ = c.do_work().unwrap();
        for (publisher, lane) in lanes.iter_mut().enumerate() {
            while sent[publisher] < messages {
                let mut payload = [0u8; 100];
                payload[0] = u8::try_from(publisher).unwrap();
                payload[1..5].copy_from_slice(&sent[publisher].to_le_bytes());
                match lane.offer(&payload).unwrap() {
                    OfferOutcome::Accepted { .. } => sent[publisher] += 1,
                    _ => break,
                }
            }
        }
        for (image, reader) in readers.iter_mut().enumerate() {
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
                    seen[image].push((bytes[0], index));
                },
                BUDGET,
            );
        }
        seen.iter().all(|seen| seen.len() == 64)
    });
    let mut publishers = [seen[0][0].0, seen[1][0].0];
    for (image, seen) in seen.iter().enumerate() {
        let publisher = publishers[image];
        let expect: Vec<(u8, u32)> = (0..messages).map(|index| (publisher, index)).collect();
        assert_eq!(seen, &expect, "image {image}: only its publisher, in order");
    }
    publishers.sort_unstable();
    assert_eq!(publishers, [0, 1]);
    drop(readers);
    drop(lanes);
    assert!(b.remove_network_subscription(subscription).unwrap());
    pump(&mut a, &mut b, |_, b| {
        let _ = c.do_work().unwrap();
        b.net.as_ref().unwrap().image_count() == 0
    });
}

/// A local stream and an image of its key coexist, in either order
/// (karyos#490; per-source-images.md, D2-1 and D2-4): the image is exposed
/// beside a local stream of its key, a local stream may be added over a
/// live image's key, and key lookups take the local stream while the alias
/// path of a network subscription takes the image.
#[test]
fn a_local_key_and_an_image_alias_coexist() {
    use karyos_protocol::cnc::StreamKey;
    let key = StreamKey {
        stream_id: 10,
        session_id: 3,
    };
    // A key names the local stream; the image is there by registration.
    let lookups = |b: &EmbeddedDriver| {
        let local = b.find_stream(key, Some(Lane::ZERO)).unwrap();
        let image = b.network_image(10, 3).unwrap().registration();
        (
            b.streams[local].source.is_none(),
            b.streams
                .iter()
                .any(|stream| stream.id == image && stream.source.is_some()),
        )
    };
    // A local stream first: the image of its key is exposed beside it.
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _local = b.add_aggregate(aggregate(10, 3, 1)).unwrap();
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
    assert_eq!(b.network_images_unexposed(), 0);
    assert_eq!(lookups(&b), (true, true));
    // An image first: a local stream of its key is added beside it.
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
    let _local = b.add_aggregate(aggregate(10, 3, 1)).unwrap();
    assert_eq!(lookups(&b), (true, true));
    // Two local streams of one key are still refused.
    assert!(matches!(
        b.add_aggregate(aggregate(10, 3, 1)),
        Err(crate::error::DriverError::DuplicateStream {
            stream_id: 10,
            session_id: 3
        })
    ));
}

/// DESIGN's P2 on #493: a client holding a network subscription of a
/// stream id and asking for that stream's key by `AddSubscription` gets the
/// local stream, never the loopback image of the same key: a key names the
/// local stream for every client, and images attach by registration.
#[test]
fn a_key_names_the_local_stream_for_a_network_subscriber_too() {
    use karyos_client::Outcome;
    use karyos_protocol::cnc::{StreamKey, SubscriberRole};
    let mut b = driver(ThreadingMode::Shared);
    let mut client = b.connect().unwrap();
    let port = free_port();
    let address = SocketAddr::new(LOOPBACK, port);
    let complete =
        |b: &mut EmbeddedDriver, client: &mut karyos_client::ClientConductor, sequence| {
            let mut outcome = None;
            for _ in 0..20_000 {
                let _ = b.do_work().unwrap();
                let _ = client.poll(usize::MAX, |completion| {
                    if completion.sequence == sequence {
                        outcome = Some(completion.outcome);
                    }
                });
                if outcome.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            outcome.unwrap()
        };
    // The client's network subscription of stream 10.
    let sequence = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint={address}"),
            10,
            SubscriberRole::Required,
        )
        .unwrap();
    assert!(matches!(
        complete(&mut b, &mut client, sequence),
        Outcome::NetworkSubscription { .. }
    ));
    // The driver's own network publication of (10, 3) to it: its loopback
    // image shares the key.
    let publication = b
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    for _ in 0..20_000 {
        let _ = b.do_work().unwrap();
        let _ = client.poll(usize::MAX, |_| {});
        if b.network_image(10, 3).is_some() {
            break;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    let image = b.network_image(10, 3).unwrap().registration();
    let leases = |b: &EmbeddedDriver, id: u64| {
        b.streams
            .iter()
            .find(|stream| stream.id == id)
            .unwrap()
            .leases
            .live()
    };
    let local = publication.registration();
    let (local_before, image_before) = (leases(&b, local), leases(&b, image));
    // The same client asks for the key.
    let key = StreamKey {
        stream_id: 10,
        session_id: 3,
    };
    let sequence = client
        .add_subscription(key, SubscriberRole::Required)
        .unwrap();
    // Held while the leases are read: the handle owns its lease.
    let granted = complete(&mut b, &mut client, sequence);
    assert!(matches!(granted, Outcome::Subscription(_)));
    assert_eq!(leases(&b, local), local_before + 1, "the local stream");
    assert_eq!(leases(&b, image), image_before, "not the image");
    drop(granted);
}

/// An image the stream table has no room for is installed, fed and
/// counted, not exposed; the first stays exposed.
#[test]
fn an_image_without_room_is_counted_not_exposed() {
    let mut a = driver(ThreadingMode::Shared);
    let mut c = driver(ThreadingMode::Shared);
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        max_streams: 1,
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _first = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let second = c
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| {
        let _ = c.do_work().unwrap();
        b.network_images_unexposed() == 1
    });
    assert_eq!(b.network_images(10).len(), 1);
    // The unexposed image is still fed past its first term: its terms are
    // prepared by the network, so the reliable publisher is never held.
    let mut lane = c.publication(second.lane(Lane::ZERO).unwrap()).unwrap();
    let mut accepted = 0u32;
    pump(&mut a, &mut b, |_, _| {
        let _ = c.do_work().unwrap();
        while accepted < 256 {
            match lane.offer(&[5u8; 1000]).unwrap() {
                OfferOutcome::Accepted { .. } => accepted += 1,
                _ => break,
            }
        }
        accepted == 256
    });
    // Removing the subscription retires both images; the unexposed one
    // drops its conductors, so both are reclaimed.
    assert!(b.remove_network_subscription(subscription).unwrap());
    pump(&mut a, &mut b, |_, b| {
        let _ = c.do_work().unwrap();
        b.net.as_ref().unwrap().image_count() == 0
    });
}

/// A replay target has no source (per-source-images.md, D2-1): it is
/// refused over a live image's key, as over any stream's, and an image
/// over a replay target's key stays unexposed and counted.
#[test]
fn a_replay_target_and_an_image_never_share_a_key() {
    use crate::replay::ReplayTargetConfig;
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH};

    let target = |stream_id, session_id| ReplayTargetConfig {
        stream_id,
        session_id,
        term_length: MIN_TERM_LENGTH,
        initial_term_id: 7,
        mtu: DEFAULT_MTU,
        join: 0,
        lane: Lane::ZERO,
        source_stream_id: 42,
        source_session_id: 1,
    };
    // An image first: a replay target of its key is refused.
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
    assert!(matches!(
        b.replay_target(target(10, 3)),
        Err(crate::error::DriverError::DuplicateStream {
            stream_id: 10,
            session_id: 3
        })
    ));
    // A replay target first: the image of its key is not exposed.
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _target = b.replay_target(target(10, 3)).unwrap();
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_images_unexposed() == 1);
    assert!(b.network_images(10).is_empty());
}

/// #283 P2: two subscriptions of one endpoint and stream share the
/// receiver's entry; removing one leaves the image, removing the last
/// retires it.
#[test]
fn subscriptions_of_one_key_are_counted() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let first = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let second = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
    assert!(b.remove_network_subscription(first).unwrap());
    for _ in 0..200 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    assert!(b.network_image(10, 3).is_some(), "the other still holds it");
    assert!(b.remove_network_subscription(second).unwrap());
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_none());
    assert!(!b.remove_network_subscription(second).unwrap(), "gone");
}

/// ACS 16071: a second subscription of one endpoint and stream with
/// another reliability is refused, not given the first's; the refusal
/// holds nothing, and once the first goes the other reliability is
/// accepted.
#[test]
fn a_subscription_with_another_reliability_is_refused() {
    let mut b = driver(ThreadingMode::Shared);
    let address = ANY_PORT;
    let reliable = channel(address);
    let unreliable = UdpConfig {
        reliable: false,
        ..channel(address)
    };
    let first = b.add_network_subscription(10, &reliable).unwrap();
    assert_eq!(
        b.add_network_subscription(10, &unreliable),
        Err(crate::DriverError::ReliabilityMismatch)
    );
    // The same reliability shares the entry.
    let second = b.add_network_subscription(10, &reliable).unwrap();
    assert!(b.remove_network_subscription(first).unwrap());
    assert!(b.remove_network_subscription(second).unwrap());
    // The endpoint retires over a few cycles; then it opens again.
    let mut added = false;
    for _ in 0..500 {
        let _ = b.do_work().unwrap();
        if b.add_network_subscription(10, &unreliable).is_ok() {
            added = true;
            break;
        }
    }
    assert!(
        added,
        "the other reliability is accepted once the first is gone"
    );
}

/// MC-1: subscriptions sharing a receiver entry must agree on its
/// identity: another receiver id, another group tag, none where the first
/// has one, and one where the first has none are each refused, with the
/// endpoint released; the same identity shares the entry.
#[test]
fn a_subscription_with_another_identity_is_refused() {
    use crate::membership::ReceiverIdentity;

    let identity = |id: u64, group_tag: u64| ReceiverIdentity {
        receiver_id: core::num::NonZeroU64::new(id).unwrap(),
        group_tag,
    };
    let mut b = driver(ThreadingMode::Shared);
    let first = b
        .add_network_subscription_as(10, &channel(ANY_PORT), identity(77, 5))
        .unwrap();
    for other in [identity(78, 5), identity(77, 6)] {
        assert_eq!(
            b.add_network_subscription_as(10, &channel(ANY_PORT), other),
            Err(crate::DriverError::ReceiverIdentityMismatch)
        );
    }
    assert_eq!(
        b.add_network_subscription(10, &channel(ANY_PORT)),
        Err(crate::DriverError::ReceiverIdentityMismatch),
        "none where the first has one"
    );
    let second = b
        .add_network_subscription_as(10, &channel(ANY_PORT), identity(77, 5))
        .unwrap();
    // Another stream, derived identity: one where it has none is refused.
    let derived = b.add_network_subscription(11, &channel(ANY_PORT)).unwrap();
    assert_eq!(
        b.add_network_subscription_as(11, &channel(ANY_PORT), identity(77, 5)),
        Err(crate::DriverError::ReceiverIdentityMismatch)
    );
    for subscription in [first, second, derived] {
        assert!(b.remove_network_subscription(subscription).unwrap());
    }
}

/// C3: subscriptions sharing a receiver entry agree on its conflated
/// lane: another lane, none where the first has one, or one where the
/// first has none, is refused; the same lane shares the entry.
#[test]
fn a_subscription_with_another_conflated_lane_is_refused() {
    use karyos_sys::frame::Lane;

    const CONFIG: karyos_sys::conflation::ConflationConfig =
        karyos_sys::conflation::ConflationConfig {
            keys: 4,
            value_capacity: 8,
            journal_capacity: 1024,
            refresh: false,
        };
    let lane1 = Lane::try_new(1).unwrap();
    let mut b = driver(ThreadingMode::Shared);
    let first = b
        .add_network_subscription_conflated(10, &channel(ANY_PORT), Lane::ZERO, CONFIG)
        .unwrap();
    assert_eq!(
        b.add_network_subscription_conflated(10, &channel(ANY_PORT), lane1, CONFIG),
        Err(crate::DriverError::ConflationMismatch)
    );
    assert_eq!(
        b.add_network_subscription(10, &channel(ANY_PORT)),
        Err(crate::DriverError::ConflationMismatch),
        "none where the first has one"
    );
    let other = karyos_sys::conflation::ConflationConfig {
        value_capacity: 16,
        ..CONFIG
    };
    assert_eq!(
        b.add_network_subscription_conflated(10, &channel(ANY_PORT), Lane::ZERO, other),
        Err(crate::DriverError::ConflationMismatch),
        "the same lane with another table"
    );
    let second = b
        .add_network_subscription_conflated(10, &channel(ANY_PORT), Lane::ZERO, CONFIG)
        .unwrap();
    let plain = b.add_network_subscription(11, &channel(ANY_PORT)).unwrap();
    assert_eq!(
        b.add_network_subscription_conflated(11, &channel(ANY_PORT), Lane::ZERO, CONFIG),
        Err(crate::DriverError::ConflationMismatch),
        "one where the first has none"
    );
    for subscription in [first, second, plain] {
        assert!(b.remove_network_subscription(subscription).unwrap());
    }
}

/// W5b B5: the conductor mirrors the receiver's subscription table, so a
/// new key beyond it is refused at once; a key already held still shares
/// its entry, and the receiver never refuses one the mirror admitted.
#[test]
fn the_receivers_subscription_table_is_mirrored() {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.subscriptions = 1;
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let first = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let shared = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    assert_eq!(
        b.add_network_subscription(11, &channel(ANY_PORT)),
        Err(crate::error::DriverError::NetworkSubscriptionsFull)
    );
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.network_subscription_refusals(), 0);
    // Removing every handle of the key frees its entry.
    assert!(b.remove_network_subscription(first).unwrap());
    assert!(b.remove_network_subscription(shared).unwrap());
    let _other = b.add_network_subscription(11, &channel(ANY_PORT)).unwrap();
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.network_subscription_refusals(), 0);
}

/// A free port, for a multicast group endpoint, outside the ephemeral
/// range (karyos#520, [`crate::test_ports`]).
fn free_port() -> u16 {
    crate::test_ports::test_port()
}

/// RC-15 interim table (ACS 16103): an invalid control group table is
/// refused when the network starts.
#[test]
fn an_invalid_control_group_table_is_refused() {
    use crate::error::DriverError;
    use crate::net::{ControlGroup, MAX_CONTROL_GROUPS};

    let mut table = [None; MAX_CONTROL_GROUPS];
    table[0] = Some(ControlGroup {
        data_group: SocketAddr::from(([239, 7, 7, 1], 4000)),
        interface: None,
        control_group: SocketAddr::from(([10, 0, 0, 1], 4001)),
    });
    let refused = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            nak_control_groups: table,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    });
    assert!(matches!(refused, Err(DriverError::InvalidConfig)));
}

/// RC-15: a reliable multicast subscription whose data group has a table
/// entry also holds an endpoint joined to the control group, or counts a
/// failed join and runs without peer input; it is accepted either way. An
/// unreliable one joins nothing, and removing the last handle releases
/// the control group endpoint.
#[test]
fn a_multicast_subscription_joins_its_control_group() {
    use crate::error::DriverError;

    // The group ports are free when picked, but a parallel test can bind
    // one before the driver does: an endpoint that cannot bind is a fresh
    // attempt with fresh ports, never a failure.
    for _ in 0..8 {
        match control_group_attempt() {
            Ok(_) => return,
            Err(DriverError::NetworkEndpoint) => {}
            Err(error) => panic!("{error:?}"),
        }
    }
    panic!("no free group ports in 8 attempts");
}

/// karyos#1709: the NAKs to a control group leave with the `ttl` of the
/// subscription. Another stream with another `ttl` has a control endpoint of its
/// own on the same port. The same stream cannot have two, and without a control
/// group the `ttl` has no effect.
#[cfg(target_os = "linux")]
#[test]
fn each_ttl_has_a_control_endpoint_of_its_own() {
    use crate::error::DriverError;

    let mut driver = driver(ThreadingMode::Shared);
    let (data, control, bare) = (free_port(), free_port(), free_port());
    let channel = |group: &str, port: u16, rest: String| {
        let uri = format!("karyos:udp?group={group}:{port}|interface=127.0.0.1{rest}");
        match karyos_protocol::channel::ChannelConfig::parse(&uri)
            .unwrap()
            .media
        {
            karyos_protocol::channel::Media::Udp(channel) => channel,
            other => panic!("{uri}: {other:?}"),
        }
    };
    let with = |ttl: &str| {
        let rest = format!("|nak-control=239.7.9.2:{control}{ttl}");
        channel("239.7.9.1", data, rest)
    };
    let _ = driver.add_network_subscription(6, &with("")).unwrap();
    assert_eq!(driver.network_control_join_failures(), 0);
    let held = driver.network_held_endpoints();
    let _ = driver.add_network_subscription(6, &with("|ttl=1")).unwrap();
    assert_eq!(driver.network_held_endpoints(), held, "1 is the default");
    assert_eq!(
        driver.add_network_subscription(6, &with("|ttl=5")),
        Err(DriverError::MulticastTtlMismatch)
    );
    assert_eq!(driver.network_held_endpoints(), held);
    let other = driver.add_network_subscription(7, &with("|ttl=5")).unwrap();
    assert_eq!(driver.network_control_join_failures(), 0);
    assert_eq!(
        driver.network_held_endpoints(),
        held + 1,
        "the data endpoint is shared, the control endpoint is not"
    );
    assert!(driver.remove_network_subscription(other).unwrap());
    assert_eq!(driver.network_held_endpoints(), held);

    let none = |ttl: &str| channel("239.7.9.3", bare, ttl.to_owned());
    let _ = driver.add_network_subscription(8, &none("")).unwrap();
    let _ = driver.add_network_subscription(8, &none("|ttl=5")).unwrap();
}

/// One attempt of [`a_multicast_subscription_joins_its_control_group`]:
/// `Ok(false)` when the host cannot join the data group at all.
fn control_group_attempt() -> Result<bool, crate::error::DriverError> {
    use crate::error::DriverError;
    use crate::net::{ControlGroup, MAX_CONTROL_GROUPS};

    let data_group = SocketAddr::from(([239, 7, 7, 1], free_port()));
    let other_group = SocketAddr::from(([239, 7, 8, 1], free_port()));
    let mut table = [None; MAX_CONTROL_GROUPS];
    table[0] = Some(ControlGroup {
        data_group,
        interface: None,
        control_group: SocketAddr::from(([239, 7, 7, 2], free_port())),
    });
    table[1] = Some(ControlGroup {
        data_group: other_group,
        interface: None,
        control_group: SocketAddr::from(([239, 7, 8, 2], free_port())),
    });
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: table,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let multicast = |group, reliable| UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        reliable,
        ..channel(group)
    };
    let before = driver.network_held_endpoints();
    // A host without multicast on its default interface cannot join the
    // data group either: nothing to check there.
    let reliable = match driver.add_network_subscription(6, &multicast(data_group, true)) {
        Ok(reliable) => reliable,
        Err(DriverError::NetworkEndpoint) => return Err(DriverError::NetworkEndpoint),
        Err(_) => return Ok(false),
    };
    let failed = driver.network_control_join_failures();
    let held = driver.network_held_endpoints();
    // The receiver's entry is multicast: its images time NAKs by cycle.
    for _ in 0..20 {
        let _ = driver.do_work().unwrap();
    }
    assert_eq!(
        driver.net.as_ref().unwrap().receiver_multicast(reliable),
        Some(true)
    );
    // Its data and control group endpoints, and the driver's SOLICIT
    // endpoint (plan 164).
    let solicit = driver.network_solicit_endpoints().len();
    assert_eq!(solicit, 1, "one SOLICIT endpoint for IPv4");
    // ADR-0096 decision 2: it is bound to the unspecified address of the
    // key's family, as the key's group endpoint is, so a CHALLENGE from it
    // takes the same route as one from the group endpoint.
    assert!(
        driver
            .network_solicit_endpoints()
            .iter()
            .all(|bound| bound.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        "{:?}",
        driver.network_solicit_endpoints()
    );
    assert_eq!(
        held,
        before + 2 + solicit - usize::try_from(failed).unwrap()
    );
    // Its own data group, whose table entry it does not join; the SOLICIT
    // endpoint is shared.
    let unreliable = driver.add_network_subscription(7, &multicast(other_group, false))?;
    assert_eq!(driver.network_held_endpoints(), held + 1);
    assert_eq!(driver.network_solicit_endpoints().len(), 1, "shared");
    assert_eq!(driver.network_control_join_failures(), failed);
    assert!(driver.remove_network_subscription(unreliable).unwrap());
    assert!(driver.remove_network_subscription(reliable).unwrap());
    assert_eq!(driver.network_held_endpoints(), before);
    assert!(
        driver.network_solicit_endpoints().is_empty(),
        "closed with the last"
    );
    Ok(true)
}

/// A unicast subscription's receiver entry is not multicast.
#[test]
fn a_unicast_subscription_is_not_multicast() {
    let mut driver = driver(ThreadingMode::Shared);
    let subscription = driver
        .add_network_subscription(9, &channel(ANY_PORT))
        .unwrap();
    for _ in 0..20 {
        let _ = driver.do_work().unwrap();
    }
    assert_eq!(
        driver
            .net
            .as_ref()
            .unwrap()
            .receiver_multicast(subscription),
        Some(false)
    );
}

/// Redundant paths (owner item 12): while the backend cannot isolate path
/// sockets, a channel with `paths` is refused and counted, and nothing is
/// held.
#[test]
fn a_channel_with_paths_is_refused_until_paths_are_isolated() {
    let mut driver = driver(ThreadingMode::Shared);
    // A backend that cannot isolate path sockets (macOS; Linux isolates
    // them, karyos#624).
    driver.net.as_mut().unwrap().assume_unisolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 1], free_port()));
    let channel = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(LOOPBACK),
        ],
        ..channel(group)
    };
    assert_eq!(
        driver.add_network_subscription(6, &channel),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(driver.network_path_counters(), (1, 0));
    assert_eq!(driver.network_held_endpoints(), 0);
}

/// rp-w1: with isolated paths (assumed here), a multicast subscription
/// with two paths holds one endpoint per path, each joined to the group on
/// its interface and with its own receiver entry; a path whose join fails
/// is counted and the subscription keeps the others. Removal releases
/// every path's endpoint.
#[test]
fn a_subscription_holds_an_endpoint_per_path() {
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 2], free_port()));
    let channel = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(LOOPBACK),
        ],
        ..channel(group)
    };
    // A host without multicast on its default interface cannot join the
    // first path either: nothing to check there.
    let Ok(subscription) = driver.add_network_subscription(6, &channel) else {
        crate::test_ports::skipped(
            "host",
            "no multicast on the default interface: the first path cannot join",
        );
        return;
    };
    let (refused, failed) = driver.network_path_counters();
    assert_eq!(refused, 0);
    if failed > 0 {
        // The later path cannot join here (macOS std sockets bind no two
        // sockets to one port, and loopback may refuse the membership):
        // only its failure was exercised.
        crate::test_ports::skipped(
            "host",
            "the second path of a_subscription_holds_an_endpoint_per_path: its join failed on this host",
        );
        // Its first path and the SOLICIT endpoint (plan 164).
        assert_eq!(driver.network_held_endpoints(), 2);
        assert!(driver.remove_network_subscription(subscription).unwrap());
        assert_eq!(driver.network_held_endpoints(), 0);
        return;
    }
    // Both paths and the SOLICIT endpoint (plan 164).
    assert_eq!(driver.network_held_endpoints(), 3);
    assert!(driver.remove_network_subscription(subscription).unwrap());
    assert_eq!(driver.network_held_endpoints(), 0);
}

/// #304 with rp-w1: every path of a subscription with a configured
/// identity carries it, so the receiver entry of each later path names the
/// same identity as the first path's.
#[test]
fn every_path_of_a_subscription_carries_its_identity() {
    let identity = |id: u64, group_tag: u64| crate::membership::ReceiverIdentity {
        receiver_id: core::num::NonZeroU64::new(id).unwrap(),
        group_tag,
    };
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 3], free_port()));
    let channel = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(LOOPBACK),
        ],
        ..channel(group)
    };
    // As above: a host without multicast has nothing to check.
    let Ok(subscription) = driver.add_network_subscription_as(6, &channel, identity(77, 5)) else {
        crate::test_ports::skipped(
            "host",
            "no multicast on the default interface: the first path cannot join",
        );
        return;
    };
    for _ in 0..4 {
        let _ = driver.do_work().unwrap();
    }
    let identities = driver.net.as_ref().unwrap().path_identities(6);
    // One per path: the SOLICIT endpoint holds no receiver entry.
    assert_eq!(
        identities.len(),
        driver.network_held_endpoints() - driver.network_solicit_endpoints().len()
    );
    assert!(!identities.is_empty());
    assert!(
        identities.iter().all(|held| *held == Some(identity(77, 5))),
        "{identities:?}"
    );
    assert!(driver.remove_network_subscription(subscription).unwrap());
}

/// Unicast `paths` need a destination per path (owner item 11): refused.
#[test]
fn unicast_paths_are_refused() {
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let address = ANY_PORT;
    let channel = UdpConfig {
        interface: None,
        paths: vec![Interface::Address(LOOPBACK), Interface::Address(LOOPBACK)],
        ..channel(address)
    };
    assert_eq!(
        driver.add_network_subscription(6, &channel),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    // Paired unicast paths (karyos#635) are served where path sockets are
    // isolated (karyos#1043), and stay refused, typed and counted, for a
    // subscription and a publication where they are not (macOS).
    driver.net.as_mut().unwrap().assume_unisolated_paths();
    let paired = paired_channel("127.0.0.1@127.0.0.1:9;127.0.0.2@127.0.0.2:9");
    assert_eq!(
        driver.add_network_subscription(7, &paired),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert!(matches!(
        driver.add_network_publication(aggregate(7, 3, 1), &paired),
        Err(crate::error::DriverError::UnsupportedChannel)
    ));
    assert_eq!(driver.network_path_counters().0, 2);
}

/// The channel of a paired unicast paths URI `paths` value (karyos#635).
fn paired_channel(paths: &str) -> UdpConfig {
    let Ok(karyos_protocol::channel::ChannelConfig {
        media: karyos_protocol::channel::Media::Udp(paired),
        ..
    }) = karyos_protocol::channel::ChannelConfig::parse(&format!("karyos:udp?paths={paths}"))
    else {
        panic!("paired paths do not parse: {paths}");
    };
    paired
}

/// karyos#1043: a paired unicast paths subscription receives path `i` at
/// its own endpoint `endpoints[i]`, joining no group; the interface before
/// each `@` is the sender's, so a name there is no refusal here.
#[test]
fn paired_paths_receive_each_path_at_its_endpoint() {
    let paired = paired_channel("eth1@127.0.0.1:40123;eth2@127.0.0.2:40124");
    assert_eq!(
        super::receive_route(&paired, false),
        Ok((SocketAddr::from(([127, 0, 0, 1], 40123)), None))
    );
    assert_eq!(
        super::later_routes(&paired),
        Ok(vec![(SocketAddr::from(([127, 0, 0, 2], 40124)), None)])
    );
    // A hand-built channel with one endpoint per path missing.
    let mut short = paired.clone();
    short.paths.pop();
    assert_eq!(
        super::later_routes(&short),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
}

/// karyos#1708: only `group` names a multicast group. One in `endpoint` or in a
/// paired path, the first or a later one, is refused before anything opens.
#[test]
fn a_group_is_no_endpoint_of_a_subscription() {
    use crate::error::DriverError;

    let groups: [SocketAddr; 2] = [
        "239.7.9.4:40123".parse().unwrap(),
        "[ff15::7:9]:40123".parse().unwrap(),
    ];
    let mut driver = driver(ThreadingMode::Shared);
    let unicast = |at: SocketAddr| UdpConfig {
        destination: Destination::Unicast(at),
        paths: Vec::new(),
        ..paired_channel("127.0.0.1@127.0.0.1:9;127.0.0.2@127.0.0.2:9")
    };
    let _ = driver
        .add_network_subscription(6, &unicast(SocketAddr::new(LOOPBACK, free_port())))
        .unwrap();
    let held = driver.network_held_endpoints();
    for group in groups {
        assert_eq!(
            driver.add_network_subscription(7, &unicast(group)),
            Err(DriverError::UnsupportedChannel),
            "{group}"
        );
        for at in [0, 1] {
            let mut paired = paired_channel("127.0.0.1@127.0.0.1:9;127.0.0.2@127.0.0.2:9");
            let Destination::PairedPaths { endpoints } = &mut paired.destination else {
                panic!("{paired:?}");
            };
            endpoints[at] = group;
            // The two interfaces of the channel are one here, which the add refuses
            // too, so the routes are asked as well.
            let route = super::receive_route(&paired, false).map(|_| ());
            let later = super::later_routes(&paired).map(|_| ());
            assert_eq!(
                route.and(later),
                Err(DriverError::UnsupportedChannel),
                "path {at}: {group}"
            );
            assert_eq!(
                driver.add_network_subscription(7, &paired),
                Err(DriverError::UnsupportedChannel),
                "path {at}: {group}"
            );
        }
    }
    assert_eq!(driver.network_held_endpoints(), held);
}

/// karyos#1043 (Codex review of #1230): a paired path's datagrams leave by
/// the route to its endpoint, not by its source address, so the egress
/// interface of that route must be the one owning the path's address, and
/// the paths' egress interfaces must differ. A path whose route leaves by
/// another interface than its source's is refused; two paths whose routes
/// leave by one NIC are refused; a path that cannot be resolved is
/// refused; IPv6 paired paths are refused as unverifiable here.
#[cfg(target_os = "linux")]
#[test]
fn paired_paths_must_leave_through_distinct_interfaces() {
    use super::super::subscribe::paired_paths_on_distinct_interfaces_with;
    // A host with 10.0.x.x on eth0 and 10.1.x.x on eth1: an address
    // belongs to the interface of its second octet, and the route to a
    // target leaves by the interface of the target's.
    let host = |address: IpAddr| match address {
        IpAddr::V4(v4) => Some(u32::from(v4.octets()[1]) + 2),
        IpAddr::V6(_) => Some(1),
    };
    let paired = paired_channel("10.0.0.5@10.0.0.9:40123;10.1.0.5@10.1.0.9:40123");
    assert_eq!(
        paired_paths_on_distinct_interfaces_with(&paired, host, host),
        Ok(())
    );
    // The unspecified source takes the route's own interface.
    let any = paired_channel("0.0.0.0@10.0.0.9:40123;10.1.0.5@10.1.0.9:40123");
    assert_eq!(
        paired_paths_on_distinct_interfaces_with(&any, host, host),
        Ok(())
    );
    // Path 2's source is on eth1, but the route to its endpoint leaves by
    // eth0: its datagrams would not take its interface.
    let crossed = paired_channel("10.0.0.5@10.0.0.9:40123;10.1.0.5@10.0.0.10:40123");
    assert_eq!(
        paired_paths_on_distinct_interfaces_with(&crossed, host, host),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    // Both routes leave by one NIC, even though the sources differ.
    let one_nic = |_| Some(2);
    assert_eq!(
        paired_paths_on_distinct_interfaces_with(&paired, host, one_nic),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    // Either lookup without an answer.
    for (source, route) in [(None, Some(2)), (Some(2), None)] {
        assert_eq!(
            paired_paths_on_distinct_interfaces_with(&paired, |_| source, |_| route),
            Err(crate::error::DriverError::UnsupportedChannel)
        );
    }
    // IPv6 has no route lookup here: refused as unverifiable.
    let ipv6 = paired_channel("::1@[::1]:40123");
    assert_eq!(
        paired_paths_on_distinct_interfaces_with(&ipv6, host, host),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
}

/// #294 tests: an unsubscription the receiver's full ring refuses waits,
/// and is posted once the ring has room, keeping its buffer.
#[test]
fn an_unsubscription_waits_for_room_in_the_ring() {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.command_capacity = 2;
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    // Its endpoint and its subscription fill the ring until the next
    // cycle.
    let first = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let net = b.net.as_mut().unwrap();
    net.remove_subscription_later(first);
    assert_eq!(net.pending_unsubscribes(), 1, "the full ring refused it");
    let capacity = net.pending_unsubscribe_capacity();
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    let net = b.net.as_ref().unwrap();
    assert_eq!(net.pending_unsubscribes(), 0);
    assert_eq!(
        net.pending_unsubscribe_capacity(),
        capacity,
        "the buffer is kept"
    );
    assert_eq!(net.subscription_count(), 0);
}

/// #307 review P3: unicast with a single path is refused too.
#[test]
fn a_unicast_channel_with_one_path_is_refused() {
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let channel = UdpConfig {
        interface: None,
        paths: vec![Interface::Address(LOOPBACK)],
        ..channel(ANY_PORT)
    };
    assert_eq!(
        driver.add_network_subscription(6, &channel),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
}

/// The multicast channel of `group` with `paths` (isolation assumed).
fn path_channel(group: SocketAddr, paths: Vec<Interface>) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        paths,
        ..channel(group)
    }
}

/// C4 follow-up: an image on any path of a conflated subscription finds
/// its view's lane and table, the later paths' included.
#[test]
fn every_path_of_a_conflated_subscription_finds_its_view() {
    use karyos_sys::frame::Lane;

    const CONFIG: karyos_sys::conflation::ConflationConfig =
        karyos_sys::conflation::ConflationConfig {
            keys: 4,
            value_capacity: 8,
            journal_capacity: 1024,
            refresh: false,
        };
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 3], free_port()));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let channel = path_channel(group, vec![any, Interface::Address(LOOPBACK)]);
    // As above: a host without multicast has nothing to check.
    let Ok(subscription) =
        driver.add_network_subscription_conflated(6, &channel, Lane::ZERO, CONFIG)
    else {
        crate::test_ports::skipped(
            "host",
            "no multicast on the default interface: the first path cannot join",
        );
        return;
    };
    let net = driver.net.as_ref().unwrap();
    let endpoints = net.subscription_endpoints(6);
    // Linux joins the later path; elsewhere it may fail (std sockets bind
    // no two sockets to one port), and only the first path is checked.
    #[cfg(target_os = "linux")]
    assert_eq!(endpoints.len(), 2, "both paths joined");
    #[cfg(not(target_os = "linux"))]
    if driver.network_path_counters().1 == 0 {
        assert_eq!(endpoints.len(), 2, "both paths joined");
    }
    for endpoint in endpoints {
        assert_eq!(net.conflation_of(endpoint, 6), Some((Lane::ZERO, CONFIG)));
    }
    assert!(driver.remove_network_subscription(subscription).unwrap());
}

/// #307 review P2-4: a second handle of a key must ask for the same
/// paths; other paths would be dropped unseen, so they are refused and
/// counted.
#[test]
fn a_shared_key_with_other_paths_is_refused() {
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 3], free_port()));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let Ok(_first) = driver.add_network_subscription(6, &path_channel(group, vec![any.clone()]))
    else {
        return;
    };
    let refused = driver.network_path_counters().0;
    assert_eq!(
        driver.add_network_subscription(
            6,
            &path_channel(group, vec![any.clone(), Interface::Address(LOOPBACK)])
        ),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(driver.network_path_counters().0, refused + 1);
    // The same paths share the key.
    assert!(
        driver
            .add_network_subscription(6, &path_channel(group, vec![any]))
            .is_ok()
    );
}

/// A subscription table entry of `stream_id` on endpoint `first`, with
/// later paths on `later` (tests of the table's rules).
pub(in crate::net) fn entry(
    first: u32,
    stream_id: i32,
    later: &[u32],
) -> crate::net::NetSubscription {
    let mut paths = [None; crate::net::LATER_PATHS];
    for (slot, path) in paths.iter_mut().zip(later) {
        *slot = Some(crate::agents::EndpointId(*path));
    }
    crate::net::NetSubscription {
        auth: None,
        auth_installation: 0,
        endpoint: crate::agents::EndpointId(first),
        stream_id,
        max_term_length: 65536,
        reliable: true,
        control: None,
        solicit: None,
        solicit_v6: false,
        solicit_reopen: crate::net::Reopen::default(),
        control_reopens: Default::default(),
        later: paths,
        watch: crate::agents::endpoints::paths::PathWatch::default(),
        later_routes: [None; crate::net::LATER_PATHS],
        later_controls: [None; crate::net::LATER_PATHS],
        control_held: [false; crate::net::MAX_CONTROL_GROUPS],
        control_admitted: [None; crate::net::LATER_PATHS + 1],
        identity: None,
        conflated: None,
        register_at: None,
        path_skew: None,
        ttl: 1,
        registration: None,
        users: 1,
        pending_later: [None; crate::net::LATER_PATHS],
        pending_controls: [None; crate::net::LATER_PATHS + 1],
        first_names_address: false,
    }
}

/// #307 review P2-2: an entry serves its stream on its first path and on
/// each later one, and nothing else.
#[test]
fn an_entry_serves_its_stream_on_every_path() {
    use crate::agents::EndpointId;

    let held = entry(1, 6, &[2, 3]);
    for endpoint in [1, 2, 3] {
        assert!(held.serves(EndpointId(endpoint), 6), "{endpoint}");
    }
    assert!(!held.serves(EndpointId(4), 6));
    assert!(!held.serves(EndpointId(2), 7));
    assert_eq!(held.entries(), Some(3));
}

/// #307 review P2-1: the mirror of the receiver's table counts each
/// path's entry: with room for 4, two subscriptions of 2 paths fill it,
/// and a third key is refused.
#[test]
fn the_mirror_counts_every_paths_entry() {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.subscriptions = 4;
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let net = driver.net.as_mut().unwrap();
    net.subscriptions.push(entry(100, 6, &[101]));
    net.subscriptions.push(entry(102, 7, &[103]));
    assert_eq!(
        driver.add_network_subscription(8, &channel(ANY_PORT)),
        Err(crate::error::DriverError::NetworkSubscriptionsFull)
    );
}

/// #307 review P2-2: a first path on an endpoint another subscription of
/// the stream holds as a later path would share its receiver entry:
/// refused, and nothing is left held.
#[test]
fn a_first_path_never_shares_a_later_paths_entry() {
    let mut driver = driver(ThreadingMode::Shared);
    // Open the endpoint as an ordinary subscription of another stream, then
    // make it a later path of stream 6 in the table.
    let other = driver
        .add_network_subscription(9, &channel(ANY_PORT))
        .unwrap();
    let endpoint = other.endpoint();
    let net = driver.net.as_mut().unwrap();
    net.subscriptions.push(entry(200, 6, &[endpoint.0]));
    let held = driver.network_held_endpoints();
    assert_eq!(
        driver.add_network_subscription(6, &channel(ANY_PORT)),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(driver.network_held_endpoints(), held);
}

/// #312 review: a later path on the same endpoint as the subscription's
/// own first path (`paths=[any, any]`) would share its receiver entry: it
/// is skipped and counted, and only one endpoint is held.
#[test]
fn a_later_path_aliasing_the_first_is_skipped() {
    let mut driver = driver(ThreadingMode::Shared);
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let group = SocketAddr::from(([239, 7, 9, 5], free_port()));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let Ok(_subscription) =
        driver.add_network_subscription(6, &path_channel(group, vec![any.clone(), any]))
    else {
        return;
    };
    assert_eq!(driver.network_path_counters().1, 1);
    // The first path and the SOLICIT endpoint (plan 164).
    assert_eq!(driver.network_held_endpoints(), 2);
}

/// #312 review: a new key's later paths count toward the mirror's room:
/// with one entry held and room for two, a key with a later path does not
/// fit, though its first path alone would.
#[test]
fn a_new_keys_later_paths_need_room() {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.subscriptions = 2;
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    driver.net.as_mut().unwrap().assume_isolated_paths();
    driver
        .net
        .as_mut()
        .unwrap()
        .subscriptions
        .push(entry(300, 9, &[]));
    let group = SocketAddr::from(([239, 7, 9, 6], free_port()));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let refused = driver.add_network_subscription(
        6,
        &path_channel(group, vec![any, Interface::Address(LOOPBACK)]),
    );
    // A host that cannot join the first path refuses it earlier.
    if !matches!(refused, Err(crate::error::DriverError::NetworkEndpoint)) {
        assert_eq!(
            refused,
            Err(crate::error::DriverError::NetworkSubscriptionsFull)
        );
    }
}

/// N-4a (network streams over shared terms, resolution 2): an exposed
/// image's lanes follow the remote sender's geometry and the receive
/// owner writes the mapping it was given, so neither the aggregate nor
/// one of its lanes may be reconfigured, and the image stays at its first
/// generation.
/// Before this refusal `reconfigure_aggregate` returned
/// `Ok(Generation(1))`: the lane was sealed for a cutover while the
/// receiver kept writing the old mapping.
#[test]
fn reconfiguring_an_exposed_image_is_refused() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let mut image = None;
    pump(&mut a, &mut b, |_, b| {
        image = b.network_image(10, 3);
        image.is_some()
    });
    let image = image.unwrap();
    let lane = image.lane(Lane::ZERO).unwrap();
    // A reconfiguration any local stream of this geometry accepts.
    let reconfiguration = crate::generations::Reconfiguration {
        term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
        spare_slots: 5,
    };
    let refused = b.reconfigure_aggregate(&image, reconfiguration);
    assert!(
        matches!(refused, Err(crate::error::DriverError::ImageCutover { .. })),
        "{refused:?}"
    );
    let refused = b.reconfigure_stream(lane, reconfiguration);
    assert!(
        matches!(refused, Err(crate::error::DriverError::ImageCutover { .. })),
        "{refused:?}"
    );
    let generations = b.generations(lane).unwrap();
    assert_eq!(generations.len(), 1, "{generations:?}");
    assert_eq!(
        generations[0].generation,
        karyos_sys::term::Generation::default()
    );
    let _ = (a.close_network(), b.close_network());
}

/// A driver of `spare_slots` image spares, on the shared threading mode.
fn image_driver(spare_slots: u8) -> EmbeddedDriver {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.images.spare_slots = spare_slots;
    EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap()
}

/// A remote client of `driver`, admitted with its export ledger.
fn remote_client(driver: &mut EmbeddedDriver) -> (u64, karyos_sys::command_ring::RingProducer) {
    let (producer, consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
    let link = std::sync::Arc::new(karyos_client::link::ClientLink::new());
    let client = driver
        .admit(
            consumer,
            link,
            Some(crate::ledger::Ledger::new(4, 4, 1 << 30)),
        )
        .unwrap();
    (client, producer)
}

/// Writes an `AddSubscription` of `role` on lane 0 of `(stream_id,
/// session_id)`.
fn add_remote_subscription(
    producer: &mut karyos_sys::command_ring::RingProducer,
    sequence: u64,
    (stream_id, session_id): (i32, i32),
    role: karyos_protocol::cnc::SubscriberRole,
) {
    use karyos_protocol::cnc::{Command, MAX_COMMAND_LENGTH, StreamKey};
    let command = Command::AddSubscription {
        sequence,
        stream: StreamKey {
            stream_id,
            session_id,
        },
        lane: Lane::ZERO,
        role,
    };
    let mut bytes = [0u8; MAX_COMMAND_LENGTH];
    let length = command.encode(&mut bytes).unwrap();
    producer.write(command.type_id(), &bytes[..length]).unwrap();
}

/// The grants of remote client `client`.
fn grants(driver: &EmbeddedDriver, client: u64) -> usize {
    driver
        .ledger(client)
        .map_or(0, |ledger| ledger.grants().len())
}

/// An image lane's spare-slot credits (SPEC.md §4, "Admission reserves
/// the worst case": the reservations never exceed `S - C`) are shared by
/// its receive owner, which holds `L = 3` of them, and every optional or
/// observer reader, which takes one. With the template's default five
/// spares (`C = 1`), one optional reader fits per lane, whoever asks: a
/// second one is refused with `ResourcesUnavailable`, from the same
/// client, from another client or in process, while required readers
/// take no credit. One more spare slot admits one more optional reader. A
/// local stream with the same five spares and its one publisher credit
/// admits three.
#[test]
fn an_image_lane_admits_as_many_optional_readers_as_its_spare_credits() {
    use karyos_protocol::cnc::SubscriberRole;
    let image = (10, 3);
    let run = |spare_slots: u8, check: &mut dyn FnMut(&mut EmbeddedDriver)| {
        let mut a = driver(ThreadingMode::Shared);
        let mut b = image_driver(spare_slots);
        let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
        let address = bound(&b, 10);
        let _publication = a
            .add_network_publication(aggregate(10, 3, 1), &channel(address))
            .unwrap();
        pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
        check(&mut b);
        let _ = (a.close_network(), b.close_network());
    };
    let serve = |driver: &mut EmbeddedDriver| {
        for _ in 0..20 {
            let _ = driver.do_work().unwrap();
        }
    };
    // Two optional readers from one remote client: the second is refused.
    run(5, &mut |b| {
        let (client, mut producer) = remote_client(b);
        add_remote_subscription(&mut producer, 1, image, SubscriberRole::Optional);
        add_remote_subscription(&mut producer, 2, image, SubscriberRole::Optional);
        serve(b);
        assert_eq!(grants(b, client), 1, "one client");
    });
    // One optional reader from each of two remote clients: the same.
    run(5, &mut |b| {
        let (first, mut first_producer) = remote_client(b);
        let (second, mut second_producer) = remote_client(b);
        add_remote_subscription(&mut first_producer, 1, image, SubscriberRole::Optional);
        serve(b);
        add_remote_subscription(&mut second_producer, 1, image, SubscriberRole::Optional);
        serve(b);
        assert_eq!((grants(b, first), grants(b, second)), (1, 0), "two clients");
    });
    // In process: the same credit.
    run(5, &mut |b| {
        let handle = b.network_image(10, 3).unwrap();
        let _first = b.subscribe_aggregate(&handle, Role::Optional).unwrap();
        let second = b.subscribe_aggregate(&handle, Role::Optional);
        assert!(second.is_err(), "in process");
    });
    // Required readers take no credit.
    run(5, &mut |b| {
        let (client, mut producer) = remote_client(b);
        for sequence in 1..=3 {
            add_remote_subscription(&mut producer, sequence, image, SubscriberRole::Required);
        }
        serve(b);
        assert_eq!(grants(b, client), 3, "required");
    });
    // One more spare slot, one more optional reader.
    run(6, &mut |b| {
        let (client, mut producer) = remote_client(b);
        for sequence in 1..=3 {
            add_remote_subscription(&mut producer, sequence, image, SubscriberRole::Optional);
        }
        serve(b);
        assert_eq!(grants(b, client), 2, "six spares");
    });
    // A local stream of five spares: its publisher holds one credit.
    let mut local = image_driver(5);
    let mut config = aggregate(20, 1, 1).stream;
    config.buffer.spare_slots = 5;
    let _stream = local.add_stream(config).unwrap();
    let (client, mut producer) = remote_client(&mut local);
    for sequence in 1..=4 {
        add_remote_subscription(&mut producer, sequence, (20, 1), SubscriberRole::Optional);
    }
    serve(&mut local);
    assert_eq!(grants(&local, client), 3, "local stream");
}

/// A driver clock the test moves.
#[derive(Debug, Clone, Default)]
struct ManualClock(std::sync::Arc<std::sync::atomic::AtomicU64>);

impl crate::clock::MonotonicClock for ManualClock {
    fn now(&mut self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Resolution 8 (network streams over shared terms): a remote client's
/// liveness retirement (`serve_liveness`, then `stop_serving`) ends its
/// image grants whose descriptor never left, with its registrations, at
/// once. A grant already sent may still be mapped by a process that only
/// stopped, so it stays charged and pins the retired image's storage
/// until the client's exit proof (its close flag), which ends it; only
/// then is the image reclaimed. The export ledger does not depend on the
/// backing, so a heap driver stands for the IPC driver that grants images
/// from step n3.
#[test]
fn a_liveness_retirement_ends_unsent_image_grants_and_the_exit_proof_the_rest() {
    use karyos_protocol::cnc::{Command, MAX_COMMAND_LENGTH, StreamKey, SubscriberRole};
    let clock = ManualClock::default();
    let mut a = driver(ThreadingMode::Shared);
    let mut b = EmbeddedDriver::with_clock(
        DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                ..NetworkConfig::default()
            }),
            heartbeat_interval: 10,
            client_liveness_timeout: 100,
            ..DriverConfig::default()
        },
        Box::new(clock.clone()),
    )
    .unwrap();
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_some());
    let registrations = b.registrations.len();
    // A remote client, admitted with its export ledger.
    let (mut producer, consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
    let link = std::sync::Arc::new(karyos_client::link::ClientLink::new());
    let client = b
        .admit(
            consumer,
            std::sync::Arc::clone(&link),
            Some(crate::ledger::Ledger::new(4, 4, 1 << 30)),
        )
        .unwrap();
    for sequence in 1..=2 {
        let command = Command::AddSubscription {
            sequence,
            stream: StreamKey {
                stream_id: 10,
                session_id: 3,
            },
            lane: Lane::ZERO,
            role: SubscriberRole::Required,
        };
        let mut bytes = [0u8; MAX_COMMAND_LENGTH];
        let length = command.encode(&mut bytes).unwrap();
        producer.write(command.type_id(), &bytes[..length]).unwrap();
    }
    pump(&mut a, &mut b, |_, b| {
        b.ledger(client)
            .is_some_and(|ledger| ledger.grants().len() == 2)
    });
    let grants = b.ledger(client).unwrap().grants().to_vec();
    let image_stream = grants[0].stream;
    assert!(grants.iter().all(|grant| grant.stream == image_stream));
    assert!(grants.iter().all(|grant| !grant.sent));
    // The first grant's descriptor left; the second is still held.
    b.ledger_mut(client).unwrap().mark_sent(grants[0].export);
    // The client stops beating: its liveness timeout passes.
    clock.0.store(100, std::sync::atomic::Ordering::Relaxed);
    pump(&mut a, &mut b, |_, b| {
        b.ledger(client)
            .is_some_and(|ledger| ledger.grants().len() == 1)
    });
    let left = b.ledger(client).unwrap().grants().to_vec();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].export, grants[0].export, "the sent grant is kept");
    assert_eq!(b.registrations.len(), registrations, "its registrations go");
    // The image retires; the sent grant keeps its stream and storage.
    assert!(b.remove_network_subscription(subscription).unwrap());
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_none());
    for _ in 0..50 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    assert!(b.streams.iter().any(|stream| stream.id == image_stream));
    assert_eq!(b.net.as_ref().unwrap().image_count(), 1);
    assert!(
        b.net.as_ref().unwrap().image_charge() > 0,
        "the sent grant keeps the image's storage charged"
    );
    // The exit proof ends the sent grant: the stream frees and the image
    // is reclaimed.
    link.mark_closed();
    pump(&mut a, &mut b, |_, b| {
        b.net.as_ref().unwrap().image_count() == 0
    });
    assert_eq!(b.net.as_ref().unwrap().image_charge(), 0);
    assert!(b.ledger(client).is_none());
    assert!(b.streams.iter().all(|stream| stream.id != image_stream));
    let _ = (a.close_network(), b.close_network());
}

/// Network streams' terminal bound (network-sessions.md, Liveness and
/// terminal transitions): EOS on each lane's last message names its bound,
/// the image closes cleanly once both lanes' complete prefixes reach it,
/// and the subscriber reads every message, the EOS one marked, then a clean
/// terminal: every lane closed at `EndOfStream`.
#[test]
fn eos_on_every_lane_ends_the_image_cleanly_after_the_last_message() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let publication = a
        .add_network_publication(aggregate(10, 3, 2), &channel(address))
        .unwrap();
    let mut image = None;
    pump(&mut a, &mut b, |_, b| {
        image = b.network_image(10, 3);
        image.is_some()
    });
    let mut reader = b
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lanes = [
        a.publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap(),
        a.publication(publication.lane(Lane::try_new(1).unwrap()).unwrap())
            .unwrap(),
    ];
    let eos = karyos_sys::log_buffer::AppendOptions {
        end_of_stream: true,
        ..karyos_sys::log_buffer::AppendOptions::default()
    };
    // Two messages on lane 0, the second the end; one on lane 1.
    let mut offered = [0u8; 2];
    let plan: [&[(u8, bool)]; 2] = [&[(1, false), (2, true)], &[(3, true)]];
    let mut seen = Vec::new();
    let mut terminal = None;
    pump(&mut a, &mut b, |_, _| {
        for (lane, publication) in lanes.iter_mut().enumerate() {
            while let Some(&(fill, end)) = plan[lane].get(usize::from(offered[lane])) {
                let options = if end {
                    eos
                } else {
                    karyos_sys::log_buffer::AppendOptions::default()
                };
                match publication.offer_with(&[fill; 300], options).unwrap() {
                    OfferOutcome::Accepted { .. } => offered[lane] += 1,
                    _ => break,
                }
            }
        }
        let poll = reader.poll(
            |bytes, lane, info| seen.push((lane.get(), bytes[0], info.end_of_stream)),
            BUDGET,
        );
        if poll.terminal.is_some() {
            terminal = Some(poll);
        }
        terminal.is_some()
    });
    let poll = terminal.unwrap();
    seen.sort_unstable();
    assert_eq!(seen, [(0, 1, false), (0, 2, true), (1, 3, true)]);
    assert!(poll.terminal.unwrap().clean, "{poll:?}");
    for lane in &poll.lanes {
        assert!(
            matches!(
                lane.end,
                Some(karyos_client::aggregate::LaneEnd::Closed {
                    reason: karyos_sys::log_buffer::SealReason::EndOfStream,
                    ..
                })
            ),
            "{lane:?}"
        );
    }
    let receiver = b.net.as_ref().unwrap().receiver_counters().unwrap();
    assert_eq!(
        (receiver.eos_bounds, receiver.images_closed_eos),
        (2, 1),
        "{receiver:?}"
    );
    drop(lanes);
    let _ = (a.close_network(), b.close_network());
}

#[cfg(target_os = "linux")]
mod ipc;

mod start_join;

/// Writes `command` to a remote client's ring.
fn write_command(
    producer: &mut karyos_sys::command_ring::RingProducer,
    command: karyos_protocol::cnc::Command,
) {
    let mut bytes = [0u8; karyos_protocol::cnc::MAX_COMMAND_LENGTH];
    let length = command.encode(&mut bytes).unwrap();
    producer.write(command.type_id(), &bytes[..length]).unwrap();
}

/// The responses `observer` has not read yet.
fn responses(
    observer: &mut karyos_sys::broadcast::BroadcastReceiver,
) -> Vec<karyos_protocol::cnc::Response> {
    let mut out = Vec::new();
    while let karyos_sys::broadcast::Received::Message {
        type_id, payload, ..
    } = observer.receive()
    {
        if let Ok(response) = karyos_protocol::cnc::Response::decode(type_id, payload) {
            out.push(response);
        }
    }
    out
}

/// Every message the driver broadcast that `observer` has not read, as
/// text: responses and events (a closed image's `PublicationClosed`).
fn broadcast(observer: &mut karyos_sys::broadcast::BroadcastReceiver) -> Vec<String> {
    let mut out = Vec::new();
    while let karyos_sys::broadcast::Received::Message {
        type_id, payload, ..
    } = observer.receive()
    {
        if let Ok(response) = karyos_protocol::cnc::Response::decode(type_id, payload) {
            out.push(format!("{response:?}"));
        } else if let Ok(event) = karyos_protocol::cnc::Event::decode(type_id, payload) {
            out.push(format!("{event:?}"));
        } else {
            out.push(format!("type {type_id:#x}"));
        }
    }
    out
}

/// Binding commands to images (`quantstratum-docs:
/// karyos/design/per-source-images.md`, D2-2 and D2-3): with two images
/// of one alias, `AddSubscription` by the alias grants the oldest and
/// `AddImageSubscription` grants the image it names. A local stream's
/// registration, a network publication's, a lane the image lacks and a
/// retiring image are `UnknownStream`, the image registration its detail.
#[test]
fn commands_bind_by_alias_to_the_oldest_image_and_by_registration_to_one() {
    use karyos_protocol::cnc::{Command, ErrorCode, Response, SubscriberRole};

    let mut a = driver(ThreadingMode::Shared);
    let mut c = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = bound(&b, 10);
    let _first = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let _second = c
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    pump(&mut a, &mut b, |_, b| {
        let _ = c.do_work().unwrap();
        b.network_images(10).len() == 2
    });
    // Oldest is the lowest aggregate registration, as `find_stream`
    // takes it, whatever order the images are listed in.
    let mut images: Vec<_> = b
        .network_images(10)
        .into_iter()
        .map(|(image, _)| image)
        .collect();
    images.sort_by_key(crate::embedded::AggregateHandle::registration);
    let [oldest, newest] = images[..] else {
        panic!("two images");
    };
    let local = b.add_aggregate(aggregate(20, 1, 1)).unwrap();
    // A publication with no receiver sends to a socket the test holds.
    let silent = UdpSocket::bind(ANY_PORT).unwrap();
    let publication = b
        .add_network_publication(aggregate(30, 1, 1), &channel(silent.local_addr().unwrap()))
        .unwrap();
    let mut observer = b.broadcast.receiver();
    let (client, mut producer) = remote_client(&mut b);
    // Both publishers stay driven, so neither image goes stale or misses
    // a repair while the commands are served.
    let serve = |a: &mut EmbeddedDriver, c: &mut EmbeddedDriver, b: &mut EmbeddedDriver| {
        for _ in 0..20 {
            let _ = (a.do_work().unwrap(), c.do_work().unwrap());
            let _ = b.do_work().unwrap();
        }
    };
    let image_subscription = |sequence, image, lane| Command::AddImageSubscription {
        sequence,
        image,
        lane: Lane::try_new(lane).unwrap(),
        role: SubscriberRole::Required,
    };
    let live = |b: &EmbeddedDriver| {
        let mut live: Vec<u64> = b
            .network_images(10)
            .iter()
            .map(|(image, _)| image.registration())
            .collect();
        live.sort_unstable();
        live
    };
    assert_eq!(
        live(&b),
        [oldest.registration(), newest.registration()],
        "both images live before the commands"
    );
    add_remote_subscription(&mut producer, 1, (10, 3), SubscriberRole::Required);
    write_command(
        &mut producer,
        image_subscription(2, newest.registration(), 0),
    );
    serve(&mut a, &mut c, &mut b);
    let streams: Vec<u64> = b
        .ledger(client)
        .unwrap()
        .grants()
        .iter()
        .map(|grant| grant.stream)
        .collect();
    // What the driver said while the commands ran (a closed image names
    // its reason there) and the images still live: if the alias missed the
    // oldest, these say why (the test has failed so, rarely, under load).
    let said = broadcast(&mut observer);
    assert_eq!(
        streams,
        [oldest.registration(), newest.registration()],
        "the alias reaches the oldest, the registration its image; live after the \
         commands: {:?}; the driver said: {said:?}",
        live(&b)
    );
    // None of these is an image's live lane.
    let refused = [
        (3, local.registration(), 0),
        (4, publication.registration(), 0),
        (5, newest.registration(), 1),
    ];
    for (sequence, image, lane) in refused {
        write_command(&mut producer, image_subscription(sequence, image, lane));
    }
    serve(&mut a, &mut c, &mut b);
    let mut events = b.broadcast.receiver();
    assert!(b.remove_network_subscription(subscription).unwrap());
    pump(&mut a, &mut b, |_, b| b.network_image(10, 3).is_none());
    // Each image's retirement closes its lane naming the image (D2-3).
    let mut closed = Vec::new();
    while let karyos_sys::broadcast::Received::Message {
        type_id, payload, ..
    } = events.receive()
    {
        if let Ok(karyos_protocol::cnc::Event::PublicationClosed { stream, image, .. }) =
            karyos_protocol::cnc::Event::decode(type_id, payload)
        {
            closed.push((stream.stream_id, image));
        }
    }
    closed.sort_unstable();
    assert_eq!(
        closed,
        [(10, oldest.registration()), (10, newest.registration())]
    );
    write_command(
        &mut producer,
        image_subscription(6, oldest.registration(), 0),
    );
    serve(&mut a, &mut c, &mut b);
    assert_eq!(grants(&b, client), 2, "nothing more granted");
    let errors: Vec<(u64, ErrorCode, u64)> = responses(&mut observer)
        .into_iter()
        .filter_map(|response| match response {
            Response::Error {
                request,
                code,
                detail,
            } => Some((request.sequence, code, detail)),
            _ => None,
        })
        .collect();
    assert_eq!(
        errors,
        [
            (3, ErrorCode::UnknownStream, local.registration()),
            (4, ErrorCode::UnknownStream, publication.registration()),
            (5, ErrorCode::UnknownStream, newest.registration()),
            (6, ErrorCode::UnknownStream, oldest.registration()),
        ]
    );
}

/// A client conductor of the subscribing driver (per-source-images.md,
/// D2-3 and D2-5): a network subscription by URI hears two
/// `ImageAvailable` events for two images of one alias, each naming its
/// image registration and its source, and a plain `add_subscription` by
/// the alias still attaches the oldest image.
#[test]
fn a_conductor_hears_each_image_and_attaches_by_alias_to_the_oldest() {
    use karyos_client::Outcome;
    use karyos_protocol::cnc::{Event, StreamKey, SubscriberRole};

    let mut a = driver(ThreadingMode::Shared);
    let mut c = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let address = SocketAddr::new(LOOPBACK, free_port());
    let mut client = b.connect().unwrap();
    let uri = format!("karyos:udp?endpoint={address}");
    let subscribed = client
        .add_network_subscription(&uri, 10, SubscriberRole::Required)
        .unwrap();
    let _first = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let _second = c
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let mut heard = Vec::new();
    let mut outcomes = Vec::new();
    pump(&mut a, &mut b, |_, _| {
        let _ = c.do_work().unwrap();
        let _ = client.poll(usize::MAX, |completion| outcomes.push(completion));
        for event in client.take_events() {
            if let Event::ImageAvailable {
                stream,
                image,
                source,
                ..
            } = event
            {
                heard.push((stream, image, source));
            }
        }
        heard.len() == 2
    });
    assert!(
        outcomes
            .iter()
            .any(|completion| completion.sequence == subscribed
                && matches!(completion.outcome, Outcome::NetworkSubscription { .. }))
    );
    let alias = StreamKey {
        stream_id: 10,
        session_id: 3,
    };
    heard.sort_unstable_by_key(|(_, image, _)| *image);
    let images: Vec<_> = b
        .network_images(10)
        .into_iter()
        .map(|(handle, source)| (alias, handle.registration(), source))
        .collect();
    assert_eq!(heard, images, "each image with its registration and source");
    let attach = client
        .add_subscription(alias, SubscriberRole::Required)
        .unwrap();
    pump(&mut a, &mut b, |_, _| {
        let _ = c.do_work().unwrap();
        let _ = client.poll(usize::MAX, |completion| outcomes.push(completion));
        outcomes
            .iter()
            .any(|completion| completion.sequence == attach)
    });
    let completion = outcomes
        .iter()
        .find(|completion| completion.sequence == attach)
        .unwrap();
    assert!(matches!(completion.outcome, Outcome::Subscription(_)));
    let oldest = images[0].1;
    assert_eq!(
        b.registrations
            .last()
            .map(crate::commands::Registration::stream),
        Some(oldest),
        "the alias attaches the oldest image"
    );
}

/// Stages of the driver thread of a facade test.
const PUBLISH: u8 = 1;
const REMOVE: u8 = 2;
const STOP: u8 = 3;

/// An in-process facade over driver `b`, which a driver thread serves with
/// a publisher `a`: one image of stream 10 per `PUBLISH`, retired at
/// `REMOVE`. The thread publishes `b`'s registration count.
struct FacadeRig {
    client: karyos_client::Client<karyos_client::ClientConductor>,
    reading: Option<karyos_client::Subscription<karyos_sys::term_bytes::HeapTerms>>,
    stage: std::sync::Arc<std::sync::atomic::AtomicU8>,
    registrations: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    thread: std::thread::JoinHandle<EmbeddedDriver>,
}

impl FacadeRig {
    fn new() -> Self {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

        use karyos_client::{Client, Context, IdleStrategy};
        use karyos_protocol::cnc::StreamId;

        let port = free_port();
        let stage = Arc::new(AtomicU8::new(0));
        let registrations = Arc::new(AtomicUsize::new(0));
        let (send, receive) = std::sync::mpsc::channel();
        let driving = Arc::clone(&stage);
        let counting = Arc::clone(&registrations);
        let thread = std::thread::spawn(move || {
            let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
            send.send(b.connect().unwrap()).unwrap();
            let destination = SocketAddr::new(LOOPBACK, port);
            let mut publication = None;
            loop {
                match driving.load(Ordering::Acquire) {
                    PUBLISH if publication.is_none() => {
                        publication = Some(
                            a.add_network_publication(aggregate(10, 3, 1), &channel(destination))
                                .unwrap(),
                        );
                    }
                    REMOVE => {
                        if let Some(publication) = publication.take() {
                            a.remove_aggregate(&publication).unwrap();
                        }
                    }
                    STOP => break,
                    _ => {}
                }
                let _ = a.do_work().unwrap();
                let _ = b.do_work().unwrap();
                counting.store(b.registrations.len(), Ordering::Release);
                std::thread::sleep(Duration::from_micros(50));
            }
            for _ in 0..50 {
                let _ = b.do_work().unwrap();
            }
            let _ = (a.close_network(), b.close_network());
            b
        });
        let context = Context::builder()
            .idle_strategy(IdleStrategy::Sleep(Duration::from_micros(100)))
            // As long as the waits' deadline: a loaded host can hold the
            // driver thread past a shorter liveness timeout, which ends
            // the client and loses its release.
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap();
        let mut client = Client::with_conductor(receive.recv().unwrap(), context);
        let reading = client
            .add_subscription(
                &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
                StreamId::new(10),
            )
            .unwrap();
        Self {
            client,
            reading: Some(reading),
            stage,
            registrations,
            thread,
        }
    }

    fn stage(&self, stage: u8) {
        self.stage
            .store(stage, std::sync::atomic::Ordering::Release);
    }

    fn registrations(&self) -> usize {
        self.registrations
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Serves the client, and reads its subscription when `read`, until
    /// `done`.
    fn until(&mut self, read: bool, done: &dyn Fn(&Self) -> bool) {
        // A deadline far above any load seen, never a count of services:
        // a loaded host only slows the driver thread.
        let start = std::time::Instant::now();
        while !done(self) {
            assert!(
                start.elapsed() < Duration::from_secs(120),
                "not reached: stage {}, registrations {}, images {:?}",
                self.stage.load(std::sync::atomic::Ordering::Acquire),
                self.registrations(),
                self.reading.as_ref().map(|reading| reading.image_count())
            );
            self.service(read);
        }
    }

    fn service(&mut self, read: bool) {
        let _ = self.client.poll();
        if read && let Some(reading) = self.reading.as_mut() {
            let _ = reading.poll(|_, _| {}, karyos_client::MessageLimit::new(64));
        }
        std::thread::sleep(Duration::from_micros(100));
    }

    /// Serves the client a while, so it releases what was let go of, then
    /// stops the driver thread and asserts that `b` forgot every
    /// registration by the command, none swept.
    fn ends_with_none_swept(mut self) {
        // Until the driver forgot the registration, bounded by a deadline,
        // not by a count of services: under load the release reaches the
        // driver thread later. A sweep would also forget it, so the
        // counter below still tells the command from a sweep. The
        // subscription is still read (karyos#1067): a retired image whose
        // clean end is not positioned yet is held by it and released only
        // at a later poll (`Images::settle_held`), so a subscription no
        // longer read keeps that registration.
        self.until(true, &|rig| rig.registrations() == 0);
        self.stage(STOP);
        let b = self.thread.join().unwrap();
        assert!(b.registrations.is_empty(), "the registration was removed");
        assert_eq!(
            b.counters.value(crate::counters::Event::RegistrationsSwept),
            0,
            "removed by the command, not swept"
        );
        drop((self.reading, self.client));
    }
}

/// The client facade releases a retired image's handle with
/// `RemoveSubscription` (`Connection::release_subscription`), so the driver
/// forgets its registration by the command, not by sweeping a dropped
/// handle: an in-process facade reads one image, the image retires, and
/// the driver ends with no registration and none swept.
#[test]
fn the_facade_removes_a_retired_images_subscription() {
    let mut rig = FacadeRig::new();
    rig.stage(PUBLISH);
    rig.until(true, &|rig| {
        rig.reading.as_ref().is_some_and(|r| r.image_count() == 1)
    });
    rig.until(true, &|rig| rig.registrations() == 1);
    rig.stage(REMOVE);
    rig.until(true, &|rig| {
        rig.reading.as_ref().is_some_and(|r| r.image_count() == 0)
    });
    rig.ends_with_none_swept();
}

/// An image that retires before its subscription ever polled it is
/// released by the client at `ImageUnavailable`, with `RemoveSubscription`,
/// not dropped: the subscription is never read, so the handle is still in
/// the inbox when the image retires.
#[test]
fn the_facade_removes_an_image_retired_before_it_was_read() {
    let mut rig = FacadeRig::new();
    rig.stage(PUBLISH);
    rig.until(false, &|rig| rig.registrations() == 1);
    // The attach's answer reaches the inbox at the client's next services.
    for _ in 0..100 {
        rig.service(false);
    }
    rig.stage(REMOVE);
    rig.until(false, &|rig| rig.registrations() == 0);
    rig.ends_with_none_swept();
}

/// Dropping a network subscription that still reads an image releases the
/// image's handle with `RemoveSubscription`, not by dropping it.
#[test]
fn a_dropped_network_subscription_removes_its_images() {
    let mut rig = FacadeRig::new();
    rig.stage(PUBLISH);
    rig.until(true, &|rig| {
        rig.reading.as_ref().is_some_and(|r| r.image_count() == 1)
    });
    // The driver thread publishes its count after its duty cycle, so the
    // client can hold the image while the count still reads 0: wait for
    // the image's registration before dropping, or the wait below passes
    // on that stale 0 without serving the client, whose release is then
    // never sent (karyos#1067).
    rig.until(true, &|rig| rig.registrations() == 1);
    drop(rig.reading.take());
    rig.until(false, &|rig| rig.registrations() == 0);
    rig.ends_with_none_swept();
}

/// Plan 169: the driver's SOLICIT endpoint is never a data endpoint. A
/// publication with no interface binds the unspecified address on port
/// 0, the same address as the SOLICIT endpoint, and still holds an
/// endpoint of its own: the SOLICITs do not leave from it, nor share its
/// resets and tables.
#[test]
fn a_default_interface_publication_does_not_share_the_solicit_endpoint() {
    let mut driver = driver(ThreadingMode::Shared);
    let sink = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    let _publication = driver
        .add_network_publication(
            aggregate(10, 1, 1),
            &UdpConfig {
                interface: None,
                ..channel(sink.local_addr().unwrap())
            },
        )
        .unwrap();
    assert_eq!(driver.network_held_endpoints(), 1);
    let group = SocketAddr::from(([239, 7, 9, 1], free_port()));
    let multicast = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        ..channel(group)
    };
    // A host without multicast on its default interface cannot join the
    // group: nothing to check there.
    if driver.add_network_subscription(6, &multicast).is_err() {
        crate::test_ports::skipped(
            "host",
            "no multicast on the default interface: the group cannot be joined",
        );
        return;
    }
    let solicit = driver.network_solicit_endpoints();
    assert_eq!(solicit.len(), 1, "{solicit:?}");
    // The publication's, the subscription's and the SOLICIT endpoint.
    assert_eq!(driver.network_held_endpoints(), 3);
}

/// karyos#654 (owner item 8): a channel's `nak-control` enters its paths'
/// groups into the driver's one control group table, beside the
/// configured entries; the same mapping again is accepted, a conflicting
/// one and a ninth entry are refused, typed, and a refusal leaves the
/// table as it was.
#[test]
fn nak_control_maps_through_the_driver_table() {
    use crate::error::DriverError;
    use crate::net::{ControlGroup, MAX_CONTROL_GROUPS};

    let at = |last: u8, port: u16| SocketAddr::from(([239, 7, 0, last], port));
    let mut table = [None; MAX_CONTROL_GROUPS];
    table[0] = Some(ControlGroup {
        data_group: at(1, 4000),
        interface: None,
        control_group: at(2, 4001),
    });
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: table,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let net = driver.net.as_mut().unwrap();
    let multicast = |group, control: Vec<SocketAddr>, paths: Vec<Interface>| UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        nak_control: control,
        paths,
        ..channel(group)
    };
    // The configured mapping, repeated by a URI: accepted, nothing added.
    net.map_nak_control(&multicast(at(1, 4000), vec![at(2, 4001)], Vec::new()))
        .unwrap();
    assert_eq!(net.control_groups().iter().flatten().count(), 1);
    // A conflicting one on the same driver.
    assert_eq!(
        net.map_nak_control(&multicast(at(1, 4000), vec![at(3, 4001)], Vec::new())),
        Err(DriverError::ControlGroupConflict {
            data_group: at(1, 4000),
        })
    );
    // Two paths, each its own group, each its own entry.
    let paths = vec![
        Interface::Address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        Interface::Address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
    ];
    net.map_nak_control(&multicast(
        at(10, 4000),
        vec![at(11, 4001), at(12, 4001)],
        paths.clone(),
    ))
    .unwrap();
    let held: Vec<_> = net.control_groups().iter().flatten().copied().collect();
    assert_eq!(held.len(), 3);
    assert!(held.contains(&ControlGroup {
        data_group: at(10, 4000),
        interface: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        control_group: at(12, 4001),
    }));
    // Fill the table to its eight entries, then a ninth is refused.
    for last in 20..25 {
        net.map_nak_control(&multicast(
            at(last, 4000),
            vec![at(last + 100, 4001)],
            Vec::new(),
        ))
        .unwrap();
    }
    assert_eq!(
        net.control_groups().iter().flatten().count(),
        MAX_CONTROL_GROUPS
    );
    let before = *net.control_groups();
    assert_eq!(
        net.map_nak_control(&multicast(at(30, 4000), vec![at(130, 4001)], Vec::new())),
        Err(DriverError::ControlGroupsFull)
    );
    assert_eq!(*net.control_groups(), before);
    // A count that is not one per path, built without the URI.
    assert_eq!(
        net.map_nak_control(&multicast(at(10, 4000), vec![at(11, 4001)], paths)),
        Err(DriverError::UnsupportedChannel)
    );
    // A channel without the key changes nothing.
    net.map_nak_control(&multicast(at(40, 4000), Vec::new(), Vec::new()))
        .unwrap();
    assert_eq!(*net.control_groups(), before);
}

/// karyos#1056: a channel's `path-skew` is checked once at admission, for
/// a subscription and a publication alike, and every handle of one key
/// asks for the same one.
#[test]
fn path_skew_is_validated_at_admission_and_shared_by_a_key() {
    use crate::error::DriverError;

    let mut b = driver(ThreadingMode::Shared);
    let skewed = |skew: Duration| UdpConfig {
        path_skew: Some(skew),
        ..channel(ANY_PORT)
    };
    let _first = b
        .add_network_subscription(10, &skewed(Duration::from_millis(2)))
        .unwrap();
    // The same key with another skew, or with none, is refused.
    assert_eq!(
        b.add_network_subscription(10, &skewed(Duration::from_millis(3))),
        Err(DriverError::UnsupportedChannel)
    );
    assert_eq!(
        b.add_network_subscription(10, &channel(ANY_PORT)),
        Err(DriverError::UnsupportedChannel)
    );
    // The same one is a second handle of the key.
    let _second = b
        .add_network_subscription(10, &skewed(Duration::from_millis(2)))
        .unwrap();
    // Above 1 s, built without the URI: refused on both sides.
    assert_eq!(
        b.add_network_subscription(11, &skewed(Duration::from_secs(2))),
        Err(DriverError::InvalidConfig)
    );
    assert!(matches!(
        b.add_network_publication(
            aggregate(12, 3, 1),
            &UdpConfig {
                path_skew: Some(Duration::from_secs(2)),
                ..channel(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9))
            }
        ),
        Err(DriverError::InvalidConfig)
    ));
}

/// Whether this host can join an IPv4 multicast group on its default
/// interface: a subscription test that needs the join says so, instead of
/// passing when every add fails (karyos#1086 review).
fn multicast_joins() -> bool {
    let joined =
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).and_then(|socket| {
            socket.join_multicast_v4(&Ipv4Addr::new(239, 8, 99, 1), &Ipv4Addr::UNSPECIFIED)
        });
    if let Err(error) = &joined {
        crate::test_ports::skipped("host", format_args!("no multicast: {error}"));
    }
    joined.is_ok()
}

/// A reliable multicast channel of `group` on the default interface, with
/// `nak_control`.
fn control_channel(group: SocketAddr, nak_control: Vec<SocketAddr>) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: None,
        nak_control,
        ..channel(group)
    }
}

/// karyos#1086: the control group entries channels' `nak-control` adds
/// leave the driver's table with their last subscription, so channels
/// naming nine distinct groups in turn never exhaust its eight entries;
/// the count is visible. Every add must succeed: a host that cannot join
/// a group is detected, not passed through.
#[test]
fn nak_control_entries_leave_with_their_last_subscription() {
    if !multicast_joins() {
        return;
    }
    let mut b = driver(ThreadingMode::Shared);
    assert_eq!(b.network_control_groups_in_use(), 0);
    for n in 0..9u8 {
        // A port of its own: the last key's endpoint may still be retiring.
        let (port, control) = (free_port(), free_port());
        let at = |n: u8, last: u8| {
            SocketAddr::from(([239, 8, n, last], if last == 1 { port } else { control }))
        };
        let added = b.add_network_subscription(
            i32::from(n) + 10,
            &control_channel(at(n, 1), vec![at(n, 2)]),
        );
        // A refused add names the endpoint that could not open and its OS
        // error, so a failure says which bind it was.
        let subscription = added.unwrap_or_else(|error| {
            panic!(
                "{n}: {error:?}; the endpoint that could not open: {:?}",
                b.net.as_ref().unwrap().last_open_failure()
            )
        });
        assert_eq!(b.network_control_groups_in_use(), 1, "{n}");
        assert!(b.remove_network_subscription(subscription).unwrap());
        assert_eq!(b.network_control_groups_in_use(), 0, "{n}");
        // The key's endpoints retire through the agents: their table
        // entries must leave before the next key opens its own.
        for _ in 0..1000 {
            if b.net.as_ref().unwrap().endpoints.is_empty() {
                break;
            }
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(b.net.as_ref().unwrap().endpoints.is_empty(), "{n}");
    }
}

/// karyos#1086 review: an add that fails after its channel's
/// `nak-control` entered the table, here on an interface the host does
/// not have (TEST-NET-1), releases the entry. The endpoint that could not
/// open is recorded with its address and OS error, as the flake
/// diagnostics of `nak_control_entries_leave_with_their_last_subscription`
/// read it.
#[test]
fn a_failed_add_releases_its_nak_control_entry() {
    use crate::agents::endpoints::EndpointError;
    use crate::error::DriverError;

    let mut b = driver(ThreadingMode::Shared);
    let port = free_port();
    let group = SocketAddr::from(([239, 8, 30, 1], port));
    let channel = UdpConfig {
        interface: Some(Interface::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))),
        ..control_channel(
            group,
            vec![SocketAddr::from(([239, 8, 30, 2], free_port()))],
        )
    };
    assert_eq!(
        b.add_network_subscription(30, &channel),
        Err(DriverError::NetworkEndpoint)
    );
    assert_eq!(b.network_control_groups_in_use(), 0);
    let (address, error) = b.net.as_ref().unwrap().last_open_failure().unwrap();
    assert_eq!(address.port(), group.port(), "{address} {error}");
    assert!(
        matches!(
            error,
            EndpointError::Open(karyos_io::backend::OpenError::Os { .. })
        ),
        "an OS error with its errno: {error:?}"
    );
}

/// karyos#1086 review: a key whose channel has no `nak-control` but joins
/// the control group another key's channel mapped holds that entry, so
/// the entry stays while it is joined, and leaves with the last of them.
#[test]
fn a_key_holds_the_control_group_it_joins_without_nak_control() {
    if !multicast_joins() {
        return;
    }
    let mut b = driver(ThreadingMode::Shared);
    let port = free_port();
    let group = SocketAddr::from(([239, 8, 40, 1], port));
    let mapped = control_channel(
        group,
        vec![SocketAddr::from(([239, 8, 40, 2], free_port()))],
    );
    let a = b.add_network_subscription(41, &mapped).unwrap();
    let plain = b
        .add_network_subscription(42, &control_channel(group, Vec::new()))
        .unwrap();
    assert_eq!(b.network_control_groups_in_use(), 1);
    assert!(b.remove_network_subscription(a).unwrap());
    assert_eq!(
        b.network_control_groups_in_use(),
        1,
        "the second key still joins it"
    );
    assert!(b.remove_network_subscription(plain).unwrap());
    assert_eq!(b.network_control_groups_in_use(), 0);
}

/// karyos#1086 review: a two-path subscription's `nak-control` enters one
/// table entry per path, and both leave the table when it closes; a failed
/// add releases both.
#[test]
fn a_two_path_subscriptions_control_groups_leave_together() {
    let mut b = driver(ThreadingMode::Shared);
    b.net.as_mut().unwrap().assume_isolated_paths();
    let at = |last: u8, port: u16| SocketAddr::from(([239, 8, 20, last], port));
    let channel = UdpConfig {
        destination: Destination::Multicast {
            group: at(1, 4000),
            ttl: None,
        },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(LOOPBACK),
        ],
        nak_control: vec![at(2, 4001), at(3, 4001)],
        ..channel(at(1, 4000))
    };
    assert_eq!(b.network_control_groups_in_use(), 0);
    // A host without multicast cannot join: the add fails, and must still
    // release both entries.
    if let Ok(subscription) = b.add_network_subscription(40, &channel) {
        assert_eq!(b.network_control_groups_in_use(), 2);
        assert!(b.remove_network_subscription(subscription).unwrap());
    }
    assert_eq!(b.network_control_groups_in_use(), 0);
}

/// karyos#1086 review: a second handle of a key whose channel names
/// `nak-control` groups the key did not join is refused, typed, and leaves
/// no entry behind; one naming the groups the key joined, or none, shares
/// the key.
#[test]
fn a_second_handle_must_match_the_keys_control_groups() {
    use crate::error::DriverError;

    if !multicast_joins() {
        return;
    }
    let mut b = driver(ThreadingMode::Shared);
    let port = free_port();
    let group = SocketAddr::from(([239, 8, 50, 1], port));
    let control = SocketAddr::from(([239, 8, 50, 2], free_port()));
    let plain = b
        .add_network_subscription(51, &control_channel(group, Vec::new()))
        .unwrap();
    assert_eq!(
        b.add_network_subscription(51, &control_channel(group, vec![control])),
        Err(DriverError::ControlGroupConflict { data_group: group })
    );
    assert_eq!(b.network_control_groups_in_use(), 0);
    let again = b
        .add_network_subscription(51, &control_channel(group, Vec::new()))
        .unwrap();
    assert!(b.remove_network_subscription(again).unwrap());
    assert!(b.remove_network_subscription(plain).unwrap());
    // A key that joined its group, on a port of its own (the first key's
    // endpoint may still be retiring): the same `nak-control`, or none, is
    // a second handle.
    let port = free_port();
    let group = SocketAddr::from(([239, 8, 51, 1], port));
    let control = SocketAddr::from(([239, 8, 51, 2], free_port()));
    let mapped = b
        .add_network_subscription(52, &control_channel(group, vec![control]))
        .unwrap();
    let same = b
        .add_network_subscription(52, &control_channel(group, vec![control]))
        .unwrap();
    let bare = b
        .add_network_subscription(52, &control_channel(group, Vec::new()))
        .unwrap();
    for handle in [bare, same, mapped] {
        assert!(b.remove_network_subscription(handle).unwrap());
    }
    assert_eq!(b.network_control_groups_in_use(), 0);
}

/// karyos#1086 review: a second handle naming the mapping its key's table
/// entry holds is refused when the key's control socket could not open,
/// here because another socket holds the control port: the receiver's
/// entry runs with no control group, so the declaration is not honored.
#[test]
fn a_second_handle_is_refused_when_the_keys_control_join_failed() {
    use crate::error::DriverError;

    if !multicast_joins() {
        return;
    }
    let mut b = driver(ThreadingMode::Shared);
    let port = free_port();
    let taken = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).unwrap();
    let group = SocketAddr::from(([239, 8, 60, 1], port));
    let control = SocketAddr::from(([239, 8, 60, 2], taken.local_addr().unwrap().port()));
    let first = b
        .add_network_subscription(61, &control_channel(group, vec![control]))
        .unwrap();
    assert_eq!(b.network_control_join_failures(), 1);
    assert_eq!(
        b.add_network_subscription(61, &control_channel(group, vec![control])),
        Err(DriverError::ControlGroupConflict { data_group: group })
    );
    assert!(b.remove_network_subscription(first).unwrap());
    assert_eq!(b.network_control_groups_in_use(), 0);
}

/// karyos#1086 review: an unreliable key joins no control group, so a
/// second handle whose channel names `nak-control` is refused, typed, and
/// leaves no entry behind.
#[test]
fn a_second_handle_of_an_unreliable_key_cannot_add_nak_control() {
    use crate::error::DriverError;

    if !multicast_joins() {
        return;
    }
    let mut b = driver(ThreadingMode::Shared);
    let port = free_port();
    let group = SocketAddr::from(([239, 8, 70, 1], port));
    let control = SocketAddr::from(([239, 8, 70, 2], free_port()));
    let unreliable = |nak_control| UdpConfig {
        reliable: false,
        ..control_channel(group, nak_control)
    };
    let first = b
        .add_network_subscription(71, &unreliable(Vec::new()))
        .unwrap();
    assert_eq!(
        b.add_network_subscription(71, &unreliable(vec![control])),
        Err(DriverError::ControlGroupConflict { data_group: group })
    );
    assert_eq!(b.network_control_groups_in_use(), 0);
    assert!(b.remove_network_subscription(first).unwrap());
}

/// Owner item 12 (karyos#624): the sockets backend isolates redundant
/// paths on Linux, so the driver admits a channel with `paths` there with
/// no switch assumed; elsewhere (macOS, until an equivalent isolation test
/// passes) the channel is refused, typed, and counted.
#[test]
fn paths_are_isolated_on_linux_and_refused_elsewhere() {
    let mut driver = driver(ThreadingMode::Shared);
    let isolated = driver.net.as_ref().unwrap().paths_isolated();
    assert_eq!(isolated, cfg!(target_os = "linux"));
    if isolated {
        return;
    }
    let group = SocketAddr::from(([239, 7, 9, 4], free_port()));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let refused = driver.network_path_counters().0;
    assert_eq!(
        driver.add_network_subscription(6, &path_channel(group, vec![any])),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(driver.network_path_counters().0, refused + 1);
}

/// Codex review of #1218 (karyos#624): paths whose addresses resolve to one
/// interface are refused, the same address twice shares its endpoint, and
/// an unresolvable path is refused where the isolation is real.
#[cfg(target_os = "linux")]
#[test]
fn paths_resolving_to_one_interface_are_refused() {
    use super::super::subscribe::paths_on_distinct_interfaces_with;
    let group = SocketAddr::from(([239, 7, 9, 6], 4000));
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let lan = Ipv4Addr::new(10, 1, 0, 5);
    // The group routes through the LAN interface, as Codex's example.
    let owner = |address: IpAddr| Some(if address.is_loopback() { 1 } else { 3 });
    let route = |to: IpAddr| (to == group.ip()).then_some(3);
    let channel = |paths| path_channel(group, paths);
    assert_eq!(
        paths_on_distinct_interfaces_with(
            &channel(vec![any.clone(), Interface::Address(IpAddr::V4(lan))]),
            owner,
            route
        ),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(
        paths_on_distinct_interfaces_with(
            &channel(vec![any.clone(), Interface::Address(LOOPBACK)]),
            owner,
            route
        ),
        Ok(())
    );
    assert_eq!(
        paths_on_distinct_interfaces_with(&channel(vec![any.clone(), any.clone()]), owner, route),
        Ok(())
    );
    assert_eq!(
        paths_on_distinct_interfaces_with(
            &channel(vec![any, Interface::Address(LOOPBACK)]),
            owner,
            |_| None
        ),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
}

/// The same refusal through the driver on this host: the unspecified path
/// and the explicit address of the interface the group routes through are
/// one interface, refused and counted.
#[cfg(target_os = "linux")]
#[test]
fn a_subscription_with_two_paths_on_one_interface_is_refused() {
    let Some(lan) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|probe| {
            probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9))?;
            probe.local_addr()
        })
        .ok()
        .and_then(|local| match local.ip() {
            IpAddr::V4(address) if !address.is_loopback() => Some(address),
            _ => None,
        })
    else {
        crate::test_ports::skipped("host", "no IPv4 address other than the loopback");
        return;
    };
    let group = SocketAddr::from(([239, 7, 9, 7], free_port()));
    let via_group = karyos_io::sockets::path_interface::route_interface(group.ip());
    let of_lan = karyos_io::sockets::path_interface::interface_index(lan.into());
    if via_group.is_none() || via_group != of_lan {
        // The group routes elsewhere on this host: no single interface here.
        crate::test_ports::skipped(
            "host",
            "the group does not route through the interface of this host's address",
        );
        return;
    }
    let mut driver = driver(ThreadingMode::Shared);
    let refused = driver.network_path_counters().0;
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(
        driver.add_network_subscription(
            6,
            &path_channel(group, vec![any, Interface::Address(IpAddr::V4(lan))])
        ),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    assert_eq!(driver.network_path_counters().0, refused + 1);
}

/// karyos#1456, the close of a real network image read on one lane (the
/// facade's reader of lane 0, by a client in the driver's process): who
/// gives up what the close left, and when. An optional subscription of
/// `karyos:udp` under `RejoinPolicy::Close` reads the first message of
/// the image a publisher on another driver sends, then does not poll
/// while the publisher sends more than the image's terms. The poll that
/// closes the image's reader gives up no mapping, and the client's
/// service takes nothing: the reader's link is the driver's to serve.
/// The driver's next duty cycle gives the mapping up, with the image
/// still exposed, still the subscription's and not sealed, and with the
/// application still holding the subscription. Nothing more is given up
/// after it.
#[test]
fn a_one_lane_image_closed_by_its_rejoin_policy_gives_its_mapping_up_at_the_next_duty_cycle() {
    use karyos_client::{Client, Context, MessageLimit, RejoinPolicy, SubscriptionOptions};
    use karyos_protocol::cnc::{StreamId, SubscriberRole};
    use karyos_sys::log_buffer::SealState;

    use crate::embedded::StreamHandle;

    /// The references to the lane's mapping.
    fn mapped(driver: &mut EmbeddedDriver, lane: StreamHandle) -> usize {
        std::sync::Arc::strong_count(&driver.stream(lane).unwrap().buffer)
    }

    /// The head of the image's lane: the end of what the receiver has.
    fn head(driver: &mut EmbeddedDriver, lane: StreamHandle) -> u64 {
        driver.stream(lane).unwrap().conductor.head().unwrap()
    }

    let long = Duration::from_secs(120);
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let port = free_port();
    let mut client = Client::with_conductor(
        b.connect().unwrap(),
        Context::builder().timeout(long).build().unwrap(),
    );
    let options = SubscriptionOptions::new(SubscriberRole::Optional, RejoinPolicy::Close);
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    // The driver runs on this thread: the add waits on another.
    let mut reading = std::thread::scope(|scope| {
        let adding = scope.spawn(|| client.add_subscription_with(&uri, StreamId::new(10), options));
        while !adding.is_finished() {
            let _ = b.do_work().unwrap();
        }
        adding.join().unwrap().unwrap()
    });
    let publication = a
        .add_network_publication(
            aggregate(10, 3, 1),
            &channel(SocketAddr::new(LOOPBACK, port)),
        )
        .unwrap();
    let mut image = None;
    pump(&mut a, &mut b, |_, b| {
        image = b.network_image(10, 3);
        image.is_some()
    });
    let image = image.unwrap();
    let lanes: Vec<_> = image.streams().collect();
    assert_eq!(lanes.len(), 1);
    let lane = lanes[0];
    let mut writer = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    // One message through: the image is the subscription's, and its
    // reader is placed.
    let start = std::time::Instant::now();
    let (mut first, mut seen) = (false, 0u32);
    while seen == 0 {
        assert!(start.elapsed() < long, "no first message");
        first = first
            || matches!(
                writer.offer(b"first").unwrap(),
                OfferOutcome::Accepted { .. }
            );
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = client.poll();
        let _ = reading
            .poll(|_, _| seen += 1, MessageLimit::new(8))
            .unwrap();
    }
    assert_eq!(reading.image_count(), 1);
    let placed = head(&mut b, lane);
    // Six terms of the image while the subscription is not polled: the
    // receiver's window moves on without an optional reader (ADR-0100).
    let payload = [7u8; 1000];
    let lap = 6 * usize::try_from(MIN_TERM_LENGTH).unwrap();
    let (mut sent, start) = (0usize, std::time::Instant::now());
    while sent < lap {
        assert!(start.elapsed() < long, "sent {sent}");
        if matches!(
            writer.offer(&payload).unwrap(),
            OfferOutcome::Accepted { .. }
        ) {
            sent += payload.len();
        }
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    // Until the receiver has it all: the image's head is six terms past
    // the reader, which is lapped whatever the host's pace.
    let (lapped, start) = (
        placed + u64::try_from(lap).unwrap(),
        std::time::Instant::now(),
    );
    while head(&mut b, lane) < lapped {
        assert!(
            start.elapsed() < long,
            "received up to {} of {lapped}",
            head(&mut b, lane)
        );
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    let held = mapped(&mut b, lane);
    let leases = b.live_leases(lane).unwrap();
    let closed = reading.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
    assert!(
        closed
            .stopped
            .is_some_and(|stop| stop.summary.closed_by_overrun.is_some()),
        "{closed:?}"
    );
    // The poll that closed gave up no mapping, and the client's service
    // takes nothing.
    let _ = client.poll();
    assert_eq!(mapped(&mut b, lane), held);
    // One duty cycle of the driver: the reader's mapping is given up,
    // with the image still exposed, not sealed, and the subscription's.
    let _ = b.do_work().unwrap();
    assert_eq!(mapped(&mut b, lane), held - 1);
    assert_eq!(b.network_image(10, 3).as_ref(), Some(&image));
    assert_eq!(b.seal_state(lane).unwrap(), SealState::Active);
    assert_eq!(reading.image_count(), 1);
    // The registration's lease stays the subscription's.
    assert_eq!(b.live_leases(lane).unwrap(), leases);
    // Nothing more is delivered, and nothing more is given up.
    let mut more = 0u32;
    for _ in 0..8 {
        let _ = reading
            .poll(|_, _| more += 1, MessageLimit::new(8))
            .unwrap();
        let _ = client.poll();
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    assert_eq!(more, 0);
    assert_eq!(mapped(&mut b, lane), held - 1);
    drop(reading);
    drop(writer);
    let _ = (a.close_network(), b.close_network());
}

/// karyos#1456: the handle [`EmbeddedDriver::network_image`] gives the
/// embedding program names an image, and removes nothing. A client of
/// driver `b` subscribes to every lane of the images of stream 10 and
/// attaches the two lanes of the image that arrives, one request each.
/// With the driver holding the lane it granted first, and the client not
/// served since, the embedding program asks `b` to remove the image by
/// that handle, and then each of its lanes: all are refused and nothing
/// is sealed. The client's attach goes on, the image is handed over
/// whole, and both lanes deliver. Before, the removal sealed the lanes
/// with no `ImageUnavailable`, and the client handed over the lanes it
/// had.
#[test]
fn an_images_handle_removes_nothing_and_a_client_attaching_its_lanes_gets_them_all() {
    use karyos_client::{
        Client, Context, MessageLimit, RejoinPolicy, SubscriptionLanes, SubscriptionOptions,
    };
    use karyos_protocol::cnc::{StreamId, SubscriberRole};

    use crate::error::DriverError;

    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let port = free_port();
    let mut client = Client::with_conductor(
        b.connect().unwrap(),
        Context::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap(),
    );
    let options = SubscriptionOptions::new(SubscriberRole::Required, RejoinPolicy::default())
        .with_lanes(SubscriptionLanes::Every);
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    // The driver runs on this thread: the add waits on another.
    let mut reading = std::thread::scope(|scope| {
        let adding = scope.spawn(|| client.add_subscription_with(&uri, StreamId::new(10), options));
        while !adding.is_finished() {
            let _ = b.do_work().unwrap();
        }
        adding.join().unwrap().unwrap()
    });
    let publication = a
        .add_network_publication(
            aggregate(10, 3, 2),
            &channel(SocketAddr::new(LOOPBACK, port)),
        )
        .unwrap();
    let mut image = None;
    pump(&mut a, &mut b, |_, b| {
        image = b.network_image(10, 3);
        image.is_some()
    });
    let image = image.unwrap();
    let lanes: Vec<_> = image.streams().collect();
    assert_eq!(lanes.len(), 2);
    let leases = |b: &mut EmbeddedDriver| {
        [
            b.live_leases(lanes[0]).unwrap(),
            b.live_leases(lanes[1]).unwrap(),
        ]
    };
    // The client hears of the image and asks for its lanes; the driver
    // answers. Stopped at the driver's first grant, before the client is
    // served again: the image is not the subscription's yet.
    let idle = leases(&mut b);
    let start = std::time::Instant::now();
    while leases(&mut b) == idle {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "no lane granted"
        );
        let _ = client.poll();
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    assert_eq!(reading.image_count(), 0);
    assert!(matches!(
        b.remove_aggregate(&image),
        Err(DriverError::ImageRemoval { .. })
    ));
    for lane in &lanes {
        assert!(matches!(
            b.remove_stream(*lane),
            Err(DriverError::ImageRemoval { .. })
        ));
        // The seal for a missed deadline is the same door.
        assert!(matches!(
            b.seal_deadline_missed(*lane),
            Err(DriverError::ImageRemoval { .. })
        ));
        assert_eq!(
            b.seal_state(*lane).unwrap(),
            karyos_sys::log_buffer::SealState::Active
        );
    }
    // Nothing was sealed: the image is exposed as it was.
    assert_eq!(b.network_image(10, 3).as_ref(), Some(&image));
    // The attach goes on, and both lanes deliver.
    let mut publications = [
        a.publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap(),
        a.publication(publication.lane(Lane::try_new(1).unwrap()).unwrap())
            .unwrap(),
    ];
    let mut seen = [0u32; 2];
    while seen.contains(&0) {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "delivered {seen:?} of {} images",
            reading.image_count()
        );
        for (lane, publication) in publications.iter_mut().enumerate() {
            let _ = publication
                .offer(&[u8::try_from(lane).unwrap(); 16])
                .unwrap();
        }
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = client.poll();
        let _ = reading
            .poll(
                |bytes, _| seen[usize::from(bytes[0])] += 1,
                MessageLimit::new(8),
            )
            .unwrap();
    }
    assert_eq!(reading.image_count(), 1);
    drop(reading);
    drop(publications);
    let _ = (a.close_network(), b.close_network());
}

fn missing_paths_gauge(driver: &EmbeddedDriver) -> u64 {
    crate::net::e2e::cells(driver, "network paths missing")
        .into_iter()
        .next()
        .map_or(0, |(value, _)| value)
}

/// #1606: a later path refused with `NetworkBusy` (retiring endpoint at
/// that address) is retried from `Network::duty` once the address is
/// free, drops `network paths missing` from 1 to 0, and receives data
/// when the first path is not used.
#[test]
fn later_path_busy_at_add_retries_in_duty_and_receives() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = s1.local_addr().unwrap();
    let p2 = s2.local_addr().unwrap();
    drop((s1, s2));

    let mut b = driver(ThreadingMode::Shared);
    b.net.as_mut().unwrap().assume_isolated_paths();
    // Put `p2` into retiring state on `b`.
    let temp = b.add_network_subscription(99, &channel(p2)).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    // One duty cycle moves `p2` from `send_endpoints` into `retiring`.
    let _ = b.do_work().unwrap();

    // Add paired 2-path subscription while `p2` is retiring: path 2 hits
    // `NetworkBusy`, is kept as pending, and `network paths missing` == 1.
    // Push the retry deadline far into the future so the first do_work()
    // cannot fire it; read the gauge, then make the retry due.
    let paired = paired_channel(&format!("eth1@{p1};eth2@{p2}"));
    let sub = b.add_network_subscription(10, &paired).unwrap();
    b.net.as_mut().unwrap().set_pending_later_next_try(0, u64::MAX);
    assert_eq!(b.network_path_counters().1, 0);
    let _ = b.do_work().unwrap();
    assert_eq!(missing_paths_gauge(&b), 1);
    b.net.as_mut().unwrap().set_pending_later_next_try(0, 0);

    // Wait past the retry interval while `b.do_work()` retires `temp` and
    // opens `p2`.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while missing_paths_gauge(&b) != 0 && std::time::Instant::now() < deadline {
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(missing_paths_gauge(&b), 0);
    assert_eq!(b.network_path_counters().1, 0);

    // Send only to `p2` (first path `p1` is never sent to) and verify `b`
    // receives over the retried second path.
    let mut a = driver(ThreadingMode::Shared);
    let pub_handle = a
        .add_network_publication(aggregate(10, 3, 1), &channel(p2))
        .unwrap();
    let wait_img = std::time::Instant::now() + Duration::from_secs(5);
    let mut image = None;
    while image.is_none() && std::time::Instant::now() < wait_img {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        image = b.network_image(10, 3);
    }
    let image = image.expect("image should install over retried second path");
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a.publication(pub_handle.lane(Lane::ZERO).unwrap()).unwrap();
    let mut sent = 0u32;
    let mut seen = 0u32;
    let wait_msg = std::time::Instant::now() + Duration::from_secs(5);
    while seen < 4 && std::time::Instant::now() < wait_msg {
        if sent < 4
            && matches!(
                lane.offer(&sent.to_le_bytes()).unwrap(),
                OfferOutcome::Accepted { .. }
            )
        {
            sent += 1;
        }
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = reader.poll(
            |bytes, _, _| {
                assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), seen);
                seen += 1;
            },
            BUDGET,
        );
    }
    assert_eq!(seen, 4);
    drop(reader);
    drop(lane);
    b.remove_network_subscription(sub).unwrap();
    let _ = (a.close_network(), b.close_network());
}

/// #1606: a later multicast path that is pending retry and, when retried,
/// is on the same interface as a held path is counted as a failure and not
/// retried again (`paths_apart` runs on the retry, not only at add time).
#[test]
fn later_path_busy_at_add_refused_by_paths_apart_at_retry() {
    if !multicast_joins() {
        return;
    }
    let port = free_port();
    let group: SocketAddr = format!("239.7.1.1:{port}").parse().unwrap();
    // Both paths name the loopback address so they land on the same interface.
    let sub_channel = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: Some(Interface::Address(LOOPBACK)),
        paths: vec![Interface::Address(LOOPBACK), Interface::Address(LOOPBACK)],
        ..channel(group)
    };

    // Hold the port until after add so the later path hits NetworkBusy.
    let busy_sock = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let mut b = driver(ThreadingMode::Shared);
    b.net.as_mut().unwrap().assume_isolated_paths();

    let sub = b.add_network_subscription(10, &sub_channel);
    // Release the port so the retry can open the endpoint.
    drop(busy_sock);
    let Ok(sub) = sub else {
        crate::test_ports::skipped(
            "host",
            "later_path_busy_at_add_refused_by_paths_apart_at_retry: first path cannot join",
        );
        return;
    };
    // Push the retry deadline far out so the first do_work() cannot fire it;
    // read the gauge after the counter update, then make the retry due.
    b.net.as_mut().unwrap().set_pending_later_next_try(0, u64::MAX);
    let _ = b.do_work().unwrap();
    let missing = missing_paths_gauge(&b);
    if missing == 0 {
        // Port was not busy at add: nothing to test on this run; skip.
        b.remove_network_subscription(sub).unwrap();
        let _ = b.close_network();
        return;
    }
    assert_eq!(missing, 1);
    b.net.as_mut().unwrap().set_pending_later_next_try(0, 0);
    let (refused_before, _) = b.network_path_counters();

    // Run until the pending path is resolved (retried and refused by paths_apart).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while missing_paths_gauge(&b) != 0 && std::time::Instant::now() < deadline {
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let (refused_after, _) = b.network_path_counters();
    assert_eq!(missing_paths_gauge(&b), 0);
    assert!(
        refused_after > refused_before,
        "paths_apart check at retry should count a failure"
    );

    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606: a NAK control group refused with `NetworkBusy` at add is
/// retried in `Network::duty` and attached via `SetControlGroup` once the
/// endpoint finishes retiring.
#[test]
fn control_group_busy_at_add_retries_in_duty() {
    if !multicast_joins() {
        return;
    }
    let data_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ctrl_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let data_port = data_sock.local_addr().unwrap().port();
    let ctrl_port = ctrl_sock.local_addr().unwrap().port();
    drop((data_sock, ctrl_sock));

    let group: SocketAddr = format!("239.1.2.3:{data_port}").parse().unwrap();
    let control_group: SocketAddr = format!("239.1.2.4:{ctrl_port}").parse().unwrap();
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: [
                Some(crate::net::ControlGroup {
                    data_group: group,
                    control_group,
                    interface: Some(LOOPBACK),
                }),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ],
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let multicast = |group_addr, reliable| UdpConfig {
        destination: Destination::Multicast {
            group: group_addr,
            ttl: None,
        },
        interface: Some(Interface::Address(LOOPBACK)),
        reliable,
        ..channel(group_addr)
    };
    let temp = b
        .add_network_subscription(98, &multicast(control_group, false))
        .unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let sub = b
        .add_network_subscription(10, &multicast(group, true))
        .unwrap();
    assert_eq!(
        b.network_control_join_failures(),
        0,
        "last_open_failure={:?}",
        b.net.as_ref().and_then(|n| n.last_open_failure.as_ref())
    );
    // Pump past the retry interval so the control group retires and
    // attaches via `SetControlGroup`.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut attached = false;
    while std::time::Instant::now() < deadline {
        let _ = b.do_work().unwrap();
        if b.net
            .as_ref()
            .is_some_and(|n| n.subscriptions[0].control.is_some())
        {
            attached = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(attached, "control group did not attach after retiring");
    assert_eq!(
        b.network_control_join_failures(),
        0,
        "last_open_failure={:?}",
        b.net.as_ref().and_then(|n| n.last_open_failure.as_ref())
    );
    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606: a pending later path reserves capacity in `entries()` so another
/// subscription cannot overfill `subscription_capacity` before the retry
/// succeeds.
#[test]
fn pending_later_path_reserves_subscription_capacity() {
    let p1 = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let p2 = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let p3 = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();

    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            agents: crate::agents::AgentConfig {
                subscriptions: 2,
                ..crate::agents::AgentConfig::default()
            },
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    b.net.as_mut().unwrap().assume_isolated_paths();

    // Hold `p2` then remove it so `p2` is retiring (`NetworkBusy`) when
    // `p1` + `p2` paired subscription is added.
    let temp = b.add_network_subscription(99, &channel(p2)).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let paired = paired_channel(&format!("eth1@{p1};eth2@{p2}"));
    let sub = b.add_network_subscription(10, &paired).unwrap();
    assert!(
        b.net.as_ref().unwrap().subscriptions[0].pending_later[0].is_some(),
        "p2 should be pending retry"
    );

    // Capacity is 2 (1 for p1 + 1 reserved for pending p2), so a third
    // subscription must be rejected with NetworkSubscriptionsFull.
    assert_eq!(
        b.add_network_subscription(11, &channel(p3)),
        Err(crate::DriverError::NetworkSubscriptionsFull)
    );

    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606: a second handle naming `nak-control` while the first handle's
/// control group join is still pending returns `NetworkBusy` instead of
/// `ControlGroupConflict`.
#[test]
fn second_handle_with_nak_control_while_pending_returns_busy() {
    if !multicast_joins() {
        return;
    }
    let data_port = free_port();
    let ctrl_port = free_port();
    let group: SocketAddr = format!("239.1.2.5:{data_port}").parse().unwrap();
    let control_group: SocketAddr = format!("239.1.2.6:{ctrl_port}").parse().unwrap();

    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: [
                Some(crate::net::ControlGroup {
                    data_group: group,
                    control_group,
                    interface: Some(LOOPBACK),
                }),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ],
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let multicast = |group_addr, reliable| UdpConfig {
        destination: Destination::Multicast {
            group: group_addr,
            ttl: None,
        },
        interface: Some(Interface::Address(LOOPBACK)),
        reliable,
        ..channel(group_addr)
    };

    let temp = b
        .add_network_subscription(98, &multicast(control_group, false))
        .unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let sub = b
        .add_network_subscription(10, &multicast(group, true))
        .unwrap();
    assert!(
        b.net.as_ref().unwrap().subscriptions[0].pending_controls[0].is_some(),
        "control group should be pending retry"
    );
    let mut second = multicast(group, true);
    second.nak_control = vec![control_group];
    assert_eq!(
        b.add_network_subscription(10, &second),
        Err(crate::DriverError::NetworkBusy)
    );

    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606: removing a subscription ends pending later-path retries and
/// clears `network paths missing` back to 0.
#[test]
fn removing_subscription_stops_pending_later_retries() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = s1.local_addr().unwrap();
    let p2 = s2.local_addr().unwrap();
    drop((s1, s2));

    let mut b = driver(ThreadingMode::Shared);
    b.net.as_mut().unwrap().assume_isolated_paths();
    let temp = b.add_network_subscription(97, &channel(p2)).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    // Push the retry deadline far into the future so the first do_work()
    // cannot fire it; read the gauge, then remove the subscription.
    let paired = paired_channel(&format!("eth1@{p1};eth2@{p2}"));
    let sub = b.add_network_subscription(10, &paired).unwrap();
    b.net.as_mut().unwrap().set_pending_later_next_try(0, u64::MAX);
    let _ = b.do_work().unwrap();
    assert_eq!(missing_paths_gauge(&b), 1);
    b.remove_network_subscription(sub).unwrap();
    let _ = b.do_work().unwrap();
    assert_eq!(missing_paths_gauge(&b), 0);
    assert_eq!(b.network_path_counters().1, 0);
    let _ = b.close_network();
}

/// #1606: a later path that never opens reaches the bounded retry limit,
/// counts one failure, stops retrying, and leaves the first path intact.
#[test]
fn exhausted_later_path_retries_stop_and_count_failure() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = s1.local_addr().unwrap();
    let p2 = s2.local_addr().unwrap();
    drop((s1, s2));

    let mut b = driver(ThreadingMode::Shared);
    let net = b.net.as_mut().unwrap();
    net.assume_isolated_paths();

    // Hold `p2` in retiring state via a temporary subscription, then add
    // the 2-path subscription so path 2 is pending.
    let temp = b.add_network_subscription(96, &channel(p2)).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let paired = paired_channel(&format!("eth1@{p1};eth2@{p2}"));
    let sub = b.add_network_subscription(10, &paired).unwrap();
    // Advance the pending attempt counter to one before the bound and keep
    // `p2` unopenable by binding an external UDP socket to `p2` once the
    // retiring endpoint closes, or forcing `attempts` at the bound.
    let net = b.net.as_mut().unwrap();
    let pending = net.subscriptions[0].pending_later[0].as_mut().unwrap();
    pending.attempts = crate::net::LATER_RETRY_MAX_ATTEMPTS - 1;
    pending.next_try_ns = 0;
    // Keep `p2` returning `NetworkBusy` by still having `temp` retiring
    // (don't poll `endpoints` to completion yet; call `retry_later_subscriptions`
    // directly with `now = 1`).
    net.retry_later_subscriptions(1);
    assert!(net.subscriptions[0].pending_later[0].is_none());
    assert_eq!(net.path_counters().1, 1);
    // Subsequent retries do not increment `path_failures` further, and the
    // first path remains open.
    net.retry_later_subscriptions(1_000_000_000);
    assert_eq!(net.path_counters().1, 1);
    assert!(net.subscriptions[0].later[0].is_none());
    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606 R2: when a second `AddSubscription` on the same channel is refused
/// because the receiver's ring is full (`NetworkBusy`), it must not leak a
/// reference in the control group table; removing the first subscription drops
/// `network_control_groups_in_use()` back to 0.
#[test]
fn refused_add_after_control_hold_releases_control_group_slot() {
    if !multicast_joins() {
        return;
    }
    let data_port = free_port();
    let ctrl_port = free_port();
    let group: SocketAddr = format!("239.1.2.7:{data_port}").parse().unwrap();
    let control_group: SocketAddr = format!("239.1.2.8:{ctrl_port}").parse().unwrap();

    let mut b = driver(ThreadingMode::Shared);
    let mut cfg = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: Some(Interface::Address(LOOPBACK)),
        reliable: true,
        ..channel(group)
    };
    cfg.nak_control = vec![control_group];

    let sub1 = b.add_network_subscription(10, &cfg).unwrap();
    assert_eq!(b.network_control_groups_in_use(), 1);

    assert!(b.net.as_ref().unwrap().fill_receiver_ring() > 0);
    assert_eq!(
        b.add_network_subscription(11, &cfg),
        Err(crate::DriverError::NetworkBusy)
    );

    // Drain the full receiver ring before removing `sub1`.
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(sub1).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.network_control_groups_in_use(), 0);
    let _ = b.close_network();
}

/// #1606 R2: a pending later path retains its `later_controls` configuration
/// so its NAK control group can still be joined when the later path retries.
#[test]
fn later_path_control_group_is_retained_for_retry() {
    if !multicast_joins() {
        return;
    }
    let data_port = free_port();
    let ctrl_port1 = free_port();
    let ctrl_port2 = free_port();
    let g1: SocketAddr = format!("239.1.2.9:{data_port}").parse().unwrap();
    let first_control: SocketAddr = format!("239.1.2.10:{ctrl_port1}").parse().unwrap();
    let second_control: SocketAddr = format!("239.1.2.11:{ctrl_port2}").parse().unwrap();

    let mut b = driver(ThreadingMode::Shared);
    b.net.as_mut().unwrap().assume_isolated_paths();

    // Let `second_control` retire so the later path's control group opens
    // into a pending retry.
    let ctrl_only = UdpConfig {
        destination: Destination::Multicast {
            group: second_control,
            ttl: None,
        },
        interface: Some(Interface::Address(LOOPBACK)),
        reliable: false,
        ..channel(second_control)
    };
    let temp = b.add_network_subscription(95, &ctrl_only).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let paired = UdpConfig {
        destination: Destination::Multicast {
            group: g1,
            ttl: None,
        },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(LOOPBACK),
        ],
        reliable: true,
        nak_control: vec![first_control, second_control],
        ..channel(g1)
    };
    let sub = b.add_network_subscription(10, &paired).unwrap();
    if b.network_path_counters().1 > 0 {
        // macOS std sockets bind no two sockets to one port for the same
        // multicast group; on Linux both paths open.
        crate::test_ports::skipped(
            "host",
            "later_path_control_group_is_retained_for_retry: later path failed on this host",
        );
        b.remove_network_subscription(sub).unwrap();
        let _ = b.close_network();
        return;
    }
    let entry = &b.net.as_ref().unwrap().subscriptions[0];
    assert!(entry.later[0].is_some(), "later path must be open");
    assert!(
        entry.pending_controls[1].is_some(),
        "later path control group must be pending retry"
    );
    for _ in 0..30 {
        let _ = b.do_work().unwrap();
        if b.net.as_ref().unwrap().subscriptions[0].later_controls[0].is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        b.net.as_ref().unwrap().subscriptions[0].later_controls[0].is_some(),
        "later path control group must join on retry"
    );
    b.remove_network_subscription(sub).unwrap();
    let _ = b.close_network();
}

/// #1606 R2: when the receiver ring is full during `Endpoints::open`,
/// `add_network_subscription` returns `NetworkBusy` (not `NetworkEndpoint`).
#[test]
fn full_receiver_ring_on_endpoint_open_returns_network_busy() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = s1.local_addr().unwrap();
    drop(s1);

    let mut b = driver(ThreadingMode::Shared);
    assert!(b.net.as_ref().unwrap().fill_receiver_ring() > 0);
    assert_eq!(
        b.add_network_subscription(10, &channel(p1)),
        Err(crate::DriverError::NetworkBusy)
    );
    assert_eq!(b.network_path_counters().1, 0);
    let _ = b.close_network();
}

/// #1606 R2: a pending control group join holds its table slot while waiting
/// so removing an earlier key does not drop the slot for another pending key.
#[test]
fn pending_control_group_holds_table_slot_until_removed() {
    if !multicast_joins() {
        return;
    }
    let data_port = free_port();
    let ctrl_port = free_port();
    let group: SocketAddr = format!("239.1.2.12:{data_port}").parse().unwrap();
    let control_group: SocketAddr = format!("239.1.2.13:{ctrl_port}").parse().unwrap();

    let mut b = driver(ThreadingMode::Shared);
    let multicast = |group_addr, reliable, with_ctrl: bool| {
        let mut cfg = UdpConfig {
            destination: Destination::Multicast {
                group: group_addr,
                ttl: None,
            },
            interface: Some(Interface::Address(LOOPBACK)),
            reliable,
            ..channel(group_addr)
        };
        if with_ctrl {
            cfg.nak_control = vec![control_group];
        }
        cfg
    };

    let temp = b
        .add_network_subscription(94, &multicast(control_group, false, false))
        .unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    b.remove_network_subscription(temp).unwrap();
    let _ = b.do_work().unwrap();

    let sub1 = b
        .add_network_subscription(10, &multicast(group, true, true))
        .unwrap();
    assert_eq!(b.network_control_groups_in_use(), 1);
    let sub2 = b
        .add_network_subscription(11, &multicast(group, true, false))
        .unwrap();
    assert_eq!(b.network_control_groups_in_use(), 1);

    b.remove_network_subscription(sub1).unwrap();
    for _ in 0..10 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.network_control_groups_in_use(), 1);

    b.remove_network_subscription(sub2).unwrap();
    for _ in 0..20 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(b.network_control_groups_in_use(), 0);
    let _ = b.close_network();
}
