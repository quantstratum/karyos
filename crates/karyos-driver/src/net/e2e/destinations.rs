// SPDX-License-Identifier: Apache-2.0

//! Multi-destination unicast end to end, the manual-mode first sends
//! (`quantstratum-docs: karyos/design/multi-destination-unicast.md`;
//! ADR-0056, ADR-0082; karyos#630): one publication sends every datagram
//! over unicast to each configured destination, each with its own
//! establishment, SMs and image, on loopback with no multicast at all. A
//! required destination bounds the sender, a slow optional one is removed
//! without stalling the others (MD-7), and a retransmission goes only to
//! the destination that asked (MD-8). Dynamic registration is refused.

use std::net::{SocketAddr, UdpSocket};

use karyos_client::OfferOutcome;
use karyos_client::aggregate::LaneEnd;
use karyos_protocol::channel::{
    ControlMode, Destination, FlowControl, Interface, Security, UdpConfig,
};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{Role, SealReason};
use karyos_sys::sizing::DEFAULT_MTU;

use super::{
    ANY_PORT, BUDGET, LOOPBACK, aggregate, bound, channel, driver, driver_with, pump, stepped_clock,
};
use crate::agents::ThreadingMode;
use crate::embedded::EmbeddedDriver;
use crate::error::DriverError;
use crate::membership::{PublicationRoles, ReceiverIdentity, Strategy};

/// A manual multi-destination channel to `destinations`.
pub(super) fn destinations(destinations: &[SocketAddr], reliable: bool) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::MultiDestination {
            destinations: destinations.to_vec(),
            control: None,
            mode: ControlMode::Manual,
        },
        interface: Some(Interface::Address(LOOPBACK)),
        paths: Vec::new(),
        reliable,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

/// Loopback addresses no receiver can bind while this is held: each is
/// the ephemeral port of a socket kept open (karyos#900). A fixed port
/// can be one a receiver drew from the same ephemeral range, which turns
/// an expected `Added` into `Present`.
struct Reserved {
    sockets: Vec<UdpSocket>,
}

impl Reserved {
    /// `count` reserved loopback ports.
    fn new(count: usize) -> Self {
        let sockets = (0..count)
            .map(|_| UdpSocket::bind(SocketAddr::from((LOOPBACK, 0))).unwrap())
            .collect();
        Self { sockets }
    }

    /// The `index`th reserved address.
    fn at(&self, index: usize) -> SocketAddr {
        self.sockets[index].local_addr().unwrap()
    }
}

/// Receivers on their own drivers, each subscribed to stream 10 on any
/// port, with the addresses they bound.
fn receivers(count: usize) -> (Vec<EmbeddedDriver>, Vec<SocketAddr>) {
    receivers_on(count, false)
}

/// [`receivers`] on reliable or unreliable subscriptions.
pub(super) fn receivers_on(count: usize, reliable: bool) -> (Vec<EmbeddedDriver>, Vec<SocketAddr>) {
    receivers_as(count, reliable, None)
}

/// [`receivers_on`], every one with the same configured `identity`, or
/// without one: the first image of each driver has the same id then too.
fn receivers_as(
    count: usize,
    reliable: bool,
    identity: Option<ReceiverIdentity>,
) -> (Vec<EmbeddedDriver>, Vec<SocketAddr>) {
    let mut drivers = Vec::with_capacity(count);
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let mut receiver = driver(ThreadingMode::Shared);
        subscribe(&mut receiver, &channel(ANY_PORT, reliable), identity);
        addresses.push(bound(&receiver, 10));
        drivers.push(receiver);
    }
    (drivers, addresses)
}

/// Subscribes `receiver` to stream 10 on `channel`, as `identity` if it is
/// given one.
fn subscribe(
    receiver: &mut EmbeddedDriver,
    channel: &UdpConfig,
    identity: Option<ReceiverIdentity>,
) {
    let _ = match identity {
        None => receiver.add_network_subscription(10, channel),
        Some(identity) => receiver.add_network_subscription_as(10, channel, identity),
    }
    .unwrap();
}

/// The identity `receiver_id` in the group `group_tag`.
fn identity(receiver_id: u64, group_tag: u64) -> ReceiverIdentity {
    ReceiverIdentity {
        receiver_id: core::num::NonZeroU64::new(receiver_id).unwrap(),
        group_tag,
    }
}

/// The status messages of restarted required receivers `a` refused, as an
/// operator reads them.
fn refused_restarts(a: &EmbeddedDriver) -> u64 {
    super::cells(a, "status messages refused boot changed")[0].0
}

/// karyos#1605: receivers of one id, the default one or a configured one,
/// are different receivers at different destinations. A publication sends
/// to all of them when the required one joins last and when every one is
/// required, and no status message is refused as a restart.
#[test]
fn required_destinations_with_one_receiver_id_all_receive() {
    use karyos_protocol::cnc::NetworkAdmission;

    let strategies = [
        None,
        Some((Strategy::Min, FlowControl::Min)),
        Some((Strategy::Max, FlowControl::Max)),
        Some((Strategy::Tagged(9), FlowControl::Tagged(9))),
    ];
    for strategy in strategies {
        let tagged = matches!(strategy, Some((Strategy::Tagged(_), _)));
        let tag = if tagged { 9 } else { 0 };
        for identity in [None, Some(identity(5, tag))] {
            // A group's members need a configured id.
            if tagged && identity.is_none() {
                continue;
            }
            for all_required in [false, true] {
                let case = format!("{strategy:?} {identity:?} all required {all_required}");
                let mut a = driver(ThreadingMode::Shared);
                let (mut receivers, addresses) = receivers_as(3, true, identity);
                let mut channel = destinations(&addresses, true);
                channel.flow_control = strategy.map(|(_, flow)| flow);
                let roles = strategy.map(|(strategy, _)| PublicationRoles {
                    strategy,
                    required: Vec::new(),
                    tags: if tagged { vec![(5, 9)] } else { Vec::new() },
                });
                let required = if all_required {
                    &addresses[..]
                } else {
                    &addresses[2..]
                };
                let publication = a
                    .add_network_publication_with_destinations(
                        aggregate(10, 3, 1),
                        &channel,
                        roles,
                        required,
                    )
                    .unwrap();
                // They join one after the other, the last one required.
                let mut images = Vec::new();
                for at in 0..receivers.len() {
                    let last = at + 1 == receivers.len();
                    let mut running: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
                        .chain(receivers[..=at].iter_mut())
                        .collect();
                    pump(&mut running, |drivers| {
                        assert_eq!(refused_restarts(drivers[0]), 0, "{case}: {at} joins");
                        let sender = drivers[0].net.as_ref().unwrap().sender_counters().unwrap();
                        let open = drivers[0].network_publication_admission(&publication)
                            == Some(NetworkAdmission::Open);
                        assert!(last || !open, "{case}: open without the last one");
                        drivers[at + 1].network_image(10, 3).is_some()
                            && sender.sm_accepted > 0
                            && open == last
                    });
                    images.push(receivers[at].network_image(10, 3).unwrap());
                }
                let mut readers: Vec<_> = receivers
                    .iter_mut()
                    .zip(&images)
                    .map(|(receiver, image)| {
                        receiver.subscribe_aggregate(image, Role::Required).unwrap()
                    })
                    .collect();
                let mut lane = a
                    .publication(publication.lane(Lane::ZERO).unwrap())
                    .unwrap();
                let (mut sent, mut seen) = (0u32, vec![0u32; receivers.len()]);
                let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
                    .chain(receivers.iter_mut())
                    .collect();
                pump(&mut all, |_| {
                    while sent < 32 {
                        match lane.offer(&sent.to_le_bytes()).unwrap() {
                            OfferOutcome::Accepted { .. } => sent += 1,
                            _ => break,
                        }
                    }
                    for (reader, seen) in readers.iter_mut().zip(seen.iter_mut()) {
                        let _ = reader.poll(
                            |bytes, _, _| {
                                assert_eq!(bytes, seen.to_le_bytes(), "{case}");
                                *seen += 1;
                            },
                            BUDGET,
                        );
                    }
                    seen.iter().all(|seen| *seen == 32)
                });
                assert_eq!(refused_restarts(&a), 0, "{case}");
            }
        }
    }
}

/// karyos#900: a reserved address is never one a receiver bound, and no
/// receiver can bind it while it is held.
#[test]
fn a_reserved_destination_is_never_a_receivers_port() {
    let (_receivers, addresses) = receivers(4);
    let reserved = Reserved::new(8);
    for index in 0..8 {
        let address = reserved.at(index);
        assert!(!addresses.contains(&address), "{address} is a receiver's");
        assert!(UdpSocket::bind(address).is_err(), "{address} is free");
    }
    let (_late, late) = receivers(4);
    for index in 0..8 {
        assert!(!late.contains(&reserved.at(index)));
    }
}

/// One publication reaches three unicast destinations, each through its
/// own image, every message once and in order.
#[test]
fn a_publication_reaches_every_destination_through_its_own_image() {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(3);
    let publication = a
        .add_network_publication(aggregate(10, 3, 1), &destinations(&addresses, false))
        .unwrap();
    let mut images = vec![None; receivers.len()];
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            for (image, receiver) in images.iter_mut().zip(drivers.iter().skip(1)) {
                *image = receiver.network_image(10, 3);
            }
            images.iter().all(Option::is_some)
        });
    }
    let mut readers: Vec<_> = receivers
        .iter_mut()
        .zip(&images)
        .map(|(receiver, image)| {
            receiver
                .subscribe_aggregate(image.as_ref().unwrap(), Role::Required)
                .unwrap()
        })
        .collect();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, vec![0u32; receivers.len()]);
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |_| {
        while sent < 128 {
            let mut payload = [0u8; 1000];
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
                BUDGET,
            );
        }
        seen.iter().all(|seen| *seen == 128)
    });
}

/// A required destination bounds the sender: under `fc=max`, with the
/// required receiver's subscriber stopped, the publisher is back
/// pressured once that receiver's window is used, while the optional
/// receiver keeps consuming.
#[test]
fn a_required_destination_bounds_the_sender() {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(2);
    let mut channel = destinations(&addresses, false);
    channel.flow_control = Some(FlowControl::Max);
    let publication = a
        .add_network_publication_with_destinations(
            aggregate(10, 3, 1),
            &channel,
            Some(PublicationRoles {
                strategy: Strategy::Max,
                required: Vec::new(),
                tags: Vec::new(),
            }),
            &addresses[..1],
        )
        .unwrap();
    let mut images = vec![None; receivers.len()];
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            for (image, receiver) in images.iter_mut().zip(drivers.iter().skip(1)) {
                *image = receiver.network_image(10, 3);
            }
            images.iter().all(Option::is_some)
        });
    }
    // The required receiver's subscriber never polls: its consumption
    // stays at its join.
    let _stalled = receivers[0]
        .subscribe_aggregate(images[0].as_ref().unwrap(), Role::Required)
        .unwrap();
    let mut optional = receivers[1]
        .subscribe_aggregate(images[1].as_ref().unwrap(), Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut accepted = 0u64;
    let mut pressured = false;
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |_| {
        match lane.offer(&[7u8; 1000]).unwrap() {
            OfferOutcome::Accepted { .. } => accepted += 1,
            OfferOutcome::BackPressured => pressured = true,
            _ => {}
        }
        let _ = optional.poll(|_, _, _| {}, BUDGET);
        pressured && accepted > 0
    });
    // Bounded: far fewer than a stream's worth were accepted.
    assert!(accepted < 1024, "accepted {accepted}");
}

/// What manual mode refuses: dynamic registration (a typed error),
/// `control` with a manual set, a destination named twice, and a required
/// destination that is not one.
#[test]
fn what_manual_mode_does_not_take_yet_is_refused() {
    let mut a = driver(ThreadingMode::Shared);
    let one: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let two: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    let mut dynamic = destinations(&[one], false);
    dynamic.destination = Destination::MultiDestination {
        destinations: Vec::new(),
        control: Some(two),
        mode: ControlMode::Dynamic,
    };
    assert!(matches!(
        a.add_network_publication(aggregate(10, 3, 1), &dynamic),
        Err(DriverError::DynamicRegistrationUnsupported)
    ));
    let mut controlled = destinations(&[one], false);
    controlled.destination = Destination::MultiDestination {
        destinations: vec![one],
        control: Some(two),
        mode: ControlMode::Manual,
    };
    assert!(matches!(
        a.add_network_publication(aggregate(10, 3, 1), &controlled),
        Err(DriverError::UnsupportedChannel)
    ));
    assert!(matches!(
        a.add_network_publication(aggregate(10, 3, 1), &destinations(&[one, one], false)),
        Err(DriverError::UnsupportedChannel)
    ));
    assert!(matches!(
        a.add_network_publication_with_destinations(
            aggregate(10, 3, 1),
            &destinations(&[one], false),
            None,
            &[two],
        ),
        Err(DriverError::InvalidConfig)
    ));
    // A required destination on a channel without destinations.
    assert!(matches!(
        a.add_network_publication_with_destinations(
            aggregate(10, 3, 1),
            &channel(one, false),
            None,
            &[one],
        ),
        Err(DriverError::InvalidConfig)
    ));
}

/// Connects `receivers` to a publication on `a` with `channel`, returning
/// the publication and each receiver's image.
fn connect(
    a: &mut EmbeddedDriver,
    receivers: &mut [EmbeddedDriver],
    channel: &UdpConfig,
    required: &[SocketAddr],
    roles: Option<PublicationRoles>,
) -> (
    crate::embedded::AggregateHandle,
    Vec<crate::embedded::AggregateHandle>,
) {
    let publication = a
        .add_network_publication_with_destinations(aggregate(10, 3, 1), channel, roles, required)
        .unwrap();
    let mut images = vec![None; receivers.len()];
    let mut all: Vec<&mut EmbeddedDriver> =
        std::iter::once(a).chain(receivers.iter_mut()).collect();
    pump(&mut all, |drivers| {
        for (image, receiver) in images.iter_mut().zip(drivers.iter().skip(1)) {
            *image = receiver.network_image(10, 3);
        }
        images.iter().all(Option::is_some)
    });
    (
        publication,
        images.into_iter().map(Option::unwrap).collect(),
    )
}

/// MD-7: under `fc=max`, an optional destination whose receiver stops
/// (its driver no longer runs: no SM, no read) fills its queue and is
/// removed, reported as slow, while the other destination receives every
/// message without a stall.
#[test]
fn a_slow_optional_destination_is_removed_without_stalling_the_others() {
    use crate::agents::data::RemovalReason;

    let mut a = driver(ThreadingMode::Shared);
    // Reliable, so a datagram the live receiver's socket drops is
    // repaired: the test is about the removal, not about loopback loss.
    let (mut receivers, addresses) = receivers_on(2, true);
    let mut channel = destinations(&addresses, true);
    channel.flow_control = Some(FlowControl::Max);
    let roles = PublicationRoles {
        strategy: Strategy::Max,
        required: Vec::new(),
        tags: Vec::new(),
    };
    let (publication, images) = connect(&mut a, &mut receivers, &channel, &[], Some(roles));
    let mut live = receivers.pop().unwrap();
    let _frozen = receivers.pop().unwrap();
    let mut reader = live
        .subscribe_aggregate(&images[1], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(&mut [&mut a, &mut live], |_| {
        while sent < 512 {
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(
            |bytes, _, _| {
                let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(index, seen, "in order, exactly once");
                seen += 1;
            },
            BUDGET,
        );
        seen == 512
    });
    let mut removed = Vec::new();
    pump(&mut [&mut a, &mut live], |drivers| {
        removed = drivers[0].network_removed_destinations(&publication);
        !removed.is_empty()
    });
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0].destination, addresses[0]);
    assert_eq!(removed[0].reason, RemovalReason::Slow);
    // The removed destination no longer keeps the lane from draining: the
    // publication's EOS reaches the remaining one, whose image ends there.
    // The handle is released first, so the seal is positioned.
    drop(lane);
    a.remove_aggregate(&publication).unwrap();
    let mut end = None;
    pump(&mut [&mut a, &mut live], |_| {
        let poll = reader.poll(|_, _, _| seen += 1, BUDGET);
        if poll.terminal.is_some() {
            end = Some(poll.lanes[0].end);
        }
        end.is_some()
    });
    assert!(
        matches!(
            end,
            Some(Some(LaneEnd::Closed {
                reason: SealReason::EndOfStream,
                ..
            }))
        ),
        "{end:?}"
    );
}

/// MD-7 under `min` (no `fc`): a destination whose receiver stops bounds
/// the others until its liveness expiry and is never removed as slow
/// (design 4.5).
#[test]
fn under_min_a_stopped_destination_bounds_and_is_not_removed() {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let channel = destinations(&addresses, true);
    let (publication, images) = connect(&mut a, &mut receivers, &channel, &[], None);
    let mut live = receivers.pop().unwrap();
    let _frozen = receivers.pop().unwrap();
    let mut reader = live
        .subscribe_aggregate(&images[1], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut sent = 0u32;
    for _ in 0..3_000 {
        while sent < 512 {
            let payload = [0u8; 1000];
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = a.do_work().unwrap();
        let _ = live.do_work().unwrap();
        let _ = reader.poll(|_, _, _| {}, BUDGET);
    }
    let removed = a.network_removed_destinations(&publication);
    assert!(removed.is_empty(), "{removed:?}");
}

/// MD-8: on a reliable channel, a datagram one destination lost is
/// repaired to that destination only.
#[test]
fn a_retransmission_reaches_only_the_requester() {
    let mut a = driver(ThreadingMode::Shared);
    let mut receivers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..2 {
        let mut receiver = driver(ThreadingMode::Shared);
        let _ = receiver
            .add_network_subscription(10, &channel(ANY_PORT, true))
            .unwrap();
        addresses.push(bound(&receiver, 10));
        receivers.push(receiver);
    }
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    // The first receiver loses its second DATA datagram.
    super::shared(&mut receivers[0]).receiver.drop_data(&[1]);
    let mut readers: Vec<_> = receivers
        .iter_mut()
        .zip(&images)
        .map(|(receiver, image)| receiver.subscribe_aggregate(image, Role::Required).unwrap())
        .collect();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, [0u32; 2]);
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |_| {
        while sent < 16 {
            let mut payload = [0u8; 1000];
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
                BUDGET,
            );
        }
        seen == [16, 16]
    });
    let counters = super::shared(&mut a).sender.destination_counters(0);
    let repairs = |address: SocketAddr| {
        counters
            .iter()
            .find(|(held, _)| *held == address)
            .map(|(_, counters)| counters.repairs)
            .unwrap()
    };
    assert!(repairs(addresses[0]) >= 1, "{counters:?}");
    assert_eq!(repairs(addresses[1]), 0, "{counters:?}");
}

/// Pumps `a` and `receivers` until the sender answered one destination
/// change of `publication`, which it returns.
fn answer(
    a: &mut EmbeddedDriver,
    receivers: &mut [EmbeddedDriver],
    publication: &crate::embedded::AggregateHandle,
) -> (SocketAddr, crate::agents::data::DestinationChange) {
    let mut answers = Vec::new();
    let mut all: Vec<&mut EmbeddedDriver> =
        std::iter::once(a).chain(receivers.iter_mut()).collect();
    pump(&mut all, |drivers| {
        answers = drivers[0].take_network_destination_changes(publication);
        !answers.is_empty()
    });
    answers[0]
}

/// MD-3, MD-14: an optional destination moves by a removal and an
/// addition at run time. The new one gets its own image and the messages
/// from its join; the removed one is reported as removed by command and
/// cannot come back before its quarantine.
#[test]
fn an_optional_destination_moves_by_removal_and_addition() {
    use crate::agents::data::{DestinationChange, RemovalReason};

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(3);
    let (publication, _) = {
        let (listed, _) = receivers.split_at_mut(2);
        connect(
            &mut a,
            listed,
            &destinations(&addresses[..2], false),
            &[],
            None,
        )
    };
    a.remove_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Removed)
    );
    // A group is refused before the sender gets a command: the next answer is that
    // of the next change (ADR-0150).
    assert_eq!(
        a.add_network_destination(&publication, SocketAddr::from(([239, 1, 1, 1], 4000))),
        Err(crate::error::DriverError::UnsupportedChannel)
    );
    a.add_network_destination(&publication, addresses[2])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[2], DestinationChange::Added)
    );
    // Back at once: still quarantined.
    a.add_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Quarantined)
    );
    // The new destination gets its own image, and messages.
    let mut image = None;
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            image = drivers[3].network_image(10, 3);
            image.is_some()
        });
    }
    let mut reader = receivers[2]
        .subscribe_aggregate(image.as_ref().unwrap(), Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |_| {
        while sent < 64 {
            match lane.offer(&sent.to_le_bytes()).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        seen == 64
    });
    let removed = a.network_removed_destinations(&publication);
    assert!(
        removed
            .iter()
            .any(|removal| removal.destination == addresses[0]
                && removal.reason == RemovalReason::Command),
        "{removed:?}"
    );
}

/// ADR-0082: a required destination is fixed at creation. It is never
/// removed or added at run time, and a restart of its receiver (a new boot
/// at the same endpoint) is rejected, with the default receiver id and
/// with a configured one: the old member is lost, the publication's
/// admission is `LostRequired` and an operator sees the refused status
/// messages (karyos#1605).
#[test]
fn a_required_destination_neither_moves_nor_restarts() {
    for identity in [None, Some(identity(5, 0))] {
        required_destination_restarts(identity);
    }
}

/// [`a_required_destination_neither_moves_nor_restarts`] with receivers of
/// `identity`.
fn required_destination_restarts(identity: Option<ReceiverIdentity>) {
    use crate::agents::data::DestinationChange;
    use karyos_protocol::cnc::NetworkAdmission;

    let mut a = super::fast_driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_as(2, false, identity);
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, false),
        &addresses[..1],
        None,
    );
    a.remove_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Required)
    );
    a.add_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Required)
    );
    // The required receiver restarts at the same endpoint: a new driver,
    // a new boot id.
    let old = receivers.remove(0);
    drop(old);
    assert_eq!(refused_restarts(&a), 0);
    let mut restarted = driver(ThreadingMode::Shared);
    subscribe(&mut restarted, &channel(addresses[0], false), identity);
    assert_eq!(bound(&restarted, 10), addresses[0], "the same endpoint");
    receivers.insert(0, restarted);
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        drivers[0].network_publication_admission(&publication)
            == Some(NetworkAdmission::LostRequired)
    });
    // The restarted receiver is never readmitted in its place, also once
    // the old one's binding is gone: only the restarted one is bound there.
    let refused = refused_restarts(all[0]);
    for _ in 0..2_000 {
        for driver in all.iter_mut() {
            let _ = driver.do_work().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_micros(100));
    }
    pump(&mut all, |drivers| refused_restarts(drivers[0]) > refused);
    assert_eq!(
        all[0].network_publication_admission(&publication),
        Some(NetworkAdmission::LostRequired)
    );
}

/// Design 3.7: a removed destination is reported and retired, as a
/// removed publication is: its queues and route close at the next duty
/// and its slot is freed then. Twenty moves of an
/// optional destination never answer `Full`, never fail to open, and leave
/// the publication with its two destinations; the removal history keeps
/// the newest sixteen and counts the rest.
#[test]
fn twenty_moves_neither_fill_the_table_nor_leak() {
    use crate::agents::data::DestinationChange;

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(1);
    // Destinations nobody listens on: routed and opened, never live.
    let reserved = Reserved::new(21);
    let moving = |index: u16| reserved.at(usize::from(index));
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&[addresses[0], moving(0)], false),
        &[],
        None,
    );
    for index in 0..20u16 {
        a.remove_network_destination(&publication, moving(index))
            .unwrap();
        assert_eq!(
            answer(&mut a, &mut receivers, &publication),
            (moving(index), DestinationChange::Removed)
        );
        let retired = u64::from(index) + 1;
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            super::shared(drivers[0])
                .sender
                .outbound_counters(0)
                .unwrap()
                .destinations_retired
                == retired
        });
        a.add_network_destination(&publication, moving(index + 1))
            .unwrap();
        assert_eq!(
            answer(&mut a, &mut receivers, &publication),
            (moving(index + 1), DestinationChange::Added)
        );
    }
    let sender = &super::shared(&mut a).sender;
    let destinations: Vec<SocketAddr> = sender
        .destination_counters(0)
        .into_iter()
        .map(|(address, _)| address)
        .collect();
    assert_eq!(destinations, [addresses[0], moving(20)]);
    let counters = sender.outbound_counters(0).unwrap();
    assert_eq!(counters.destinations_retired, 20);
    assert_eq!(
        (counters.route_failures, counters.queue_failures),
        (0, 0),
        "{counters:?}"
    );
    assert_eq!(a.network_removed_destinations(&publication).len(), 16);
    assert_eq!(a.network_removals_overwritten(&publication), 4);
}

/// Plan 157, point 2: a move at `DEFAULT_MAX_DESTINATIONS` answers `Full` while
/// the removed destination holds its slot, and once its removal shows in
/// `network_removed_destinations` (it is reported in the cycle of the
/// removal, which hands its route and queues to the close list), the move
/// retried is added. It checks the public contract end to end in both
/// threading modes; the cycle order it relies on is guarded by the sender
/// test `a_move_right_after_the_report_is_added_in_the_cycle_order`, and
/// the bound by the unit churn test.
#[test]
fn a_move_at_capacity_waits_for_the_removal_to_retire() {
    move_at_capacity(ThreadingMode::Shared);
    move_at_capacity(ThreadingMode::Dedicated);
}

/// karyos#889: a driver configured for 64 destinations takes a
/// publication up to 64 and answers `Full` to the 65th.
#[test]
fn a_publication_takes_up_to_the_configured_max_destinations() {
    use crate::agents::AgentConfig;
    use crate::agents::data::{DestinationChange, MAX_MAX_DESTINATIONS};

    let mut a = driver_with(
        ThreadingMode::Shared,
        AgentConfig {
            max_destinations: MAX_MAX_DESTINATIONS,
            ..AgentConfig::default()
        },
    );
    let (mut receivers, addresses) = receivers(1);
    let reserved = Reserved::new(MAX_MAX_DESTINATIONS);
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, false),
        &[],
        None,
    );
    for index in 1..MAX_MAX_DESTINATIONS {
        a.add_network_destination(&publication, reserved.at(index))
            .unwrap();
        assert_eq!(
            answer(&mut a, &mut receivers, &publication),
            (reserved.at(index), DestinationChange::Added),
            "destination {index}"
        );
    }
    a.add_network_destination(&publication, reserved.at(0))
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (reserved.at(0), DestinationChange::Full)
    );
}

/// karyos#889: a driver refuses `max_destinations` outside 1 to 64, and
/// above its endpoints' `max_routes`, by the typed error.
#[test]
fn a_driver_refuses_max_destinations_out_of_range() {
    use crate::agents::AgentConfig;
    use crate::embedded::DriverConfig;
    use crate::net::{EndpointTables, NetworkConfig};

    let start = |max_destinations: usize, max_routes: u16| {
        EmbeddedDriver::with_config(DriverConfig {
            network: Some(NetworkConfig {
                agents: AgentConfig {
                    max_destinations,
                    ..AgentConfig::default()
                },
                endpoint_tables: EndpointTables {
                    max_routes: std::num::NonZeroU16::new(max_routes).unwrap(),
                    ..EndpointTables::default()
                },
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        })
        .err()
    };
    for (value, routes) in [(0, 128), (65, 128), (16, 8)] {
        assert!(
            matches!(start(value, routes), Some(DriverError::MaxDestinations { value: refused }) if refused == value),
            "{value} with {routes} routes"
        );
    }
    assert!(start(64, 64).is_none());
}

/// [`a_move_at_capacity_waits_for_the_removal_to_retire`] in `threading`.
fn move_at_capacity(threading: ThreadingMode) {
    use crate::agents::data::{DEFAULT_MAX_DESTINATIONS, DestinationChange};

    let mut a = driver(threading);
    let (mut receivers, addresses) = receivers(1);
    // Index 0 is unused; the move goes to the last.
    let reserved = Reserved::new(DEFAULT_MAX_DESTINATIONS + 1);
    let at = |index: usize| reserved.at(index);
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, false),
        &[],
        None,
    );
    for index in 1..DEFAULT_MAX_DESTINATIONS {
        a.add_network_destination(&publication, at(index)).unwrap();
        assert_eq!(
            answer(&mut a, &mut receivers, &publication),
            (at(index), DestinationChange::Added)
        );
    }
    a.remove_network_destination(&publication, at(1)).unwrap();
    a.add_network_destination(&publication, at(DEFAULT_MAX_DESTINATIONS))
        .unwrap();
    let mut answers = Vec::new();
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            answers.extend(drivers[0].take_network_destination_changes(&publication));
            answers.len() == 2
        });
    }
    let changes: Vec<DestinationChange> = answers.iter().map(|(_, change)| *change).collect();
    match threading {
        // One thread serves the two commands back to back, before the
        // removal is reported.
        ThreadingMode::Shared => assert_eq!(
            changes,
            [DestinationChange::Removed, DestinationChange::Full],
            "the slot is held until the removal retires"
        ),
        // The sender's thread may report, retire and close the removal
        // between the two posts: either answer, then the end state below.
        _ => assert!(
            matches!(
                changes.as_slice(),
                [
                    DestinationChange::Removed,
                    DestinationChange::Full | DestinationChange::Added
                ]
            ),
            "{changes:?}"
        ),
    }
    let added_early = changes.last() == Some(&DestinationChange::Added);
    // The public signal: once the removal shows, a retried move is added.
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        drivers[0]
            .network_removed_destinations(&publication)
            .iter()
            .any(|removal| removal.destination == at(1))
    });
    let expected = if added_early {
        DestinationChange::Present
    } else {
        DestinationChange::Added
    };
    a.add_network_destination(&publication, at(DEFAULT_MAX_DESTINATIONS))
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (at(DEFAULT_MAX_DESTINATIONS), expected)
    );
}

/// Design 3.7, MD-8: a destination removed and added back after its
/// quarantine is a fresh one: nothing of its old repair path, jobs or
/// counts, reaches the receiver's new incarnation.
#[test]
fn a_destination_added_back_starts_with_a_fresh_repair_path() {
    use crate::agents::data::DestinationChange;

    // A quarantine of 100 ms at the sender. The receivers keep the default
    // liveness, so a loaded host retires no image that is read below
    // (karyos#1772).
    let mut a = super::fast_driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    // The first receiver loses a datagram, which is repaired to it.
    super::shared(&mut receivers[0]).receiver.drop_data(&[1]);
    let mut reader = receivers[0]
        .subscribe_aggregate(&images[0], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    let repairs = |driver: &mut EmbeddedDriver| {
        super::shared(driver)
            .sender
            .destination_counters(0)
            .into_iter()
            .find(|(address, _)| *address == addresses[0])
            .map(|(_, counters)| counters.repairs)
    };
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |_| {
            while sent < 16 {
                let mut payload = [0u8; 1000];
                payload[..4].copy_from_slice(&sent.to_le_bytes());
                match lane.offer(&payload).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
            seen == 16
        });
    }
    assert!(repairs(&mut a).unwrap() >= 1);
    a.remove_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Removed)
    );
    // Added back once its quarantine has passed.
    let mut added = None;
    for _ in 0..200 {
        a.add_network_destination(&publication, addresses[0])
            .unwrap();
        let (_, outcome) = answer(&mut a, &mut receivers, &publication);
        if outcome == DestinationChange::Added {
            added = Some(outcome);
            break;
        }
        assert_eq!(outcome, DestinationChange::Quarantined);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(added, Some(DestinationChange::Added));
    assert_eq!(repairs(&mut a), Some(0), "a fresh repair path");
}

/// karyos#1720: the cells `network retransmits` and `network naks received`
/// of a publication with a list are the sums over its destinations, and only
/// grow: a destination that leaves, or comes back with a fresh repair path,
/// takes nothing away, and what another one repairs later is added.
#[test]
fn the_repair_cells_sum_the_destinations_and_keep_what_a_removed_one_had() {
    use crate::agents::data::DestinationChange;

    // A quarantine of 100 ms at the sender. The receivers keep the default
    // liveness, so a loaded host retires no image that is read below.
    let mut a = super::fast_driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let stream = publication.registration();
    let cells = |driver: &EmbeddedDriver| {
        ["network retransmits", "network naks received"].map(|label| {
            let of_stream: Vec<u64> = super::cells(driver, label)
                .into_iter()
                .filter(|(_, keys)| keys.stream == stream)
                .map(|(value, _)| value)
                .collect();
            assert_eq!(of_stream.len(), 1, "{label}");
            of_stream[0]
        })
    };
    // What the repair paths of the destinations in the table counted.
    let paths = |driver: &mut EmbeddedDriver| {
        super::shared(driver)
            .sender
            .destination_repairs(0)
            .into_iter()
            .fold([0u64; 2], |[sent, naks], (_, counts)| {
                [
                    sent + counts.submitted,
                    naks + counts.jobs_created
                        + counts.jobs_joined
                        + counts.lingering
                        + counts.jobs_full,
                ]
            })
    };
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    // Receiver `at` loses the second datagram of sixteen, which is repaired
    // to it.
    let mut loses_one = |a: &mut EmbeddedDriver, receivers: &mut [EmbeddedDriver], at: usize| {
        super::shared(&mut receivers[at]).receiver.drop_data(&[1]);
        let mut reader = receivers[at]
            .subscribe_aggregate(&images[at], Role::Required)
            .unwrap();
        let (mut sent, mut seen) = (0u32, 0u32);
        let mut all: Vec<&mut EmbeddedDriver> =
            std::iter::once(a).chain(receivers.iter_mut()).collect();
        pump(&mut all, |_| {
            while sent < 16 {
                match lane.offer(&[0u8; 1000]).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
            seen == 16
        });
    };
    assert_eq!(cells(&a), [0, 0]);
    loses_one(&mut a, &mut receivers, 0);
    let first = cells(&a);
    assert!(first[0] > 0 && first[1] > 0, "{first:?}");
    assert_eq!(first, paths(&mut a));

    a.remove_network_destination(&publication, addresses[0])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[0], DestinationChange::Removed)
    );
    // Added back once its quarantine has passed: its counts start at 0.
    let mut added = false;
    for _ in 0..200 {
        a.add_network_destination(&publication, addresses[0])
            .unwrap();
        let (_, outcome) = answer(&mut a, &mut receivers, &publication);
        assert_eq!(cells(&a), first, "{outcome:?}");
        added = outcome == DestinationChange::Added;
        if added {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(added);
    let left = paths(&mut a);
    assert_eq!(left, [0, 0], "the other destination repaired nothing");

    // The other one repairs too: added to what the first one had.
    loses_one(&mut a, &mut receivers, 1);
    let (after, now) = (cells(&a), paths(&mut a));
    assert!(now[0] > 0 && now[1] > 0, "{now:?}");
    assert_eq!(after, [first[0] + now[0], first[1] + now[1]]);
}

/// MD-8: each destination's repair cap is the job table's share for
/// `DEFAULT_MAX_DESTINATIONS`, so a reliable publication grown to sixteen
/// destinations at run time never holds more jobs than its table.
#[test]
fn additions_never_overcommit_the_repair_job_table() {
    use crate::agents::data::{DEFAULT_MAX_DESTINATIONS, DestinationChange};
    use crate::repair::jobs::JobsConfig;

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(1, true);
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let table = JobsConfig::default().repair_jobs;
    let reserved = Reserved::new(DEFAULT_MAX_DESTINATIONS);
    for port in 0..u16::try_from(DEFAULT_MAX_DESTINATIONS).unwrap() {
        a.add_network_destination(&publication, reserved.at(usize::from(port)))
            .unwrap();
        let (_, outcome) = answer(&mut a, &mut receivers, &publication);
        let capacity = super::shared(&mut a).sender.fanout_job_capacity(0);
        assert!(capacity <= table, "{capacity} jobs over a table of {table}");
        if usize::from(port) + 1 < DEFAULT_MAX_DESTINATIONS {
            assert_eq!(outcome, DestinationChange::Added);
        } else {
            assert_eq!(outcome, DestinationChange::Full);
        }
    }
    assert_eq!(super::shared(&mut a).sender.fanout_job_capacity(0), table);
}

/// MD-15: a destination added at run time joins at the cursor when it goes
/// live, so its sent frontier never holds the publication's below it: one
/// added after the traffic, with nothing of its own to send, does not keep
/// the publication from its EOS, which reaches both receivers.
#[test]
fn a_late_destination_does_not_hold_the_eos() {
    use crate::agents::data::DestinationChange;

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(2);
    let (publication, images) = {
        let (first, _) = receivers.split_at_mut(1);
        connect(
            &mut a,
            first,
            &destinations(&addresses[..1], false),
            &[],
            None,
        )
    };
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut first = receivers[0]
        .subscribe_aggregate(&images[0], Role::Required)
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |_| {
            while sent < 8 {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = first.poll(|_, _, _| seen += 1, BUDGET);
            seen == 8
        });
    }
    a.add_network_destination(&publication, addresses[1])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (addresses[1], DestinationChange::Added)
    );
    let mut image = None;
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            image = drivers[2].network_image(10, 3);
            image.is_some()
        });
    }
    let mut second = receivers[1]
        .subscribe_aggregate(image.as_ref().unwrap(), Role::Required)
        .unwrap();
    drop(lane);
    a.remove_aggregate(&publication).unwrap();
    let mut ends = [None, None];
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |_| {
        for (reader, end) in [&mut first, &mut second].into_iter().zip(&mut ends) {
            let poll = reader.poll(|_, _, _| {}, BUDGET);
            if poll.terminal.is_some() {
                *end = Some(poll.lanes[0].end);
            }
        }
        ends.iter().all(Option::is_some)
    });
    for end in ends {
        assert!(
            matches!(
                end,
                Some(Some(LaneEnd::Closed {
                    reason: SealReason::EndOfStream,
                    ..
                }))
            ),
            "{end:?}"
        );
    }
}

/// Review N1: the address family is the publication's, kept when every
/// destination has been removed, so an addition still answers `Added`, and
/// one of another family `Unknown`.
#[test]
fn an_addition_after_every_destination_removed_is_still_taken() {
    use crate::agents::data::DestinationChange;

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(1);
    let reserved = Reserved::new(2);
    let lone = reserved.at(0);
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&[addresses[0], lone], false),
        &[],
        None,
    );
    for gone in [addresses[0], lone] {
        a.remove_network_destination(&publication, gone).unwrap();
        assert_eq!(
            answer(&mut a, &mut receivers, &publication),
            (gone, DestinationChange::Removed)
        );
    }
    // No destination is left: the publication is not served, so its
    // removed targets retire only once one is added and served again.
    let next = reserved.at(1);
    a.add_network_destination(&publication, next).unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (next, DestinationChange::Added)
    );
    // Of another family, so no IPv4 receiver can hold it.
    let v6: SocketAddr = "[::1]:43002".parse().unwrap();
    a.add_network_destination(&publication, v6).unwrap();
    assert_eq!(
        answer(&mut a, &mut receivers, &publication),
        (v6, DestinationChange::Unknown)
    );
}

/// MD-12, review N3: an endpoint reset is not a send fault of any
/// destination. Three resets, each reopening the endpoint between rounds
/// of traffic, remove no optional destination, the idle one included.
#[test]
fn endpoint_resets_remove_no_optional_destination() {
    unreliable_resets(false);
}

/// karyos#1594: the same when each reset finds the publisher's port taken,
/// so the publisher moves to a new one: its receiver binds the new source
/// and still gets the stream, and one move asks for no further reset.
#[test]
fn a_moved_publisher_reaches_its_destinations_again() {
    unreliable_resets(true);
}

/// Three resets between rounds of traffic to a receiver and an idle
/// destination, each moving the publisher's port when `moves`.
fn unreliable_resets(moves: bool) {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers(1);
    let reserved = Reserved::new(1);
    let idle = reserved.at(0);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&[addresses[0], idle], false),
        &[],
        None,
    );
    let (endpoint, alias) = a
        .net
        .as_ref()
        .unwrap()
        .publication_route(publication.registration())
        .unwrap();
    let mut reader = receivers[0]
        .subscribe_aggregate(&images[0], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    if moves {
        a.net.as_mut().unwrap().occupy_ports_on_reset();
    }
    let half = 8;
    let (mut sent, mut seen) = (0u32, 0u32);
    for (reset, until) in (0..=3u64).zip([16u32, 32, 48, 64]) {
        if reset > 0 {
            a.net
                .as_ref()
                .unwrap()
                .links()
                .sender
                .post(|_reply| crate::agents::AgentCommand::ForceReset { endpoint, alias })
                .unwrap();
        }
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            // Half of the round's messages only once the reset is done, so
            // the round ends with the endpoint in use in its new epoch.
            let done = drivers[0].net.as_ref().unwrap().reopened() >= reset;
            while sent < if done { until } else { until - half } {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
            done && seen >= until
        });
    }
    assert_resets(&a, moves);
    assert!(a.network_removed_destinations(&publication).is_empty());
    let destinations: Vec<SocketAddr> = super::shared(&mut a)
        .sender
        .destination_counters(0)
        .into_iter()
        .map(|(address, _)| address)
        .collect();
    assert_eq!(destinations, [addresses[0], idle]);
    // Review B3 of #829: the resets' refused opens are not limits.
    let counters = super::shared(&mut a).sender.outbound_counters(0).unwrap();
    assert_eq!(counters.endpoint_limits, 0, "{counters:?}");
}

/// Pumps until `a` serves `publication`, so that a reset forced next is one
/// it asks for.
fn served(
    a: &mut EmbeddedDriver,
    receivers: &mut [EmbeddedDriver],
    publication: &crate::embedded::AggregateHandle,
) {
    let registration = publication.registration();
    let mut all: Vec<&mut EmbeddedDriver> =
        std::iter::once(a).chain(receivers.iter_mut()).collect();
    pump(&mut all, |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.publication_established(registration)
    });
}

/// karyos#1594: a destination added after the publisher moved, and one
/// added while no receiver has answered at the new port yet, both join and
/// get what is sent from then on, as does the one there from the start.
#[test]
fn destinations_added_around_a_move_join() {
    use crate::agents::data::DestinationChange;

    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(3, true);
    let (publication, _) = connect(
        &mut a,
        &mut receivers[..1],
        &destinations(&addresses[..1], true),
        &[],
        None,
    );
    served(&mut a, &mut receivers[..1], &publication);
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    super::force_reset(&a, &publication);
    // The publisher alone, so nothing answers it after the move.
    pump(&mut [&mut a], |drivers| {
        drivers[0].net.as_ref().unwrap().reopened() == 1
    });
    a.add_network_destination(&publication, addresses[1])
        .unwrap();
    assert_eq!(
        answer(&mut a, &mut [], &publication),
        (addresses[1], DestinationChange::Added)
    );
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut readers: Vec<Option<_>> = (0..3).map(|_| None).collect();
    let (mut sent, mut last) = (0u32, [None::<u32>; 3]);
    for (count, until) in [(2usize, 32u32), (3, 64)] {
        if count == 3 {
            a.add_network_destination(&publication, addresses[2])
                .unwrap();
            assert_eq!(
                answer(&mut a, &mut receivers, &publication),
                (addresses[2], DestinationChange::Added)
            );
        }
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            for (reader, receiver) in readers.iter_mut().zip(drivers.iter_mut().skip(1)) {
                if reader.is_none()
                    && let Some(image) = receiver.network_image(10, 3)
                {
                    *reader = receiver.subscribe_aggregate(&image, Role::Required).ok();
                }
            }
            if readers.iter().take(count).any(Option::is_none) {
                return false;
            }
            while sent < until {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            for (reader, last) in readers.iter_mut().flatten().zip(last.iter_mut()) {
                let _ = reader.poll(
                    |bytes, _, _| {
                        let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                        assert!(last.is_none_or(|last| index == last + 1), "in order");
                        *last = Some(index);
                    },
                    BUDGET,
                );
            }
            last.iter().take(count).all(|last| *last == Some(until - 1))
        });
    }
    assert_eq!(a.net.as_ref().unwrap().reopened(), 1);
}

/// karyos#1594: a publisher whose receivers answer long after the reset
/// asks for no other one meanwhile, with one destination and with several.
#[test]
fn a_moved_publisher_asks_for_no_further_reset_while_unanswered() {
    for count in [1usize, 2] {
        let mut a = driver(ThreadingMode::Shared);
        let (mut receivers, addresses) = receivers_on(count, true);
        let channel = if count == 1 {
            channel(addresses[0], true)
        } else {
            destinations(&addresses, true)
        };
        let (publication, _) = connect(&mut a, &mut receivers, &channel, &[], None);
        served(&mut a, &mut receivers, &publication);
        a.net.as_mut().unwrap().occupy_ports_on_reset();
        super::force_reset(&a, &publication);
        pump(&mut [&mut a], |drivers| {
            drivers[0].net.as_ref().unwrap().reopened() == 1
        });
        let asked = super::shared(&mut a).sender.counters().reset_requests;
        for _ in 0..crate::agents::data::RESET_REQUEST_CYCLES * 8 {
            let _ = a.do_work().unwrap();
        }
        let now = super::shared(&mut a).sender.counters().reset_requests;
        assert_eq!(now, asked, "{count} destinations");
        assert_eq!(a.net.as_ref().unwrap().reopened(), 1);
        // A new fault in the new epoch asks for its own reset.
        served(&mut a, &mut receivers, &publication);
        super::force_reset(&a, &publication);
        pump(&mut [&mut a], |drivers| {
            drivers[0].net.as_ref().unwrap().reopened() == 2
        });
        assert!(super::shared(&mut a).sender.counters().reset_requests > asked);
    }
}

/// karyos#1594: after a move, a reliable destination that answers several
/// announcements after the other gets all it missed, in order and exactly
/// once: what was sent before the move, and at the new port before it
/// answered.
#[test]
fn a_late_reliable_destination_gets_what_it_missed_after_a_move() {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        super::shared(drivers[0])
            .sender
            .destinations_not_live(0)
            .is_empty()
    });
    let mut second = receivers.pop().unwrap();
    let mut first = receivers.pop().unwrap();
    let mut readers = [
        first
            .subscribe_aggregate(&images[0], Role::Required)
            .unwrap(),
        second
            .subscribe_aggregate(&images[1], Role::Required)
            .unwrap(),
    ];
    let mut seen = [0u32; 2];
    let mut read = |at: usize| {
        let count = &mut seen[at];
        let _ = readers[at].poll(
            |bytes, _, _| {
                let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(index, *count, "in order, exactly once");
                *count += 1;
            },
            BUDGET,
        );
        *count
    };
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    super::force_reset(&a, &publication);
    let start = std::time::Instant::now();
    let mut sent = 0u32;
    pump(&mut [&mut a, &mut first], |drivers| {
        let done = drivers[0].net.as_ref().unwrap().reopened() == 1;
        while sent < if done { 64 } else { 32 } {
            match lane.offer(&sent.to_le_bytes()).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        read(0) >= 64 && start.elapsed() > std::time::Duration::from_millis(400)
    });
    pump(&mut [&mut a, &mut first, &mut second], |_| read(1) >= 64);
    assert_eq!(read(0), 64);
}

/// What two reliable destinations read around `moves` moves of the
/// publisher's port, the second one not running from each move until `lag`
/// after it. With `silent` it runs after each move only until it is
/// answered, before its next SM, and after the last one not for that long:
/// messages each read, of the total, and the destinations removed. Each reads its messages in order and exactly
/// once.
fn read_around_moves(
    max: bool,
    required: bool,
    moves: u64,
    lag: std::time::Duration,
    silent: Option<std::time::Duration>,
) -> ([u32; 2], u32, Vec<crate::agents::data::DestinationRemoval>) {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let mut channel = destinations(&addresses, true);
    // Four messages: what is lost if only the one that answers first
    // counts for the retention.
    channel.retransmit_window = Some(4096);
    channel.flow_control = max.then_some(FlowControl::Max);
    let bounding = if required { &addresses[1..] } else { &[] };
    let roles = PublicationRoles {
        strategy: if max { Strategy::Max } else { Strategy::Min },
        required: Vec::new(),
        tags: Vec::new(),
    };
    // The second one joins first: the images of both have the same receiver
    // id, and a required destination is refused once another has its id.
    let (publication, late) = connect(&mut a, &mut receivers[1..], &channel, bounding, Some(roles));
    served(&mut a, &mut receivers[1..], &publication);
    let mut images = vec![None, late.into_iter().next()];
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        images[0] = drivers[1].network_image(10, 3);
        images[0].is_some()
            && super::shared(drivers[0])
                .sender
                .destinations_not_live(0)
                .is_empty()
    });
    let mut readers: Vec<_> = receivers
        .iter_mut()
        .zip(&images)
        .map(|(receiver, image)| {
            receiver
                .subscribe_aggregate(image.as_ref().unwrap(), Role::Required)
                .unwrap()
        })
        .collect();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut second = receivers.pop().unwrap();
    let mut first = receivers.pop().unwrap();
    let (mut sent, mut seen) = (0u32, [0u32; 2]);
    let mut step = |until: u32| {
        while sent < until {
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        for (reader, count) in readers.iter_mut().zip(&mut seen) {
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *count, "in order, exactly once");
                    *count += 1;
                },
                BUDGET,
            );
        }
        (sent, seen)
    };
    pump(&mut [&mut a, &mut first, &mut second], |_| {
        step(16) == (16, [16, 16])
    });
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    for reset in 1..=moves {
        super::force_reset(&a, &publication);
        let mut back = None;
        pump(&mut [&mut a, &mut first], |drivers| {
            let done = drivers[0].net.as_ref().unwrap().reopened() >= reset;
            if done && back.is_none() {
                back = Some(std::time::Instant::now() + lag);
            }
            let _ = step(if done { 5000 } else { 16 });
            // The next reset waits until the first one is served at this port:
            // one forced before that is lost with the epoch it was for.
            let served = reset == moves
                || !super::shared(drivers[0])
                    .sender
                    .destinations_not_live(0)
                    .contains(&addresses[0]);
            served && back.is_some_and(|back| std::time::Instant::now() >= back)
        });
        // Until it is answered at the new port, before its next SM. The
        // other one is live there first: a reset forced before the
        // publication is served again counts as done.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while silent.is_some() {
            assert!(std::time::Instant::now() < deadline, "never answered");
            let _ = a.do_work().unwrap();
            let _ = first.do_work().unwrap();
            let _ = step(5000);
            let sender = &super::shared(&mut a).sender;
            let answered = sender.reset_bindings().contains(&addresses[1]);
            if answered || !a.network_removed_destinations(&publication).is_empty() {
                break;
            }
            let sender = &super::shared(&mut a).sender;
            if !sender.destinations_not_live(0).contains(&addresses[0]) {
                let _ = second.do_work().unwrap();
            }
        }
    }
    if let Some(silent) = silent {
        let back = std::time::Instant::now() + silent;
        pump(&mut [&mut a, &mut first], |_| {
            let _ = step(5000);
            std::time::Instant::now() >= back
        });
    }
    if max && !required {
        // Until the retention no longer has what the second one lacks. Which
        // of the two is answered first at the new port is open, so without
        // this the second one could come back in time.
        let mut lacks = None;
        pump(&mut [&mut a, &mut first], |drivers| {
            let (_, seen) = step(5000);
            let lacks = *lacks.get_or_insert(u64::from(seen[1]) * 1056);
            let floor = super::shared(drivers[0]).sender.retention_floor(0);
            floor.is_some_and(|floor| floor > lacks)
        });
    }
    let total = step(0).0 + 64;
    let mut removed = Vec::new();
    pump(&mut [&mut a, &mut first, &mut second], |drivers| {
        let (_, seen) = step(total);
        removed = drivers[0].network_removed_destinations(&publication);
        seen[0] == total && (seen[1] == total || !removed.is_empty())
    });
    (step(0).1, total, removed)
}

/// karyos#1594: a reliable destination that answers later than the other
/// after a move loses nothing, with a small retransmit window too: under
/// `min` after one move and after two in a row, and under `max` when it is
/// required. Nor does one that is silent again after the answer for longer
/// than an unconfirmed binding lives (`setup_challenge_timeout`, 1 s).
#[test]
fn a_destination_that_answers_later_after_a_move_loses_nothing() {
    let millis = std::time::Duration::from_millis;
    for (max, required, moves, lag, silent) in [
        (false, false, 1, millis(0), None),
        (false, false, 1, millis(300), None),
        (false, false, 2, millis(200), None),
        (true, true, 1, millis(300), None),
        (false, false, 1, millis(0), Some(millis(1500))),
        (false, false, 2, millis(0), Some(millis(1500))),
        (false, true, 1, millis(0), Some(millis(1500))),
        (false, true, 2, millis(0), Some(millis(1500))),
        (true, true, 1, millis(0), Some(millis(1500))),
        (true, true, 2, millis(0), Some(millis(1500))),
    ] {
        let (seen, total, removed) = read_around_moves(max, required, moves, lag, silent);
        let case =
            format!("max {max}, required {required}, {moves} moves, {lag:?}, silent {silent:?}");
        assert_eq!(seen, [total; 2], "{case}: {removed:?}");
        assert!(removed.is_empty(), "{case}: {removed:?}");
    }
}

/// karyos#1594, MD-7: under `max` an optional destination that lacks what
/// the retention no longer has after a move is removed and reported as
/// slow, and the other one gets everything: one that stood still while the
/// endpoint reopened or for longer, and one silent again after its answer.
#[test]
fn an_optional_destination_too_late_after_a_move_is_removed_as_slow() {
    let millis = std::time::Duration::from_millis;
    for (moves, lag, silent) in [
        (1, millis(0), None),
        (1, millis(400), None),
        (1, millis(0), Some(millis(1500))),
        (2, millis(0), Some(millis(1500))),
    ] {
        let (seen, total, removed) = read_around_moves(true, false, moves, lag, silent);
        let case = format!("{moves} moves, {lag:?}, silent {silent:?}: {removed:?}");
        assert_eq!(seen, [total, 16], "{case}");
        assert_eq!(removed.len(), 1, "{case}");
        assert_eq!(
            removed[0].reason,
            crate::agents::data::RemovalReason::Slow,
            "{case}"
        );
    }
}

/// karyos#1594: a destination that never answers after a move, or never
/// comes back after its answer, bounds the others under `min` only until
/// its member expires.
#[test]
fn a_destination_that_never_answers_after_a_move_stops_holding_the_others() {
    for answers in [false, true] {
        never_back_after_a_move(answers);
    }
}

fn never_back_after_a_move(answers: bool) {
    let mut a = driver(ThreadingMode::Shared);
    a.net.as_mut().unwrap().set_clock(stepped_clock::now);
    let (mut receivers, addresses) = receivers_on(2, true);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    served(&mut a, &mut receivers, &publication);
    let mut gone = receivers.pop().unwrap();
    let mut first = receivers.pop().unwrap();
    let mut reader = first
        .subscribe_aggregate(&images[0], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    super::force_reset(&a, &publication);
    if answers {
        pump(&mut [&mut a, &mut first, &mut gone], |drivers| {
            let sender = &super::shared(drivers[0]).sender;
            sender.reset_bindings().contains(&addresses[1])
        });
    }
    let (mut sent, mut seen) = (0u32, 0u32);
    // The member of the one that is gone expires, not the other's: the clock
    // passes the liveness in steps, each after a status message of the live
    // one, so that a pause of the host expires neither early.
    let (mut steps, mut accepted) = (0, None);
    // Several terms.
    pump(&mut [&mut a, &mut first], |drivers| {
        let sender = &super::shared(drivers[0]).sender;
        let now = sender.counters().sm_accepted;
        if steps < 3
            && accepted.is_none_or(|accepted| now > accepted)
            && !sender.destinations_not_live(0).contains(&addresses[0])
        {
            stepped_clock::pass(4_000 * super::MS);
            accepted = Some(now);
            steps += 1;
        }
        while sent < 512 {
            match lane.offer(&[0; 1000]).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        seen == 512
    });
    assert!(a.network_removed_destinations(&publication).is_empty());
}

/// karyos#1594: when every receiver goes silent, with no reset, and the
/// bindings expire before the members, each destination is announced to
/// again.
#[test]
fn destinations_that_all_lapsed_are_announced_to_again() {
    let mut a = driver_with(ThreadingMode::Shared, super::fast_agents());
    let (mut receivers, addresses) = receivers_on(2, true);
    let _ = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let not_live =
        |driver: &mut EmbeddedDriver| super::shared(driver).sender.destinations_not_live(0);
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| not_live(drivers[0]).is_empty());
    // The receivers stop until the publication is not connected.
    let changes =
        |driver: &mut EmbeddedDriver| super::shared(driver).sender.counters().connection_changes;
    let before = changes(&mut a);
    pump(&mut [&mut a], |drivers| changes(drivers[0]) > before);
    assert_eq!(not_live(&mut a), addresses);
}

/// karyos#1594: a publisher that did not run for longer than its bindings
/// live, with no reset, reaches each of its destinations again.
#[test]
fn a_paused_publisher_reaches_its_destinations_again() {
    let mut a = driver(ThreadingMode::Shared);
    a.net.as_mut().unwrap().set_clock(stepped_clock::now);
    let mut receivers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..2 {
        let mut receiver = driver(ThreadingMode::Shared);
        receiver.net.as_mut().unwrap().set_clock(stepped_clock::now);
        let _ = receiver
            .add_network_subscription(10, &channel(ANY_PORT, true))
            .unwrap();
        addresses.push(bound(&receiver, 10));
        receivers.push(receiver);
    }
    let (publication, _) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        super::shared(drivers[0])
            .sender
            .destinations_not_live(0)
            .is_empty()
    });
    // Only the receivers run, until their images are gone.
    let committed = |driver: &EmbeddedDriver| {
        let counters = driver.net.as_ref().unwrap().receiver_counters().unwrap();
        (counters.data_committed, counters.images_retired)
    };
    let mut running: Vec<&mut EmbeddedDriver> = receivers.iter_mut().collect();
    // First what the publisher sent before it stopped.
    let mut turns = 0;
    pump(&mut running, |_| {
        turns += 1;
        turns == 100
    });
    stepped_clock::pass_liveness();
    pump(&mut running, |drivers| {
        drivers.iter().all(|driver| committed(driver).1 >= 1)
    });
    let before: Vec<u64> = receivers.iter().map(|driver| committed(driver).0).collect();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
        .chain(receivers.iter_mut())
        .collect();
    pump(&mut all, |drivers| {
        let _ = lane.offer(&[0; 4]);
        drivers
            .iter()
            .skip(1)
            .zip(&before)
            .all(|(driver, before)| committed(driver).0 > *before)
    });
}

/// The three resets asked for were the only ones, and with `moves` the
/// port moved. Not each time for certain, nor never without `moves`: a
/// process another test starts holds a copy of the socket until its exec,
/// so it can take the port in the place of the test's own socket.
fn assert_resets(a: &EmbeddedDriver, moves: bool) {
    let net = a.net.as_ref().unwrap();
    assert_eq!(net.reopened(), 3);
    assert!(!moves || net.ports_moved() >= 1, "never moved");
}

/// MD-20 (karyos#802): a reliable publication whose endpoint resets three
/// times between rounds of traffic catches each destination up by its own
/// repair path instead of resending everything to all of them: both
/// receivers still get every message, in order and exactly once, and no
/// destination is removed.
#[test]
fn a_reliable_reset_catches_each_destination_up_in_order() {
    reliable_resets(false);
}

/// karyos#1594: the same when each reset moves the publisher to a new
/// port: each destination binds the new source and gets what it missed.
#[test]
fn a_moved_reliable_publisher_catches_each_destination_up_in_order() {
    reliable_resets(true);
}

/// Three resets between rounds of traffic to two reliable receivers, each
/// moving the publisher's port when `moves`.
fn reliable_resets(moves: bool) {
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &[],
        None,
    );
    let (endpoint, alias) = a
        .net
        .as_ref()
        .unwrap()
        .publication_route(publication.registration())
        .unwrap();
    let mut second = receivers.pop().unwrap();
    let mut first = receivers.pop().unwrap();
    let mut readers = [
        first
            .subscribe_aggregate(&images[0], Role::Required)
            .unwrap(),
        second
            .subscribe_aggregate(&images[1], Role::Required)
            .unwrap(),
    ];
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    if moves {
        a.net.as_mut().unwrap().occupy_ports_on_reset();
    }
    let half = 32;
    let mut sent = 0u32;
    let mut seen = [0u32; 2];
    for (reset, until) in (0..=3u64).zip([64u32, 128, 192, 256]) {
        if reset > 0 {
            a.net
                .as_ref()
                .unwrap()
                .links()
                .sender
                .post(|_reply| crate::agents::AgentCommand::ForceReset { endpoint, alias })
                .unwrap();
        }
        pump(&mut [&mut a, &mut first, &mut second], |drivers| {
            // Half of the round's messages only once the reset is done, so
            // the round ends with the endpoint in use in its new epoch.
            let done = drivers[0].net.as_ref().unwrap().reopened() >= reset;
            while sent < if done { until } else { until - half } {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            for (reader, count) in readers.iter_mut().zip(seen.iter_mut()) {
                let _ = reader.poll(
                    |bytes, _, _| {
                        let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                        assert_eq!(index, *count, "in order, exactly once");
                        *count += 1;
                    },
                    BUDGET,
                );
            }
            done && seen.iter().all(|count| *count >= until)
        });
    }
    assert_eq!(seen, [256, 256]);
    assert_resets(&a, moves);
    assert!(a.network_removed_destinations(&publication).is_empty());
    // That nothing below a reset's position goes twice to a destination
    // that had it is shown frame by frame at driver level
    // (`agents::data::tests::a_reset_resends_only_what_each_destination_lacks`):
    // here receivers drop copies, and the per-destination repair counts
    // also carry NAK repairs for loopback loss, so no count would tell it.
}

/// karyos#859: an idle multi-destination publication sends each
/// destination its idle DATA heartbeats, which are image evidence, not path
/// evidence (RP-2). Whether each destination's subscriber keeps its path
/// through `KARYOS_IDLE_SECS` (default 25) idle seconds, or loses it at
/// `path_liveness_timeout` and binds it again by SOLICIT: a measurement.
#[test]
#[ignore = "a measurement: KARYOS_IDLE_SECS idle seconds"]
#[allow(
    clippy::print_stdout,
    reason = "a measurement printed to the job's log"
)]
fn m859_an_idle_multi_destination_publication_keeps_its_paths() {
    use std::time::{Duration, Instant};

    let secs = std::env::var("KARYOS_IDLE_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(25u64);
    let mut a = driver(ThreadingMode::Shared);
    let (mut receivers, addresses) = receivers_on(2, true);
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &destinations(&addresses, true))
        .unwrap();
    let mut images = vec![None; receivers.len()];
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            for (image, receiver) in images.iter_mut().zip(drivers.iter().skip(1)) {
                *image = receiver.network_image(10, 3);
            }
            images.iter().all(Option::is_some)
        });
    }
    let start = Instant::now();
    let mut next = Duration::from_secs(5);
    while start.elapsed() < Duration::from_secs(secs) {
        let _ = a.do_work().unwrap();
        for receiver in &mut receivers {
            let _ = receiver.do_work().unwrap();
        }
        if start.elapsed() >= next {
            next += Duration::from_secs(5);
            for (index, receiver) in receivers.iter().enumerate() {
                let counters = receiver.net.as_ref().unwrap().receiver_counters().unwrap();
                println!(
                    "idle_destinations {:>3} s receiver {index}: paths_bound {} data_unbound {} path_heartbeats {} heartbeats {} stationary {} images {}",
                    start.elapsed().as_secs(),
                    counters.paths_bound,
                    counters.data_unbound,
                    counters.path_heartbeats,
                    counters.heartbeats,
                    counters.heartbeats_stationary,
                    receiver.net.as_ref().unwrap().image_count(),
                );
            }
        }
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// karyos#859: an idle multi-destination publication sends each live
/// destination a PATH_HB, so each subscriber keeps its path through three
/// `path_liveness_timeout`s (1 s here) and binds nothing again. Without it
/// each path was lost at the timeout and bound again by SOLICIT.
#[test]
fn an_idle_multi_destination_publication_keeps_each_path() {
    use std::time::{Duration, Instant};

    let mut agents = crate::agents::AgentConfig::default();
    agents.sessions.path_liveness_timeout = 1_000_000_000;
    let mut a = driver(ThreadingMode::Shared);
    let mut receivers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..2 {
        let mut receiver = driver_with(ThreadingMode::Shared, agents);
        let _ = receiver
            .add_network_subscription(10, &channel(ANY_PORT, true))
            .unwrap();
        addresses.push(bound(&receiver, 10));
        receivers.push(receiver);
    }
    let _publication = a
        .add_network_publication(aggregate(10, 3, 1), &destinations(&addresses, true))
        .unwrap();
    {
        let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
            .chain(receivers.iter_mut())
            .collect();
        pump(&mut all, |drivers| {
            drivers
                .iter()
                .skip(1)
                .all(|receiver| receiver.network_image(10, 3).is_some())
        });
    }
    let bound_before: Vec<u64> = receivers
        .iter()
        .map(|receiver| {
            receiver
                .net
                .as_ref()
                .unwrap()
                .receiver_counters()
                .unwrap()
                .paths_bound
        })
        .collect();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        let _ = a.do_work().unwrap();
        for receiver in &mut receivers {
            let _ = receiver.do_work().unwrap();
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    for (receiver, before) in receivers.iter().zip(bound_before) {
        let counters = receiver.net.as_ref().unwrap().receiver_counters().unwrap();
        assert_eq!(
            counters.paths_bound, before,
            "a path bound again: {counters:?}"
        );
        assert_eq!(counters.data_unbound, 0, "a path lost: {counters:?}");
        assert!(counters.path_heartbeats > 0);
    }
}

/// SPEC §13 "Multi-destination isolation" under `tagged` (karyos#645):
/// with `fc=tagged:9` and the live receiver in group 9, an optional
/// destination outside the group whose receiver stops (its driver no
/// longer runs) is removed with a loss event, reason slow, while the
/// tagged destination receives every message in order. The `min` and
/// `max` halves are `under_min_a_stopped_destination_bounds_and_is_not_removed`
/// and `a_slow_optional_destination_is_removed_without_stalling_the_others`.
#[test]
fn test_multi_destination_isolation_tagged_stopped_optional_is_removed() {
    use crate::agents::data::RemovalReason;
    use crate::membership::ReceiverIdentity;

    let mut a = driver(ThreadingMode::Shared);
    let mut frozen = driver(ThreadingMode::Shared);
    let _ = frozen
        .add_network_subscription(10, &channel(ANY_PORT, true))
        .unwrap();
    let mut live = driver(ThreadingMode::Shared);
    let _ = live
        .add_network_subscription_as(
            10,
            &channel(ANY_PORT, true),
            ReceiverIdentity {
                receiver_id: core::num::NonZeroU64::new(88).unwrap(),
                group_tag: 9,
            },
        )
        .unwrap();
    let addresses = [bound(&frozen, 10), bound(&live, 10)];
    let mut channel = destinations(&addresses, true);
    channel.flow_control = Some(FlowControl::Tagged(9));
    let roles = PublicationRoles {
        strategy: Strategy::Tagged(9),
        required: Vec::new(),
        tags: vec![(88, 9)],
    };
    let mut receivers = vec![frozen, live];
    let (publication, images) = connect(&mut a, &mut receivers, &channel, &[], Some(roles));
    let mut live = receivers.pop().unwrap();
    let _frozen = receivers.pop().unwrap();
    let mut reader = live
        .subscribe_aggregate(&images[1], Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(&mut [&mut a, &mut live], |_| {
        while sent < 512 {
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(
            |bytes, _, _| {
                let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(index, seen, "in order, exactly once");
                seen += 1;
            },
            BUDGET,
        );
        seen == 512
    });
    let mut removed = Vec::new();
    pump(&mut [&mut a, &mut live], |drivers| {
        removed = drivers[0].network_removed_destinations(&publication);
        !removed.is_empty()
    });
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0].destination, addresses[0]);
    assert_eq!(removed[0].reason, RemovalReason::Slow);
}

/// karyos#1610: a publisher moving its port four times inside three seconds
/// does not stall the receiver for `path_liveness_timeout` (10 s) on either
/// reliable or unreliable channels.
#[test]
fn a_publisher_moving_four_times_in_three_seconds_does_not_stall_receiver() {
    use std::time::{Duration, Instant};

    for reliable in [true, false] {
        let mut a = driver(ThreadingMode::Shared);
        let (mut receivers, addresses) = receivers_on(1, reliable);
        let (publication, images) = connect(
            &mut a,
            &mut receivers,
            &channel(addresses[0], reliable),
            &[],
            None,
        );
        let (endpoint, alias) = a
            .net
            .as_ref()
            .unwrap()
            .publication_route(publication.registration())
            .unwrap();
        let mut reader = receivers[0]
            .subscribe_aggregate(&images[0], Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        a.net.as_mut().unwrap().occupy_ports_on_reset();
        let (mut sent, mut seen) = (0u32, 0u32);
        // Send initial traffic before the first reset so the sender acts on it.
        {
            let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
                .chain(receivers.iter_mut())
                .collect();
            pump(&mut all, |_| {
                while sent < 16 {
                    match lane.offer(&sent.to_le_bytes()).unwrap() {
                        OfferOutcome::Accepted { .. } => sent += 1,
                        _ => break,
                    }
                }
                let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
                seen >= 16
            });
        }
        for move_idx in 1..=4u64 {
            let until = (u32::try_from(move_idx).unwrap() + 1) * 16;
            a.net
                .as_ref()
                .unwrap()
                .links()
                .sender
                .post(|_reply| crate::agents::AgentCommand::ForceReset { endpoint, alias })
                .unwrap();
            let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
                .chain(receivers.iter_mut())
                .collect();
            pump(&mut all, |drivers| {
                drivers[0].net.as_ref().unwrap().ports_moved() >= move_idx
            });
            let settle = Instant::now();
            while settle.elapsed() < Duration::from_millis(100) {
                let _ = a.do_work().unwrap();
                let _ = receivers[0].do_work().unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
            let after_move = Instant::now();
            let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut a)
                .chain(receivers.iter_mut())
                .collect();
            pump(&mut all, |_| {
                while sent < until {
                    match lane.offer(&sent.to_le_bytes()).unwrap() {
                        OfferOutcome::Accepted { .. } => sent += 1,
                        _ => break,
                    }
                }
                let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
                seen >= until
            });
            assert!(
                after_move.elapsed() < Duration::from_secs(2),
                "reliable={reliable} move {move_idx}: waited {:?} after move",
                after_move.elapsed()
            );
        }
        assert_eq!(receivers[0].network_image(10, 3), Some(images[0]));
    }
}

/// karyos#1639: a publisher that moves back to an earlier port, whose path its
/// receivers still hold, goes on once they have challenged that silent path
/// again, long before `path_liveness_timeout` ends it; the destination that
/// bounds the stream holds the other one no longer than that, although its
/// window is full at the return. A hole from before the return is asked for
/// over the old path too, and nothing that the publisher sends meanwhile
/// keeps that path from being silent.
#[test]
fn a_publisher_back_at_an_earlier_port_goes_on_before_its_old_path_ends() {
    use std::time::{Duration, Instant};

    /// Runs all drivers once; returns what was sent and seen so far.
    type Turn<'a> = dyn FnMut(&mut EmbeddedDriver, &mut [EmbeddedDriver]) -> (u32, [u32; 2]) + 'a;

    let mut a = driver(ThreadingMode::Shared);
    // The first path is held for longer than any run: a loaded host takes more
    // than the default 10 s to come back to it.
    let mut agents = crate::agents::AgentConfig::default();
    agents.sessions.path_liveness_timeout = 600_000 * super::MS;
    let mut receivers: Vec<_> = (0..2)
        .map(|_| driver_with(ThreadingMode::Shared, agents))
        .collect();
    let mut addresses = Vec::new();
    for receiver in &mut receivers {
        subscribe(receiver, &channel(ANY_PORT, true), None);
        addresses.push(bound(receiver, 10));
    }
    let (publication, images) = connect(
        &mut a,
        &mut receivers,
        &destinations(&addresses, true),
        &addresses[..1],
        None,
    );
    let (endpoint, alias) = a
        .net
        .as_ref()
        .unwrap()
        .publication_route(publication.registration())
        .unwrap();
    let address = |a: &EmbeddedDriver| a.net.as_ref().unwrap().endpoint_address(endpoint).unwrap();
    let first = address(&a);
    let mut readers: Vec<_> = receivers
        .iter_mut()
        .zip(&images)
        .map(|(receiver, image)| receiver.subscribe_aggregate(image, Role::Required).unwrap())
        .collect();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, [0u32; 2]);
    let mut turn = |a: &mut EmbeddedDriver, receivers: &mut [EmbeddedDriver]| {
        if let OfferOutcome::Accepted { .. } = lane.offer(&sent.to_le_bytes()).unwrap() {
            sent += 1;
        }
        let _ = a.do_work().unwrap();
        for ((receiver, reader), seen) in receivers.iter_mut().zip(&mut readers).zip(&mut seen) {
            let _ = receiver.do_work().unwrap();
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *seen, "in order, exactly once");
                    *seen += 1;
                },
                BUDGET,
            );
        }
        std::thread::sleep(Duration::from_micros(500));
        (sent, seen)
    };
    // Turns until both receivers have what was sent before them and more.
    let goes_on =
        |turn: &mut Turn<'_>, a: &mut EmbeddedDriver, receivers: &mut [EmbeddedDriver]| {
            let until = turn(a, receivers).0 + 16;
            let began = Instant::now();
            while turn(a, receivers).1.iter().any(|seen| *seen < until) {
                assert!(began.elapsed() < Duration::from_secs(60), "not reached");
            }
            began.elapsed()
        };
    let moves = |a: &EmbeddedDriver| a.net.as_ref().unwrap().ports_moved();
    let _ = goes_on(&mut turn, &mut a, &mut receivers);
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    super::force_reset(&a, &publication);
    pump(&mut [&mut a], |drivers| moves(drivers[0]) == 1);
    assert_ne!(address(&a), first);
    // Until the first path has been silent for longer than its limit.
    let silent = Instant::now();
    while silent.elapsed() < Duration::from_millis(1_200) {
        let _ = goes_on(&mut turn, &mut a, &mut receivers);
    }
    // A hole in the first receiver that is not repaired before the return, then
    // back to the first port.
    a.net.as_mut().unwrap().sender_ignores_naks(true);
    super::shared(&mut receivers[0]).receiver.drop_data(&[0]);
    // The hole holds the reader of the required one, until its window is full.
    let filling = Instant::now();
    let (mut last, mut same) = (0, 0);
    while same < 100 {
        let now = turn(&mut a, &mut receivers).0;
        same = if now == last { same + 1 } else { 0 };
        last = now;
        assert!(filling.elapsed() < Duration::from_secs(60), "never full");
    }
    let left = super::shared(&mut a).sender.destination_windows(0)[0];
    // Full for the sender: no room for a datagram of the largest size.
    assert!(left < u64::from(DEFAULT_MTU), "{left} left in its window");
    drop(a.net.as_mut().unwrap().take_occupied());
    a.net.as_mut().unwrap().move_ports_to(first.port());
    super::force_reset(&a, &publication);
    pump(&mut [&mut a], |drivers| moves(drivers[0]) == 2);
    a.net.as_mut().unwrap().sender_ignores_naks(false);
    assert_eq!(address(&a), first);
    let waited = goes_on(&mut turn, &mut a, &mut receivers);
    for (receiver, image) in receivers.iter_mut().zip(&images) {
        assert_eq!(receiver.network_image(10, 3), Some(*image));
        let (last, counters) = super::shared(receiver).receiver.path_state(first, alias);
        assert!(last.is_some(), "the path was kept");
        assert_eq!(counters.lost, 0, "after {waited:?}");
        assert!(counters.renewed > 0);
    }
}

fn duplicate_receiver_cell(driver: &EmbeddedDriver, stream: u64) -> Vec<u64> {
    super::cells(driver, "network duplicate receiver")
        .into_iter()
        .filter(|(_, keys)| keys.stream == stream)
        .map(|(value, _)| value)
        .collect()
}

/// #1607: with one receiver driver at two required destinations (default
/// ids, same configured id, and different configured ids), the publication
/// stays `NotJoined` and `network duplicate receiver` grows, while the
/// first destination keeps its membership.
#[test]
fn two_required_destinations_at_one_receiver_stay_closed_and_count_duplicate() {
    use crate::membership::ReceiverIdentity;
    use karyos_protocol::cnc::NetworkAdmission;

    for ids in [None, Some((77u64, 77u64)), Some((77u64, 88u64))] {
        let agents = crate::agents::AgentConfig {
            image_liveness_timeout: 1_000_000_000,
            ..crate::agents::AgentConfig::default()
        };
        let mut a = driver_with(ThreadingMode::Shared, agents);
        let mut b = driver(ThreadingMode::Shared);
        let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let p1 = s1.local_addr().unwrap();
        let p2 = s2.local_addr().unwrap();
        drop((s1, s2));

        match ids {
            None => {
                let _ = b.add_network_subscription(10, &channel(p1, false)).unwrap();
                let _ = b.add_network_subscription(10, &channel(p2, false)).unwrap();
            }
            Some((id1, id2)) => {
                let mk = |id| ReceiverIdentity {
                    receiver_id: std::num::NonZeroU64::new(id).unwrap(),
                    group_tag: 0,
                };
                let _ = b
                    .add_network_subscription_as(10, &channel(p1, false), mk(id1))
                    .unwrap();
                let _ = b
                    .add_network_subscription_as(10, &channel(p2, false), mk(id2))
                    .unwrap();
            }
        }
        let addresses = [bound(&b, 10), p2];
        let publication = a
            .add_network_publication_with_destinations(
                aggregate(10, 3, 1),
                &destinations(&addresses, true),
                None,
                &addresses,
            )
            .unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            duplicate_receiver_cell(drivers[0], publication.registration())[0] > 0
        });
        // Wait past `receiver_timeout` to confirm the first destination keeps
        // its membership and the publication stays `NotJoined` (not `LostRequired`).
        let settle = std::time::Instant::now();
        while settle.elapsed() < std::time::Duration::from_millis(1200) {
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            a.network_publication_admission(&publication),
            Some(NetworkAdmission::NotJoined),
            "ids={ids:?}"
        );
        assert!(
            b.network_image(10, 3).is_some(),
            "first destination kept image"
        );
    }
}

/// #1607: an optional second destination at the same receiver driver is
/// served and counted under `network duplicate receiver`, while two
/// separate receiver drivers keep `network duplicate receiver` at 0.
#[test]
fn optional_duplicate_destination_is_served_and_two_drivers_count_zero() {
    use karyos_protocol::cnc::NetworkAdmission;

    // One receiver driver at two destinations, second optional.
    let agents = crate::agents::AgentConfig {
        image_liveness_timeout: 1_000_000_000,
        ..crate::agents::AgentConfig::default()
    };
    let mut a = driver_with(ThreadingMode::Shared, agents);
    let mut b = driver(ThreadingMode::Shared);
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1 = s1.local_addr().unwrap();
    let p2 = s2.local_addr().unwrap();
    drop((s1, s2));
    let _sub1 = b.add_network_subscription(10, &channel(p1, false)).unwrap();
    let sub2 = b.add_network_subscription(10, &channel(p2, false)).unwrap();
    let addresses = [p1, p2];
    let publication = a
        .add_network_publication_with_destinations(
            aggregate(10, 3, 1),
            &destinations(&addresses, false),
            None,
            &addresses[..1],
        )
        .unwrap();
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].network_publication_admission(&publication) == Some(NetworkAdmission::Open)
            && duplicate_receiver_cell(drivers[0], publication.registration())[0] > 0
    });
    // Removing the optional second destination's subscription leaves the
    // required first destination healthy and the publication `Open`.
    assert!(b.remove_network_subscription(sub2).unwrap());
    let settle = std::time::Instant::now();
    while settle.elapsed() < std::time::Duration::from_millis(1200) {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(
        a.network_publication_admission(&publication),
        Some(NetworkAdmission::Open)
    );
    assert_eq!(duplicate_receiver_cell(&a, publication.registration()), [1]);

    // Two separate receiver drivers, both required: counter stays at 0.
    let mut a2 = driver(ThreadingMode::Shared);
    let (mut receivers, two_addrs) = receivers(2);
    let (pub2, _) = connect(
        &mut a2,
        &mut receivers,
        &destinations(&two_addrs, false),
        &two_addrs,
        None,
    );
    assert_eq!(duplicate_receiver_cell(&a2, pub2.registration()), [0]);
}
