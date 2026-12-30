// SPDX-License-Identifier: Apache-2.0

//! ADR-0100 (karyos#844): a network subscription that exists when an image
//! of its key is built gets an awaiting cell at the image's join, and an
//! `AddImageSubscriptionOf` naming it adopts that cell in place.

use std::sync::Arc;

use karyos_client::link::{Capability, ClientLink};
use karyos_protocol::cnc::{ChannelUri, Command, ErrorCode, Event, Response, SubscriberRole};
use karyos_sys::broadcast::{BroadcastReceiver, Received};
use karyos_sys::log_buffer::PollOutcome;

use super::*;

/// An in-process client of `driver`, its command ring and its link.
fn local_client(
    driver: &mut EmbeddedDriver,
) -> (u64, karyos_sys::command_ring::RingProducer, Arc<ClientLink>) {
    let (producer, consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
    let link = Arc::new(ClientLink::new());
    let client = driver.admit(consumer, Arc::clone(&link), None).unwrap();
    (client, producer, link)
}

/// Responses and events `observer` has not read yet.
fn drain(observer: &mut BroadcastReceiver) -> (Vec<Response>, Vec<Event>) {
    let (mut responses, mut events) = (Vec::new(), Vec::new());
    while let Received::Message {
        type_id, payload, ..
    } = observer.receive()
    {
        if let Ok(response) = Response::decode(type_id, payload) {
            responses.push(response);
        } else if let Ok(event) = Event::decode(type_id, payload) {
            events.push(event);
        }
    }
    (responses, events)
}

/// A publisher `a`, a subscribing driver `b` with an image deadline of
/// `deadline` ns, an in-process client of `b` whose network subscription
/// of `role` exists before the image, and the image once built: the
/// client, its ring, its link, the subscription's registration, the image,
/// the publisher's lane 0 publication and its aggregate.
struct Rig {
    a: EmbeddedDriver,
    b: EmbeddedDriver,
    published: crate::embedded::AggregateHandle,
    producer: karyos_sys::command_ring::RingProducer,
    link: Arc<ClientLink>,
    observer: BroadcastReceiver,
    parent: u64,
    image: u64,
    publication: karyos_client::ClientPublication,
}

impl Rig {
    fn new(role: SubscriberRole, deadline: u64) -> Self {
        Self::with_client(role, deadline, false)
    }

    /// As [`Rig::new`]; with `remote`, the client is admitted with an
    /// export ledger, so its attaches are grants (`add_remote`).
    fn with_client(role: SubscriberRole, deadline: u64, remote: bool) -> Self {
        Self::with_ledger(
            role,
            deadline,
            remote.then(|| crate::ledger::Ledger::new(4, 4, 1 << 30)),
        )
    }

    /// As [`Rig::with_client`], the remote client admitted with `ledger`.
    fn with_ledger(
        role: SubscriberRole,
        deadline: u64,
        ledger: Option<crate::ledger::Ledger>,
    ) -> Self {
        let a = driver(ThreadingMode::Shared);
        let mut network = NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        };
        network.images.image_join_deadline = deadline;
        let mut b = EmbeddedDriver::with_config(DriverConfig {
            network: Some(network),
            ..DriverConfig::default()
        })
        .unwrap();
        let address = SocketAddr::new(LOOPBACK, free_port());
        let mut observer = b.broadcast.receiver();
        let (_client, mut producer, link) = match ledger {
            Some(ledger) => {
                let (producer, consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
                let link = Arc::new(ClientLink::new());
                let client = b.admit(consumer, Arc::clone(&link), Some(ledger)).unwrap();
                (client, producer, link)
            }
            None => local_client(&mut b),
        };
        write_command(
            &mut producer,
            Command::AddNetworkSubscription {
                sequence: 1,
                stream_id: 10,
                role,
                uri: ChannelUri::new(&format!("karyos:udp?endpoint={address}")).unwrap(),
            },
        );
        let mut parent = None;
        // Bounded by a deadline, not 200 duty cycles: a loaded host can
        // take longer to answer (karyos#1067).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            let _ = b.do_work().unwrap();
            parent = setup_answer(&drain(&mut observer).0, 1).or(parent);
            if parent.is_some() {
                break;
            }
        }
        let parent = parent.expect("the network subscription is ready");
        let mut a = a;
        let handle = a
            .add_network_publication(aggregate(10, 3, 1), &channel(address))
            .unwrap();
        let publication = a.publication(handle.lane(Lane::ZERO).unwrap()).unwrap();
        pump(&mut a, &mut b, |_, b| b.network_images(10).len() == 1);
        let image = b.network_images(10)[0].0.registration();
        let _ = drain(&mut observer);
        Self {
            a,
            b,
            published: handle,
            producer,
            link,
            observer,
            parent,
            image,
            publication,
        }
    }

    /// Offers `payload` until the publication is connected and takes it,
    /// then lets it reach the image.
    fn offer(&mut self, payload: &[u8]) -> u64 {
        let mut position = None;
        pump(&mut self.a, &mut self.b, |_, _| {
            if position.is_none()
                && let Ok(OfferOutcome::Accepted { position: at, .. }) =
                    self.publication.offer(payload)
            {
                position = Some(at);
            }
            position.is_some()
        });
        for _ in 0..50 {
            let _ = (self.a.do_work().unwrap(), self.b.do_work().unwrap());
        }
        position.unwrap()
    }

    /// Sends `command` and serves it: the response and the events.
    fn send(&mut self, command: Command) -> (Vec<Response>, Vec<Event>) {
        write_command(&mut self.producer, command);
        for _ in 0..20 {
            let _ = (self.a.do_work().unwrap(), self.b.do_work().unwrap());
        }
        drain(&mut self.observer)
    }

    /// The subscription handed over for `key`.
    fn take(&self, key: u64) -> karyos_sys::log_buffer::Subscription<Arc<LogBuffer>> {
        match self.link.take(key).unwrap().capability {
            Capability::Subscription(inner) => inner,
            other => panic!("not a subscription: {other:?}"),
        }
    }

    fn attach_of(&self, sequence: u64) -> Command {
        Command::AddImageSubscriptionOf {
            sequence,
            image: self.image,
            parent: self.parent,
            lane: Lane::ZERO,
        }
    }
}

type LogBuffer = karyos_sys::log_buffer::LogBuffer<karyos_sys::term_bytes::HeapTerms>;

/// The registration of the network subscription set up by request
/// `sequence`, once its readiness is among `responses`. A refusal of that
/// request fails at once with its code and detail, rather than waiting out
/// the setup's deadline (karyos#1221 review).
fn setup_answer(responses: &[Response], sequence: u64) -> Option<u64> {
    let mut ready = None;
    for response in responses {
        match response {
            Response::NetworkSubscriptionReady { registration, .. } => ready = Some(*registration),
            Response::Error {
                request,
                code,
                detail,
            } if request.sequence == sequence => {
                panic!("the network subscription was refused: {code:?}, detail {detail}")
            }
            _ => {}
        }
    }
    ready
}

#[test]
#[should_panic(expected = "the network subscription was refused")]
fn a_refused_setup_fails_at_once() {
    let refused = Response::Error {
        request: karyos_protocol::cnc::RequestId {
            client: 1,
            sequence: 1,
        },
        code: ErrorCode::UnknownRegistration,
        detail: 7,
    };
    let _ = setup_answer(&[refused], 1);
}

#[test]
fn another_requests_refusal_is_not_the_setups() {
    let refused = Response::Error {
        request: karyos_protocol::cnc::RequestId {
            client: 1,
            sequence: 2,
        },
        code: ErrorCode::UnknownRegistration,
        detail: 7,
    };
    assert_eq!(setup_answer(&[refused], 1), None);
}

fn key(responses: &[Response]) -> u64 {
    responses
        .iter()
        .find_map(|response| match response {
            Response::SubscriptionReady { key, .. } => Some(*key),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no SubscriptionReady in {responses:?}"))
}

fn first_message(
    subscription: &mut karyos_sys::log_buffer::Subscription<Arc<LogBuffer>>,
) -> Option<u64> {
    let mut out = [0u8; 2048];
    for _ in 0..100 {
        match subscription.poll(&mut out).unwrap() {
            PollOutcome::Message { position, .. } => return Some(position),
            _ => std::thread::sleep(Duration::from_micros(100)),
        }
    }
    None
}

/// An optional subscription that existed before the image reads the
/// message offered before its attach, from the image's join; no loss is
/// reported.
#[test]
fn an_awaiting_optional_subscription_reads_from_the_join() {
    let mut rig = Rig::new(SubscriberRole::Optional, 10_000_000_000);
    let early = rig.offer(b"early");
    let (responses, events) = rig.send(rig.attach_of(2));
    let mut subscription = rig.take(key(&responses));
    assert_eq!(first_message(&mut subscription), Some(early));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ImageJoinLoss { .. })),
        "{events:?}"
    );
}

/// A legacy attach joins at the head, as before ADR-0100, and withdraws
/// its client's awaiting cell of its role, so nothing is left waiting: the
/// message offered before the attach is not read.
#[test]
fn a_legacy_attach_joins_at_the_head_and_withdraws_its_cell() {
    let mut rig = Rig::new(SubscriberRole::Optional, 10_000_000_000);
    let _early = rig.offer(b"early");
    let (responses, _) = rig.send(Command::AddImageSubscription {
        sequence: 2,
        image: rig.image,
        lane: Lane::ZERO,
        role: SubscriberRole::Optional,
    });
    let mut subscription = rig.take(key(&responses));
    assert_eq!(first_message(&mut subscription), None);
    // The lane admits one optional reader by default: the legacy one leaves
    // first. Its cell is gone, so a later parent-aware attach joins at the
    // head too, and is told what it missed.
    drop(subscription);
    let (responses, events) = rig.send(rig.attach_of(3));
    let _late = rig.take(key(&responses));
    assert!(
        events.iter().any(
            |event| matches!(event, Event::ImageJoinLoss { parent, .. } if *parent == rig.parent)
        ),
        "{events:?}"
    );
}

/// A required awaiting cell ends at `image_join_deadline`: the later
/// attach joins at the head, and its `ImageJoinLoss` names the range from
/// the join to where it started, its committed cursor.
#[test]
fn an_expired_required_cell_joins_at_the_head_with_its_loss() {
    let mut rig = Rig::new(SubscriberRole::Required, 1);
    let early = rig.offer(b"early");
    let (responses, events) = rig.send(rig.attach_of(2));
    let mut subscription = rig.take(key(&responses));
    let started = subscription.position();
    let loss = events.iter().find_map(|event| match event {
        Event::ImageJoinLoss {
            parent, from, to, ..
        } if *parent == rig.parent => Some((*from, *to)),
        _ => None,
    });
    assert_eq!(loss, Some((early, started)), "{events:?}");
    assert!(started > early);
    assert_eq!(first_message(&mut subscription), None);
}

/// A response or an event, as the broadcast carried it.
#[derive(Debug)]
enum Seen {
    Response(Response),
    Event(Event),
}

/// Adds to `seen` what `observer` has not read yet, in the broadcast's
/// order.
fn drain_in_order(observer: &mut BroadcastReceiver, seen: &mut Vec<Seen>) {
    while let Received::Message {
        type_id, payload, ..
    } = observer.receive()
    {
        if let Ok(response) = Response::decode(type_id, payload) {
            seen.push(Seen::Response(response));
        } else if let Ok(event) = Event::decode(type_id, payload) {
            seen.push(Seen::Event(event));
        }
    }
}

/// karyos#1433: a client that reads every lane of an image takes the
/// refusal of a lane's attach for the image's last lane only when no
/// `ImageUnavailable` of the image preceded it. So a lane the live image
/// lacks is refused with no such event, and the `ImageUnavailable` of an
/// image that retires precedes, in the one broadcast responses and events
/// share, the refusal of every attach of its lanes: an attach is written
/// before each of the driver's duty cycles while the image retires, so one
/// is served in the cycle that retires it.
#[test]
fn a_retired_images_unavailable_precedes_the_refusal_of_its_lanes() {
    let mut rig = Rig::new(SubscriberRole::Optional, 10_000_000_000);
    let (parent, image) = (rig.parent, rig.image);
    let refused = |seen: &Seen| {
        matches!(
            seen,
            Seen::Response(Response::Error {
                code: ErrorCode::UnknownRegistration,
                detail,
                ..
            }) if *detail == parent
        )
    };
    let gone = |seen: &Seen| {
        matches!(
            seen,
            Seen::Event(Event::ImageUnavailable {
                registration,
                image: of,
                ..
            }) if *registration == parent && *of == image
        )
    };
    // The image has one lane: its lane 1 is refused, the image still there.
    let mut seen = Vec::new();
    write_command(
        &mut rig.producer,
        Command::AddImageSubscriptionOf {
            sequence: 2,
            image,
            parent,
            lane: Lane::try_new(1).unwrap(),
        },
    );
    for _ in 0..20 {
        let _ = (rig.a.do_work().unwrap(), rig.b.do_work().unwrap());
    }
    drain_in_order(&mut rig.observer, &mut seen);
    assert!(seen.iter().any(refused), "{seen:?}");
    assert!(!seen.iter().any(gone), "{seen:?}");
    assert_eq!(rig.b.network_images(10).len(), 1);
    // Its publisher goes, and an attach of lane 0 is written before each
    // duty cycle until one is refused.
    rig.a.remove_aggregate(&rig.published).unwrap();
    // Where in the broadcast, counted from here, the image's event and the
    // first refusal are, and the attaches granted.
    let (mut at, mut unavailable, mut refusal, mut granted) = (0usize, None, None, 0usize);
    let mut sequence = 3;
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while refusal.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the image did not retire"
        );
        // The image retires at its liveness timeout, which is the client's
        // too, and this client has no conductor to beat for it.
        rig.producer.beat().unwrap();
        write_command(
            &mut rig.producer,
            Command::AddImageSubscriptionOf {
                sequence,
                image,
                parent,
                lane: Lane::ZERO,
            },
        );
        sequence += 1;
        let _ = rig.a.do_work().unwrap();
        let _ = rig.b.do_work().unwrap();
        let mut seen = Vec::new();
        drain_in_order(&mut rig.observer, &mut seen);
        for seen in &seen {
            if gone(seen) {
                unavailable = unavailable.or(Some(at));
            }
            if refused(seen) {
                refusal = refusal.or(Some(at));
            }
            // An attach granted while the image lived is given back.
            if let Seen::Response(Response::SubscriptionReady { key, .. }) = seen {
                drop(rig.take(*key));
                granted += 1;
            }
            at += 1;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        unavailable.is_some_and(|event| Some(event) < refusal),
        "ImageUnavailable at {unavailable:?}, the first refusal at {refusal:?}"
    );
    // Lane 0 was granted while the image lived, so the refusal is the
    // retirement's and not the test's.
    assert!(granted > 0);
}

/// A parent that is not a live network subscription of the client, of
/// the image's key, is refused, and no cell is taken.
#[test]
fn an_attach_naming_another_parent_is_refused() {
    let mut rig = Rig::new(SubscriberRole::Optional, 10_000_000_000);
    let early = rig.offer(b"early");
    let (responses, _) = rig.send(Command::AddImageSubscriptionOf {
        sequence: 2,
        image: rig.image,
        parent: rig.parent + 1000,
        lane: Lane::ZERO,
    });
    assert!(
        responses.iter().any(|response| matches!(
            response,
            Response::Error {
                code: ErrorCode::UnknownRegistration,
                ..
            }
        )),
        "{responses:?}"
    );
    // The awaiting cell is still there for its own parent.
    let (responses, _) = rig.send(rig.attach_of(3));
    let mut subscription = rig.take(key(&responses));
    assert_eq!(first_message(&mut subscription), Some(early));
}

/// A required subscription that attaches before its deadline adopts its
/// awaiting cell and reads from the join, with no loss.
#[test]
fn an_awaiting_required_subscription_reads_from_the_join() {
    let mut rig = Rig::new(SubscriberRole::Required, 10_000_000_000);
    let early = rig.offer(b"early");
    let (responses, events) = rig.send(rig.attach_of(2));
    let mut subscription = rig.take(key(&responses));
    assert_eq!(first_message(&mut subscription), Some(early));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ImageJoinLoss { .. })),
        "{events:?}"
    );
}

/// A remote client's parent-aware attach is granted the awaiting cell
/// itself, under the export the cell was registered with at the build,
/// and the driver's export counter does not move back.
#[test]
fn a_remote_attach_is_granted_the_awaiting_cell() {
    let mut rig = Rig::with_client(SubscriberRole::Optional, 10_000_000_000, true);
    let _early = rig.offer(b"early");
    let before = rig.b.next_export;
    let (responses, _) = rig.send(rig.attach_of(2));
    assert!(
        responses
            .iter()
            .any(|response| matches!(response, Response::SubscriptionReady { .. })),
        "{responses:?}"
    );
    let client = rig
        .b
        .clients
        .iter()
        .find(|slot| slot.ledger.is_some())
        .map(|slot| slot.id())
        .unwrap();
    let grant = *rig.b.ledger(client).unwrap().grants().last().unwrap();
    assert!(grant.export < before, "the cell's export, from the build");
    assert!(rig.b.next_export >= before);
}

/// Review of #1175: a remote attach completes as a local one does. An
/// expired required cell's remote attach is granted at the head, and its
/// `ImageJoinLoss` is sent and counted.
#[test]
fn a_late_remote_attach_reports_its_loss() {
    let mut rig = Rig::with_client(SubscriberRole::Required, 1, true);
    let early = rig.offer(b"early");
    let (responses, events) = rig.send(rig.attach_of(2));
    assert!(
        responses
            .iter()
            .any(|response| matches!(response, Response::SubscriptionReady { .. })),
        "{responses:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::ImageJoinLoss { parent, from, .. } if *parent == rig.parent && *from == early
        )),
        "{events:?}"
    );
}

/// Review of #1175: a remote grant refused after the awaiting cell was
/// found (a fetch the ledger's region bound cannot carry) leaves the cell on
/// its stream, still awaiting, for its expiry or its parent's removal.
#[test]
fn a_refused_remote_grant_leaves_the_cell_awaiting() {
    let mut rig = Rig::with_ledger(
        SubscriberRole::Required,
        10_000_000_000,
        Some(crate::ledger::Ledger::new(4, 0, 1 << 30)),
    );
    let _early = rig.offer(b"early");
    let awaiting = |rig: &Rig| {
        rig.b
            .streams
            .iter()
            .map(|stream| stream.awaiting.len())
            .sum::<usize>()
    };
    assert_eq!(awaiting(&rig), 1);
    let (responses, _) = rig.send(rig.attach_of(2));
    assert!(
        responses
            .iter()
            .any(|response| matches!(response, Response::Error { .. })),
        "{responses:?}"
    );
    assert_eq!(awaiting(&rig), 1, "the refused grant left the cell tracked");
}

/// karyos#1067: an in-process network subscription of the embedded API
/// that awaits its images (ADR-0100 decisions 1 to 4) reads an image from
/// its join, position 0, although the image received every message before
/// the attach; a second attach finds no cell and gets the typed error that
/// sends a caller to the head fallback (decision 6).
#[test]
fn an_embedded_awaiting_subscription_reads_from_the_join_what_came_before() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let address = SocketAddr::new(LOOPBACK, free_port());
    let subscription = b.add_network_subscription(10, &channel(address)).unwrap();
    b.await_network_images(subscription, Role::Required)
        .unwrap();
    let handle = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let mut publication = a.publication(handle.lane(Lane::ZERO).unwrap()).unwrap();
    pump(&mut a, &mut b, |_, b| b.network_images(10).len() == 1);
    // Every message reaches the image before anything attaches.
    let payloads: [&[u8]; 3] = [b"first", b"second", b"third"];
    let mut positions = Vec::new();
    for payload in payloads {
        let mut at = None;
        pump(&mut a, &mut b, |_, _| {
            if at.is_none()
                && let Ok(OfferOutcome::Accepted { position, .. }) = publication.offer(payload)
            {
                at = Some(position);
            }
            at.is_some()
        });
        positions.push(at.unwrap());
    }
    for _ in 0..50 {
        let _ = (a.do_work().unwrap(), b.do_work().unwrap());
    }
    assert_eq!(positions[0], 0, "the publication starts at 0");
    let image = b.network_images(10)[0].0;
    let lane = image.lane(Lane::ZERO).unwrap();
    let mut reader = b.subscribe_image_of(subscription, lane).unwrap();
    let mut read = Vec::new();
    let start = std::time::Instant::now();
    while read.len() < payloads.len() {
        assert!(start.elapsed() < Duration::from_secs(30), "read {read:?}");
        let _ = (a.do_work().unwrap(), b.do_work().unwrap());
        let _ = reader.poll(
            |bytes, info| read.push((info.position, bytes.to_vec())),
            karyos_client::MessageLimit::new(8),
        );
    }
    assert_eq!(
        read,
        positions
            .iter()
            .zip(payloads)
            .map(|(position, payload)| (*position, payload.to_vec()))
            .collect::<Vec<_>>(),
        "every message, from the join"
    );
    assert!(matches!(
        b.subscribe_image_of(subscription, lane),
        Err(crate::error::DriverError::NoAwaitingCell)
    ));
    // A subscription that does not await its images has no cell either.
    let other = b
        .add_network_subscription(11, &channel(SocketAddr::new(LOOPBACK, free_port())))
        .unwrap();
    assert!(matches!(
        b.subscribe_image_of(other, lane),
        Err(crate::error::DriverError::NoAwaitingCell)
    ));
}

/// A removal that the full ring refuses leaves the awaiting reader of the subscription
/// where it is, and one that is accepted withdraws it.
#[test]
fn a_refused_removal_keeps_the_awaiting_reader() {
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let address = SocketAddr::new(LOOPBACK, free_port());
    let subscription = b.add_network_subscription(10, &channel(address)).unwrap();
    b.await_network_images(subscription, Role::Required)
        .unwrap();
    let _ = a
        .add_network_publication(aggregate(10, 3, 1), &channel(address))
        .unwrap();
    let awaiting = |b: &EmbeddedDriver| {
        let cells: usize = b.streams.iter().map(|stream| stream.awaiting.len()).sum();
        (b.embedded_awaiting.len(), cells)
    };
    pump(&mut a, &mut b, |_, b| awaiting(b) == (1, 1));

    assert!(b.net.as_ref().unwrap().fill_receiver_ring() > 0);
    let refused = b.remove_network_subscription(subscription);
    assert_eq!(refused, Err(crate::error::DriverError::NetworkBusy));
    assert_eq!(awaiting(&b), (1, 1));
    let _ = b.do_work().unwrap();
    assert_eq!(b.remove_network_subscription(subscription), Ok(true));
    assert_eq!(awaiting(&b), (0, 0));
}

/// What the embedded API awaits in `driver`: its entries, and its cells that nobody
/// has taken.
fn embedded_awaiting(driver: &EmbeddedDriver) -> (usize, usize) {
    let parents = |parent| {
        let mut entries = driver.embedded_awaiting.iter();
        entries.any(|(_, entry)| entry.parent == parent)
    };
    let cells = driver.streams.iter().flat_map(|stream| &stream.awaiting);
    let cells = cells.filter(|cell| parents(cell.parent)).count();
    (driver.embedded_awaiting.len(), cells)
}

/// karyos#1788: the handles of a key are equal, and what one of them awaits stays until
/// the last one is removed: an image that joined before the first removal, or after it,
/// is read from its join.
#[test]
fn awaiting_readers_stay_until_the_last_handle_of_their_key() {
    for image_first in [true, false] {
        let mut a = driver(ThreadingMode::Shared);
        let mut b = driver(ThreadingMode::Shared);
        let address = SocketAddr::new(LOOPBACK, free_port());
        let first = b.add_network_subscription(10, &channel(address)).unwrap();
        let second = b.add_network_subscription(10, &channel(address)).unwrap();
        assert_eq!(first, second);
        b.await_network_images(second, Role::Required).unwrap();
        if !image_first {
            assert_eq!(b.remove_network_subscription(first), Ok(true));
            assert_eq!(embedded_awaiting(&b), (1, 0));
        }
        let _ = a
            .add_network_publication(aggregate(10, 3, 1), &channel(address))
            .unwrap();
        pump(&mut a, &mut b, |_, b| embedded_awaiting(b) == (1, 1));
        if image_first {
            assert_eq!(b.remove_network_subscription(first), Ok(true));
            assert_eq!(embedded_awaiting(&b), (1, 1));
        }
        let lane = b.network_images(10)[0].0.lane(Lane::ZERO).unwrap();
        let reader = b.subscribe_image_of(second, lane).unwrap();
        assert_eq!(reader.position(), 0);
        assert_eq!(embedded_awaiting(&b), (1, 0));

        assert_eq!(b.remove_network_subscription(second), Ok(true));
        assert_eq!(embedded_awaiting(&b), (0, 0));
        assert_eq!(b.remove_network_subscription(second), Ok(false));
    }
}

/// A client of the driver can hold the same key. Its handle does not keep what the
/// embedded API awaits, whose last handle is gone, and its end does not take it.
#[test]
fn a_clients_handle_is_not_one_of_the_embedded_api() {
    for client_first in [true, false] {
        let mut rig = Rig::new(SubscriberRole::Required, 1_000_000_000);
        let (parent, client) = (rig.parent, rig.b.net_owned[0].client);
        let crate::net::client::Owned::Subscription { handle, .. } = rig.b.net_owned[0].owned
        else {
            unreachable!()
        };
        let address = rig.b.network_subscription_address(10).unwrap();
        let embedded = rig
            .b
            .add_network_subscription(10, &channel(address))
            .unwrap();
        assert_eq!(embedded, handle);
        rig.b
            .await_network_images(embedded, Role::Required)
            .unwrap();
        assert_eq!(rig.b.awaiting_entries.len(), 2);
        if client_first {
            assert!(rig.b.remove_owned_subscription(client, parent));
            assert_eq!(rig.b.embedded_awaiting.len(), 1);
            assert_eq!(rig.b.remove_network_subscription(embedded), Ok(true));
            assert!(rig.b.awaiting_entries.is_empty());
        } else {
            assert_eq!(rig.b.remove_network_subscription(embedded), Ok(true));
            assert!(rig.b.embedded_awaiting.is_empty());
            let left: Vec<u64> = rig.b.awaiting_entries.iter().map(|it| it.parent).collect();
            assert_eq!(left, [parent]);
        }
    }
}

/// A handle that was given back takes nothing more: the subscription of a client with
/// the same key goes on, and ends with the client's own handle.
#[test]
fn a_spent_handle_does_not_remove_a_clients_subscription() {
    let mut rig = Rig::new(SubscriberRole::Required, 1_000_000_000);
    let (parent, client) = (rig.parent, rig.b.net_owned[0].client);
    let address = rig.b.network_subscription_address(10).unwrap();
    let mut add = || {
        let added = rig.b.add_network_subscription(10, &channel(address));
        added.unwrap()
    };
    let (embedded, again) = (add(), add());
    assert_eq!(embedded, again);
    let handles = |b: &EmbeddedDriver| b.net.as_ref().unwrap().subscription_handles(embedded);
    assert_eq!(handles(&rig.b), 3);
    for (removed, left) in [(true, 2), (true, 1), (false, 1), (false, 1)] {
        assert_eq!(rig.b.remove_network_subscription(embedded), Ok(removed));
        assert_eq!(handles(&rig.b), left);
    }
    assert_eq!(rig.b.network_subscription_address(10), Some(address));

    // Nor does it take the client's removal, which waits for room in the ring.
    assert!(rig.b.net.as_ref().unwrap().fill_receiver_ring() > 0);
    assert!(rig.b.remove_owned_subscription(client, parent));
    assert_eq!(rig.b.remove_network_subscription(embedded), Ok(false));
    assert_eq!(rig.b.net.as_ref().unwrap().pending_unsubscribes(), 1);
    let _ = rig.b.do_work().unwrap();
    let _ = rig.b.do_work().unwrap();
    assert_eq!(rig.b.net.as_ref().unwrap().pending_unsubscribes(), 0);
    assert_eq!(rig.b.network_subscription_address(10), None);
}

/// Nor is one whose removal still waits for room in the ring of the receiver.
#[test]
fn a_handle_that_waits_to_be_removed_keeps_no_awaiting_reader() {
    let mut rig = Rig::new(SubscriberRole::Required, 1_000_000_000);
    let (parent, client) = (rig.parent, rig.b.net_owned[0].client);
    let address = rig.b.network_subscription_address(10).unwrap();
    assert!(rig.b.net.as_ref().unwrap().fill_receiver_ring() > 0);
    assert!(rig.b.remove_owned_subscription(client, parent));
    assert_eq!(rig.b.net.as_ref().unwrap().pending_unsubscribes(), 1);
    let embedded = rig
        .b
        .add_network_subscription(10, &channel(address))
        .unwrap();
    rig.b
        .await_network_images(embedded, Role::Required)
        .unwrap();
    assert_eq!(rig.b.remove_network_subscription(embedded), Ok(true));
    assert!(rig.b.awaiting_entries.is_empty());
}

/// A spent handle awaits nothing, also while a client holds the same key, and nothing
/// is kept for it: a new handle of the key starts without an entry.
#[test]
fn a_spent_handle_awaits_nothing() {
    let mut rig = Rig::new(SubscriberRole::Required, 1_000_000_000);
    let (parent, client) = (rig.parent, rig.b.net_owned[0].client);
    let address = rig.b.network_subscription_address(10).unwrap();
    for by_client in [true, false] {
        if !by_client {
            assert!(rig.b.remove_owned_subscription(client, parent));
        }
        let handle = rig
            .b
            .add_network_subscription(10, &channel(address))
            .unwrap();
        rig.b.await_network_images(handle, Role::Required).unwrap();
        assert_eq!(rig.b.remove_network_subscription(handle), Ok(true));
        assert_eq!(
            rig.b.await_network_images(handle, Role::Required),
            Err(crate::error::DriverError::UnknownNetworkSubscription)
        );
        assert!(rig.b.embedded_awaiting.is_empty());
        assert_eq!(rig.b.awaiting_entries.len(), usize::from(by_client));
    }
}
