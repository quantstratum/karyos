// SPDX-License-Identifier: Apache-2.0

//! An authenticated channel after a silence longer than the image liveness,
//! with both processes alive (karyos#1776): it is established again and its
//! data arrives in order, each message once.

use super::*;

use karyos_client::OfferOutcome;
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::log_buffer::Role;

use crate::net::e2e::stepped_clock;

/// The second receiver of the list.
const SECOND: u64 = 78;
const SECOND_KEY: u32 = 29;

const BUDGET: Budget = Budget {
    work: 256,
    bytes: 1 << 22,
};

fn second_pairwise() -> String {
    PAIRWISE
        .replace("key_id=9\n", "key_id=29\n")
        .replace("receiver_id=77", "receiver_id=78")
        .replace(&"22".repeat(32), &"55".repeat(32))
}

/// The channel of `receivers` (pairwise key and receiver id) at `endpoint`.
fn channel_to(endpoint: &str, receivers: &[(u32, u64)]) -> UdpConfig {
    let joined = |values: Vec<String>| values.join(";");
    let keys = joined(receivers.iter().map(|(key, _)| key.to_string()).collect());
    let ids = joined(receivers.iter().map(|(_, id)| id.to_string()).collect());
    parsed(&format!(
        "karyos:udp?{endpoint}|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key={keys}|receiver-id={ids}"
    ))
}

/// A publisher (first) and its receivers.
struct Channel {
    drivers: Vec<EmbeddedDriver>,
    _keys: Vec<Mem>,
    lane: karyos_client::ClientPublication,
    /// The number of the next message.
    next: u32,
}

impl Channel {
    /// A publication to `receivers`, a list if `list`, established with each.
    fn new(receivers: &[(u32, u64)], list: bool) -> Self {
        let second = second_pairwise();
        let channel = channel_key(3, STREAM);
        let files = [
            ("3-1.key", channel.as_str()),
            ("9-1.key", PAIRWISE),
            ("29-1.key", second.as_str()),
        ];
        let (mut drivers, mut keys, mut addresses) = (Vec::new(), Vec::new(), Vec::new());
        for receiver in receivers {
            let (mut driver, key) = keyed(&files);
            driver
                .add_network_subscription_as(
                    STREAM,
                    &channel_to("endpoint=127.0.0.1:0", &[*receiver]),
                    identity(receiver.1),
                )
                .unwrap();
            let address = driver.network_subscription_address(STREAM).unwrap();
            addresses.push(address.to_string());
            drivers.push(driver);
            keys.push(key);
        }
        let to = if list {
            format!("destinations={}", addresses.join(";"))
        } else {
            format!("endpoint={}", addresses[0])
        };
        let (mut publisher, key) = keyed(&files);
        let handle = publisher
            .add_network_publication(aggregate(STREAM), &channel_to(&to, receivers))
            .unwrap();
        drivers.insert(0, publisher);
        keys.push(key);
        let lane = drivers[0]
            .publication(handle.lane(Lane::ZERO).unwrap())
            .unwrap();
        let mut channel = Self {
            drivers,
            _keys: keys,
            lane,
            next: 0,
        };
        assert!(
            channel.pump(|drivers| drivers[1..].iter().all(|driver| images(driver) == 1)),
            "never established: {}",
            channel.state()
        );
        channel
    }

    fn pump(&mut self, done: impl FnMut(&mut [&mut EmbeddedDriver]) -> bool) -> bool {
        let mut drivers: Vec<_> = self.drivers.iter_mut().collect();
        pump(&mut drivers, done)
    }

    fn state(&self) -> String {
        let net = |at: usize| self.drivers[at].net.as_ref().unwrap();
        let receivers: Vec<_> = (1..self.drivers.len())
            .map(|at| net(at).receiver_counters())
            .collect();
        format!("{:?}\n{receivers:?}", net(0).sender_counters())
    }

    /// Sends 32 messages; each receiver reads them from its present image, in
    /// order and once.
    fn deliver(&mut self) {
        let from = self.next;
        let to = from + 32;
        let mut readers: Vec<_> = self.drivers[1..]
            .iter_mut()
            .map(|driver| {
                let image = driver.network_image(STREAM, 1).unwrap();
                let reader = driver.subscribe_aggregate(&image, Role::Optional).unwrap();
                (reader, from)
            })
            .collect();
        let mut drivers: Vec<_> = self.drivers.iter_mut().collect();
        let (lane, next) = (&mut self.lane, &mut self.next);
        let delivered = pump(&mut drivers, |_| {
            while *next < to {
                match lane.offer(&next.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => *next += 1,
                    _ => break,
                }
            }
            for (reader, seen) in &mut readers {
                let _ = reader.poll(
                    |bytes, _, _| {
                        let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                        assert_eq!(index, *seen, "in order, exactly once");
                        *seen += 1;
                    },
                    BUDGET,
                );
            }
            readers.iter().all(|(_, seen)| *seen == to)
        });
        let seen: Vec<_> = readers.iter().map(|(_, seen)| *seen).collect();
        assert!(delivered, "{seen:?} of {from}..{to}: {}", self.state());
    }

    /// Runs until `flow` is complete and `done` holds.
    fn flow(
        &mut self,
        flow: &mut Flow,
        mut done: impl FnMut(&[&mut EmbeddedDriver]) -> bool,
    ) -> bool {
        let lane = &mut self.lane;
        let mut drivers: Vec<_> = self.drivers.iter_mut().collect();
        pump(&mut drivers, |drivers| {
            flow.turn(lane);
            flow.complete() && done(drivers)
        })
    }

    /// The clocks of the drivers in `quiet` pass the liveness with nothing
    /// received, then the quarantine of the image that ended. The channel is
    /// established again.
    fn silence(&mut self, quiet: &[usize]) {
        for at in quiet {
            let net = self.drivers[*at].net.as_mut().unwrap();
            net.set_clock(stepped_clock::now);
        }
        let before: Vec<_> = self.drivers.iter().map(ended).collect();
        stepped_clock::pass_liveness();
        let receivers = quiet.iter().copied().filter(|at| *at > 0);
        let gone = self.pump(|drivers| receivers.clone().all(|at| ended(drivers[at]) > before[at]));
        assert!(gone, "no image ended: {}", self.state());
        stepped_clock::pass_liveness();
        let back = self.pump(|drivers| drivers[1..].iter().all(|driver| images(driver) == 1));
        assert!(back, "not established again: {}", self.state());
    }
}

fn images(driver: &EmbeddedDriver) -> usize {
    driver.network_images(STREAM).len()
}

/// The images of `driver` that ended since its start.
fn ended(driver: &EmbeddedDriver) -> u64 {
    let counters = driver.net.as_ref().unwrap().receiver_counters();
    counters.map_or(0, |counters| counters.images_retired)
}

/// Neither side ran for longer than the liveness.
#[test]
fn a_channel_is_established_again_after_a_silence_of_both_sides() {
    let mut channel = Channel::new(&[(9, RECEIVER)], false);
    for _ in 0..3 {
        channel.deliver();
        channel.silence(&[0, 1]);
    }
    channel.deliver();
}

/// Only the receiver saw the silence.
#[test]
fn a_channel_is_established_again_after_a_silence_its_receiver_saw() {
    let mut channel = Channel::new(&[(9, RECEIVER)], false);
    channel.deliver();
    channel.silence(&[1]);
    channel.deliver();
}

/// One destination of a list comes back; the other keeps its image and
/// reads every message, those sent meanwhile too.
#[test]
fn a_destination_of_a_list_is_established_again_after_a_silence() {
    let mut channel = Channel::new(&[(9, RECEIVER), (SECOND_KEY, SECOND)], true);
    let net = channel.drivers[1].net.as_mut().unwrap();
    net.set_clock(stepped_clock::now);
    let mut flow = Flow::default();
    flow.read(&mut channel.drivers[2], 0..=0);
    flow.read(&mut channel.drivers[1], 0..=0);
    flow.limit = 32;
    assert!(channel.flow(&mut flow, |_| true), "{}", channel.state());
    drop(flow.readers.pop());

    flow.limit += 32;
    stepped_clock::pass_liveness();
    let gone = channel.flow(&mut flow, |drivers| ended(drivers[1]) == 1);
    assert!(gone, "the other reads on: {}", channel.state());
    stepped_clock::pass_liveness();
    // It joins at one of the messages sent while it comes back.
    let join = flow.sent;
    flow.limit += 32;
    let back = channel.flow(&mut flow, |drivers| images(drivers[1]) == 1);
    assert!(back, "the other reads on: {}", channel.state());

    let join = join..=flow.sent;
    flow.read(&mut channel.drivers[1], join);
    flow.limit += 32;
    assert!(channel.flow(&mut flow, |_| true), "{}", channel.state());
    assert_eq!(ended(&channel.drivers[2]), 0, "the other goes on");
}

/// The channel of a subscription that registers at `control`.
fn registered_at(control: SocketAddr) -> String {
    format!(
        "karyos:udp?control={control}|control-mode=dynamic|interface=127.0.0.1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}"
    )
}

fn loopback() -> crate::sessions::register::RegistrationAllowlist {
    use crate::sessions::register::{AddressRange, RegistrationAllowlist};

    let network = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0));
    RegistrationAllowlist::new(&[AddressRange::new(network, 8).unwrap()]).unwrap()
}

/// The receiver role of `driver`.
fn receiver(driver: &mut EmbeddedDriver) -> &mut crate::agents::roles::ReceiverRole {
    driver.net.as_mut().unwrap().receiver_role().unwrap()
}

fn sender(driver: &EmbeddedDriver) -> crate::agents::roles::SenderCounters {
    driver.net.as_ref().unwrap().sender_counters().unwrap()
}

/// Every request of a window has one boot id and one nonce, its image has
/// that boot id, and a window that ended without an image is followed by one
/// with others, which establishes the channel.
#[test]
fn a_window_that_ended_is_followed_by_one_with_another_boot_id() {
    let mut channel = Channel::new(&[(9, RECEIVER)], false);
    channel.deliver();
    let first = receiver(&mut channel.drivers[1]).image_boot_ids();
    for at in 0..2 {
        let net = channel.drivers[at].net.as_mut().unwrap();
        net.set_clock(stepped_clock::now);
    }
    receiver(&mut channel.drivers[1]).hold_setup(true);
    stepped_clock::pass_liveness();
    assert!(channel.pump(|drivers| ended(drivers[1]) == 1));
    stepped_clock::pass_liveness();
    let asked = |driver: &mut EmbeddedDriver| {
        let mut pairs = receiver(driver).pairs_sent();
        pairs.dedup();
        pairs
    };
    let before = asked(&mut channel.drivers[1]).len();
    assert!(channel.pump(|drivers| asked(drivers[1]).len() > before));
    stepped_clock::pass(1_100 * 1_000_000);
    assert!(channel.pump(|drivers| asked(drivers[1]).len() > before + 1));
    receiver(&mut channel.drivers[1]).hold_setup(false);
    assert!(
        channel.pump(|drivers| images(drivers[1]) == 1),
        "not established again: {}",
        channel.state()
    );
    let windows = asked(&mut channel.drivers[1]);
    for (at, (_, boot_id, nonce)) in windows.iter().enumerate() {
        for (_, other, other_nonce) in &windows[..at] {
            assert_ne!(boot_id, other, "{windows:?}");
            assert_ne!(nonce, other_nonce, "{windows:?}");
        }
    }
    let image = receiver(&mut channel.drivers[1]).image_boot_ids();
    assert_eq!(image[0].1, windows.last().unwrap().1);
    assert_ne!(image, first);
    channel.deliver();
}

/// A publication takes a receiver back under eight further boot ids for one
/// pairwise key file. The next one is refused, with a count of its own.
#[test]
fn the_returns_of_a_receiver_are_bounded() {
    let mut channel = Channel::new(&[(9, RECEIVER)], false);
    for _ in 0..crate::wire_auth::MAX_RETIRED_BOOTS {
        channel.silence(&[0, 1]);
    }
    channel.deliver();
    assert_eq!(sender(&channel.drivers[0]).auth_boot_ids_full, 0);
    stepped_clock::pass_liveness();
    assert!(channel.pump(|drivers| images(drivers[1]) == 0));
    stepped_clock::pass_liveness();
    assert!(channel.pump(|drivers| sender(drivers[0]).auth_boot_ids_full > 0));
    assert_eq!(images(&channel.drivers[1]), 0);
}

/// Requests that are lost on their way to the publisher leave the bound as
/// it is: the receiver can come back as often after them.
#[test]
fn requests_that_are_lost_leave_the_bound_as_it_is() {
    let mut channel = Channel::new(&[(9, RECEIVER)], false);
    for at in 0..2 {
        let net = channel.drivers[at].net.as_mut().unwrap();
        net.set_clock(stepped_clock::now);
    }
    receiver(&mut channel.drivers[1]).lose_requests(true);
    stepped_clock::pass_liveness();
    assert!(channel.pump(|drivers| ended(drivers[1]) == 1));
    stepped_clock::pass_liveness();
    let boot_ids = |driver: &mut EmbeddedDriver| {
        let mut sent: Vec<_> = receiver(driver).pairs_sent();
        sent.dedup();
        sent.len()
    };
    for _ in 0..=crate::wire_auth::MAX_RETIRED_BOOTS {
        let before = boot_ids(&mut channel.drivers[1]);
        assert!(channel.pump(|drivers| boot_ids(drivers[1]) > before));
        stepped_clock::pass(2_100 * 1_000_000);
    }
    assert_eq!(images(&channel.drivers[1]), 0);
    receiver(&mut channel.drivers[1]).lose_requests(false);
    assert!(channel.pump(|drivers| images(drivers[1]) == 1));
    for _ in 1..crate::wire_auth::MAX_RETIRED_BOOTS {
        channel.silence(&[0, 1]);
    }
    channel.deliver();
    assert_eq!(sender(&channel.drivers[0]).auth_boot_ids_full, 0);
}

/// A required receiver that was lost is not taken back in its place by an
/// image under another boot id: the publication stays without it.
#[test]
fn a_required_receiver_is_not_replaced_after_a_silence() {
    use karyos_protocol::cnc::NetworkAdmission;

    let channel = channel_key(3, STREAM);
    let files = [("3-1.key", channel.as_str()), ("9-1.key", PAIRWISE)];
    let (mut subscriber, _receiver_keys) = keyed(&files);
    let uri = registered_at(SocketAddr::new(LOOPBACK, crate::test_ports::test_port()));
    subscriber
        .add_dynamic_network_subscription(STREAM, &parsed(&uri), identity(RECEIVER))
        .unwrap();
    let (mut publisher, _keys) = keyed(&files);
    let publication = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&uri.replace("|interface=127.0.0.1", "")),
            loopback(),
            Some(crate::membership::PublicationRoles {
                strategy: karyos_protocol::roles::Strategy::Min,
                required: vec![RECEIVER],
                tags: Vec::new(),
            }),
        )
        .unwrap();
    for driver in [&mut subscriber, &mut publisher] {
        driver.net.as_mut().unwrap().set_clock(stepped_clock::now);
    }
    let mut drivers = [&mut subscriber, &mut publisher];
    let admission = |driver: &EmbeddedDriver| driver.network_publication_admission(&publication);
    let admitted = pump(&mut drivers, |drivers| {
        images(drivers[0]) == 1 && admission(drivers[1]) == Some(NetworkAdmission::Open)
    });
    assert!(admitted, "{:?}", admission(drivers[1]));
    stepped_clock::pass_liveness();
    assert!(pump(&mut drivers, |drivers| {
        ended(drivers[0]) == 1 && admission(drivers[1]) == Some(NetworkAdmission::LostRequired)
    }));
    stepped_clock::pass_liveness();
    // It registers again, and is refused.
    let before = receiver(drivers[0]).registered_boot_ids().len();
    assert!(pump(&mut drivers, |drivers| {
        receiver(drivers[0]).registered_boot_ids().len() > before + 1
    }));
    assert_eq!(images(drivers[0]), 0);
    assert_eq!(admission(drivers[1]), Some(NetworkAdmission::LostRequired));
}

/// Two publications to one receiver process: one is subscribed again and
/// comes back under a boot id of its own, the other keeps its image and its
/// boot id, and its publisher refuses none of its controls.
#[test]
fn one_publication_comes_back_while_another_goes_on() {
    const OTHER: i32 = STREAM + 1;
    let (channel_3, channel_4) = (channel_key(3, STREAM), channel_key(4, OTHER));
    let files = [
        ("3-1.key", channel_3.as_str()),
        ("4-1.key", channel_4.as_str()),
        ("9-1.key", PAIRWISE),
    ];
    let udp = |endpoint: &str, key: u32| {
        parsed(&format!(
            "karyos:udp?endpoint={endpoint}|interface=127.0.0.1|security=authenticated|channel-key={key}|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}"
        ))
    };
    let (mut subscriber, _receiver_keys) = keyed(&files);
    let mut publishers = Vec::new();
    let mut subscriptions = Vec::new();
    for (stream, key) in [(STREAM, 3), (OTHER, 4)] {
        let address = SocketAddr::new(LOOPBACK, crate::test_ports::test_port()).to_string();
        let subscription = subscriber
            .add_network_subscription_as(stream, &udp(&address, key), identity(RECEIVER))
            .unwrap();
        let (mut publisher, keys) = keyed(&files);
        let handle = publisher
            .add_network_publication(aggregate(stream), &udp(&address, key))
            .unwrap();
        subscriptions.push((subscription, address));
        publishers.push((publisher, keys, handle));
    }
    let [(first, ..), (other, ..)] = &mut publishers[..] else {
        unreachable!()
    };
    for driver in [&mut subscriber, &mut *first, &mut *other] {
        let net = driver.net.as_mut().unwrap();
        net.set_clock(stepped_clock::now);
    }
    let mut drivers = [&mut subscriber, first, other];
    let both = |driver: &EmbeddedDriver| {
        [STREAM, OTHER].map(|stream| driver.network_images(stream).len()) == [1, 1]
    };
    assert!(pump(&mut drivers, |drivers| both(drivers[0])));
    let boot_id = |driver: &mut EmbeddedDriver, stream: i32| {
        let images = receiver(driver).image_boot_ids();
        images.iter().find(|(held, _)| *held == stream).unwrap().1
    };
    let before = [STREAM, OTHER].map(|stream| boot_id(drivers[0], stream));
    assert_ne!(before[0], before[1], "one for each association");
    assert!(
        drivers[0]
            .remove_network_subscription(subscriptions[0].0)
            .unwrap()
    );
    assert!(pump(&mut drivers, |drivers| {
        drivers[0].network_images(STREAM).is_empty()
    }));
    let again = udp(&subscriptions[0].1, 3);
    // Its port is free again once its endpoint is closed.
    assert!(pump(&mut drivers, |drivers| {
        let added = drivers[0].add_network_subscription_as(STREAM, &again, identity(RECEIVER));
        added.is_ok()
    }));
    // The quarantine passes in steps that the other publication outlives.
    for _ in 0..6 {
        stepped_clock::pass(2_000 * 1_000_000);
        let sent = |driver: &EmbeddedDriver| {
            let counters = driver.net.as_ref().unwrap().receiver_counters();
            counters.unwrap().sm_sent
        };
        let (status, heard) = (sent(drivers[0]), sender(drivers[2]).sm_accepted);
        assert!(pump(&mut drivers, |drivers| {
            sent(drivers[0]) > status && sender(drivers[2]).sm_accepted > heard
        }));
    }
    assert!(pump(&mut drivers, |drivers| both(drivers[0])));
    let after = [STREAM, OTHER].map(|stream| boot_id(drivers[0], stream));
    assert_ne!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    assert_eq!(sender(drivers[2]).auth_rejected, 0);
}

/// A registering subscription comes back after a silence: every REGISTER and
/// CHALLENGE of one registration has one boot id, and the next has another.
#[test]
fn a_registered_subscription_is_established_again_after_a_silence() {
    let uri = registered_at(SocketAddr::new(LOOPBACK, crate::test_ports::test_port()));
    let channel = channel_key(3, STREAM);
    let files = [("3-1.key", channel.as_str()), ("9-1.key", PAIRWISE)];
    let (mut subscriber, _receiver_keys) = keyed(&files);
    subscriber
        .add_dynamic_network_subscription(STREAM, &parsed(&uri), identity(RECEIVER))
        .unwrap();
    subscriber
        .net
        .as_mut()
        .unwrap()
        .set_clock(stepped_clock::now);
    // Registers for a while with no publisher there.
    for _ in 0..4 {
        stepped_clock::pass(2_000 * 1_000_000);
        let sent = receiver(&mut subscriber).registered_boot_ids().len();
        assert!(pump(&mut [&mut subscriber], |drivers| {
            receiver(drivers[0]).registered_boot_ids().len() > sent
        }));
    }
    let (mut publisher, _keys) = keyed(&files);
    let publication = publisher
        .add_dynamic_network_publication(
            aggregate(STREAM),
            &parsed(&uri.replace("|interface=127.0.0.1", "")),
            loopback(),
            None,
        )
        .unwrap();
    let mut lane = publisher
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut flow = Flow::default();
    publisher
        .net
        .as_mut()
        .unwrap()
        .set_clock(stepped_clock::now);
    let mut drivers = [&mut subscriber, &mut publisher];
    let mut registered = Vec::new();
    for round in 0..3_usize {
        if round > 0 {
            let before = ended(drivers[0]);
            stepped_clock::pass_liveness();
            assert!(pump(&mut drivers, |drivers| ended(drivers[0]) > before));
            stepped_clock::pass_liveness();
        }
        let back = pump(&mut drivers, |drivers| images(drivers[0]) == 1);
        assert!(back, "round {round}: {:?}", sender(drivers[1]));
        let role = receiver(drivers[0]);
        registered = role.registered_boot_ids();
        registered.dedup();
        assert_eq!(registered.len(), round + 1, "{registered:?}");
        assert_eq!(role.image_boot_ids()[0].1, registered[round]);
        let mut challenged = role.pairs_sent();
        challenged.dedup();
        assert_eq!(challenged.len(), round + 1, "{challenged:?}");
        // Its first message is the one the image before it expected next.
        let next = flow.readers.pop().map_or(0..=0, |(_, next)| next);
        flow.read(drivers[0], next);
        flow.limit += 32;
        let delivered = pump(&mut drivers, |_| {
            flow.turn(&mut lane);
            flow.complete()
        });
        assert!(delivered, "round {round}: {:?}", sender(drivers[1]));
    }
    registered.sort_unstable();
    registered.dedup();
    assert_eq!(registered.len(), 3);
}

/// Two subscriptions of one channel share one window and one image, and the
/// image stays with the one that is left.
#[test]
fn two_subscriptions_share_one_window_and_one_image() {
    let channel = channel_key(3, STREAM);
    let files = [("3-1.key", channel.as_str()), ("9-1.key", PAIRWISE)];
    let (mut subscriber, _receiver_keys) = keyed(&files);
    let address = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
    let udp = channel_to(&format!("endpoint={address}"), &[(9, RECEIVER)]);
    let [first, _second] = [(); 2].map(|()| {
        let added = subscriber.add_network_subscription_as(STREAM, &udp, identity(RECEIVER));
        added.unwrap()
    });
    let (mut publisher, _keys) = keyed(&files);
    let handle = publisher
        .add_network_publication(aggregate(STREAM), &udp)
        .unwrap();
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut drivers = [&mut subscriber, &mut publisher];
    assert!(pump(&mut drivers, |drivers| images(drivers[0]) == 1));
    let mut flow = Flow::default();
    flow.read(drivers[0], 0..=0);
    for _ in 0..2 {
        flow.limit += 32;
        assert!(pump(&mut drivers, |_| {
            flow.turn(&mut lane);
            flow.complete()
        }));
        let role = receiver(drivers[0]);
        let mut windows = role.pairs_sent();
        windows.dedup();
        assert_eq!(windows.len(), 1, "{windows:?}");
        assert_eq!(role.image_boot_ids(), [(STREAM, windows[0].1)]);
        // The second round has one subscription left.
        let _ = drivers[0].remove_network_subscription(first).unwrap();
    }
}

/// Two receiver ids of one process at one publication, on two endpoints: the
/// first has an image of its own with one path, and the second none, which is
/// counted. Once the first is gone, the second has its image.
#[test]
fn two_receiver_ids_of_a_process_never_share_an_image() {
    let (channel, second) = (channel_key(3, STREAM), second_pairwise());
    let files = [
        ("3-1.key", channel.as_str()),
        ("9-1.key", PAIRWISE),
        ("29-1.key", second.as_str()),
    ];
    let (mut subscriber, _receiver_keys) = keyed(&files);
    let receivers = [(9, RECEIVER), (SECOND_KEY, SECOND)];
    let addresses = [(); 2].map(|()| SocketAddr::new(LOOPBACK, crate::test_ports::test_port()));
    let mut added = Vec::new();
    for (receiver, address) in receivers.iter().zip(addresses) {
        let udp = channel_to(&format!("endpoint={address}"), &[*receiver]);
        let one = subscriber.add_network_subscription_as(STREAM, &udp, identity(receiver.1));
        added.push(one.unwrap());
    }
    let (mut publisher, _keys) = keyed(&files);
    let list = format!("destinations={};{}", addresses[0], addresses[1]);
    let _ = publisher
        .add_network_publication(aggregate(STREAM), &channel_to(&list, &receivers))
        .unwrap();
    for driver in [&mut subscriber, &mut publisher] {
        driver.net.as_mut().unwrap().set_clock(stepped_clock::now);
    }
    let counters = |driver: &EmbeddedDriver| {
        let net = driver.net.as_ref().unwrap();
        net.receiver_counters().unwrap()
    };
    let mut drivers = [&mut subscriber, &mut publisher];
    let refused = pump(&mut drivers, |drivers| {
        images(drivers[0]) == 1 && counters(drivers[0]).setup_other_receiver > 3
    });
    assert!(refused, "{:?}", counters(drivers[0]));
    assert_eq!(counters(drivers[0]).paths_bound, 0);
    let first = receiver(drivers[0]).image_boot_ids()[0].1;
    // Which of the two was first is not decided.
    let of = receiver(drivers[0]).image_receiver_ids()[0];
    let at = receivers.iter().position(|(_, id)| *id == of).unwrap();
    assert!(drivers[0].remove_network_subscription(added[at]).unwrap());
    assert!(pump(&mut drivers, |drivers| ended(drivers[0]) == 1));
    stepped_clock::pass_liveness();
    assert!(pump(&mut drivers, |drivers| images(drivers[0]) == 1));
    let role = receiver(drivers[0]);
    assert_eq!(role.image_receiver_ids(), [receivers[1 - at].1]);
    assert_ne!(role.image_boot_ids()[0].1, first);
}

/// While no random numbers come, no window opens; that is counted. An image
/// of the same receiver goes on, and the window opens once they do.
#[test]
fn an_image_goes_on_while_no_random_numbers_come() {
    const OTHER: i32 = STREAM + 1;
    let (channel_3, channel_4) = (channel_key(3, STREAM), channel_key(4, OTHER));
    let files = [
        ("3-1.key", channel_3.as_str()),
        ("4-1.key", channel_4.as_str()),
        ("9-1.key", PAIRWISE),
    ];
    let udp = |key: u32| {
        let address = SocketAddr::new(LOOPBACK, crate::test_ports::test_port());
        parsed(&format!(
            "karyos:udp?endpoint={address}|interface=127.0.0.1|security=authenticated|channel-key={key}|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id={RECEIVER}"
        ))
    };
    let [first, other] = [udp(3), udp(4)];
    let (mut subscriber, _receiver_keys) = keyed(&files);
    let (mut publisher, _keys) = keyed(&files);
    let (mut second, _second_keys) = keyed(&files);
    subscriber
        .add_network_subscription_as(STREAM, &first, identity(RECEIVER))
        .unwrap();
    let handle = publisher
        .add_network_publication(aggregate(STREAM), &first)
        .unwrap();
    second
        .add_network_publication(aggregate(OTHER), &other)
        .unwrap();
    let mut lane = publisher
        .publication(handle.lane(Lane::ZERO).unwrap())
        .unwrap();
    let mut drivers = [&mut subscriber, &mut publisher, &mut second];
    assert!(pump(&mut drivers, |drivers| images(drivers[0]) == 1));
    let mut flow = Flow::default();
    flow.read(drivers[0], 0..=0);
    let missing = |driver: &mut EmbeddedDriver| receiver(driver).session_counters().no_random;
    let before = missing(drivers[0]);
    let asked = receiver(drivers[0]).pairs_sent();
    crate::sessions::withhold_random(true);
    drivers[0]
        .add_network_subscription_as(OTHER, &other, identity(RECEIVER))
        .unwrap();
    flow.limit = 32;
    let went_on = pump(&mut drivers, |drivers| {
        flow.turn(&mut lane);
        flow.complete() && missing(drivers[0]) > before + 1
    });
    assert!(went_on, "{:?}", flow.sent);
    assert_eq!(receiver(drivers[0]).pairs_sent(), asked);
    crate::sessions::withhold_random(false);
    assert!(pump(&mut drivers, |drivers| {
        drivers[0].network_images(OTHER).len() == 1
    }));
    flow.limit += 32;
    assert!(pump(&mut drivers, |_| {
        flow.turn(&mut lane);
        flow.complete()
    }));
}
