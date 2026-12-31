// SPDX-License-Identifier: Apache-2.0

//! Admission of authenticated multicast (ADR-0129 decisions 2, 3 and 6;
//! karyos#649): a publication sends under its own `group` key and names
//! its receiver roster; a subscription verifies one `group` key per
//! authorised sender and signs each sender's controls under its own
//! pairwise key for that sender. A `channel` file on multicast and a
//! `group` file on unicast are refused, typed, before anything is posted.

use super::*;
use karyos_protocol::channel::{ChannelReceiver, ChannelReceivers, ChannelSender, ChannelSenders};

const GROUP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 1, 1, 9)), 4000);

/// The `group` file of `publisher_id` under `key_id`.
fn group_key(key_id: u32, publisher_id: u64) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{}\nchannel_id=7\nstream_id={STREAM}\npublisher_id={publisher_id}\n",
        key_id % 256,
        "33".repeat(31)
    )
}

/// The pairwise file `key_id` of `receiver_id` and `publisher_id`.
fn pairwise_key(key_id: u32, receiver_id: u64, publisher_id: u64) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{}\nreceiver_id={receiver_id}\npublisher_id={publisher_id}\n",
        key_id % 256,
        "44".repeat(31)
    )
}

fn senders(list: &[(u32, u64)]) -> ChannelSenders {
    ChannelSenders::from_slice(
        &list
            .iter()
            .map(|&(group_key_id, publisher_id)| ChannelSender {
                group_key_id,
                publisher_id,
            })
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

fn receivers(list: &[(u32, u64)]) -> ChannelReceivers {
    let list: Vec<ChannelReceiver> = list
        .iter()
        .map(|&(pairwise_key_id, receiver_id)| ChannelReceiver {
            pairwise_key_id,
            receiver_id,
        })
        .collect();
    ChannelReceivers::from_slice(&list)
        .or_else(|| ChannelReceivers::per_sender(&list))
        .unwrap()
}

/// A multicast channel of `senders` and `roster`.
fn multicast(sender_list: &[(u32, u64)], roster: &[(u32, u64)]) -> AuthenticatedChannel {
    let first = roster[0];
    AuthenticatedChannel {
        channel_key_id: sender_list[0].0,
        channel_id: 7,
        publisher_id: sender_list[0].1,
        pairwise_key_id: first.0,
        receiver_id: first.1,
        receivers: receivers(roster),
        senders: senders(sender_list),
        authority: None,
    }
}

fn group_udp(channel: AuthenticatedChannel) -> UdpConfig {
    udp(
        Destination::Multicast {
            group: GROUP,
            ttl: None,
        },
        Security::Authenticated(channel),
    )
}

/// A publisher holding its own `group` key and its roster's pairwise keys
/// admits a multicast publication; the wrong key purpose, a second sender
/// or a guard authority refuse it, typed, and nothing is created.
#[test]
fn a_multicast_publication_admits_its_own_group_key_and_its_roster() {
    let group = group_key(21, 5);
    let p77 = pairwise_key(9, 77, 5);
    let p78 = pairwise_key(12, 78, 5);
    let channel_file = channel_key(21, STREAM);
    let roster = [(9, 77), (12, 78)];

    // A `channel` file under the sender's key id: refused on multicast.
    let (mut wrong, _) = keyed(&[
        ("21-1.key", &channel_file),
        ("9-1.key", &p77),
        ("12-1.key", &p78),
    ]);
    assert_eq!(
        wrong
            .add_network_publication(
                aggregate(STREAM),
                &group_udp(multicast(&[(21, 5)], &roster))
            )
            .unwrap_err(),
        refused(AuthRefusal::ChannelKey)
    );

    let (mut publisher, _) = keyed(&[("21-1.key", &group), ("9-1.key", &p77), ("12-1.key", &p78)]);
    // Two senders on a publication: it sends under its own key only.
    assert_eq!(
        publisher
            .add_network_publication(
                aggregate(STREAM),
                &group_udp(multicast(&[(21, 5), (22, 6)], &roster))
            )
            .unwrap_err(),
        refused(AuthRefusal::ChannelScope)
    );
    // A guard authority on multicast is refused at admission.
    let mut guarded = multicast(&[(21, 5)], &roster);
    guarded.authority = Some(ChannelAuthority {
        key_id: 10,
        authority_id: 10,
        guard_id: 11,
        control: control(),
        follower_id: 0,
        require_abort_ack: false,
    });
    assert_eq!(
        publisher
            .add_network_publication(aggregate(STREAM), &group_udp(guarded))
            .unwrap_err(),
        refused(AuthRefusal::Unsupported {
            operation: AuthUnsupported::Multicast
        })
    );
    // A multicast channel without its senders, and a sender list on a
    // unicast channel, are not authenticated multicast.
    let mut bare = multicast(&[(21, 5)], &roster);
    bare.senders = ChannelSenders::NONE;
    let mut listed = auth(None);
    listed.senders = senders(&[(3, 5)]);
    for config in [
        group_udp(bare),
        udp(
            Destination::Unicast(SocketAddr::new(LOOPBACK, 9)),
            Security::Authenticated(listed),
        ),
    ] {
        assert_eq!(
            publisher
                .add_network_publication(aggregate(STREAM), &config)
                .unwrap_err(),
            refused(AuthRefusal::Unsupported {
                operation: AuthUnsupported::Multicast
            })
        );
    }
    assert_eq!(publisher.net.as_ref().unwrap().publication_count(), 0);

    publisher
        .add_network_publication(
            aggregate(STREAM),
            &group_udp(multicast(&[(21, 5)], &roster)),
        )
        .unwrap();
    assert_eq!(publisher.net.as_ref().unwrap().publication_count(), 1);
}

/// A subscription to two senders admits with each sender's `group` file
/// and its own pairwise file for each; a missing one, or a pairwise file
/// naming the other sender, refuses it, typed.
#[test]
fn a_multicast_subscription_admits_one_group_key_and_one_pairwise_key_per_sender() {
    let g5 = group_key(21, 5);
    let g6 = group_key(22, 6);
    let p5 = pairwise_key(9, 77, 5);
    let p6 = pairwise_key(10, 77, 6);
    let channel = || multicast(&[(21, 5), (22, 6)], &[(9, 77), (10, 77)]);
    let subscribe = |driver: &mut EmbeddedDriver| {
        driver.add_network_subscription_as(STREAM, &group_udp(channel()), identity(RECEIVER))
    };

    let (mut missing_group, _) = keyed(&[("21-1.key", &g5), ("9-1.key", &p5), ("10-1.key", &p6)]);
    assert_eq!(
        subscribe(&mut missing_group).unwrap_err(),
        refused(AuthRefusal::ChannelKey)
    );

    // The second pairwise file names the first sender: not this pair.
    let crossed = pairwise_key(10, 77, 5);
    let (mut wrong_pair, _) = keyed(&[
        ("21-1.key", &g5),
        ("22-1.key", &g6),
        ("9-1.key", &p5),
        ("10-1.key", &crossed),
    ]);
    assert_eq!(
        subscribe(&mut wrong_pair).unwrap_err(),
        refused(AuthRefusal::PairwiseScope)
    );

    // A `channel` file where a sender's `group` key belongs.
    let channel_file = channel_key(22, STREAM);
    let (mut wrong_purpose, _) = keyed(&[
        ("21-1.key", &g5),
        ("22-1.key", &channel_file),
        ("9-1.key", &p5),
        ("10-1.key", &p6),
    ]);
    assert_eq!(
        subscribe(&mut wrong_purpose).unwrap_err(),
        refused(AuthRefusal::ChannelKey)
    );

    let (mut subscriber, _) = keyed(&[
        ("21-1.key", &g5),
        ("22-1.key", &g6),
        ("9-1.key", &p5),
        ("10-1.key", &p6),
    ]);
    subscribe(&mut subscriber).unwrap();
    assert_eq!(subscriber.net.as_ref().unwrap().subscription_count(), 1);
}

/// A `group` file is never a unicast channel's key (ADR-0129 decision 2).
#[test]
fn a_group_file_is_refused_on_a_unicast_channel() {
    let group = group_key(3, 5);
    let (mut publisher, _) = keyed(&[("3-1.key", &group), ("9-1.key", PAIRWISE)]);
    assert_eq!(
        publisher
            .add_network_publication(
                aggregate(STREAM),
                &udp(
                    Destination::Unicast(SocketAddr::new(LOOPBACK, 9)),
                    Security::Authenticated(auth(None))
                )
            )
            .unwrap_err(),
        refused(AuthRefusal::ChannelKey)
    );
}

/// Whether this host carries IPv4 multicast on its default route back to
/// itself (as `net::e2e`'s probe): only such a host runs the multicast
/// end-to-end tests; any other skips, saying so on stderr.
#[cfg(target_os = "linux")]
fn loopback_multicast() -> Result<(), String> {
    use std::net::UdpSocket;
    let group = Ipv4Addr::new(239, 255, 0, 2);
    let receiver = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .map_err(|error| format!("probe bind: {error}"))?;
    receiver
        .join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
        .map_err(|error| format!("probe join: {error}"))?;
    receiver
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|error| format!("probe timeout: {error}"))?;
    let port = receiver.local_addr().map_err(|e| e.to_string())?.port();
    let sender = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .map_err(|error| format!("probe sender: {error}"))?;
    sender
        .send_to(b"probe", SocketAddr::new(IpAddr::V4(group), port))
        .map_err(|error| format!("probe send: {error}"))?;
    let mut buffer = [0u8; 8];
    match receiver.recv(&mut buffer) {
        Ok(5) if &buffer[..5] == b"probe" => Ok(()),
        Ok(_) => Err("probe received something else".into()),
        Err(error) => Err(format!("no loopback multicast: {error}")),
    }
}

/// The multicast channel of `channel` on `group`, default interface.
#[cfg(target_os = "linux")]
fn on_group(group: SocketAddr, channel: AuthenticatedChannel) -> UdpConfig {
    let mut config = udp(
        Destination::Multicast { group, ttl: None },
        Security::Authenticated(channel),
    );
    config.interface = None;
    config
}

/// Subscribes `driver` to the group `address` over `channel` as
/// `receiver_id`, on a port that no other socket holds; returns the group
/// with that port (karyos#1576).
#[cfg(target_os = "linux")]
fn subscribe_on_free_port(
    driver: &mut EmbeddedDriver,
    address: Ipv4Addr,
    channel: AuthenticatedChannel,
    receiver_id: u64,
) -> SocketAddr {
    let group = |port| SocketAddr::new(IpAddr::V4(address), port);
    let (_, port) = crate::test_ports::on_test_port(driver, |driver, port| {
        driver.add_network_subscription_as(
            STREAM,
            &on_group(group(port), channel),
            identity(receiver_id),
        )
    });
    group(port)
}

/// Offers `count` numbered messages on `lane` and polls `readers` until
/// each saw them all, in order and once; at most 60 seconds.
#[cfg(target_os = "linux")]
fn deliver(
    drivers: &mut [&mut EmbeddedDriver],
    lanes: &mut [karyos_client::ClientPublication],
    readers: &mut [(karyos_client::aggregate::AggregateSubscription, u32)],
    count: u32,
) -> bool {
    use karyos_client::OfferOutcome;
    let mut sent = vec![0u32; lanes.len()];
    pump(drivers, |_| {
        for (lane, sent) in lanes.iter_mut().zip(sent.iter_mut()) {
            while *sent < count {
                let mut payload = [0u8; 256];
                payload[..4].copy_from_slice(&sent.to_le_bytes());
                match lane.offer(&payload).unwrap() {
                    OfferOutcome::Accepted { .. } => *sent += 1,
                    _ => break,
                }
            }
        }
        for (reader, seen) in readers.iter_mut() {
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *seen, "in order, exactly once");
                    *seen += 1;
                },
                karyos_protocol::lanes::drr::Budget {
                    work: 256,
                    bytes: 1 << 22,
                },
            );
        }
        readers.iter().all(|(_, seen)| *seen >= count)
    })
}

/// ADR-0129 end to end: one authenticated multicast publication reaches
/// two receivers of its roster on one group, each through its own image
/// established by an AUTH MC ANSWER under the sender's `group` key; each
/// image is bound to that key with a sequence floor, nothing is dropped
/// below it, and every datagram verifies.
#[cfg(target_os = "linux")]
#[test]
fn an_authenticated_multicast_publication_reaches_its_roster() {
    use karyos_sys::log_buffer::Role;
    if let Err(why) = loopback_multicast() {
        crate::test_ports::skipped(
            "host",
            format_args!("an_authenticated_multicast_publication_reaches_its_roster: {why}"),
        );
        return;
    }
    let g21 = group_key(21, 5);
    let (p77, p78) = (pairwise_key(9, 77, 5), pairwise_key(12, 78, 5));
    let (mut publisher, _) = keyed(&[("21-1.key", &g21), ("9-1.key", &p77), ("12-1.key", &p78)]);
    let (mut first, _) = keyed(&[("21-1.key", &g21), ("9-1.key", &p77)]);
    let (mut second, _) = keyed(&[("21-1.key", &g21), ("12-1.key", &p78)]);
    let group = subscribe_on_free_port(
        &mut first,
        Ipv4Addr::new(239, 255, 0, 41),
        multicast(&[(21, 5)], &[(9, 77)]),
        77,
    );
    second
        .add_network_subscription_as(
            STREAM,
            &on_group(group, multicast(&[(21, 5)], &[(12, 78)])),
            identity(78),
        )
        .unwrap();
    let handle = publisher
        .add_network_publication(
            aggregate(STREAM),
            &on_group(group, multicast(&[(21, 5)], &[(9, 77), (12, 78)])),
        )
        .unwrap();
    let up = pump(&mut [&mut publisher, &mut first, &mut second], |drivers| {
        !drivers[1].network_images(STREAM).is_empty()
            && !drivers[2].network_images(STREAM).is_empty()
    });
    assert!(
        up,
        "never established: {:?} {:?}",
        roles(&first),
        roles(&second)
    );

    let images = [
        first.network_image(STREAM, 1).unwrap(),
        second.network_image(STREAM, 1).unwrap(),
    ];
    let mut readers = vec![
        (
            first
                .subscribe_aggregate(&images[0], Role::Required)
                .unwrap(),
            0,
        ),
        (
            second
                .subscribe_aggregate(&images[1], Role::Required)
                .unwrap(),
            0,
        ),
    ];
    let mut lanes = vec![
        publisher
            .publication(handle.lane(Lane::ZERO).unwrap())
            .unwrap(),
    ];
    assert!(
        deliver(
            &mut [&mut publisher, &mut first, &mut second],
            &mut lanes,
            &mut readers,
            64
        ),
        "not every message arrived"
    );
    for driver in [&first, &second] {
        let counters = driver.net.as_ref().unwrap().receiver_counters().unwrap();
        assert_eq!(
            (
                counters.auth_before_floor,
                counters.auth_wrong_sender,
                counters.auth_rejected
            ),
            (0, 0, 0)
        );
        let floors = driver.net.as_ref().unwrap().image_floors();
        assert_eq!(floors.len(), 1);
        assert_eq!(floors[0].key_id, 21);
    }
}

/// A publisher (first) and the members 77 and 78 of its group, on a clock
/// the test steps.
#[cfg(target_os = "linux")]
struct Group {
    drivers: Vec<EmbeddedDriver>,
    _keys: Vec<Mem>,
    /// `None` once the publication is removed.
    lane: Option<karyos_client::ClientPublication>,
    /// The publication and its channel.
    publication: (crate::embedded::AggregateHandle, UdpConfig),
    /// The channel of the member 78, and its subscription.
    second: (UdpConfig, Option<crate::net::NetworkSubscription>),
}

#[cfg(target_os = "linux")]
impl Group {
    /// The group `239.255.0.<last>`, both members established unless
    /// `late`, where 78 subscribes once 77 is. `None` on a host without
    /// multicast.
    fn new(test: &str, last: u8, late: bool) -> Option<Self> {
        if let Err(why) = loopback_multicast() {
            crate::test_ports::skipped("host", format_args!("{test}: {why}"));
            return None;
        }
        let g21 = group_key(21, 5);
        let (p77, p78) = (pairwise_key(9, 77, 5), pairwise_key(12, 78, 5));
        let (mut publisher, a) =
            keyed(&[("21-1.key", &g21), ("9-1.key", &p77), ("12-1.key", &p78)]);
        let (mut first, b) = keyed(&[("21-1.key", &g21), ("9-1.key", &p77)]);
        let (mut second, c) = keyed(&[("21-1.key", &g21), ("12-1.key", &p78)]);
        let group = subscribe_on_free_port(
            &mut first,
            Ipv4Addr::new(239, 255, 0, last),
            multicast(&[(21, 5)], &[(9, 77)]),
            77,
        );
        let channel = on_group(group, multicast(&[(21, 5)], &[(12, 78)]));
        let subscribe = |second: &mut EmbeddedDriver| {
            let added = second.add_network_subscription_as(STREAM, &channel, identity(78));
            Some(added.unwrap())
        };
        let mut subscription = None;
        if !late {
            subscription = subscribe(&mut second);
        }
        let sent = on_group(group, multicast(&[(21, 5)], &[(9, 77), (12, 78)]));
        let handle = publisher
            .add_network_publication(aggregate(STREAM), &sent)
            .unwrap();
        let lane = publisher
            .publication(handle.lane(Lane::ZERO).unwrap())
            .unwrap();
        let mut group = Self {
            drivers: vec![publisher, first, second],
            _keys: vec![a, b, c],
            lane: Some(lane),
            publication: (handle, sent),
            second: (channel.clone(), subscription),
        };
        if late {
            assert!(group.pump(|drivers| sender(drivers[0]).sm_accepted > 3));
            group.second.1 = subscribe(&mut group.drivers[2]);
        } else {
            assert!(
                group.pump(|drivers| drivers[1..].iter().all(|driver| images(driver) == 1)),
                "never established"
            );
        }
        Some(group)
    }

    fn pump(&mut self, done: impl FnMut(&mut [&mut EmbeddedDriver]) -> bool) -> bool {
        let mut drivers: Vec<_> = self.drivers.iter_mut().collect();
        pump(&mut drivers, done)
    }

    /// The drivers in `quiet` take their clock from the test.
    fn step(&mut self, quiet: &[usize]) {
        for at in quiet {
            let net = self.drivers[*at].net.as_mut().unwrap();
            net.set_clock(crate::net::e2e::stepped_clock::now);
        }
    }

    /// Runs until `flow` is complete and `done` holds.
    fn flow(
        &mut self,
        flow: &mut Flow,
        mut done: impl FnMut(&mut [&mut EmbeddedDriver]) -> bool,
    ) -> bool {
        let lane = self.lane.as_mut().unwrap();
        let mut drivers: Vec<_> = self.drivers.iter_mut().collect();
        pump(&mut drivers, |drivers| {
            flow.turn(lane);
            flow.complete() && done(drivers)
        })
    }

    /// The image of the first member ends in a silence, its quarantine
    /// passes, and it has another one, whose controls are sent.
    fn silence(&mut self) {
        self.end();
        self.back();
    }

    fn end(&mut self) {
        let before = received(&self.drivers[1]).images_retired;
        crate::net::e2e::stepped_clock::pass_liveness();
        assert!(self.pump(|drivers| received(drivers[1]).images_retired > before));
        crate::net::e2e::stepped_clock::pass_liveness();
    }

    fn back(&mut self) {
        let back = self.pump(|drivers| images(drivers[1]) == 1);
        assert!(back, "not back: {:?}", sender(&self.drivers[0]));
        let sent = received(&self.drivers[1]).sm_sent;
        assert!(self.pump(|drivers| received(drivers[1]).sm_sent >= sent + 5));
    }

    /// The first member sends `count` further SMs, and the publisher takes
    /// them.
    fn pump_statuses(&mut self, count: u64) {
        let sent = received(&self.drivers[1]).sm_sent;
        assert!(self.pump(|drivers| received(drivers[1]).sm_sent >= sent + count));
        let heard = sender(&self.drivers[0]).sm_accepted;
        assert!(self.pump(|drivers| sender(drivers[0]).sm_accepted > heard));
    }

    fn kept(&mut self) -> Vec<([u64; 2], u64)> {
        role(&mut self.drivers[1]).groups_kept()
    }
}

#[cfg(target_os = "linux")]
fn images(driver: &EmbeddedDriver) -> usize {
    driver.network_images(STREAM).len()
}

#[cfg(target_os = "linux")]
fn sender(driver: &EmbeddedDriver) -> crate::agents::roles::SenderCounters {
    driver.net.as_ref().unwrap().sender_counters().unwrap()
}

#[cfg(target_os = "linux")]
fn received(driver: &EmbeddedDriver) -> crate::agents::roles::ReceiverCounters {
    driver.net.as_ref().unwrap().receiver_counters().unwrap()
}

#[cfg(target_os = "linux")]
fn publisher_role(driver: &mut EmbeddedDriver) -> &mut crate::agents::roles::SenderRole {
    driver.net.as_mut().unwrap().sender_role().unwrap()
}

#[cfg(target_os = "linux")]
fn role(driver: &mut EmbeddedDriver) -> &mut crate::agents::roles::ReceiverRole {
    driver.net.as_mut().unwrap().receiver_role().unwrap()
}

/// A member of a group comes back after a silence longer than the liveness,
/// seen by it alone or by the publisher too, more often than a publisher
/// holds boot ids (karyos#1776): it keeps its boot id and the state of its
/// controls, none is refused, and the other member keeps its image.
#[cfg(target_os = "linux")]
#[test]
fn a_member_of_a_group_goes_on_after_a_silence() {
    for quiet in [&[1][..], &[0, 1]] {
        let name = "a_member_of_a_group_goes_on_after_a_silence";
        let Some(mut group) = Group::new(name, 47, false) else {
            return;
        };
        group.step(quiet);
        role(&mut group.drivers[1]).jump_groups_to(0, 3_000);
        let mut last = group.kept();
        assert_eq!(last.len(), 1);
        for _ in 0..=crate::wire_auth::MAX_RETIRED_BOOTS {
            group.silence();
            let kept = group.kept();
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].0, last[0].0, "one boot id");
            assert!(kept[0].1 > last[0].1, "{last:?} {kept:?}");
            last = kept;
        }
        let counters = sender(&group.drivers[0]);
        assert_eq!(counters.auth_rejected, 0, "{counters:?}");
        assert_eq!(counters.auth_boot_ids_full, 0);
        if quiet.len() == 1 {
            let other = received(&group.drivers[2]);
            assert_eq!(other.images_retired, 0, "the other goes on");
        }
    }
}

/// A member that comes back reads the messages from there on, each once and
/// in order, and none that it had read before. The other one reads all of
/// them, those sent while the first was away too.
#[cfg(target_os = "linux")]
#[test]
fn a_group_reads_on_while_a_member_comes_back() {
    use crate::net::e2e::stepped_clock;

    let name = "a_group_reads_on_while_a_member_comes_back";
    let Some(mut group) = Group::new(name, 57, false) else {
        return;
    };
    group.step(&[1]);
    let mut flow = Flow::default();
    flow.read(&mut group.drivers[2], 0..=0);
    flow.read(&mut group.drivers[1], 0..=0);
    flow.limit = 32;
    assert!(group.flow(&mut flow, |_| true));
    for _ in 0..3 {
        drop(flow.readers.pop());
        let before = received(&group.drivers[1]).images_retired;
        stepped_clock::pass_liveness();
        flow.limit += 32;
        assert!(group.flow(&mut flow, |drivers| {
            received(drivers[1]).images_retired > before
        }));
        stepped_clock::pass_liveness();
        // It joins at one of the messages sent while it comes back.
        let join = flow.sent;
        flow.limit += 32;
        assert!(group.flow(&mut flow, |drivers| images(drivers[1]) == 1));
        let join = join..=flow.sent;
        flow.read(&mut group.drivers[1], join);
        flow.limit += 32;
        assert!(group.flow(&mut flow, |_| true), "{:?}", flow.sent);
    }
    assert_eq!(flow.readers[0].1, flow.sent..=flow.sent);
    assert_eq!(received(&group.drivers[2]).images_retired, 0);
    assert_eq!(sender(&group.drivers[0]).auth_rejected, 0);
}

/// The windows of a member before its first image have one boot id and a
/// nonce each, and its image has that boot id.
#[cfg(target_os = "linux")]
#[test]
fn the_first_windows_of_a_member_have_one_boot_id() {
    use crate::net::e2e::stepped_clock;

    let name = "the_first_windows_of_a_member_have_one_boot_id";
    let Some(mut group) = Group::new(name, 58, true) else {
        return;
    };
    group.step(&[2]);
    role(&mut group.drivers[2]).hold_setup(true);
    let mut flow = Flow::default();
    flow.read(&mut group.drivers[1], 0..=0);
    let asked = |driver: &mut EmbeddedDriver| {
        let mut pairs = role(driver).pairs_sent();
        pairs.dedup();
        pairs
    };
    for windows in 1..=3 {
        flow.limit += 8;
        assert!(group.flow(&mut flow, |drivers| asked(drivers[2]).len() >= windows));
        stepped_clock::pass(2_100 * 1_000_000);
    }
    role(&mut group.drivers[2]).hold_setup(false);
    flow.limit += 8;
    assert!(group.flow(&mut flow, |drivers| images(drivers[2]) == 1));
    let windows = asked(&mut group.drivers[2]);
    assert!(windows.len() >= 3, "{windows:?}");
    for (at, (_, boot_id, nonce)) in windows.iter().enumerate() {
        assert_eq!(*boot_id, windows[0].1, "{windows:?}");
        assert!(
            windows[..at].iter().all(|(.., other)| other != nonce),
            "{windows:?}"
        );
    }
    let image = role(&mut group.drivers[2]).image_boot_ids();
    assert_eq!(image, [(STREAM, windows[0].1)]);
    let counters = sender(&group.drivers[0]);
    assert_eq!(counters.auth_rejected, 0, "{counters:?}");
}

/// A control that was accepted is refused when it comes again after a
/// return, and leaves the membership and its liveness as they are.
#[cfg(target_os = "linux")]
#[test]
fn a_control_that_comes_again_after_a_return_is_refused() {
    let name = "a_control_that_comes_again_after_a_return_is_refused";
    let Some(mut group) = Group::new(name, 52, false) else {
        return;
    };
    group.step(&[0, 1, 2]);
    publisher_role(&mut group.drivers[0]).keep_statuses();
    group.pump_statuses(5);
    let accepted = publisher_role(&mut group.drivers[0])
        .last_status(77)
        .unwrap();
    group.silence();
    let now = publisher_role(&mut group.drivers[0])
        .last_status(77)
        .unwrap();
    assert_ne!(accepted.3, now.3);
    for sent in [&accepted, &now] {
        crate::net::e2e::stepped_clock::pass(1_000_000);
        let publisher = &mut group.drivers[0];
        let rejected = sender(publisher).auth_rejected;
        let heard = publisher_role(publisher).members_heard();
        assert!(!publisher_role(publisher).repeat_status(sent));
        assert_eq!(sender(publisher).auth_rejected, rejected + 1);
        assert_eq!(publisher_role(publisher).members_heard(), heard);
    }
    let rejected = sender(&group.drivers[0]).auth_rejected;
    group.pump_statuses(5);
    assert_eq!(images(&group.drivers[1]), 1);
    assert_eq!(sender(&group.drivers[0]).auth_rejected, rejected);
}

/// The first NAK of an image after a return is answered, also after many
/// controls of the image before it. The next image has the sequence floor
/// of its own ANSWER.
#[cfg(target_os = "linux")]
#[test]
fn a_member_that_came_back_repairs_a_loss() {
    use karyos_sys::log_buffer::Role;

    let name = "a_member_that_came_back_repairs_a_loss";
    let Some(mut group) = Group::new(name, 53, false) else {
        return;
    };
    group.step(&[0, 1]);
    role(&mut group.drivers[1]).jump_groups_to(0, 3_000);
    group.silence();
    let image = group.drivers[1].network_image(STREAM, 1).unwrap();
    let reader = group.drivers[1]
        .subscribe_aggregate(&image, Role::Optional)
        .unwrap();
    group.drivers[1]
        .net
        .as_mut()
        .unwrap()
        .drop_receiver_data(&[1]);
    let before = sender(&group.drivers[0]);
    assert_eq!(received(&group.drivers[1]).naks, 0);
    let mut readers = [(reader, 0)];
    let mut drivers: Vec<_> = group.drivers.iter_mut().collect();
    let lanes = group.lane.as_mut_slice();
    assert!(deliver(&mut drivers, lanes, &mut readers, 64));
    let after = sender(&group.drivers[0]);
    assert!(received(&group.drivers[1]).naks > 0);
    assert!(after.naks > before.naks, "{after:?}");
    assert_eq!(after.nak_unbound, 0, "{after:?}");
    assert_eq!(after.auth_rejected, 0, "{after:?}");

    drop(readers);
    let floor = |driver: &EmbeddedDriver| driver.net.as_ref().unwrap().image_floors()[0];
    let held = floor(&group.drivers[1]);
    group.silence();
    let fresh = floor(&group.drivers[1]);
    assert_eq!(fresh.key_id, held.key_id);
    assert!(fresh.seq_floor > held.seq_floor, "{held:?} {fresh:?}");
}

/// A member goes on over a party epoch of its control key: an image that
/// comes after the change goes on under the new one.
#[cfg(target_os = "linux")]
#[test]
fn a_member_goes_on_under_the_next_party_epoch() {
    let name = "a_member_goes_on_under_the_next_party_epoch";
    let Some(mut group) = Group::new(name, 54, false) else {
        return;
    };
    group.step(&[0, 1]);
    let boot_id = group.kept()[0].0;
    role(&mut group.drivers[1]).jump_groups_to(0, crate::wire_auth::ROTATE_AT - 2);
    group.pump_statuses(5);
    let mut last = group.kept()[0];
    assert!(last.1 < 1_000, "a sequence of the new epoch: {last:?}");
    for _ in 0..2 {
        group.silence();
        let kept = group.kept();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, boot_id);
        assert!(kept[0].1 > last.1, "{last:?} {kept:?}");
        last = kept[0];
    }
    assert_eq!(sender(&group.drivers[0]).auth_rejected, 0);
}

/// A member that no longer has the state of its group joins it under
/// another boot id, up to the bound. Then it still comes back after a
/// silence under the one it has, and a further one is refused, with a count
/// of its own.
#[cfg(target_os = "linux")]
#[test]
fn a_member_comes_back_when_no_further_boot_id_fits() {
    let name = "a_member_comes_back_when_no_further_boot_id_fits";
    let Some(mut group) = Group::new(name, 55, false) else {
        return;
    };
    group.step(&[0, 1]);
    for _ in 0..crate::wire_auth::MAX_RETIRED_BOOTS {
        let held = group.kept()[0].0;
        group.end();
        role(&mut group.drivers[1]).forget_groups();
        group.back();
        assert_ne!(group.kept()[0].0, held);
    }
    let held = group.kept()[0].0;
    group.silence();
    assert_eq!(group.kept()[0].0, held);
    let counters = sender(&group.drivers[0]);
    assert_eq!(counters.auth_boot_ids_full, 0, "{counters:?}");
    assert_eq!(counters.auth_rejected, 0, "{counters:?}");

    group.end();
    role(&mut group.drivers[1]).forget_groups();
    assert!(group.pump(|drivers| sender(drivers[0]).auth_boot_ids_full > 0));
    assert_eq!(images(&group.drivers[1]), 0);
}

/// A publication that ends and starts again on its alias is another one for
/// its members: they join it under another boot id, and none of their
/// controls is refused.
#[cfg(target_os = "linux")]
#[test]
fn a_publication_that_starts_again_is_joined_under_another_boot_id() {
    use crate::net::e2e::stepped_clock;

    let name = "a_publication_that_starts_again_is_joined_under_another_boot_id";
    let Some(mut group) = Group::new(name, 56, false) else {
        return;
    };
    group.step(&[0, 1, 2]);
    let held = group.kept()[0].0;
    group.lane = None;
    group.drivers[0]
        .remove_aggregate(&group.publication.0)
        .unwrap();
    let before = received(&group.drivers[1]).images_retired;
    stepped_clock::pass_liveness();
    assert!(group.pump(|drivers| received(drivers[1]).images_retired > before));
    let channel = group.publication.1.clone();
    let mut added = None;
    assert!(
        group.pump(|drivers| {
            // The removal lingers on this clock.
            stepped_clock::pass(20_000_000);
            let again = drivers[0].add_network_publication(aggregate(STREAM), &channel);
            added = Some(format!("{again:?}"));
            again.is_ok()
        }),
        "{added:?}"
    );
    stepped_clock::pass_liveness();
    group.back();
    assert_eq!(role(&mut group.drivers[1]).image_boot_ids().len(), 1);
    assert_ne!(role(&mut group.drivers[1]).image_boot_ids()[0].1, held);
    assert_eq!(sender(&group.drivers[0]).auth_rejected, 0);
}

/// A member that ends its subscription and subscribes again goes on with
/// its boot id and its sequence.
#[cfg(target_os = "linux")]
#[test]
fn a_member_that_subscribes_again_keeps_its_boot_id_and_sequence() {
    let name = "a_member_that_subscribes_again_keeps_its_boot_id_and_sequence";
    let Some(mut group) = Group::new(name, 51, false) else {
        return;
    };
    group.step(&[0, 1, 2]);
    assert!(group.pump(|drivers| received(drivers[2]).sm_sent > 5));
    let subscription = group.second.1.take().unwrap();
    assert!(
        group.drivers[2]
            .remove_network_subscription(subscription)
            .unwrap()
    );
    assert!(group.pump(|drivers| received(drivers[2]).images_retired == 1));
    // Its keys are applied again while it has no subscription.
    let kept = role(&mut group.drivers[2]).groups_kept();
    group.end();
    let channel = group.second.0.clone();
    assert!(group.pump(|drivers| {
        let added = drivers[2].add_network_subscription_as(STREAM, &channel, identity(78));
        added.is_ok()
    }));
    let sent = received(&group.drivers[2]).sm_sent;
    let lane = group.lane.as_mut().unwrap();
    let mut drivers: Vec<_> = group.drivers.iter_mut().collect();
    let back = pump(&mut drivers, |drivers| {
        let _ = lane.offer(&[1; 100]).unwrap();
        received(drivers[2]).sm_sent >= sent + 5
    });
    assert!(back, "{:?}", received(&group.drivers[2]));
    let after = role(&mut group.drivers[2]).groups_kept();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, kept[0].0);
    assert!(after[0].1 > kept[0].1, "{kept:?} {after:?}");
    assert_eq!(sender(&group.drivers[0]).auth_rejected, 0);
}

/// The windows of a member that comes back have one boot id and a nonce
/// each. After a change of its machine's generation it has another boot
/// id.
#[cfg(target_os = "linux")]
#[test]
fn a_member_asks_with_one_boot_id_until_the_generation_changes() {
    use crate::net::e2e::stepped_clock;
    use crate::wire_enc::VmGenerationWatch;
    use crate::wire_enc::vm_generation::InjectedSignal;

    let name = "a_member_asks_with_one_boot_id_until_the_generation_changes";
    let Some(mut group) = Group::new(name, 50, false) else {
        return;
    };
    group.step(&[0, 1]);
    let kept = group.kept()[0].0;
    let asked = |driver: &mut EmbeddedDriver, from: usize| {
        let mut pairs = role(driver).pairs_sent().split_off(from);
        pairs.dedup();
        pairs
    };
    let from = role(&mut group.drivers[1]).pairs_sent().len();
    role(&mut group.drivers[1]).hold_setup(true);
    group.end();
    for windows in 1..=3 {
        assert!(group.pump(|drivers| asked(drivers[1], from).len() >= windows));
        stepped_clock::pass(2_100 * 1_000_000);
    }
    role(&mut group.drivers[1]).hold_setup(false);
    group.back();
    let windows = asked(&mut group.drivers[1], from);
    assert!(windows.len() >= 3, "{windows:?}");
    for (at, (_, boot_id, nonce)) in windows.iter().enumerate() {
        assert_eq!(*boot_id, kept, "{windows:?}");
        assert!(
            windows[..at].iter().all(|(.., other)| other != nonce),
            "{windows:?}"
        );
    }
    assert_eq!(sender(&group.drivers[0]).auth_rejected, 0);

    let (signal, injector) = InjectedSignal::new();
    role(&mut group.drivers[1]).enc_watch(VmGenerationWatch::new(Box::new(signal)));
    injector.change();
    assert!(group.pump(|drivers| role(drivers[1]).groups_kept().is_empty()));
    stepped_clock::pass_liveness();
    group.back();
    let fresh = group.kept();
    assert_eq!(fresh.len(), 1);
    assert_ne!(fresh[0].0, kept);
}

/// A member that subscribes once another one is established, when the
/// publisher announces no more, asks for the setup and joins (ADR-0129
/// decision 3; karyos#1780). It reads the messages from there on, each once
/// and in order, and the first member reads all of them.
#[cfg(target_os = "linux")]
#[test]
fn a_member_joins_an_established_group() {
    let Some(mut group) = Group::new("a_member_joins_an_established_group", 48, true) else {
        return;
    };
    let mut flow = Flow::default();
    flow.read(&mut group.drivers[1], 0..=0);
    flow.limit = 32;
    let joined = group.flow(&mut flow, |drivers| images(drivers[2]) == 1);
    assert!(joined, "never joined: {:?}", received(&group.drivers[2]));
    // It joined at one of the messages sent until then.
    let join = 0..=flow.sent;
    flow.read(&mut group.drivers[2], join);
    flow.limit += 64;
    assert!(group.flow(&mut flow, |_| true), "{:?}", flow.sent);
}

/// ADR-0129 decisions 2, 3 and 6: two publishers on one group, each under
/// its own `group` key, and one receiver subscribed to both with its own
/// pairwise key for each: two images, each bound to its sender's key,
/// each delivering only its own sender's messages.
#[cfg(target_os = "linux")]
#[test]
fn two_publishers_on_one_group_each_bind_their_own_image() {
    use karyos_sys::log_buffer::Role;
    if let Err(why) = loopback_multicast() {
        crate::test_ports::skipped(
            "host",
            format_args!("two_publishers_on_one_group_each_bind_their_own_image: {why}"),
        );
        return;
    }
    let (g5, g6) = (group_key(21, 5), group_key(22, 6));
    let (p5, p6) = (pairwise_key(9, 77, 5), pairwise_key(10, 77, 6));
    let (mut a, _) = keyed(&[("21-1.key", &g5), ("9-1.key", &p5)]);
    let (mut b, _) = keyed(&[("22-1.key", &g6), ("10-1.key", &p6)]);
    let (mut receiver, _) = keyed(&[
        ("21-1.key", &g5),
        ("22-1.key", &g6),
        ("9-1.key", &p5),
        ("10-1.key", &p6),
    ]);
    let group = subscribe_on_free_port(
        &mut receiver,
        Ipv4Addr::new(239, 255, 0, 42),
        multicast(&[(21, 5), (22, 6)], &[(9, 77), (10, 77)]),
        77,
    );
    let mut b_aggregate = aggregate(STREAM);
    b_aggregate.stream.buffer.session_id = 2;
    let ha = a
        .add_network_publication(
            aggregate(STREAM),
            &on_group(group, multicast(&[(21, 5)], &[(9, 77)])),
        )
        .unwrap();
    let hb = b
        .add_network_publication(
            b_aggregate,
            &on_group(group, multicast(&[(22, 6)], &[(10, 77)])),
        )
        .unwrap();
    let up = pump(&mut [&mut a, &mut b, &mut receiver], |drivers| {
        drivers[2].network_images(STREAM).len() == 2
    });
    assert!(up, "never established both: {:?}", roles(&receiver));
    let mut floors: Vec<u32> = receiver
        .net
        .as_ref()
        .unwrap()
        .image_floors()
        .iter()
        .map(|floor| floor.key_id)
        .collect();
    floors.sort_unstable();
    assert_eq!(floors, [21, 22], "each image bound to its own sender's key");
    // Each image is credited to the publisher its key names (ADR-0129
    // decision 2), whatever session or address it claims.
    let mut senders: Vec<(i32, Option<u64>)> = receiver
        .network_images(STREAM)
        .iter()
        .map(|(handle, _)| {
            let session = [1, 2]
                .into_iter()
                .find(|session| receiver.network_image(STREAM, *session).as_ref() == Some(handle))
                .unwrap();
            (session, receiver.network_image_sender(handle))
        })
        .collect();
    senders.sort_unstable();
    assert_eq!(senders, [(1, Some(5)), (2, Some(6))]);

    let images = [
        receiver.network_image(STREAM, 1).unwrap(),
        receiver.network_image(STREAM, 2).unwrap(),
    ];
    let mut readers = vec![
        (
            receiver
                .subscribe_aggregate(&images[0], Role::Required)
                .unwrap(),
            0,
        ),
        (
            receiver
                .subscribe_aggregate(&images[1], Role::Required)
                .unwrap(),
            0,
        ),
    ];
    let mut lanes = vec![
        a.publication(ha.lane(Lane::ZERO).unwrap()).unwrap(),
        b.publication(hb.lane(Lane::ZERO).unwrap()).unwrap(),
    ];
    assert!(
        deliver(
            &mut [&mut a, &mut b, &mut receiver],
            &mut lanes,
            &mut readers,
            32
        ),
        "not every message arrived"
    );
    let counters = receiver.net.as_ref().unwrap().receiver_counters().unwrap();
    assert_eq!(
        (
            counters.auth_before_floor,
            counters.auth_wrong_sender,
            counters.auth_rejected
        ),
        (0, 0, 0)
    );

    // The control endpoint of both images fails for good and comes back at its
    // address: keys, floors and sequences go on (ADR-0154 decision 8).
    let floors = receiver.net.as_ref().unwrap().image_floors();
    let addresses = receiver.network_solicit_endpoints();
    let net = receiver.net.as_mut().unwrap();
    let old = net.solicit_endpoint_id().unwrap();
    net.occupy_ports_on_reset();
    let (endpoints, links) = net.endpoints_mut();
    endpoints.reset(links, old).unwrap();
    assert!(pump(&mut [&mut a, &mut b, &mut receiver], |drivers| {
        drivers[2].net.as_ref().unwrap().endpoints_failed() == 1
    }));
    drop(receiver.net.as_mut().unwrap().take_occupied());
    assert!(pump(&mut [&mut a, &mut b, &mut receiver], |drivers| {
        drivers[2].network_control_recoveries().recovered == 1
    }));
    let probed = |driver: &mut EmbeddedDriver| match &mut driver.net.as_mut().unwrap().agents {
        crate::net::Agents::Shared(agents) => agents.receiver.samples_taken(),
        _ => panic!("not shared"),
    };
    let before = probed(&mut receiver);
    assert_eq!(before.len(), 2);
    for (_, seen) in &mut readers {
        *seen = 0;
    }
    assert!(
        deliver(
            &mut [&mut a, &mut b, &mut receiver],
            &mut lanes,
            &mut readers,
            32
        ),
        "not every message arrived after the recovery"
    );
    assert!(pump(&mut [&mut a, &mut b, &mut receiver], |drivers| {
        let now = probed(&mut *drivers[2]);
        // Each image, by its session.
        before.iter().all(|(session, taken)| {
            now.iter()
                .any(|(at, now)| at == session && *now >= taken + 2)
        })
    }));
    assert_eq!(receiver.network_solicit_endpoints(), addresses);
    let net = receiver.net.as_ref().unwrap();
    assert_eq!(net.image_floors(), floors);
    let counters = net.receiver_counters().unwrap();
    assert_eq!(
        (counters.auth_rejected, counters.images_retired),
        (0, 0),
        "{counters:?}"
    );
}

/// An authenticated image that ended with its control endpoint is established
/// again from the new one. The controls of the receiver go on under the same
/// pairwise key, so the publisher refuses none, and the floor is that of the new
/// ANSWER (ADR-0154 decision 8).
#[cfg(target_os = "linux")]
#[test]
fn an_authenticated_image_is_established_again_from_the_new_control_endpoint() {
    use karyos_sys::log_buffer::Role;
    if let Err(why) = loopback_multicast() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let (g21, p77) = (group_key(21, 5), pairwise_key(9, 77, 5));
    let files = [("21-1.key", g21.as_str()), ("9-1.key", p77.as_str())];
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.image_liveness_timeout = 2_000_000_000;
    network.agents.sessions.alias_quarantine = 100_000_000;
    let short = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let (mut publisher, _) = keyed(&files);
    let (mut receiver, _) = keyed_on(short, &files);
    let channel = multicast(&[(21, 5)], &[(9, 77)]);
    let group = subscribe_on_free_port(&mut receiver, Ipv4Addr::new(239, 255, 0, 44), channel, 77);
    let handle = publisher
        .add_network_publication(aggregate(STREAM), &on_group(group, channel))
        .unwrap();
    assert!(pump(&mut [&mut publisher, &mut receiver], |drivers| {
        drivers[1].network_image(STREAM, 1).is_some()
    }));
    let first = receiver.network_image(STREAM, 1).unwrap().registration();
    let floor = |driver: &EmbeddedDriver| driver.net.as_ref().unwrap().image_floors()[0];
    let before = floor(&receiver);
    let net = receiver.net.as_mut().unwrap();
    let old = net.solicit_endpoint_id().unwrap();
    net.occupy_ports_on_reset();
    let (endpoints, links) = net.endpoints_mut();
    endpoints.reset(links, old).unwrap();
    assert!(pump(&mut [&mut publisher, &mut receiver], |drivers| {
        let now = drivers[1].network_image(STREAM, 1);
        now.is_some_and(|now| now.registration() != first)
    }));
    drop(receiver.net.as_mut().unwrap().take_occupied());
    let recoveries = receiver.network_control_recoveries();
    assert_eq!((recoveries.failed, recoveries.images_ended), (1, 1));
    assert_ne!(
        receiver.net.as_ref().unwrap().solicit_endpoint_id(),
        Some(old)
    );
    let after = floor(&receiver);
    assert_eq!(after.key_id, before.key_id);
    assert!(after.seq_floor > before.seq_floor, "{before:?} {after:?}");
    let image = receiver.network_image(STREAM, 1).unwrap();
    let reader = receiver
        .subscribe_aggregate(&image, Role::Required)
        .unwrap();
    let mut readers = vec![(reader, 0)];
    let lane = handle.lane(Lane::ZERO).unwrap();
    let mut lanes = vec![publisher.publication(lane).unwrap()];
    assert!(deliver(
        &mut [&mut publisher, &mut receiver],
        &mut lanes,
        &mut readers,
        32
    ));
    let sampled = |driver: &EmbeddedDriver| {
        let counters = driver.net.as_ref().unwrap().receiver_counters();
        counters.unwrap().rttm_samples
    };
    let samples = sampled(&receiver);
    assert!(pump(&mut [&mut publisher, &mut receiver], |drivers| {
        sampled(&*drivers[1]) >= samples + 2
    }));
    let counters = receiver.net.as_ref().unwrap().receiver_counters().unwrap();
    assert_eq!(
        (counters.auth_rejected, counters.auth_before_floor),
        (0, 0),
        "{counters:?}"
    );
}

/// The `group` file `key_id` of `publisher_id` at `epoch`, its secret
/// fresh for the epoch.
#[cfg(target_os = "linux")]
fn group_key_at(key_id: u32, publisher_id: u64, epoch: u32) -> String {
    format!(
        "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch={epoch}\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{:02x}{}\nchannel_id=7\nstream_id={STREAM}\npublisher_id={publisher_id}\n",
        key_id % 256,
        epoch % 256,
        "66".repeat(30)
    )
}

/// ADR-0129 decision 6 (revocation, owner decision Q-13): a roster member
/// is revoked by revoking its pairwise file and the `group` file it holds,
/// installing a new `group` epoch with a new secret on the remaining
/// members and starting a fresh incarnation; the old one is closed
/// explicitly. The remaining receiver binds the fresh incarnation and
/// receives; the revoked member, still holding its old files, verifies
/// nothing of it and never gets an image.
#[cfg(target_os = "linux")]
#[test]
fn a_revoked_member_verifies_nothing_of_the_fresh_incarnation() {
    use karyos_sys::log_buffer::Role;
    if let Err(why) = loopback_multicast() {
        crate::test_ports::skipped(
            "host",
            format_args!("a_revoked_member_verifies_nothing_of_the_fresh_incarnation: {why}"),
        );
        return;
    }
    let g1 = group_key(21, 5);
    let (p77, p78) = (pairwise_key(9, 77, 5), pairwise_key(12, 78, 5));
    let (mut publisher, pub_keys) =
        keyed(&[("21-1.key", &g1), ("9-1.key", &p77), ("12-1.key", &p78)]);
    let (mut kept, kept_keys) = keyed(&[("21-1.key", &g1), ("9-1.key", &p77)]);
    let (mut revoked, _) = keyed(&[("21-1.key", &g1), ("12-1.key", &p78)]);
    let group = subscribe_on_free_port(
        &mut kept,
        Ipv4Addr::new(239, 255, 0, 43),
        multicast(&[(21, 5)], &[(9, 77)]),
        77,
    );
    revoked
        .add_network_subscription_as(
            STREAM,
            &on_group(group, multicast(&[(21, 5)], &[(12, 78)])),
            identity(78),
        )
        .unwrap();
    let old = publisher
        .add_network_publication(
            aggregate(STREAM),
            &on_group(group, multicast(&[(21, 5)], &[(9, 77), (12, 78)])),
        )
        .unwrap();
    assert!(pump(
        &mut [&mut publisher, &mut kept, &mut revoked],
        |drivers| {
            drivers[1].network_image(STREAM, 1).is_some()
                && drivers[2].network_image(STREAM, 1).is_some()
        }
    ));

    // Revoke member 78: its pairwise file and the group epoch it holds,
    // on the remaining members; a new group epoch with a new secret.
    let g2 = group_key_at(21, 5, 2);
    for keys in [&pub_keys, &kept_keys] {
        keys.put("revoked", "12-1\n21-1\n");
        keys.put("21-2.key", &g2);
    }
    let applied = |driver: &EmbeddedDriver| driver.wire_key_counters().unwrap().applied;
    let before = (applied(&publisher), applied(&kept));
    advance(RELOAD_INTERVAL_S);
    assert!(
        pump(&mut [&mut publisher, &mut kept, &mut revoked], |drivers| {
            applied(drivers[0]) > before.0 && applied(drivers[1]) > before.1
        }),
        "the revocation never applied: publisher {:?} {:?}, kept {:?} {:?}",
        publisher.wire_key_events(),
        publisher.wire_key_counters(),
        kept.wire_key_events(),
        kept.wire_key_counters()
    );
    // The old incarnation is closed explicitly; a fresh one starts with
    // the remaining roster.
    publisher.remove_aggregate(&old).unwrap();
    let mut fresh_config = aggregate(STREAM);
    fresh_config.stream.buffer.session_id = 2;
    let fresh = publisher
        .add_network_publication(
            fresh_config,
            &on_group(group, multicast(&[(21, 5)], &[(9, 77)])),
        )
        .unwrap_or_else(|error| {
            panic!(
                "the fresh incarnation was refused: {error:?}; reload report {:?}; counters {:?}",
                publisher.wire_key_events(),
                publisher.wire_key_counters()
            )
        });
    assert!(
        pump(&mut [&mut publisher, &mut kept, &mut revoked], |drivers| {
            drivers[1].network_image(STREAM, 2).is_some()
        }),
        "the remaining member never bound the fresh incarnation"
    );
    let image = kept.network_image(STREAM, 2).unwrap();
    let mut readers = vec![(kept.subscribe_aggregate(&image, Role::Required).unwrap(), 0)];
    let mut lanes = vec![
        publisher
            .publication(fresh.lane(Lane::ZERO).unwrap())
            .unwrap(),
    ];
    assert!(deliver(
        &mut [&mut publisher, &mut kept, &mut revoked],
        &mut lanes,
        &mut readers,
        16
    ));
    // The revoked member saw the fresh incarnation's traffic and bound
    // nothing of it: its SETUPs and DATA are under a key epoch it does not
    // hold.
    assert!(revoked.network_image(STREAM, 2).is_none());
    let counters = revoked.net.as_ref().unwrap().receiver_counters().unwrap();
    assert!(
        counters.auth_rejected + counters.auth_unbound > 0,
        "{counters:?}"
    );
}
