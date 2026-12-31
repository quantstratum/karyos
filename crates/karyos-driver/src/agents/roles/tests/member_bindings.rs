// SPDX-License-Identifier: Apache-2.0

//! The bindings a publisher records for one member while the receiver's
//! source ports change (karyos#1790, ADR-0158 decision 9).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;

use karyos_protocol::frame::Lane;
use karyos_protocol::network::{
    ChallengeBlock, LaneStatus, Lanes, Receiver, SetupAnswer, StatusMessage,
};

use super::super::super::{AgentConfig, EndpointId};
use super::super::{MembershipTiming, SenderRole};
use super::{alias, identity, outbound, publication};
use crate::membership::{Membership, MembershipCounters, Roles};
use crate::paths::MAX_PATHS;
use crate::repair::admission::Requester;

const MS: u64 = 1_000_000;
const ENDPOINT: EndpointId = EndpointId(1);
/// The required member of every publication here.
const RECEIVER: Receiver = Receiver {
    receiver_boot_id: [7, 8],
    receiver_id: 1,
};

/// The source of the receiver's path `path` at its port number `port`.
fn source(path: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, path, 9], 40_000 + port))
}

/// A sender whose one publication requires [`RECEIVER`], with the settings
/// that the driver gives a membership, or with `limit` bindings for a
/// member in their place.
fn publisher(config: &AgentConfig, limit: Option<u8>) -> SenderRole {
    let (mut sender, _receiver) = super::super::roles(config).unwrap();
    sender.sessions.add(publication(ENDPOINT)).unwrap();
    let (mut path, _log) = outbound(ENDPOINT, SocketAddr::from(([10, 0, 0, 2], 4000)));
    let mut settings = MembershipTiming::of(config).config(1, 1408, 32_768);
    settings.max_paths = limit.unwrap_or(settings.max_paths);
    let roles = Roles {
        required: &[RECEIVER.receiver_id],
        tags: &[],
    };
    path.attach_membership(Box::new(
        Membership::new(settings, identity(), alias(), &roles, 0).unwrap(),
    ));
    sender.publications.push(path);
    sender
}

/// The receiver is answered at `from`, as a path that starts there is.
fn answer(sender: &mut SenderRole, from: SocketAddr, now: u64) {
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(ENDPOINT).term,
        challenge: ChallengeBlock {
            receiver_boot_id: RECEIVER.receiver_boot_id,
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    sender.bind(ENDPOINT, from, &answer, None, now);
}

/// An SM of the receiver from `from`; whether it was accepted.
fn status(sender: &mut SenderRole, from: SocketAddr, now: u64) -> bool {
    let before = sender.counters().sm_accepted;
    let status = StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: RECEIVER,
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 32_768,
        }])
        .unwrap(),
    };
    sender.status(ENDPOINT, from, &status, now);
    sender.counters().sm_accepted > before
}

/// A path that starts at `from`: answered, then its first SM.
fn start(sender: &mut SenderRole, from: SocketAddr, now: u64) -> bool {
    answer(sender, from, now);
    status(sender, from, now)
}

fn is_member(sender: &mut SenderRole, now: u64) -> bool {
    let membership = sender.publications[0].membership_mut().unwrap();
    matches!(
        membership.requester(RECEIVER, Lane::ZERO, now),
        Requester::Member { .. }
    )
}

fn membership_counters(sender: &SenderRole) -> MembershipCounters {
    *sender.publications[0].membership().unwrap().counters()
}

/// Four paths fail together, and only the first comes back, at a new port.
/// SMs arrive from that port all the time, so the four old bindings expire
/// between two of them. Whether the required receiver is still a member
/// then.
fn stays_after_one_of_four_comes_back(limit: Option<u8>) -> bool {
    let config = AgentConfig::default();
    let mut sender = publisher(&config, limit);
    for path in 1..=4 {
        assert!(start(&mut sender, source(path, 0), 0));
    }
    let mut now = 5_000 * MS;
    assert!(start(&mut sender, source(1, 1), now));
    while now < config.image_liveness_timeout {
        assert!(is_member(&mut sender, now), "at {now}");
        now += 100 * MS;
        status(&mut sender, source(1, 1), now);
    }
    assert_eq!(sender.counters().bindings_expired, 4);
    is_member(&mut sender, now)
}

#[test]
fn a_required_member_stays_when_only_one_of_four_paths_comes_back_at_a_new_port() {
    assert!(stays_after_one_of_four_comes_back(None));
}

/// What the limit of earlier releases does in the same sequence: it shows
/// that the sequence above is the one that lost the member.
#[test]
fn with_four_bindings_the_same_sequence_loses_the_required_member() {
    assert!(!stays_after_one_of_four_comes_back(Some(4)));
}

/// One path keeps the image while the other comes back at a new port again
/// and again, faster than its old bindings expire.
#[test]
fn ports_that_change_quickly_are_recorded_up_to_the_limit() {
    let mut sender = publisher(&AgentConfig::default(), None);
    assert!(start(&mut sender, source(1, 0), 0));
    let mut now = 0;
    for port in 1..u16::from(MAX_PATHS) {
        now += 100 * MS;
        assert!(start(&mut sender, source(2, port), now));
        assert!(status(&mut sender, source(1, 0), now));
    }
    assert_eq!(sender.bindings.len(), usize::from(MAX_PATHS));
    assert_eq!(membership_counters(&sender).paths_full, 0);
    assert!(is_member(&mut sender, now));
}

/// The binding past the limit is counted and not recorded, its SM still
/// counts, and an SM after an old binding has expired records it.
#[test]
fn a_seventeenth_binding_is_recorded_only_when_an_old_one_has_gone() {
    let config = AgentConfig::default();
    let mut sender = publisher(&config, None);
    for port in 0..u16::from(MAX_PATHS) {
        assert!(start(&mut sender, source(1, port), 0));
    }
    let newest = source(1, u16::from(MAX_PATHS));
    let now = 100 * MS;
    assert!(start(&mut sender, newest, now), "the SM counts");
    assert_eq!(membership_counters(&sender).paths_full, 1);
    // One old port goes on; the others expire.
    assert!(status(&mut sender, source(1, 0), now));
    let expired = config.image_liveness_timeout;
    assert!(status(&mut sender, newest, expired));
    assert_eq!(membership_counters(&sender).paths_full, 1);
    // The old port expires too: the member has the newest binding.
    assert!(status(&mut sender, newest, now + expired));
    assert_eq!(sender.bindings.len(), 1);
    assert!(is_member(&mut sender, now + expired));
}

/// Without a free row in the sender's table (`receiver_bindings`) a new
/// port gets no binding, so the limit of the member is not reached: the SM
/// is refused and counted, and the member keeps the bindings it has.
#[test]
fn a_new_port_without_a_free_row_is_refused_and_the_member_keeps_its_bindings() {
    let config = AgentConfig {
        receiver_bindings: 4,
        max_destinations: 4,
        ..AgentConfig::default()
    };
    let mut sender = publisher(&config, None);
    for path in 1..=4 {
        assert!(start(&mut sender, source(path, 0), 0));
    }
    assert!(!start(&mut sender, source(1, 1), MS));
    assert!(sender.counters().bindings_full > 0);
    assert_eq!(membership_counters(&sender).paths_full, 0);
    assert_eq!(sender.bindings.len(), 4);
    for path in 1..=4 {
        assert!(status(&mut sender, source(path, 0), 2 * MS));
    }
    assert!(is_member(&mut sender, 2 * MS));
}
