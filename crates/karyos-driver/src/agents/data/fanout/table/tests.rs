// SPDX-License-Identifier: Apache-2.0

//! What a sender gives back of its destinations, and what the next one starts
//! from.

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use super::super::{DestinationChange, RemovalReason, remove_target};
use super::*;

const QUARANTINE: u64 = 1_000;

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// A publication that has no destination yet.
fn bare() -> Box<Outbound> {
    let term = karyos_protocol::network::TermParams {
        term_length: 65_536,
        initial_term_id: 9,
        mtu: 1408,
    };
    let alias = karyos_protocol::network::Alias {
        session_id: 5,
        stream_id: 6,
    };
    let endpoint = crate::agents::EndpointId(1);
    super::super::super::testing::outbound(endpoint, alias, address(1), term, 1, false).0
}

/// A publication over `table`, as the sender takes it.
fn over(max: usize, table: &DestinationTable) -> Box<Outbound> {
    let mut outbound = bare();
    outbound.set_table(max, table, Some(true)).unwrap();
    outbound.key_destinations(&table.keyed());
    outbound.set_destination_timing(QUARANTINE, 0);
    outbound
}

/// A publication to `ports`, the first one required.
fn listed(max: usize, ports: &[u16]) -> Box<Outbound> {
    let listed: Vec<SocketAddr> = ports.iter().copied().map(address).collect();
    over(max, &DestinationTable::listed(&listed, &listed[..1], None))
}

fn served(table: &DestinationTable) -> Vec<(u16, bool)> {
    table
        .served
        .iter()
        .map(|served| (served.address.port(), served.required))
        .collect()
}

fn quarantined(table: &DestinationTable) -> Vec<(u16, u64)> {
    let mut records: Vec<_> = table
        .quarantined
        .iter()
        .map(|(address, at)| (address.port(), *at))
        .collect();
    records.sort_unstable();
    records
}

/// Whatever the reason of a removal and whether it was reported, the destination
/// is out of the table and in quarantine from its removal.
#[test]
fn a_removed_destination_leaves_the_table_for_its_quarantine() {
    for reason in [
        RemovalReason::Command,
        RemovalReason::Slow,
        RemovalReason::Fault,
    ] {
        for reported in [false, true] {
            let mut outbound = listed(4, &[1, 2, 3]);
            let fanout = outbound.fanout.as_deref_mut().unwrap();
            remove_target(&mut fanout.targets[1], reason, 5_000);
            if reported {
                outbound.removal_reported(address(2), 5_100);
            }
            let table = outbound.take_table(5_200).unwrap();
            assert_eq!(served(&table), [(1, true), (3, false)], "{reason:?}");
            assert_eq!(quarantined(&table), [(2, 5_000)], "{reason:?}");
            assert_eq!(table.quarantine_forgotten, 0);
        }
    }
}

/// The next sender keeps the deadline: the time of the removal counts, not that
/// of the reopen.
#[test]
fn a_quarantine_ends_at_the_deadline_it_had() {
    let mut outbound = listed(4, &[1, 2]);
    let change = outbound.change_destination(address(2), false, 5_000, QUARANTINE);
    assert_eq!(change, DestinationChange::Removed);
    let mut table = outbound.take_table(5_100).unwrap();
    // Over a second reopen too.
    for now in [5_300, 5_500] {
        table = over(4, &table).take_table(now).unwrap();
    }
    let mut next = over(4, &table);
    let mut add = |now| next.change_destination(address(2), true, now, QUARANTINE);
    assert_eq!(add(5_999), DestinationChange::Quarantined);
    assert_eq!(add(6_000), DestinationChange::Added);
}

/// A full quarantine, an expired record in it, and two removals not reported yet,
/// one of them older than all: each unexpired record without a place is counted,
/// none of the destinations served makes room, and the count goes on in the next
/// sender. Nothing more is forgotten than by the same retirement in the sender.
#[test]
fn a_full_quarantine_forgets_as_a_retirement_and_counts() {
    const MAX: usize = 4;
    let full = || {
        let mut outbound = listed(MAX, &[1, 2, 3]);
        let fanout = outbound.fanout.as_deref_mut().unwrap();
        for record in [(11, 4_800), (12, 3_900), (13, 4_700), (14, 4_900)] {
            fanout.quarantined.push_back((address(record.0), record.1));
        }
        // Removed out of order: the later one is retired first.
        for (at, time) in [(1, 4_600), (2, 4_950)] {
            remove_target(&mut fanout.targets[at], RemovalReason::Command, time);
        }
        outbound.counters.quarantine_forgotten = 7;
        outbound
    };
    // 12 is past its quarantine at 5000 and leaves without a count; that makes
    // room for one of the two.
    let table = full().take_table(5_000).unwrap();
    assert_eq!(served(&table), [(1, true)]);
    let kept = [(3, 4_950), (11, 4_800), (13, 4_700), (14, 4_900)];
    assert_eq!(quarantined(&table), kept);
    assert_eq!(table.quarantine_forgotten, 8);

    let mut retired = full();
    for port in [2, 3] {
        retired.removal_reported(address(port), 5_000);
    }
    let same = retired.take_table(5_000).unwrap();
    assert_eq!(quarantined(&same), kept);
    assert_eq!(same.quarantine_forgotten, 8);

    let next = over(MAX, &table);
    assert_eq!(next.counters().quarantine_forgotten, 8);
    assert!(!next.counters().overflowed);
}

/// An overflow of the counters stays on record.
#[test]
fn an_overflow_is_kept() {
    let mut outbound = listed(4, &[1]);
    outbound.counters.overflowed = true;
    let table = outbound.take_table(0).unwrap();
    assert!(over(4, &table).counters().overflowed);
}

/// Each destination keeps its own receiver when one before it goes. One added at
/// run time has none, also at an address that had one, and gets none by a reopen.
#[test]
fn a_receiver_goes_with_its_address() {
    let ports = [address(1), address(2), address(3)];
    let table = DestinationTable::listed(&ports, &[], [71, 72, 73]);
    let mut outbound = over(4, &table);
    for port in [1, 3] {
        let _ = outbound.change_destination(address(port), false, 0, QUARANTINE);
        outbound.removal_reported(address(port), 0);
        outbound.drain_retired(&mut Vec::with_capacity(4));
    }
    for port in [1, 4] {
        let change = outbound.change_destination(address(port), true, QUARANTINE, QUARANTINE);
        assert_eq!(change, DestinationChange::Added);
    }
    let table = outbound.take_table(QUARANTINE).unwrap();
    assert_eq!(served(&table), [(2, false), (1, false), (4, false)]);
    assert_eq!(table.keyed(), [(address(2), 72)]);
    let next = over(4, &table);
    let fanout = next.fanout.as_deref().unwrap();
    assert_eq!(fanout.receiver_at(address(2)), Some(72));
    assert_eq!(fanout.receiver_at(address(1)), None);
    assert_eq!(fanout.receiver_at(address(4)), None);
}

/// An empty table is one. A publication without a list has none, so a list that
/// is missing is never taken for an empty one.
#[test]
fn an_empty_table_is_not_a_missing_one() {
    assert_eq!(bare().take_table(0), None);
    let mut outbound = over(4, &DestinationTable::listed(&[address(1)], &[], None));
    let _ = outbound.change_destination(address(1), false, 0, QUARANTINE);
    let table = outbound.take_table(0).unwrap();
    assert_eq!(served(&table), []);
    let mut next = over(4, &table);
    assert!(next.destinations().is_some());
    let change = next.change_destination(address(2), true, 0, QUARANTINE);
    assert_eq!(change, DestinationChange::Added);
}
