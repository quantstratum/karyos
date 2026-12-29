// SPDX-License-Identifier: Apache-2.0

//! The rows of a fan-out, written and read back through the cell.

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use super::super::Unread;
use super::*;

const NOTHING: Applied = Applied {
    epoch: 0,
    positions: [0; LANES],
    in_flight: 0,
};

fn id(slot: u32, generation: u32) -> MembershipId {
    MembershipId { slot, generation }
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// What a reader gets: the publication, its rows and the forgotten ones.
fn read(cell: &AppliedEpoch) -> (Applied, Vec<MembershipRow>, u64) {
    let mut rows = CopiedRows::with_room_for(cell);
    let (applied, forgotten) = cell.try_read_rows(&mut rows).unwrap();
    (applied, rows.rows().collect(), forgotten)
}

/// The ids of the ended rows that a reader gets, by slot.
fn ended(cell: &AppliedEpoch) -> Vec<u32> {
    let mut ended: Vec<u32> = read(cell)
        .1
        .iter()
        .filter(|row| !row.served)
        .map(|row| row.membership.slot)
        .collect();
    ended.sort_unstable();
    ended
}

#[test]
fn a_row_keeps_every_field() {
    let addresses = [
        SocketAddr::from(([255, 254, 1, 2], u16::MAX)),
        SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7, 0, 0).into(),
        // The same address as the first one, but not the same socket address.
        SocketAddrV6::new(Ipv4Addr::new(255, 254, 1, 2).to_ipv6_mapped(), 9, 0, 0).into(),
        SocketAddrV6::new(Ipv6Addr::from(u128::MAX), 1, u32::MAX, 3).into(),
        SocketAddrV6::new(Ipv6Addr::from(1 << 64), 1, 3, u32::MAX).into(),
    ];
    let runs = [
        ProvenRun::new(0, 1),
        None,
        ProvenRun::new(u64::MAX - 1, u64::MAX),
        ProvenRun::new(64, 128),
    ];
    for address in addresses {
        for membership in [id(0, 0), id(u32::MAX, 1), id(1, u32::MAX)] {
            for served in [false, true] {
                let row = MembershipRow {
                    address,
                    membership,
                    served,
                    runs,
                };
                assert_eq!(MembershipRow::decode(row.encode()), Some(row));
            }
        }
    }
    assert_eq!(MembershipRow::decode([0; WORDS]), None);
}

#[test]
fn a_run_is_never_empty() {
    assert_eq!(ProvenRun::new(5, 5), None);
    assert_eq!(ProvenRun::new(6, 5), None);
    let run = ProvenRun::new(5, 6).unwrap();
    assert_eq!((run.from(), run.to()), (5, 6));
}

/// Rows, epoch and work come from one publication: a change alone is not seen, and
/// a publication without the rows leaves them as they were.
#[test]
fn a_change_is_read_with_its_publication() {
    let mut table = Memberships::new(2);
    let cell = Arc::clone(table.cell());
    table.join(at(1), id(1, 1)).unwrap();
    table.join(at(2), id(2, 1)).unwrap();
    assert_eq!(read(&cell), (NOTHING, Vec::new(), 0));
    let first = Applied {
        epoch: 3,
        in_flight: 2,
        ..NOTHING
    };
    table.publish(first);
    let run = ProvenRun::new(64, 192);
    table.prove(at(2), id(2, 1), Lane::ZERO, run).unwrap();
    let (applied, rows, _) = read(&cell);
    assert_eq!((applied, rows.len()), (first, 2));
    assert!(rows.iter().all(|row| row.served && row.runs == [None; 4]));

    let second = Applied {
        in_flight: 0,
        ..first
    };
    table.publish(second);
    let (applied, rows, _) = read(&cell);
    assert_eq!(applied, second);
    assert_eq!(rows, table.rows().copied().collect::<Vec<_>>());
    assert_eq!(
        rows.iter().map(|row| row.runs[0]).collect::<Vec<_>>(),
        [None, run]
    );

    let third = Applied { epoch: 5, ..second };
    cell.publish(third);
    assert_eq!(cell.try_read(), Some(third));
    assert_eq!(read(&cell), (third, rows, 0));

    // A run that was given up is none.
    table.prove(at(2), id(2, 1), Lane::ZERO, None).unwrap();
    table.publish(third);
    assert!(read(&cell).1.iter().all(|row| row.runs == [None; 4]));
}

/// Two memberships of one address differ in the generation, and the ended one keeps
/// its runs.
#[test]
fn a_new_join_at_one_address_is_another_row() {
    let mut table = Memberships::new(1);
    let cell = Arc::clone(table.cell());
    let (old, new) = (id(1, 1), id(1, 2));
    let run = ProvenRun::new(0, 64);
    table.join(at(1), old).unwrap();
    table.prove(at(1), old, Lane::ZERO, run).unwrap();
    table.end(at(1), old).unwrap();
    table.join(at(1), new).unwrap();
    table.publish(NOTHING);
    let mut rows = read(&cell).1;
    rows.sort_by_key(|row| row.membership.generation);
    let row = |membership, served, first| MembershipRow {
        address: at(1),
        membership,
        served,
        runs: [first, None, None, None],
    };
    assert_eq!(rows, [row(old, false, run), row(new, true, None)]);
}

/// One receiver at two addresses: neither row has what the other address got, and
/// one of them ends alone.
#[test]
fn one_membership_at_two_addresses_has_two_rows() {
    let mut table = Memberships::new(2);
    let one = id(1, 1);
    let run = ProvenRun::new(0, 64);
    table.join(at(1), one).unwrap();
    table.join(at(2), one).unwrap();
    table.prove(at(2), one, Lane::ZERO, run).unwrap();
    let rows = |table: &Memberships| {
        let rows = table.rows();
        rows.map(|row| (row.address, row.membership, row.served, row.runs[0]))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rows(&table),
        [(at(1), one, true, None), (at(2), one, true, run)]
    );
    table.end(at(1), one).unwrap();
    assert_eq!(
        rows(&table),
        [(at(1), one, false, None), (at(2), one, true, run)]
    );
}

/// A membership that left an address and is there again has a new row, in which
/// nothing is proven. The one that ended stays as it was.
#[test]
fn a_membership_that_is_back_at_its_address_has_a_new_row() {
    let mut table = Memberships::new(1);
    let one = id(1, 1);
    let run = ProvenRun::new(0, 64);
    let later = ProvenRun::new(128, 192);
    table.join(at(1), one).unwrap();
    table.prove(at(1), one, Lane::ZERO, run).unwrap();
    table.end(at(1), one).unwrap();
    table.join(at(1), one).unwrap();
    let rows = |table: &Memberships| {
        let rows = table.rows();
        rows.map(|row| (row.served, row.runs[0]))
            .collect::<Vec<_>>()
    };
    assert_eq!(rows(&table), [(false, run), (true, None)]);
    table.prove(at(1), one, Lane::ZERO, later).unwrap();
    assert_eq!(rows(&table), [(false, run), (true, later)]);
}

/// The newest ended ones are kept, as many as there are destinations, whatever the
/// place of their rows; the others are counted. The served ones always have a row.
#[test]
fn the_oldest_ended_row_gives_way_and_is_counted() {
    let mut table = Memberships::new(3);
    let cell = Arc::clone(table.cell());
    table.join(at(100), id(100, 0)).unwrap();
    // Two are served beside it, and the older of them ends each time.
    table.join(at(0), id(0, 0)).unwrap();
    for next in 1..10_u32 {
        table.join(at(1), id(next, 0)).unwrap();
        let older = if next == 1 { at(0) } else { at(1) };
        table.end(older, id(next - 1, 0)).unwrap();
        table.publish(NOTHING);
        let (_, rows, forgotten) = read(&cell);
        assert_eq!(forgotten, u64::from(next.saturating_sub(3)));
        assert_eq!(
            ended(&cell),
            (next.saturating_sub(3)..next).collect::<Vec<_>>()
        );
        let served: Vec<u32> = rows
            .iter()
            .filter(|row| row.served)
            .map(|row| row.membership.slot)
            .collect();
        assert_eq!(served.len(), 2);
        assert!(served.contains(&100) && served.contains(&next));
    }
}

/// All of them at once: every place is used, and one more end still finds one.
#[test]
fn a_full_table_has_a_place_for_each() {
    let mut table = Memberships::new(u8::MAX);
    let cell = Arc::clone(table.cell());
    assert_eq!(cell.room(), 510);
    let all = u32::from(u8::MAX);
    for round in 0..3 {
        for slot in 0..all {
            table.join(at(1), id(slot, round)).unwrap();
        }
        assert_eq!(
            table.join(at(1), id(all, round)),
            Err(MembershipError::Full)
        );
        for slot in 0..all {
            table.end(at(1), id(slot, round)).unwrap();
        }
    }
    table.publish(NOTHING);
    let (_, rows, forgotten) = read(&cell);
    assert_eq!((rows.len(), forgotten), (255, 510));
    assert!(rows.iter().all(|row| row.membership.generation == 2));
}

#[test]
fn a_change_that_cannot_be_is_refused_and_changes_nothing() {
    let mut table = Memberships::new(1);
    let (one, two) = (id(1, 1), id(2, 1));
    assert_eq!(table.end(at(1), one), Err(MembershipError::NotServed));
    table.join(at(1), one).unwrap();
    assert_eq!(table.join(at(1), one), Err(MembershipError::Known));
    assert_eq!(table.join(at(2), two), Err(MembershipError::Full));
    let before: Vec<_> = table.rows().copied().collect();
    let run = ProvenRun::new(0, 64);
    assert_eq!(
        table.prove(at(2), two, Lane::ZERO, run),
        Err(MembershipError::NotServed)
    );
    assert_eq!(table.rows().copied().collect::<Vec<_>>(), before);
    table.end(at(1), one).unwrap();
    // The end is final.
    assert_eq!(table.end(at(1), one), Err(MembershipError::NotServed));
    assert_eq!(
        table.prove(at(1), one, Lane::ZERO, run),
        Err(MembershipError::NotServed)
    );
    // A sender without a fan-out has room for none.
    let mut none = Memberships::new(0);
    assert_eq!(none.join(at(1), one), Err(MembershipError::Full));
}

/// A writer that stopped inside a publication gives no rows, and the copy does not
/// keep those of the read before.
#[test]
fn the_rows_of_an_unfinished_publication_are_not_read() {
    let mut table = Memberships::new(1);
    table.join(at(1), id(1, 1)).unwrap();
    table.publish(NOTHING);
    let cell = Arc::clone(table.cell());
    let mut rows = CopiedRows::with_room_for(&cell);
    assert_eq!(cell.try_read_rows(&mut rows), Ok((NOTHING, 0)));
    assert_eq!(rows.rows().count(), 1);
    cell.sequence.store(1, Ordering::Relaxed);
    assert_eq!(cell.try_read_rows(&mut rows), Err(Unread::InProgress));
    assert_eq!(rows.rows().count(), 0);
}

/// A sender that takes over from another starts with a cell of its own: what the
/// first one proved is never read with an epoch of the second one, whether that one
/// has no row or some.
#[test]
fn a_new_table_shows_nothing_of_the_one_before() {
    let mut old = Memberships::new(2);
    for slot in [1, 2, 3] {
        old.join(at(1), id(slot, 1)).unwrap();
        let run = ProvenRun::new(0, 64);
        old.prove(at(1), id(slot, 1), Lane::ZERO, run).unwrap();
        old.end(at(1), id(slot, 1)).unwrap();
    }
    old.publish(NOTHING);
    let before = read(old.cell());
    assert_eq!((before.1.len(), before.2), (2, 1));
    let later = Applied {
        epoch: 5,
        ..NOTHING
    };
    for joined in [0, 1] {
        let mut new = Memberships::new(2);
        for slot in 0..joined {
            new.join(at(2), id(slot, 1)).unwrap();
        }
        new.publish(later);
        let (applied, rows, forgotten) = read(new.cell());
        assert_eq!((applied, forgotten), (later, 0));
        assert_eq!(rows, new.rows().copied().collect::<Vec<_>>());
        assert_eq!(rows.len(), usize::try_from(joined).unwrap());
    }
    assert_eq!(read(old.cell()), before);
}
