// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{Ipv4Addr, SocketAddr};

use super::*;

const SECOND: u64 = 1_000_000_000;

fn identity(incarnation: u64) -> Identity {
    Identity {
        driver_id: [1, 2],
        registration_id: 3,
        incarnation,
    }
}

fn term() -> TermParams {
    TermParams {
        term_length: 65_536,
        initial_term_id: 9,
        mtu: 1408,
    }
}

fn key(endpoint: u32, port: u16) -> PathKey {
    PathKey {
        endpoint: crate::agents::EndpointId(endpoint),
        source: SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), port)),
        alias: karyos_protocol::network::Alias {
            stream_id: 2,
            session_id: 1,
        },
    }
}

fn joins(positions: &[u64]) -> Lanes<u64> {
    Lanes::new(positions).unwrap()
}

fn table(paths: u8) -> PathBindings {
    PathBindings::new(PathBindingsConfig {
        max_images: 4,
        max_paths: paths,
        path_liveness_timeout: SECOND,
        path_evict_silent: SECOND,
    })
    .unwrap()
}

const SLOT: SlotRef = SlotRef {
    slot: 1,
    generation: 3,
};

fn installed(paths: u8) -> PathBindings {
    let mut table = table(paths);
    assert_eq!(
        table.bind_first(SLOT, identity(1), term(), key(0, 7000), joins(&[640, 0]), 0),
        Ok(0)
    );
    table
}

#[test]
fn a_table_needs_rows_and_paths() {
    for (max_images, max_paths) in [(0, 4), (4, 0)] {
        assert!(
            PathBindings::new(PathBindingsConfig {
                max_images,
                max_paths,
                path_liveness_timeout: SECOND,
                path_evict_silent: SECOND,
            })
            .is_err()
        );
    }
}

/// RP-1: a later path naming the image exactly is bound; its joins are
/// recorded whether above or below the image's, and never applied.
#[test]
fn a_later_path_is_bound_and_its_joins_recorded() {
    let mut table = installed(4);
    // Above the image's join on lane 0, below on lane 1 (a lagging path).
    let later = joins(&[1280, 0]);
    assert_eq!(
        table.offer_later(SLOT, key(1, 7000), identity(1), term(), later, 5),
        Ok(1)
    );
    assert_eq!(table.joins(SLOT, 1), Some(later));
    assert_eq!(table.joins(SLOT, 0), Some(joins(&[640, 0])));
    assert_eq!(table.live(SLOT), 2);
    assert_eq!(table.lookup(key(1, 7000)), Some((SLOT, 1)));
    // The same source on another endpoint is another path.
    assert_eq!(
        table.offer_later(SLOT, key(0, 7001), identity(1), term(), later, 5),
        Ok(2)
    );
    assert_eq!(table.counters().bound, 3);
}

/// RP-1: identity, term parameters and lane count must match exactly;
/// a refusal leaves the image and its bindings unchanged.
#[test]
fn a_mismatched_path_is_refused_and_changes_nothing() {
    let mut table = installed(4);
    let other_term = TermParams {
        mtu: 1200,
        ..term()
    };
    let cases = [
        (
            table.offer_later(SLOT, key(1, 1), identity(2), term(), joins(&[0, 0]), 1),
            PathRefusal::Identity,
        ),
        (
            table.offer_later(SLOT, key(1, 1), identity(1), other_term, joins(&[0, 0]), 1),
            PathRefusal::Parameters,
        ),
        (
            table.offer_later(SLOT, key(1, 1), identity(1), term(), joins(&[0]), 1),
            PathRefusal::Parameters,
        ),
        (
            table.offer_later(SLOT, key(0, 7000), identity(1), term(), joins(&[0, 0]), 1),
            PathRefusal::Bound,
        ),
    ];
    for (result, refusal) in cases {
        assert_eq!(result, Err(refusal));
    }
    assert_eq!(table.live(SLOT), 1);
    assert_eq!(table.joins(SLOT, 0), Some(joins(&[640, 0])));
    let counters = table.counters();
    assert_eq!(
        (counters.refused_identity, counters.refused_parameters),
        (1, 2)
    );
}

/// A full image refuses another path; a stale slot generation is not the
/// image.
#[test]
fn full_and_stale_images_refuse() {
    let mut table = installed(2);
    assert_eq!(
        table.offer_later(SLOT, key(1, 1), identity(1), term(), joins(&[0, 0]), 1),
        Ok(1)
    );
    assert_eq!(
        table.offer_later(SLOT, key(2, 1), identity(1), term(), joins(&[0, 0]), 1),
        Err(PathRefusal::Full)
    );
    assert_eq!(table.counters().refused_full, 1);
    let stale = SlotRef {
        generation: 2,
        ..SLOT
    };
    assert_eq!(
        table.offer_later(stale, key(3, 1), identity(1), term(), joins(&[0, 0]), 1),
        Err(PathRefusal::UnknownImage)
    );
    assert!(!table.refresh(stale, 0, 1));
    assert_eq!(table.live(stale), 0);
    let beyond = SlotRef {
        slot: 9,
        generation: 0,
    };
    assert_eq!(
        table.bind_first(beyond, identity(1), term(), key(0, 1), joins(&[0]), 0),
        Err(PathRefusal::UnknownImage)
    );
}

/// RP-2: a binding with no fresh evidence for the timeout is lost and
/// counted, the image keeps its other bindings, and a refresh or a
/// PATH_HB keeps a binding live.
#[test]
fn a_path_without_fresh_evidence_is_lost() {
    let mut table = installed(4);
    table
        .offer_later(SLOT, key(1, 7000), identity(1), term(), joins(&[640, 0]), 0)
        .unwrap();
    // Path 0 gets fresh DATA, path 1 a PATH_HB, just before the timeout.
    assert!(table.refresh(SLOT, 0, SECOND - 1));
    assert_eq!(table.path_hb(key(1, 7000), SECOND - 1), Some((SLOT, 1)));
    let mut lost = Vec::new();
    assert_eq!(
        table.timers(SECOND, u32::MAX, |slot, path, key| lost
            .push((slot, path, key))),
        0
    );
    // Only path 1 is refreshed again.
    assert!(table.refresh(SLOT, 1, 2 * SECOND - 2));
    assert_eq!(
        table.timers(2 * SECOND - 1, u32::MAX, |slot, path, key| lost
            .push((slot, path, key))),
        1
    );
    assert_eq!(lost, vec![(SLOT, 0, key(0, 7000))]);
    assert_eq!(table.live(SLOT), 1);
    assert_eq!(table.lookup(key(0, 7000)), None);
    assert_eq!(table.counters().lost, 1);
    // A path that comes back binds again, through its fresh challenge.
    assert_eq!(
        table.offer_later(
            SLOT,
            key(0, 7000),
            identity(1),
            term(),
            joins(&[700, 0]),
            2 * SECOND
        ),
        Ok(0)
    );
}

/// PATH_HB creates nothing: from an unbound key it is counted and
/// ignored.
#[test]
fn a_path_hb_creates_nothing() {
    let mut table = installed(4);
    assert_eq!(table.path_hb(key(5, 5), 1), None);
    assert_eq!(table.counters().path_hb_unbound, 1);
    assert_eq!(table.live(SLOT), 1);
}

/// Retirement removes the row; a new image at the slot's next generation
/// starts afresh.
#[test]
fn retirement_clears_the_image() {
    let mut table = installed(4);
    table
        .offer_later(SLOT, key(1, 1), identity(1), term(), joins(&[0, 0]), 1)
        .unwrap();
    table.image_retired(SLOT);
    assert_eq!(table.live(SLOT), 0);
    assert_eq!(table.lookup(key(1, 1)), None);
    let next = SlotRef {
        generation: 4,
        ..SLOT
    };
    assert_eq!(
        table.bind_first(next, identity(2), term(), key(2, 2), joins(&[0]), 5),
        Ok(0)
    );
    assert_eq!(table.live(next), 1);
    assert_eq!(table.live(SLOT), 0);
}

/// A first binding at a slot's new generation drops every binding of the
/// slot's earlier image (#247 review P3).
#[test]
fn a_first_binding_replaces_an_older_generation() {
    let mut table = installed(4);
    table
        .offer_later(SLOT, key(1, 1), identity(1), term(), joins(&[0, 0]), 1)
        .unwrap();
    let next = SlotRef {
        generation: 4,
        ..SLOT
    };
    table
        .bind_first(next, identity(2), term(), key(2, 2), joins(&[0]), 5)
        .unwrap();
    assert_eq!(table.lookup(key(1, 1)), None);
    assert_eq!(table.lookup(key(0, 7000)), None);
    assert_eq!(table.live(next), 1);
}

/// When all `max_paths` places are occupied, a new address of the same
/// image evicts the binding that has been silent longest once it has been
/// silent for `path_evict_silent`, reporting it as lost to its owner.
#[test]
fn a_silent_binding_is_evicted_when_full_and_reported_lost() {
    let mut table = PathBindings::new(PathBindingsConfig {
        max_images: 4,
        max_paths: 4,
        path_liveness_timeout: 10 * SECOND,
        path_evict_silent: SECOND,
    })
    .unwrap();
    assert_eq!(
        table.bind_first(SLOT, identity(1), term(), key(0, 7000), joins(&[0, 0]), 0),
        Ok(0)
    );
    assert_eq!(
        table.offer_later(
            SLOT,
            key(1, 7001),
            identity(1),
            term(),
            joins(&[0, 0]),
            100_000_000
        ),
        Ok(1)
    );
    assert_eq!(
        table.offer_later(
            SLOT,
            key(2, 7002),
            identity(1),
            term(),
            joins(&[0, 0]),
            200_000_000
        ),
        Ok(2)
    );
    assert_eq!(
        table.offer_later(
            SLOT,
            key(3, 7003),
            identity(1),
            term(),
            joins(&[0, 0]),
            300_000_000
        ),
        Ok(3)
    );
    // Keep paths 1..=3 fresh while path 0 stays silent since t = 0.
    assert!(table.refresh(SLOT, 1, 500_000_000));
    assert!(table.refresh(SLOT, 2, 600_000_000));
    assert!(table.refresh(SLOT, 3, 700_000_000));

    // Before `path_evict_silent` (1 s), all 4 places are kept and a 5th is refused.
    let mut lost = Vec::new();
    assert_eq!(
        table.offer_later_with(
            SLOT,
            key(4, 7004),
            identity(1),
            term(),
            joins(&[0, 0]),
            SECOND - 1,
            |slot, path, k| lost.push((slot, path, k)),
        ),
        Err(PathRefusal::Full)
    );
    assert!(lost.is_empty());

    // At 1 s, path 0 (silent longest) is evicted and reported lost.
    assert_eq!(
        table.offer_later_with(
            SLOT,
            key(4, 7004),
            identity(1),
            term(),
            joins(&[0, 0]),
            SECOND,
            |slot, path, k| lost.push((slot, path, k)),
        ),
        Ok(0)
    );
    assert_eq!(lost, vec![(SLOT, 0, key(0, 7000))]);
    assert_eq!(table.lookup(key(0, 7000)), None);
    assert_eq!(table.lookup(key(4, 7004)), Some((SLOT, 0)));
    assert_eq!(table.counters().lost, 1);
    assert_eq!(table.live(SLOT), 4);

    // When two places are both past `path_evict_silent` with different ages,
    // the one silent longest is evicted (not the shorter-silent one).
    // Here key(1, 7001) has been silent since 500 ms and key(2, 7002) since
    // 600 ms; refresh key(3, 7003) and key(4, 7004) so only 1 and 2 are past
    // 1 s at t = 2.0 s.
    assert!(table.refresh(SLOT, 3, 1_500_000_000));
    assert!(table.refresh(SLOT, 0, 1_600_000_000));
    let mut lost_two = Vec::new();
    assert_eq!(
        table.offer_later_with(
            SLOT,
            key(5, 7005),
            identity(1),
            term(),
            joins(&[0, 0]),
            2 * SECOND,
            |slot, path, k| lost_two.push((slot, path, k)),
        ),
        Ok(1)
    );
    assert_eq!(lost_two, vec![(SLOT, 1, key(1, 7001))]);
    assert_eq!(table.lookup(key(1, 7001)), None);
    assert_eq!(table.lookup(key(2, 7002)), Some((SLOT, 2)));
    assert_eq!(table.lookup(key(5, 7005)), Some((SLOT, 1)));
}

/// While a place is still free, a silent binding keeps its place until
/// `path_liveness_timeout`.
#[test]
fn a_silent_binding_keeps_its_place_until_liveness_timeout_while_a_place_is_free() {
    let mut table = PathBindings::new(PathBindingsConfig {
        max_images: 4,
        max_paths: 4,
        path_liveness_timeout: 10 * SECOND,
        path_evict_silent: SECOND,
    })
    .unwrap();
    assert_eq!(
        table.bind_first(SLOT, identity(1), term(), key(0, 7000), joins(&[0, 0]), 0),
        Ok(0)
    );
    assert_eq!(
        table.offer_later(SLOT, key(1, 7001), identity(1), term(), joins(&[0, 0]), 0),
        Ok(1)
    );
    assert_eq!(table.timers(2 * SECOND, 8, |_, _, _| {}), 0);
    // A 3rd path takes the free index 2 without evicting path 0 or 1.
    let mut lost = Vec::new();
    assert_eq!(
        table.offer_later_with(
            SLOT,
            key(2, 7002),
            identity(1),
            term(),
            joins(&[0, 0]),
            2 * SECOND,
            |slot, path, k| lost.push((slot, path, k)),
        ),
        Ok(2)
    );
    assert!(lost.is_empty());
    assert_eq!(table.live(SLOT), 3);
    assert_eq!(table.timers(10 * SECOND, 8, |_, _, _| {}), 2);
    assert_eq!(table.live(SLOT), 1);
}
