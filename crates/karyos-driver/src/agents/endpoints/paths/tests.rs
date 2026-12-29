// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Paths on addresses of their own, on these interfaces; 0 is one not known.
fn on<const N: usize>(interfaces: [u32; N]) -> [Option<PathAt>; MAX_PATHS] {
    let mut paths = [None; MAX_PATHS];
    for (id, (slot, interface)) in (1..).zip(paths.iter_mut().zip(interfaces)) {
        *slot = Some(PathAt {
            endpoint: EndpointId(id),
            addressed: true,
            interface: (interface != 0).then_some(interface),
        });
    }
    paths
}

/// The paths of what is reported now.
fn reports(watch: &mut PathWatch) -> Vec<(usize, Option<usize>)> {
    std::iter::from_fn(|| watch.report())
        .map(Finding::places)
        .collect()
}

#[test]
fn every_pair_and_every_path_has_a_number_of_its_own() {
    let all: Vec<_> = Finding::all().collect();
    let numbers: Vec<_> = all.iter().map(|finding| finding.number()).collect();
    assert_eq!(numbers, (0..10).collect::<Vec<_>>());
    let shared = on([3, 3, 3, 3]);
    assert_eq!(findings(&shared, true).collect::<Vec<_>>(), all[..6]);
    let hidden = on([0, 0, 0, 0]);
    assert_eq!(findings(&hidden, true).collect::<Vec<_>>(), all[6..]);
    assert_eq!(findings(&hidden, false).count(), 0);
}

/// A second pair is reported beside the first, and what is left when one of them has
/// parted still holds.
#[test]
fn a_second_pair_on_one_interface_is_a_finding_of_its_own() {
    let mut watch = PathWatch::default();
    watch.compare(&on([3, 4, 5, 6]), true);
    assert!(!watch.affected());
    watch.compare(&on([3, 3, 5, 6]), true);
    assert_eq!(reports(&mut watch), [(0, Some(1))]);
    watch.compare(&on([3, 3, 5, 5]), true);
    assert_eq!(reports(&mut watch), [(2, Some(3))]);
    watch.compare(&on([3, 4, 5, 5]), true);
    assert!(watch.affected());
    assert_eq!(reports(&mut watch), []);
    watch.compare(&on([3, 4, 5, 6]), true);
    assert!(!watch.affected());
    // It ended, so it is new when it comes back.
    watch.compare(&on([3, 3, 5, 6]), true);
    assert_eq!(reports(&mut watch), [(0, Some(1))]);
}

/// A path that is away does not count, and it is not reported again when it comes
/// back as it was.
#[test]
fn a_path_that_is_away_ends_no_finding() {
    let mut watch = PathWatch::default();
    let shared = on([3, 3]);
    watch.compare(&shared, true);
    assert_eq!(reports(&mut watch).len(), 1);
    let mut away = shared;
    away[1] = None;
    watch.compare(&away, true);
    assert!(!watch.affected());
    watch.compare(&shared, true);
    assert!(watch.affected());
    assert_eq!(reports(&mut watch), []);
}

/// A pair that meets again on another interface is new, whether it parted in between
/// or both paths went there together.
#[test]
fn a_pair_on_another_interface_is_reported_again() {
    let mut watch = PathWatch::default();
    for shared in [3, 4] {
        watch.compare(&on([shared, shared]), true);
        assert_eq!(reports(&mut watch), [(0, Some(1))], "{shared}");
        watch.compare(&on([shared, shared]), true);
        assert_eq!(reports(&mut watch), [], "{shared}");
    }
    watch.compare(&on([3, 4]), true);
    watch.compare(&on([5, 5]), true);
    assert_eq!(reports(&mut watch), [(0, Some(1))]);
}

/// A path that no longer names its interface is told from one on a shared interface.
#[test]
fn a_path_without_an_interface_is_reported_as_such() {
    let mut watch = PathWatch::default();
    watch.compare(&on([3, 0]), true);
    assert_eq!(reports(&mut watch), [(1, None)]);
    watch.compare(&on([3, 4]), true);
    assert!(!watch.affected());
    let mut anywhere = on([3, 0]);
    anywhere[1].as_mut().unwrap().addressed = false;
    watch.compare(&anywhere, true);
    assert!(!watch.affected());
}
