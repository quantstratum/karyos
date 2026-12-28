// SPDX-License-Identifier: Apache-2.0

//! `guard_stream` takes no lane of a network publication: the sender of one runs
//! without a gate, and went on after the end of the guard (karyos#1701).

use super::*;
use crate::embedded::NetworkLane;
use crate::net::NetworkGuard;

/// An open guard, and one that is managed.
fn guards(driver: &mut EmbeddedDriver) -> [crate::guards::GuardHandle; 2] {
    let plain = driver.add_guard("plain").unwrap();
    assert_eq!(driver.reopen_guard(plain, 1, 1), Ok(2));
    [plain, driver.add_managed_guard("managed").unwrap()]
}

/// Each guard is refused on each lane of `publication`, before anything changes.
fn refused(driver: &mut EmbeddedDriver, publication: &AggregateHandle) {
    let guards = [driver.guard("plain"), driver.guard("managed")].map(Option::unwrap);
    for lane in publication.streams() {
        let stream = driver.stream(lane).unwrap();
        let (id, credits) = (stream.id, stream.conductor.spare_credits());
        let was = stream.guarded.is_some();
        for guard in guards {
            assert_eq!(
                driver.guard_stream(lane, guard, 2, None),
                Err(DriverError::GuardOnNetworkLane { stream: id })
            );
        }
        let stream = driver.stream(lane).unwrap();
        assert_eq!(stream.guarded.is_some(), was);
        assert_eq!(stream.conductor.spare_credits(), credits);
    }
}

/// The publication works after the refusal, and the end of the guard that it
/// did not get is nothing to it.
#[test]
fn a_network_publication_added_without_a_guard_takes_none_later() {
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let [plain, _] = guards(&mut a);
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    refused(&mut a, &publication);
    let mut reader = b.subscribe_aggregate(&image, Role::Optional).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..16);
    let _ = a.close_guard(plain, 2).unwrap();
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 16..32);
}

/// Every lane of every kind of network publication, also of one that has a guard
/// and of one whose next incarnation has no sender yet.
#[test]
fn every_lane_of_a_network_publication_is_refused() {
    let mut driver = driver(ThreadingMode::Shared);
    let [plain, _] = guards(&mut driver);
    let nobody = silent();
    let there = channel(nobody.local_addr().unwrap(), true);
    let lanes = |stream_id| {
        let mut config = aggregate(stream_id, 3, 2);
        config.stream.buffer.spare_slots = 4;
        config
    };
    let mut timed = lanes(11);
    timed.stream.buffer.schedule_capacity = 64;
    let options = karyos_client::schedule::ScheduleOptions::default();
    let roles = crate::membership::PublicationRoles {
        strategy: crate::membership::Strategy::Min,
        required: vec![77],
        tags: Vec::new(),
    };
    let guard = NetworkGuard {
        guard: plain,
        messages: 2,
        rate: None,
    };
    for publication in [
        driver.add_network_publication(lanes(10), &there),
        driver.add_timed_network_publication(timed, &there, None, options),
        driver.add_network_publication_with_roles(lanes(12), &there, roles),
        driver.add_guarded_network_publication(lanes(13), &there, guard),
    ] {
        let publication = publication.unwrap();
        refused(&mut driver, &publication);
        for lane in publication.streams() {
            driver.stream(lane).unwrap().network = NetworkLane::AwaitingSender;
        }
        refused(&mut driver, &publication);
    }

    // The lanes of a local aggregate are taken as before.
    let local = driver.add_aggregate(lanes(14)).unwrap();
    for lane in local.streams() {
        driver.guard_stream(lane, plain, 2, None).unwrap();
    }
}
