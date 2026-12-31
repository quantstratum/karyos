// SPDX-License-Identifier: Apache-2.0

//! A later path or a NAK control group that found its address in use by an endpoint
//! of the driver when its subscription was added opens later (karyos#1606): over
//! endpoints whose interface and failures the test decides.

use karyos_io::backend::driver::GroupTx;
use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};
use karyos_sys::alloc_count::count_allocations;

use super::control_reopen::{Knobs, Scripted, control_of, fail_for_good, run_for, scripted_on};
use super::*;
use crate::agents::{AgentConfig, network_agents};
use crate::net::{
    ControlGroup, EndpointPurpose, LATER_RETRY_MAX_ATTEMPTS, LaterRoute, MAX_CONTROL_GROUPS,
    NetworkSubscription, PathControl, control_group,
};

const STREAM: i32 = 10;
/// The first stream of the subscriptions that had the addresses before.
const BEFORE: i32 = 11;
const FAULT: OpenError = OpenError::Os {
    operation: "open",
    errno: 5,
};

pub(super) fn on(last: u8) -> IpAddr {
    IpAddr::from([10, 77, 0, last])
}

pub(super) fn group(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([239, 255, 16, last], port))
}

/// The path on `10.77.0.last` to the group of the tests.
pub(super) fn path(last: u8) -> LaterRoute {
    path_to(group(95, 4001), last)
}

pub(super) fn path_to(group: SocketAddr, last: u8) -> LaterRoute {
    let IpAddr::V4(address) = on(last) else {
        unreachable!()
    };
    let config = MulticastConfig::new(group.ip(), InterfaceSel::Address(address));
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), group.port());
    (bind, Some(config))
}

fn names(data_group: SocketAddr, last: Option<u8>, control_group: SocketAddr) -> ControlGroup {
    ControlGroup {
        data_group,
        interface: last.map(on),
        control_group,
    }
}

/// A driver with three interfaces that isolate paths, and with `groups`.
fn driver_with(groups: &[ControlGroup]) -> (Scripted, Knobs) {
    driver_of(groups, AgentConfig::default().command_capacity)
}

/// The same with room for `command_capacity` commands to each agent.
pub(super) fn driver_of(groups: &[ControlGroup], command_capacity: usize) -> (Scripted, Knobs) {
    let mut table = [None; MAX_CONTROL_GROUPS];
    for (slot, group) in table.iter_mut().zip(groups) {
        *slot = Some(*group);
    }
    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2), (on(3), 3)];
    let config = DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: table,
            agents: AgentConfig {
                command_capacity,
                ..AgentConfig::default()
            },
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    };
    scripted_on(backend, config)
}

/// Each of the first two interfaces has a control group for the group of the tests,
/// and one more data group has the first of these.
fn driver() -> (Scripted, Knobs) {
    driver_with(&[
        names(group(95, 4001), Some(1), group(96, 4002)),
        names(group(95, 4001), Some(2), group(96, 4003)),
        names(group(97, 4005), Some(1), group(96, 4002)),
    ])
}

/// Adds a subscription, one that `names` its control groups or not.
pub(super) fn add(
    driver: &mut Scripted,
    stream: i32,
    (first, later): (LaterRoute, &[LaterRoute]),
    names: bool,
    ttl: u8,
) -> Result<NetworkSubscription, DriverError> {
    let net = driver.net.as_mut().unwrap();
    let options = (None, None, None, None, ttl);
    let flags = (true, false, names);
    net.add_subscription(stream, first, later, 65_536, flags, options, None)
}

/// The subscription of a test, whose next tries wait until [`due`].
fn subscribe(
    driver: &mut Scripted,
    first: LaterRoute,
    later: &[LaterRoute],
) -> NetworkSubscription {
    let handle = add(driver, STREAM, (first, later), false, 1).unwrap();
    assert!(entry(driver).waits(), "nothing was refused");
    driver
        .net
        .as_mut()
        .unwrap()
        .set_pending_next_try(0, u64::MAX);
    handle
}

/// The next tries are due.
fn due(driver: &mut Scripted) {
    driver.net.as_mut().unwrap().set_pending_next_try(0, 0);
}

fn entry(driver: &Scripted) -> &crate::net::NetSubscription {
    &driver.net.as_ref().unwrap().subscriptions[0]
}

/// The endpoints of subscriptions on `routes` that closed: the backend keeps them
/// until the device is told otherwise.
fn leave_closing(driver: &mut Scripted, device: &Knobs, routes: &[LaterRoute]) {
    let before: Vec<_> = (BEFORE..)
        .zip(routes)
        .map(|(stream, route)| add(driver, stream, (*route, &[]), false, 1).unwrap())
        .collect();
    close_slowly(driver, device, &before);
}

/// Closes `before`, the only subscriptions, once their endpoints are active: the
/// backend keeps these until the device is told otherwise.
fn close_slowly<B: Backend>(
    driver: &mut EmbeddedDriver<HeapTerms, B>,
    device: &Knobs,
    before: &[NetworkSubscription],
) {
    pump(&mut [driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        let mut held = net.send_endpoints.iter();
        held.all(|held| net.endpoints.is_active(held.endpoint))
    });
    device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
    for before in before {
        assert!(driver.remove_network_subscription(*before).unwrap());
    }
    pump(&mut [driver], |drivers| {
        drivers[0].network_held_endpoints() == 0
    });
}

/// The addresses are free. The next tries still wait.
fn free(driver: &mut Scripted, device: &Knobs) {
    device.lock().unwrap().busy = None;
    pump(&mut [driver], |drivers| {
        let open = drivers[0].net.as_ref().unwrap().endpoints.len();
        open == drivers[0].network_held_endpoints()
    });
}

/// The endpoint of the first later path now.
fn later<B: Backend>(driver: &EmbeddedDriver<HeapTerms, B>) -> Option<EndpointId> {
    let net = driver.net.as_ref().unwrap();
    let mut entries = net.subscriptions.iter();
    entries
        .find(|entry| entry.stream_id == STREAM)
        .unwrap()
        .later[0]
}

fn wait_later<B: Backend>(driver: &mut EmbeddedDriver<HeapTerms, B>) -> EndpointId {
    pump(&mut [driver], |drivers| {
        let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
        later(&*drivers[0]).is_some_and(|path| endpoints.is_active(path))
    });
    later(driver).unwrap()
}

fn missing(driver: &Scripted) -> u64 {
    cells(driver, "network paths missing")[0].0
}

fn port_of(driver: &Scripted, endpoint: Option<EndpointId>) -> Option<u16> {
    let endpoints = &driver.net.as_ref().unwrap().endpoints;
    endpoints
        .local_address(endpoint?)
        .map(|address| address.port())
}

/// The path is there, with its control group, once the address is free. It counts as
/// missing until then, and never as failed.
#[test]
fn a_later_path_opens_once_its_address_is_free() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(2)]);
    let handle = subscribe(&mut driver, path(1), &[path(2)]);
    due(&mut driver);
    run_for(&mut driver, Duration::from_millis(100));
    assert_eq!(later(&driver), None);
    assert_eq!(missing(&driver), 1);

    device.lock().unwrap().busy = None;
    assert_ne!(wait_later(&mut driver), handle.endpoint);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let control = control_of(&driver, STREAM, 1);
    assert_eq!(port_of(&driver, control), Some(4003));
    let _ = driver.do_work().unwrap();
    assert_eq!(missing(&driver), 0);
    assert_eq!(driver.network_path_counters(), (0, 0));

    assert!(driver.remove_network_subscription(handle).unwrap());
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
}

/// So is the control group of a first path, whose data endpoint was not refused.
#[test]
fn a_control_group_opens_once_its_address_is_free() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path_to(group(97, 4005), 1)]);
    let _ = subscribe(&mut driver, path(1), &[]);
    due(&mut driver);
    run_for(&mut driver, Duration::from_millis(100));
    assert_eq!(control_of(&driver, STREAM, 0), None);
    assert_eq!(missing(&driver), 0, "the path itself is there");

    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let control = control_of(&driver, STREAM, 0);
    assert_eq!(port_of(&driver, control), Some(4002));
    assert_eq!(driver.network_control_join_failures(), 0);
}

/// Once the address is free the system refuses the socket for another reason: that
/// ends the tries of a path and of a control group, and is counted once. The path
/// stays missing.
#[test]
fn a_lasting_refusal_ends_the_tries() {
    let (mut driver, device) = driver();
    let before = [path(2), path_to(group(97, 4005), 1)];
    leave_closing(&mut driver, &device, &before);
    let _ = subscribe(&mut driver, path(1), &[path(2)]);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    due(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let failures = |driver: &Scripted| {
        (
            driver.network_path_counters(),
            driver.network_control_join_failures(),
        )
    };
    assert_eq!(failures(&driver), ((0, 1), 1));
    device.lock().unwrap().busy = None;
    run_for(&mut driver, Duration::from_millis(100));
    assert_eq!(later(&driver), None);
    assert_eq!(control_of(&driver, STREAM, 0), None);
    assert_eq!(missing(&driver), 1);
    assert_eq!(failures(&driver), ((0, 1), 1));
}

/// The address of the path moved to the interface of the first path while it waited:
/// one physical path would count as two, so it is refused for good.
#[test]
fn a_path_whose_address_moved_beside_another_path_is_refused() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(2)]);
    let _ = subscribe(&mut driver, path(1), &[path(2)]);
    device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 1)];
    due(&mut driver);
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let _ = driver.do_work().unwrap();
    assert_eq!(later(&driver), None);
    assert_eq!(driver.network_path_counters(), (0, 1));
    assert_eq!(missing(&driver), 1);
}

/// Two paths that open in the same cycle, both on an interface that is not that of
/// the first one, are compared with each other: one of them stays out.
#[test]
fn two_paths_that_open_in_one_cycle_are_compared_with_each_other() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(2), path(3)]);
    let _ = subscribe(&mut driver, path(1), &[path(2), path(3)]);
    device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 9), (on(3), 9)];
    free(&mut driver, &device);
    due(&mut driver);
    let _ = driver.do_work().unwrap();
    let held = entry(&driver).later.map(|path| path.is_some());
    assert_eq!(held, [true, false, false]);
    assert!(!entry(&driver).waits());
    assert_eq!(driver.network_path_counters(), (0, 1));
}

/// The first path fails for good while the second one waits. The subscription is not
/// reported as failed until the second one is given up, and if that one opens it goes
/// on with it.
#[test]
fn a_waiting_path_outlives_the_first_one() {
    for opens in [true, false] {
        let (mut driver, device) = driver();
        leave_closing(&mut driver, &device, &[path(2)]);
        let handle = subscribe(&mut driver, path(1), &[path(2)]);
        pump(&mut [&mut driver], |drivers| {
            let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
            endpoints.is_active(handle.endpoint)
        });
        fail_for_good(&mut driver, &device, handle.endpoint);
        run_for(&mut driver, Duration::from_millis(5));
        let gone = driver.net.as_ref().unwrap();
        assert_eq!(gone.endpoints.local_address(handle.endpoint), None);
        assert!(!driver.network_subscription_endpoint_failed(&handle));

        device.lock().unwrap().busy = (!opens).then_some((Call::Open, Err(FAULT)));
        due(&mut driver);
        pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
        assert_eq!(later(&driver).is_some(), opens);
        assert_eq!(driver.network_subscription_endpoint_failed(&handle), !opens);
        assert_eq!(driver.network_path_counters(), (0, u64::from(!opens)));
        if opens {
            let _ = wait_later(&mut driver);
            assert!(!driver.network_subscription_endpoint_failed(&handle));
        }
    }
}

/// An agent whose command ring is full takes no new endpoint for a moment: the path
/// and the control group wait on.
#[test]
fn a_full_ring_does_not_end_the_tries() {
    let (mut driver, device) = driver();
    let before = [path(2), path_to(group(97, 4005), 1)];
    leave_closing(&mut driver, &device, &before);
    let _ = subscribe(&mut driver, path(1), &[path(2)]);
    free(&mut driver, &device);
    due(&mut driver);
    let net = driver.net.as_mut().unwrap();
    assert!(net.fill_receiver_ring() > 0);
    net.retry_later_subscriptions(1);
    let entry_now = &net.subscriptions[0];
    assert_eq!(entry_now.pending_later[0].unwrap().attempts, 1);
    assert_eq!(entry_now.pending_controls[0].unwrap().attempts, 1);
    let _ = wait_later(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    assert!(control_of(&driver, STREAM, 0).is_some());
    assert_eq!(driver.network_path_counters(), (0, 0));
    assert_eq!(driver.network_control_join_failures(), 0);
}

/// Leaves room for `free` commands in the ring of the receiver.
fn leave_room(driver: &Scripted, free: usize) {
    let net = driver.net.as_ref().unwrap();
    for token in 0..AgentConfig::default().command_capacity - free {
        net.links.receiver.ping(token as u64).unwrap();
    }
}

/// How often an endpoint on each of the ports of the second path was opened: that of
/// its data and that of its control group.
fn opens(device: &Knobs) -> [usize; 2] {
    let device = device.lock().unwrap();
    [4001, 4003].map(|port| device.opens.iter().filter(|open| **open == port).count())
}

/// The second path waits with its address free, and nothing opened on its ports.
fn waiting() -> (Scripted, Knobs, NetworkSubscription) {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(2)]);
    let handle = subscribe(&mut driver, path(1), &[path(2)]);
    free(&mut driver, &device);
    device.lock().unwrap().opens.clear();
    (driver, device, handle)
}

/// One try of what waits, now.
fn retry(driver: &mut Scripted) {
    due(driver);
    driver.net.as_mut().unwrap().retry_later_subscriptions(1);
}

/// The ring fills between the open of the path and its `AddSubscription`, with room
/// for the control group or without: the next try goes on from what is open.
#[test]
fn a_ring_that_fills_after_the_open_keeps_the_endpoints() {
    for room in [1, 2] {
        let (mut driver, device, handle) = waiting();
        leave_room(&driver, room);
        retry(&mut driver);
        assert_eq!(later(&driver), None);
        assert_eq!(missing(&driver), 1);
        let opened = entry(&driver).pending_later[0].unwrap().opened;
        assert!(opened.data.is_some());
        let joined = matches!(opened.control, PathControl::Joined(_));
        assert_eq!(joined, room == 2);
        // The ring is still full, and a try allocates nothing.
        let net = driver.net.as_mut().unwrap();
        net.set_pending_next_try(0, 0);
        let ((), allocations) = count_allocations(|| net.retry_later_subscriptions(1));
        assert_eq!(allocations, 0);

        let _ = wait_later(&mut driver);
        pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
        assert_eq!(later(&driver), opened.data);
        assert_eq!(port_of(&driver, control_of(&driver, STREAM, 1)), Some(4003));
        assert_eq!(opens(&device), [1, 1], "room for {room}");
        assert_eq!(driver.network_path_counters(), (0, 0));
        assert_eq!(driver.network_control_join_failures(), 0);
        assert!(driver.remove_network_subscription(handle).unwrap());
        assert_eq!(driver.network_held_endpoints(), 0);
    }
}

/// The same for the control group of a path that is there: it stays open until the
/// receiver has been told.
#[test]
fn a_ring_that_fills_after_the_join_keeps_the_control_group() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path_to(group(97, 4005), 1)]);
    let _ = subscribe(&mut driver, path(1), &[]);
    free(&mut driver, &device);
    device.lock().unwrap().opens.clear();
    leave_room(&driver, 1);
    retry(&mut driver);
    assert_eq!(control_of(&driver, STREAM, 0), None);
    let opened = entry(&driver).pending_controls[0].unwrap().opened;
    assert!(opened.is_some());
    due(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    assert_eq!(control_of(&driver, STREAM, 0), opened);
    assert_eq!(device.lock().unwrap().opens, [4002]);
    assert_eq!(driver.network_control_join_failures(), 0);
}

/// In a ring with one slot or two, the open of a path leaves no room for its
/// `AddSubscription`. It gets there, with its control group, a command at a time.
#[test]
fn a_path_opens_through_a_ring_of_one_or_two_slots() {
    for capacity in [1, 2] {
        let table = [names(group(95, 4001), Some(2), group(96, 4003))];
        let (mut driver, device) = driver_of(&table, capacity);
        // What the first path takes is open: only its own command goes in.
        let (bind, config) = path(1);
        let net = driver.net.as_mut().unwrap();
        let first = net.hold_endpoint(bind, config).unwrap();
        run_for(&mut driver, Duration::from_millis(5));
        let net = driver.net.as_mut().unwrap();
        let socket = net.hold_path_socket(first, config.unwrap(), 0).unwrap();
        assert!(socket.endpoint.is_some());
        run_for(&mut driver, Duration::from_millis(5));
        device.lock().unwrap().opens.clear();

        let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
        assert_eq!(handle.endpoint, first);
        assert_eq!(later(&driver), None);
        let _ = wait_later(&mut driver);
        pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
        assert_eq!(port_of(&driver, control_of(&driver, STREAM, 1)), Some(4003));
        assert_eq!(opens(&device), [1, 1], "{capacity} slots");
        assert_eq!(driver.network_path_counters(), (0, 0));
    }
}

/// Opens what a first path on `path(1)` takes, its endpoint and its control
/// socket, so that over a small ring only its own command goes in.
fn hold_first(driver: &mut Scripted) -> [EndpointId; 2] {
    let (bind, config) = path(1);
    let net = driver.net.as_mut().unwrap();
    let first = net.hold_endpoint(bind, config).unwrap();
    run_for(driver, Duration::from_millis(5));
    let net = driver.net.as_mut().unwrap();
    let socket = net.hold_path_socket(first, config.unwrap(), 0).unwrap();
    run_for(driver, Duration::from_millis(5));
    [first, socket.endpoint.unwrap()]
}

/// Subscribes to both paths over a small ring, and waits for the second one.
fn subscribe_through(driver: &mut Scripted) -> NetworkSubscription {
    let held = hold_first(driver);
    let handle = add(driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    let _ = wait_later(driver);
    pump(&mut [driver], |drivers| !entry(&*drivers[0]).waits());
    let net = driver.net.as_mut().unwrap();
    for held in held {
        net.release_send_endpoint(held);
    }
    run_for(driver, Duration::from_millis(5));
    handle
}

/// The removal of such a subscription ends too, a command at a time. Its caller asks
/// once and never again: the driver goes on with it. Meanwhile the handle is spent, the
/// key is busy and no path is missing; in the end nothing is held, and the key is free.
#[test]
fn a_removal_ends_through_a_ring_of_one_or_two_slots() {
    for (capacity, by_client) in [(1, false), (1, true), (2, false), (2, true)] {
        let table = [names(group(95, 4001), Some(2), group(96, 4003))];
        let (mut driver, _device) = driver_of(&table, capacity);
        let in_use = driver.network_control_groups_in_use();
        let handle = subscribe_through(&mut driver);
        if by_client {
            let net = driver.net.as_mut().unwrap();
            net.remove_subscription_later(handle);
            assert_eq!(net.pending_unsubscribes(), 0);
        } else {
            assert_eq!(driver.remove_network_subscription(handle), Ok(true));
        }
        assert_eq!(driver.remove_network_subscription(handle), Ok(false));
        if capacity == 1 {
            assert!(entry(&driver).removing);
            assert_eq!(later(&driver), None);
            let second = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1);
            assert_eq!(second.err(), Some(DriverError::NetworkBusy));
            assert_eq!(driver.net.as_ref().unwrap().missing_paths(), 0);
        }
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.endpoints.is_empty() && net.subscriptions.is_empty()
        });
        assert_eq!(driver.network_held_endpoints(), 0);
        assert_eq!(driver.network_control_groups_in_use(), in_use);

        let _ = subscribe_through(&mut driver);
        assert!(later(&driver).is_some());
        assert_eq!(driver.network_path_counters(), (0, 0));
    }
}

/// Subscribes twice to both paths over a small ring: the handle of the first one, and
/// the other one, of the next stream, stays.
fn subscribe_beside(driver: &mut Scripted) -> NetworkSubscription {
    let leaves = subscribe_through(driver);
    let _ = add(driver, STREAM + 1, (path(1), &[path(2)]), false, 1).unwrap();
    pump(&mut [driver], |drivers| {
        let stays = beside(&*drivers[0]);
        stays.later[0].is_some() && !stays.waits()
    });
    run_for(driver, Duration::from_millis(5));
    leaves
}

/// The one of [`subscribe_beside`] that stays.
fn beside(driver: &Scripted) -> &crate::net::NetSubscription {
    let mut subscriptions = driver.net.as_ref().unwrap().subscriptions.iter();
    subscriptions.find(|it| it.stream_id != STREAM).unwrap()
}

/// Whom the receiver sends the SOLICITs of `stream` from: each path and its control
/// endpoint.
pub(super) fn sends_from(driver: &Scripted, stream: i32) -> Vec<(EndpointId, EndpointId)> {
    driver.net.as_ref().unwrap().solicit_from(stream)
}

/// A removal gets its room in a small ring and ends while the control endpoint that
/// another subscription holds too is opened again: that of a caller who asks again,
/// and that of a client, which the driver asks again. Then one command tells the
/// receiver of the new endpoint for every path that stays.
#[test]
fn a_removal_ends_beside_a_control_endpoint_that_comes_back() {
    let table = [names(group(95, 4001), Some(2), group(96, 4003))];
    for by_client in [false, true] {
        let (mut driver, device) = driver_of(&table, 1);
        let leaves = subscribe_beside(&mut driver);
        let old = beside(&driver).sockets[0].endpoint;
        fail_for_good(&mut driver, &device, old.unwrap());
        device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
        if by_client {
            let net = driver.net.as_mut().unwrap();
            net.remove_subscription_later(leaves);
        } else {
            pump(&mut [&mut driver], |drivers| {
                drivers[0].remove_network_subscription(leaves) == Ok(true)
            });
        }
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.subscriptions.len() == 1 && net.pending_unsubscribes() == 0
        });
        assert_eq!(
            beside(&driver).sockets[0].endpoint,
            old,
            "it is still being opened"
        );

        device.lock().unwrap().busy = None;
        pump(&mut [&mut driver], |drivers| {
            beside(&*drivers[0]).sockets[0].endpoint != old
        });
        run_for(&mut driver, Duration::from_millis(5));
        let stays = beside(&driver);
        let new = stays.sockets[0].endpoint.unwrap();
        let second = stays.sockets[1].endpoint.unwrap();
        assert_ne!(new, second);
        assert_eq!(
            sends_from(&driver, STREAM + 1),
            [(stays.endpoint, new), (stays.later[0].unwrap(), second)]
        );
        assert_eq!(driver.network_control_recoveries().recovered, 1);
    }
}

/// The control endpoint that both subscriptions hold fails for good, whatever the ring
/// holds. Returns it.
fn solicit_fails(driver: &mut Scripted) -> EndpointId {
    let old = beside(driver).sockets[0].endpoint.unwrap();
    let net = driver.net.as_mut().unwrap();
    let (now, address) = (net.now(), net.endpoints.local_address(old).unwrap());
    let mut rows = net.send_endpoints.iter();
    let row = rows.find(|row| row.endpoint == old).unwrap();
    let key = Some((row.bind, row.purpose));
    assert!(net.control_recovery.endpoint_failed(old, address, key, now));
    let mut rows = net.send_endpoints.iter_mut();
    rows.find(|row| row.endpoint == old).unwrap().users = 0;
    old
}

/// Whether the receiver has not heard yet that a control endpoint failed.
fn has_news(driver: &Scripted) -> bool {
    driver.net.as_ref().unwrap().control_recovery.has_news()
}

/// A removal that has begun and the news of a control endpoint wait for the same slot,
/// the only one of the ring: the removal has it first, until it has ended.
#[test]
fn a_removal_that_has_begun_goes_before_the_news_of_a_control_endpoint() {
    let table = [names(group(95, 4001), Some(2), group(96, 4003))];
    let (mut driver, _device) = driver_of(&table, 1);
    let leaves = subscribe_beside(&mut driver);

    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    assert!(entry(&driver).removing);
    // It fails while the ring still has the first command of the removal.
    let old = solicit_fails(&mut driver);
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().subscriptions.len() == 1
    });
    assert!(has_news(&driver), "the news went before the removal");
    pump(&mut [&mut driver], |drivers| {
        !has_news(&*drivers[0]) && beside(&*drivers[0]).sockets[0].endpoint != Some(old)
    });
}

/// News of a control endpoint that finds no room waits without an allocation: that it
/// failed, and that another one is open. Then the receiver has it for every path.
#[test]
fn news_of_a_control_endpoint_waits_for_room_without_an_allocation() {
    let table = [names(group(95, 4001), Some(2), group(96, 4003))];
    let (mut driver, _device) = driver_of(&table, 1);
    let _ = subscribe_beside(&mut driver);
    let waits = |driver: &mut Scripted| {
        let net = driver.net.as_mut().unwrap();
        let _ = net.fill_receiver_ring();
        for _ in 0..2 {
            let now = net.now();
            let ((), allocations) = count_allocations(|| net.recover_controls(now));
            assert_eq!(allocations, 0);
        }
    };
    let held = beside(&driver).sockets[0].endpoint.unwrap();
    let net = driver.net.as_ref().unwrap();
    let mut rows = net.send_endpoints.iter();
    let row = *rows.find(|row| row.endpoint == held).unwrap();
    let old = solicit_fails(&mut driver);
    assert_eq!(old, held);
    waits(&mut driver);
    assert!(has_news(&driver));
    pump(&mut [&mut driver], |drivers| !has_news(&*drivers[0]));

    // The new one works while the ring is full: nobody holds it before the news.
    let new = |driver: &Scripted| {
        let net = driver.net.as_ref().unwrap();
        let mut rows = net.send_endpoints.iter();
        rows.find(|it| (it.bind, it.purpose) == (row.bind, row.purpose) && it.endpoint != old)
            .map(|row| row.endpoint)
    };
    pump(&mut [&mut driver], |drivers| new(&*drivers[0]).is_some());
    let opened = new(&driver).unwrap();
    let net = driver.net.as_mut().unwrap();
    for _ in 0..1000 {
        net.agents_cycle();
        let now = net.now();
        let (endpoints, links) = net.endpoints_mut();
        endpoints.poll(links, now, |_| {}, |_| {});
        if endpoints.is_active(opened) {
            break;
        }
    }
    assert!(net.endpoints.is_active(opened));
    waits(&mut driver);
    assert_eq!(
        beside(&driver).sockets[0].endpoint,
        Some(old),
        "the news waits"
    );
    pump(&mut [&mut driver], |drivers| {
        beside(&*drivers[0]).sockets[0].endpoint == Some(opened)
    });
    run_for(&mut driver, Duration::from_millis(5));
    let stays = beside(&driver);
    let second = stays.sockets[1].endpoint.unwrap();
    assert_eq!(
        sends_from(&driver, STREAM + 1),
        [(stays.endpoint, opened), (stays.later[0].unwrap(), second)]
    );
}

/// A path that joins while the control endpoint of its interface is opened again waits
/// with the others, and all of them go on from the new one (karyos#1787, ADR-0154). The
/// first path has none while none can be opened, and gets one later (ADR-0158).
#[test]
fn a_path_that_joins_amid_a_recovery_gets_the_new_control_endpoint() {
    let (mut driver, device) = driver_of(&[], AgentConfig::default().command_capacity);
    let _ = add(&mut driver, STREAM + 1, (path(3), &[path(2)]), false, 1).unwrap();
    let (bind, config) = path(1);
    let first = driver.net.as_mut().unwrap().hold_endpoint(bind, config);
    run_for(&mut driver, Duration::from_millis(5));
    let old = beside(&driver).sockets[0].endpoint.unwrap();
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    run_for(&mut driver, Duration::from_millis(5));

    let later = [path(2), path(3)];
    let _ = add(&mut driver, STREAM, (path(1), &later), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let joined = |driver: &Scripted| {
        let mut all = driver.net.as_ref().unwrap().subscriptions.iter();
        let it = all.find(|it| it.stream_id == STREAM).unwrap();
        let paths = [it.endpoint, it.later[0].unwrap(), it.later[1].unwrap()];
        (paths, it.sockets.map(|socket| socket.endpoint))
    };
    let (paths, [none, second, third, _]) = joined(&driver);
    let second = second.unwrap();
    assert_eq!(Ok(paths[0]), first);
    assert_eq!((none, third), (None, Some(old)));
    let from = [(paths[1], second), (paths[2], old)];
    assert_eq!(sends_from(&driver, STREAM), from);

    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        let (_, [first, _, third, _]) = joined(&*drivers[0]);
        first.is_some() && third != Some(old)
    });
    run_for(&mut driver, Duration::from_millis(5));
    let (_, sockets) = joined(&driver);
    let new = sockets[2].unwrap();
    let mut from = sends_from(&driver, STREAM);
    from.sort_unstable();
    let mut expected = [
        (paths[0], sockets[0].unwrap()),
        (paths[1], second),
        (paths[2], new),
    ];
    expected.sort_unstable();
    assert_eq!(from, expected);
    assert_eq!(beside(&driver).sockets[0].endpoint, Some(new));
    assert_eq!(driver.network_control_recoveries().recovered, 1);
}

/// A ring that takes nothing of a removal leaves the subscription as it was: its
/// caller asks again, and a client's removal is asked again by the driver.
#[test]
fn a_removal_that_a_full_ring_refuses_changes_nothing() {
    let (mut driver, _device) = driver();
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    let second = wait_later(&mut driver);
    let held = driver.network_held_endpoints();
    let net = driver.net.as_mut().unwrap();
    assert!(net.fill_receiver_ring() > 0);
    let refused = driver.remove_network_subscription(handle);
    assert_eq!(refused, Err(DriverError::NetworkBusy));
    assert!(!entry(&driver).removing);
    assert_eq!(later(&driver), Some(second));
    assert_eq!(driver.network_held_endpoints(), held);
    let net = driver.net.as_mut().unwrap();
    net.remove_subscription_later(handle);
    assert_eq!(net.pending_unsubscribes(), 1);
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.endpoints.is_empty() && net.pending_unsubscribes() == 0
    });
    assert_eq!(driver.network_held_endpoints(), 0);
}

/// A removal that got as far as one of the paths ends the tries of another one, and
/// what that one has open goes.
#[test]
fn a_removal_that_has_begun_ends_the_tries() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(3)]);
    let handle = subscribe(&mut driver, path(1), &[path(2), path(3)]);
    free(&mut driver, &device);
    // The path opens and the ring is full, then it has room for one command.
    leave_room(&driver, 1);
    retry(&mut driver);
    let net = driver.net.as_mut().unwrap();
    net.set_pending_next_try(0, u64::MAX);
    let waits = net.subscriptions[0].pending_later[1].unwrap();
    assert!(waits.opened.data.is_some());
    run_for(&mut driver, Duration::from_millis(1));
    let held = driver.network_held_endpoints();
    leave_room(&driver, 1);
    assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    assert!(!entry(&driver).waits());
    // The second path, its control group and socket, and the third path.
    assert_eq!(driver.network_held_endpoints(), held - 4);
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    assert_eq!(driver.network_held_endpoints(), 0);
}

/// The rest of a removal allocates nothing, with room in the ring or without.
#[test]
fn the_rest_of_a_removal_allocates_nothing() {
    let (mut driver, _device) = driver();
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    let _ = wait_later(&mut driver);
    let net = driver.net.as_mut().unwrap();
    assert!(net.fill_receiver_ring() > 0);
    net.remove_subscription(handle).unwrap_err();
    net.subscriptions[0].removing = true;
    let ((), allocations) = count_allocations(|| net.finish_removals());
    assert_eq!((allocations, net.subscriptions.len()), (0, 1));
    // The mark stands for a removal that has begun: what is left has room now.
    net.subscriptions[0].removing = false;
    run_for(&mut driver, Duration::from_millis(1));
    let net = driver.net.as_mut().unwrap();
    net.subscriptions[0].removing = true;
    let ((), allocations) = count_allocations(|| net.finish_removals());
    assert_eq!((allocations, net.subscriptions.len()), (0, 0));
}

/// A later path on an address that a subscription in removal still has, here its third
/// path, waits until that one has left, and then opens.
#[test]
fn a_later_path_waits_for_a_subscription_that_leaves() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(3)]);
    let leaves = subscribe(&mut driver, path(1), &[path(2), path(3)]);
    let first = path_to(group(97, 4005), 1);
    let stays = add(&mut driver, STREAM, (first, &[path(3)]), false, 1).unwrap();
    let net = driver.net.as_mut().unwrap();
    assert!(net.subscriptions[1].waits());
    net.set_pending_next_try(1, u64::MAX);
    free(&mut driver, &device);
    due(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let shared = entry(&driver).later[1].unwrap();
    run_for(&mut driver, Duration::from_millis(1));

    leave_room(&driver, 1);
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    assert_eq!(entry(&driver).later, [None, Some(shared), None]);
    let net = driver.net.as_mut().unwrap();
    net.set_pending_next_try(1, 0);
    net.retry_later_subscriptions(1);
    assert!(net.subscriptions[1].waits());
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.subscriptions.len() == 1 && !net.subscriptions[0].waits()
    });
    assert_eq!(entry(&driver).endpoint, stays.endpoint);
    assert_eq!(later(&driver), Some(shared));
    assert_eq!(driver.network_path_counters(), (0, 0));
}

/// A first path on an address that a subscription in removal still has is refused as
/// busy, which passes, and not as a channel that can never be added.
#[test]
fn a_first_path_on_an_address_that_is_being_left_is_busy() {
    let (mut driver, _device) = driver();
    let handle = add(
        &mut driver,
        STREAM,
        (path(1), &[path(2), path(3)]),
        false,
        1,
    )
    .unwrap();
    let _ = wait_later(&mut driver);
    let taken = add(&mut driver, STREAM, (path(3), &[]), false, 1);
    assert_eq!(taken.unwrap_err(), DriverError::UnsupportedChannel);

    leave_room(&driver, 1);
    assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    let held = driver.network_held_endpoints();
    let taken = add(&mut driver, STREAM, (path(3), &[]), false, 1);
    assert_eq!(taken.unwrap_err(), DriverError::NetworkBusy);
    assert_eq!(driver.network_held_endpoints(), held);
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.subscriptions.is_empty() && net.endpoints.is_empty()
    });
    let _ = add(&mut driver, STREAM, (path(3), &[]), false, 1).unwrap();
}

/// A subscription in removal has no paths to compare: two that are left on one
/// interface are neither counted nor reported.
#[test]
fn a_subscription_that_leaves_is_not_compared() {
    let (mut driver, device) = driver();
    let paths = [path(2), path(3)];
    let handle = add(&mut driver, STREAM, (path(1), &paths), false, 1).unwrap();
    let _ = wait_later(&mut driver);
    let third = entry(&driver).later[1].unwrap();
    pump(&mut [&mut driver], |drivers| {
        let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
        endpoints.is_active(third)
    });
    device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2), (on(3), 1)];
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, third).unwrap();
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().channels_not_apart() == 1
    });

    run_for(&mut driver, Duration::from_millis(5));
    leave_room(&driver, 1);
    assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    assert_eq!(entry(&driver).later, [None, Some(third), None]);
    assert!(!entry(&driver).watch.affected());
    let net = driver.net.as_mut().unwrap();
    net.refresh_paths();
    assert_eq!(net.channels_not_apart(), 0);
    net.take_path_reports(|report| panic!("{report:?}"));
}

/// The tries of a control group count on when its path is there: as many in all as
/// for a path, whenever that one joined.
#[test]
fn a_control_group_has_its_tries_once() {
    for joins_at in [3, LATER_RETRY_MAX_ATTEMPTS] {
        let (mut driver, device, _) = waiting();
        // An endpoint on the port of the control group is closing.
        let (port, config) = path_to(group(99, 4003), 2);
        let net = driver.net.as_mut().unwrap();
        let other = net.hold_endpoint(port, config).unwrap();
        pump(&mut [&mut driver], |drivers| {
            let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
            endpoints.is_active(other)
        });
        device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
        driver.net.as_mut().unwrap().release_send_endpoint(other);
        run_for(&mut driver, Duration::from_millis(1));

        leave_room(&driver, 1);
        for _ in 1..joins_at {
            retry(&mut driver);
        }
        assert_eq!(later(&driver), None);
        driver
            .net
            .as_mut()
            .unwrap()
            .set_pending_next_try(0, u64::MAX);
        run_for(&mut driver, Duration::from_millis(1));
        let mut tries = joins_at - 1;
        while entry(&driver).waits() {
            assert_eq!(driver.network_control_join_failures(), 0);
            assert!(tries < LATER_RETRY_MAX_ATTEMPTS, "it goes on");
            retry(&mut driver);
            tries += 1;
            assert!(later(&driver).is_some());
        }
        assert_eq!(tries, LATER_RETRY_MAX_ATTEMPTS);
        assert_eq!(control_of(&driver, STREAM, 1), None);
        assert_eq!(driver.network_control_join_failures(), 1);
        assert_eq!(driver.network_path_counters(), (0, 0));
        device.lock().unwrap().busy = None;
    }
}

/// Two paths that are held moved to one interface. That is reported for them, and
/// says nothing against a third one on an interface of its own.
#[test]
fn a_healthy_path_opens_beside_two_that_moved_together() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(3)]);
    let handle = subscribe(&mut driver, path(1), &[path(2), path(3)]);
    let second = wait_later(&mut driver);
    let table = vec![(on(1), 1), (on(2), 1), (on(3), 3)];
    device.lock().unwrap().interfaces = table;
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, second).unwrap();
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().channels_not_apart() == 1
    });

    free(&mut driver, &device);
    due(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let third = entry(&driver).later[1].expect("the healthy path is there");
    assert!(![handle.endpoint, second].contains(&third));
    assert_eq!(driver.network_path_counters(), (0, 0));
    let _ = driver.do_work().unwrap();
    assert_eq!(missing(&driver), 0);
    assert_eq!(driver.net.as_ref().unwrap().channels_not_apart(), 1);
}

/// The control group of a path is refused for good while the path itself still waits
/// for room in the ring: that counts once, however many tries follow, and stands
/// when its cause is gone.
#[test]
fn a_control_group_refused_for_good_is_not_tried_again_with_its_path() {
    let (mut driver, device, _) = waiting();
    // The port of the control group belongs to an endpoint that sends to groups.
    let port = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4003);
    let sends = Groups::Sends(GroupTx::new());
    let net = driver.net.as_mut().unwrap();
    let sender = net
        .hold_for(port, sends, EndpointPurpose::Data, true)
        .unwrap();
    pump(&mut [&mut driver], |drivers| {
        let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
        endpoints.is_active(sender)
    });
    device.lock().unwrap().opens.clear();
    leave_room(&driver, 1);
    for _ in 0..3 {
        retry(&mut driver);
        assert_eq!(later(&driver), None);
        assert_eq!(driver.network_control_join_failures(), 1);
    }
    let net = driver.net.as_mut().unwrap();
    net.set_pending_next_try(0, u64::MAX);
    net.release_send_endpoint(sender);
    free(&mut driver, &device);

    due(&mut driver);
    let _ = wait_later(&mut driver);
    run_for(&mut driver, Duration::from_millis(50));
    assert!(!entry(&driver).waits());
    assert_eq!(control_of(&driver, STREAM, 1), None);
    assert_eq!(opens(&device), [1, 0]);
    assert_eq!(driver.network_control_join_failures(), 1);
    assert_eq!(driver.network_path_counters(), (0, 0));
}

/// A receiver that is gone takes no command later either: the path and the control
/// group are given up at the post, each counted once, and what they held is free.
#[test]
fn a_receiver_that_is_gone_ends_the_tries() {
    let (mut driver, device) = driver();
    let before = [path(2), path_to(group(97, 4005), 1)];
    leave_closing(&mut driver, &device, &before);
    let _ = subscribe(&mut driver, path(1), &[path(2)]);
    free(&mut driver, &device);
    let held = driver.network_held_endpoints();
    // The path opens with its control group, and the ring is full.
    leave_room(&driver, 2);
    retry(&mut driver);
    let net = driver.net.as_mut().unwrap();
    net.set_pending_next_try(0, u64::MAX);
    run_for(&mut driver, Duration::from_millis(1));
    // So does the control group of the first path.
    leave_room(&driver, 1);
    let waits = &mut driver.net.as_mut().unwrap().subscriptions[0];
    waits.pending_controls[0].as_mut().unwrap().next_try_ns = 0;
    driver.net.as_mut().unwrap().retry_later_subscriptions(1);
    let waits = entry(&driver);
    assert!(waits.pending_later[0].unwrap().opened.data.is_some());
    assert!(waits.pending_controls[0].unwrap().opened.is_some());
    assert_eq!(driver.network_held_endpoints(), held + 3);

    let (agents, gone) = network_agents(AgentConfig::default()).unwrap();
    drop(agents);
    driver.net.as_mut().unwrap().links.receiver = gone.receiver;
    retry(&mut driver);
    assert!(!entry(&driver).waits());
    assert_eq!(driver.network_held_endpoints(), held);
    assert_eq!(later(&driver), None);
    assert_eq!(control_of(&driver, STREAM, 0), None);
    assert_eq!(driver.network_path_counters(), (0, 1));
    assert_eq!(driver.network_control_join_failures(), 1);
}

/// What a waiting path has open goes when the subscription is closed, and when the
/// tries are used up.
#[test]
fn what_a_waiting_path_has_open_is_released() {
    for closes in [true, false] {
        let (mut driver, _device, handle) = waiting();
        let held = driver.network_held_endpoints();
        leave_room(&driver, 2);
        retry(&mut driver);
        assert_eq!(driver.network_held_endpoints(), held + 2);
        if closes {
            let net = driver.net.as_mut().unwrap();
            net.set_pending_next_try(0, u64::MAX);
            run_for(&mut driver, Duration::from_millis(1));
            assert!(entry(&driver).waits());
            assert!(driver.remove_network_subscription(handle).unwrap());
            assert_eq!(driver.network_held_endpoints(), 0);
        } else {
            for _ in 1..LATER_RETRY_MAX_ATTEMPTS {
                retry(&mut driver);
            }
            assert!(!entry(&driver).waits());
            assert_eq!(driver.network_held_endpoints(), held);
            assert_eq!(driver.network_path_counters(), (0, 1));
        }
    }
}

/// An endpoint that a waiting path has open fails for good: the next try opens
/// another one.
#[test]
fn a_waiting_path_replaces_an_endpoint_that_failed() {
    let (mut driver, device, _) = waiting();
    leave_room(&driver, 2);
    retry(&mut driver);
    let net = driver.net.as_mut().unwrap();
    net.set_pending_next_try(0, u64::MAX);
    let old = net.subscriptions[0].pending_later[0].unwrap().opened.data;
    let old = old.unwrap();
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_active(old)
    });
    fail_for_good(&mut driver, &device, old);
    let opened = entry(&driver).pending_later[0].unwrap().opened;
    assert_eq!(opened.data, None);
    assert!(matches!(opened.control, PathControl::Joined(_)));
    due(&mut driver);
    assert_ne!(wait_later(&mut driver), old);
    assert_eq!(opens(&device), [2, 1]);
    assert_eq!(driver.network_path_counters(), (0, 0));
}

/// A try that finds the address still in use allocates nothing, nor does the
/// comparison of the paths: both run in the duty cycle.
#[test]
fn a_try_that_waits_on_allocates_nothing() {
    let (mut driver, device) = driver();
    let before = [path(2), path_to(group(97, 4005), 1)];
    leave_closing(&mut driver, &device, &before);
    let _ = subscribe(&mut driver, path(1), &[path(2)]);
    due(&mut driver);
    let net = driver.net.as_mut().unwrap();
    let ((), allocations) = count_allocations(|| net.retry_later_subscriptions(1));
    assert_eq!(allocations, 0);
    let entry_now = &net.subscriptions[0];
    assert_eq!(entry_now.pending_later[0].unwrap().attempts, 1);
    assert_eq!(entry_now.pending_controls[0].unwrap().attempts, 1);

    device.lock().unwrap().busy = None;
    let second = wait_later(&mut driver);
    let net = driver.net.as_ref().unwrap();
    let first = [(net.subscriptions[0].endpoint, true)];
    let (apart, allocations) =
        count_allocations(|| net.endpoints.path_apart((second, true), first));
    assert!(apart);
    assert_eq!(allocations, 0);
}

/// What waits will join with the TTL of the first handle, so a second handle with
/// another one is refused: while a control group waits, and while the path of one
/// does. A path without a control group has no such TTL.
#[test]
fn a_second_handle_needs_the_ttl_of_a_group_that_waits() {
    let (one, plain) = (group(97, 4005), group(98, 4007));
    let bare = names(group(95, 4001), Some(2), group(96, 4003));
    for (table, before, first, later, expected) in [
        (
            vec![
                names(one, Some(1), group(96, 4002)),
                names(group(95, 4001), Some(1), group(96, 4002)),
            ],
            one,
            path(1),
            vec![],
            Some(DriverError::MulticastTtlMismatch),
        ),
        (
            vec![bare],
            group(95, 4001),
            path(1),
            vec![path(2)],
            Some(DriverError::MulticastTtlMismatch),
        ),
        (
            vec![bare],
            plain,
            path_to(plain, 1),
            vec![path_to(plain, 2)],
            None,
        ),
    ] {
        let (mut driver, device) = driver_with(&table);
        let last = if later.is_empty() { 1 } else { 2 };
        leave_closing(&mut driver, &device, &[path_to(before, last)]);
        let _ = subscribe(&mut driver, first, &later);
        let second = add(&mut driver, STREAM, (first, &later), false, 5);
        assert_eq!(second.err(), expected, "{before}");
        let _ = add(&mut driver, STREAM, (first, &later), false, 1).unwrap();
        device.lock().unwrap().busy = None;
    }
}

/// The control group of a path is the one that the table named at the add. While the
/// path waits, or only its control group does, the subscription keeps the entry of
/// the table, and another entry that is there by the time of the try changes nothing.
#[test]
fn a_waiting_path_keeps_its_control_group() {
    let data = group(95, 4001);
    for control_only in [false, true] {
        let other = names(group(97, 4005), Some(2), group(96, 4002));
        let (mut driver, device) = driver_with(&[other]);
        let before = if control_only {
            path_to(group(97, 4005), 2)
        } else {
            path(2)
        };
        leave_closing(&mut driver, &device, &[before]);
        let map = |driver: &mut Scripted, entry: ControlGroup| {
            let net = driver.net.as_mut().unwrap();
            let (table, uses) = (&mut net.control_groups, &mut net.control_group_uses);
            control_group::merge(table, uses, [entry]).unwrap()
        };
        let named = map(&mut driver, names(data, None, group(96, 4002)));
        let handle = subscribe(&mut driver, path(1), &[path(2)]);
        assert_eq!(later(&driver).is_some(), control_only);
        // The one that brought the entry goes, and another one comes.
        let net = driver.net.as_mut().unwrap();
        net.release_control_groups(&named);
        assert_eq!(driver.network_control_groups_in_use(), 2);
        let newer = map(&mut driver, names(data, Some(2), group(96, 4009)));

        // A second handle that asks for the newer one does not get it.
        let second = add(&mut driver, STREAM, (path(1), &[path(2)]), true, 1);
        let refused = if control_only {
            DriverError::NetworkBusy
        } else {
            DriverError::ControlGroupConflict { data_group: data }
        };
        assert_eq!(second.err(), Some(refused));

        device.lock().unwrap().busy = None;
        due(&mut driver);
        pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
        let control = control_of(&driver, STREAM, 1);
        assert_eq!(port_of(&driver, control), Some(4002), "{control_only}");
        let net = driver.net.as_mut().unwrap();
        net.release_control_groups(&newer);
        assert_eq!(driver.network_control_groups_in_use(), 2);
        assert!(driver.remove_network_subscription(handle).unwrap());
        assert_eq!(driver.network_control_groups_in_use(), 1);
    }
}

/// The same for an entry that only the waiting path has: it stays when the one that
/// brought it goes, and leaves with the subscription.
#[test]
fn a_waiting_path_holds_the_entry_of_its_control_group() {
    let (mut driver, device) = driver_with(&[]);
    leave_closing(&mut driver, &device, &[path(2)]);
    let net = driver.net.as_mut().unwrap();
    let entry_of_two = names(group(95, 4001), Some(2), group(96, 4003));
    let (table, uses) = (&mut net.control_groups, &mut net.control_group_uses);
    let named = control_group::merge(table, uses, [entry_of_two]).unwrap();
    let handle = subscribe(&mut driver, path(1), &[path(2)]);
    let net = driver.net.as_mut().unwrap();
    net.release_control_groups(&named);
    assert_eq!(driver.network_control_groups_in_use(), 1);

    device.lock().unwrap().busy = None;
    due(&mut driver);
    pump(&mut [&mut driver], |drivers| !entry(&*drivers[0]).waits());
    let control = control_of(&driver, STREAM, 1);
    assert_eq!(port_of(&driver, control), Some(4003));
    assert!(driver.remove_network_subscription(handle).unwrap());
    assert_eq!(driver.network_control_groups_in_use(), 0);
}

/// A subscription that closes while its path is still to open leaves nothing, and
/// nothing is opened for it any more.
#[test]
fn closing_the_subscription_ends_the_tries_of_its_path() {
    let (mut driver, device) = driver();
    leave_closing(&mut driver, &device, &[path(2)]);
    let handle = subscribe(&mut driver, path(1), &[path(2)]);
    due(&mut driver);
    assert!(driver.remove_network_subscription(handle).unwrap());
    device.lock().unwrap().busy = None;
    run_for(&mut driver, Duration::from_millis(100));
    let net = driver.net.as_ref().unwrap();
    assert!(net.endpoints.is_empty() && net.subscriptions.is_empty());
    assert_eq!(driver.network_held_endpoints(), 0);
    assert_eq!(missing(&driver), 0);
}

/// Over the sockets of the system: the path that opened later carries the stream
/// alone once the first one is gone.
#[cfg(target_os = "linux")]
#[test]
fn a_path_that_opened_later_carries_the_stream() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let Some(lan) = lan_here() else {
        crate::test_ports::skipped("host", "no second interface");
        return;
    };
    let lan = Interface::Address(IpAddr::V4(lan));
    let loopback = Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let two = UdpConfig {
        destination: Destination::Multicast {
            group: group(98, free_port()),
            ttl: None,
        },
        paths: vec![lan, loopback.clone()],
        ..channel(ANY_PORT, true)
    };
    let one = UdpConfig {
        interface: Some(loopback),
        paths: Vec::new(),
        ..two.clone()
    };
    let isolating = || {
        let mut backend = OsLocal::os();
        backend.isolates = true;
        backend
    };
    let mut a = over(isolating(), config(ThreadingMode::Shared)).unwrap();
    let backend = isolating();
    let device = Arc::clone(&backend.device);
    let mut b = over(backend, config(ThreadingMode::Shared)).unwrap();

    let before = b.add_network_subscription(BEFORE, &one).unwrap();
    close_slowly(&mut b, &device, &[before]);
    let handle = b.add_network_subscription(STREAM, &two).unwrap();
    assert!(b.net.as_ref().unwrap().subscriptions[0].waits());
    device.lock().unwrap().busy = None;
    let _ = wait_later(&mut b);

    let publication = a
        .add_network_publication(aggregate(STREAM, 3, 1), &two)
        .unwrap();
    let mut image = None;
    pump(&mut [&mut a, &mut b], |drivers| {
        image = drivers[1].network_image(STREAM, 3);
        let counters = drivers[1].net.as_ref().unwrap().receiver_counters();
        image.is_some() && counters.unwrap().paths_bound >= 1
    });
    let mut reader = b
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..64);
    super::control_reopen::fail_for_good(&mut b, &device, handle.endpoint);
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 64..128);
}
