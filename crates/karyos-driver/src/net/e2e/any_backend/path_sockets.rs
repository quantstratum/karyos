// SPDX-License-Identifier: Apache-2.0

//! The control socket of each declared path (ADR-0158, karyos#1790): where it is bound,
//! who shares it, what the driver does without one, and what a path does whose receive
//! endpoint moves to another interface.

use karyos_io::backend::CapabilityState;
use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};

use super::control_reopen::{FAULT, Knobs, Scripted, fail_for_good, run_for, scripted_on};
use super::refused_paths::{add, driver_of, group, on, path, path_to, sends_from};
use super::*;
use crate::agents::AgentConfig;
use crate::net::{
    EndpointPurpose, LaterRoute, MissingPath, NetSubscription, NoPathSocket, PathAway, PathControls,
};

const STREAM: i32 = 10;
/// No interface has the address any more (`ENODEV`).
const GONE: OpenError = OpenError::Os {
    operation: "setsockopt IP_ADD_MEMBERSHIP",
    errno: 19,
};

fn driver() -> (Scripted, Knobs) {
    driver_of(&[], AgentConfig::default().command_capacity)
}

/// A driver with three interfaces and with room for `max_endpoints` endpoints.
pub(super) fn driver_with_room(max_endpoints: usize) -> (Scripted, Knobs) {
    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2), (on(3), 3)];
    let mut config = config(ThreadingMode::Shared);
    let network = config.network.as_mut().unwrap();
    network.agents.max_endpoints = max_endpoints;
    scripted_on(backend, config)
}

fn subscription(driver: &Scripted, stream: i32) -> &NetSubscription {
    let mut all = driver.net.as_ref().unwrap().subscriptions.iter();
    all.find(|entry| entry.stream_id == stream).unwrap()
}

fn sockets(driver: &Scripted, stream: i32) -> Vec<Option<EndpointId>> {
    let sockets = subscription(driver, stream).sockets.iter();
    sockets.map(|socket| socket.endpoint).collect()
}

/// The address asked for and the interface of the control sockets that are open.
fn open(driver: &Scripted) -> Vec<(IpAddr, u32, usize)> {
    let net = driver.net.as_ref().unwrap();
    let mut open: Vec<_> = net
        .send_endpoints
        .iter()
        // One without a user closes in the next cycle.
        .filter(|row| row.users > 0)
        .filter_map(|row| match row.purpose {
            EndpointPurpose::PathSocket { device } => Some((
                row.bind.ip(),
                device.map_or(0, |device| device.get()),
                row.users,
            )),
            _ => None,
        })
        .collect();
    open.sort_unstable();
    open
}

/// A driver with `room` places in its endpoint table and a NAK control group for the group
/// of the tests on each of the first two interfaces.
fn driver_with_groups(room: usize) -> (Scripted, Knobs) {
    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2)];
    let mut config = config(ThreadingMode::Shared);
    let network = config.network.as_mut().unwrap();
    network.agents.max_endpoints = room;
    for (slot, last) in network.nak_control_groups.iter_mut().zip([1, 2]) {
        *slot = Some(crate::net::ControlGroup {
            data_group: group(95, 4001),
            interface: Some(on(last)),
            control_group: group(96, 4001 + u16::from(last)),
        });
    }
    scripted_on(backend, config)
}

/// A path that its channel gives no address.
pub(super) fn unnamed() -> LaterRoute {
    let group = group(95, 4001);
    let any = InterfaceSel::Address(Ipv4Addr::UNSPECIFIED);
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), group.port());
    (bind, Some(MulticastConfig::new(group.ip(), any)))
}

/// Each path has a socket on its own address and interface, and the subscriptions with
/// a path there share it. It closes with the last of them. A channel that declares no
/// paths keeps the control endpoint of its family.
#[test]
fn each_declared_path_has_a_socket_on_its_interface() {
    let (mut driver, _device) = driver();
    let first = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(on(1), 1, 1), (on(2), 2, 1)]);
    let held = sockets(&driver, STREAM);
    let entry = subscription(&driver, STREAM);
    assert_eq!(entry.solicit, None);
    let expected = [
        (entry.endpoint, held[0].unwrap()),
        (entry.later[0].unwrap(), held[1].unwrap()),
    ];
    assert_eq!(sends_from(&driver, STREAM), expected);
    let net = driver.net.as_ref().unwrap();
    for (endpoint, capabilities) in net.endpoints.capabilities() {
        let bound = capabilities.state(karyos_io::backend::Capability::DeviceBinding);
        let wanted = if held.contains(&Some(endpoint)) {
            CapabilityState::Active
        } else {
            CapabilityState::NotRequested
        };
        assert_eq!(bound, wanted, "{endpoint:?}");
    }

    let other = path_to(group(97, 4005), 2);
    let second = (other, [path_to(group(97, 4005), 3)]);
    let second = add(&mut driver, STREAM + 1, (second.0, &second.1), false, 1).unwrap();
    let plain = add(&mut driver, STREAM + 2, (path(1), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let shared = [(on(1), 1, 1), (on(2), 2, 2), (on(3), 3, 1)];
    assert_eq!(open(&driver), shared);
    assert_eq!(sockets(&driver, STREAM + 1)[0], held[1]);
    assert!(subscription(&driver, STREAM + 2).solicit.is_some());
    assert_eq!(sockets(&driver, STREAM + 2), [None; 4]);

    for (handle, left) in [
        (first, vec![(on(2), 2, 1), (on(3), 3, 1)]),
        (plain, vec![(on(2), 2, 1), (on(3), 3, 1)]),
        (second, vec![]),
    ] {
        assert_eq!(driver.remove_network_subscription(handle), Ok(true));
        run_for(&mut driver, Duration::from_millis(5));
        assert_eq!(open(&driver), left);
    }
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
}

/// With `control_endpoint` off a declared path has no socket of its own either.
#[test]
fn without_a_control_endpoint_no_path_has_a_socket() {
    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2)];
    let mut config = config(ThreadingMode::Shared);
    config.network.as_mut().unwrap().control_endpoint = false;
    let (mut driver, _device) = scripted_on(backend, config);
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(30));
    assert_eq!(open(&driver), []);
    assert_eq!(sends_from(&driver, STREAM), []);
    assert_eq!(driver.network_solicit_endpoint_failures(), 0);
}

/// A path whose socket cannot be opened sends from its receive endpoint. The driver
/// tries again with a pause that doubles, and tells the receiver of the socket.
#[test]
fn a_path_without_a_socket_gets_one_later() {
    let (mut driver, device) = driver();
    let net = driver.net.as_mut().unwrap();
    for last in [1, 2] {
        let (bind, config) = path(last);
        let _ = net.hold_endpoint(bind, config).unwrap();
    }
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(100));
    assert_eq!(sockets(&driver, STREAM), [None; 4]);
    assert_eq!(sends_from(&driver, STREAM), []);
    // Each at the add, and after 10, 30 and 70 ms.
    let failed = driver.network_solicit_endpoint_failures();
    assert!((4..=8).contains(&failed), "{failed}");

    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        let sockets = sockets(&*drivers[0], STREAM);
        sockets[0].is_some() && sockets[1].is_some()
    });
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(on(1), 1, 1), (on(2), 2, 1)]);
    assert_eq!(sends_from(&driver, STREAM).len(), 2);
    // A path that is bound goes on as it is.
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert_eq!(role.paths_moved, 0);
}

/// A socket that reports another interface than the receive endpoint is not used.
#[test]
fn a_socket_on_another_interface_is_not_used() {
    let (mut driver, device) = driver();
    let net = driver.net.as_mut().unwrap();
    let (bind, config) = path(1);
    let _ = net.hold_endpoint(bind, config).unwrap();
    device.lock().unwrap().interfaces = vec![(on(1), 7), (on(2), 2), (on(3), 3)];
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(sockets(&driver, STREAM)[0], None);
    assert_eq!(open(&driver), [(on(2), 2, 1)]);
    assert!(driver.network_solicit_endpoint_failures() > 0);
}

/// A receive endpoint that a reset leaves on another interface takes its path to a
/// socket there. The other paths, and another subscription on the old interface, stay.
#[test]
fn a_path_follows_its_receive_endpoint_to_another_interface() {
    let (mut driver, device) = driver();
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let before = sockets(&driver, STREAM);
    let moved = subscription(&driver, STREAM).endpoint;
    device.lock().unwrap().interfaces = vec![(on(1), 7), (on(2), 2), (on(3), 3)];
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, moved).unwrap();
    pump(&mut [&mut driver], |drivers| {
        sockets(&*drivers[0], STREAM)[0] != before[0]
    });
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(on(1), 7, 1), (on(2), 2, 1)]);
    let after = sockets(&driver, STREAM);
    assert_eq!(after[1], before[1]);
    let from = sends_from(&driver, STREAM);
    assert!(from.contains(&(moved, after[0].unwrap())), "{from:?}");
    assert_eq!(from.len(), 2);
    // The path is lost as it was: what it sent from the old interface is over.
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert_eq!(role.paths_moved, 1);

    // A reset that changes nothing leaves the sockets.
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, moved).unwrap();
    run_for(&mut driver, Duration::from_millis(20));
    assert_eq!(sockets(&driver, STREAM), after);
}

/// The ring has no room for the news: the path keeps its old socket until it has.
#[test]
fn a_full_ring_delays_the_new_interface() {
    let (mut driver, device) = driver();
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let before = sockets(&driver, STREAM);
    let moved = subscription(&driver, STREAM).endpoint;
    device.lock().unwrap().interfaces = vec![(on(1), 7), (on(2), 2), (on(3), 3)];
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, moved).unwrap();
    while {
        let net = driver.net.as_ref().unwrap();
        net.endpoints.interface(moved) != Some(7) || !net.endpoints.is_active(moved)
    } {
        let net = driver.net.as_mut().unwrap();
        net.agents_cycle();
        let now = net.now();
        let (endpoints, links) = net.endpoints_mut();
        endpoints.poll(links, now, |_| {}, |_| {});
    }
    let net = driver.net.as_mut().unwrap();
    let _ = net.fill_receiver_ring();
    assert!(net.follow_devices(), "nothing is left to do");
    assert_eq!(sockets(&driver, STREAM), before);
    driver.net.as_mut().unwrap().follow_devices = true;
    pump(&mut [&mut driver], |drivers| {
        let after = sockets(&*drivers[0], STREAM)[0];
        after.is_some() && after != before[0]
    });
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(on(1), 7, 1), (on(2), 2, 1)]);
}

/// A path without an address needs the interface that its receive endpoint reports.
/// Without one a first path is refused by name, and a later one is counted.
#[test]
fn a_path_of_no_address_needs_its_interface() {
    let (mut driver, _device) = driver();
    let refused = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1);
    let interface = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert_eq!(refused, Err(DriverError::UnknownInterface { interface }));
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    // A channel with this path alone does not declare it.
    let alone = add(&mut driver, STREAM, (unnamed(), &[]), false, 1);
    assert!(alone.is_ok());

    let _ = add(&mut driver, STREAM + 1, (path(1), &[unnamed()]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(subscription(&driver, STREAM + 1).later, [None; 3]);
    assert_eq!(driver.network_path_counters().1, 1);
}

/// In a small table the receive endpoints go first: with three places for two paths one
/// path has a socket and the other sends from its receive endpoint, until there is room.
#[test]
fn the_receive_endpoints_go_before_the_sockets() {
    for (room, with_socket) in [(2, 0), (3, 1), (4, 2)] {
        let (mut driver, _device) = driver_with_room(room);
        let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
        run_for(&mut driver, Duration::from_millis(5));
        let entry = subscription(&driver, STREAM);
        assert!(entry.later[0].is_some(), "{room} places");
        assert_eq!(driver.network_path_counters(), (0, 0));
        assert_eq!(open(&driver).len(), with_socket, "{room} places");
        assert_eq!(sends_from(&driver, STREAM).len(), with_socket);
    }

    let (mut driver, _device) = driver_with_room(4);
    let other = path_to(group(97, 4005), 3);
    let leaves = add(&mut driver, STREAM + 1, (other, &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    assert!(
        open(&driver).is_empty(),
        "two endpoints and two of the other"
    );
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    pump(&mut [&mut driver], |drivers| open(&*drivers[0]).len() == 2);
}

/// A later path that waits for its address keeps its place in the table, whichever
/// subscription a socket is for.
#[test]
fn a_path_that_waits_keeps_its_place() {
    let (mut driver, device) = driver_with_room(4);
    let leaves = add(&mut driver, STREAM + 1, (path(2), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    run_for(&mut driver, Duration::from_millis(5));
    // The table still has the two endpoints of the other one, which are closing.
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    assert!(subscription(&driver, STREAM).waits());
    run_for(&mut driver, Duration::from_millis(30));
    assert!(open(&driver).is_empty(), "it took the place of the path");
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        subscription(&*drivers[0], STREAM).later[0].is_some() && open(&*drivers[0]).len() == 2
    });
    assert_eq!(driver.network_path_counters(), (0, 0));
}

/// The sockets of two paths fail for good together. Each is opened again for itself, in
/// its own time, and each path goes on from its own.
#[test]
fn each_socket_that_fails_is_opened_again() {
    let (mut driver, device) = driver();
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let old = sockets(&driver, STREAM);
    for socket in &old[..2] {
        fail_for_good(&mut driver, &device, socket.unwrap());
    }
    pump(&mut [&mut driver], |drivers| {
        let now = sockets(&*drivers[0], STREAM);
        now[0] != old[0] && now[1] != old[1]
    });
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(on(1), 1, 1), (on(2), 2, 1)]);
    let mut from = sends_from(&driver, STREAM);
    from.sort_unstable();
    let entry = subscription(&driver, STREAM);
    let now = sockets(&driver, STREAM);
    let mut expected = [
        (entry.endpoint, now[0].unwrap()),
        (entry.later[0].unwrap(), now[1].unwrap()),
    ];
    expected.sort_unstable();
    assert_eq!(from, expected);
    assert_eq!(driver.network_control_recoveries().recovered, 2);
}

/// The NAK control groups go between the two: a socket is opened only if the groups of
/// all paths have their places, and a group only if all receive endpoints have theirs.
#[test]
fn the_nak_groups_go_before_the_sockets() {
    for (room, groups, with_socket) in [(2, 0, 0), (3, 1, 0), (4, 2, 0), (5, 2, 1), (6, 2, 2)] {
        let (mut driver, _device) = driver_with_groups(room);
        let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), true, 1).unwrap();
        run_for(&mut driver, Duration::from_millis(30));
        let entry = subscription(&driver, STREAM);
        assert!(entry.later[0].is_some(), "{room} places");
        let rows = driver.net.as_ref().unwrap().send_endpoints.iter();
        let joined = rows.filter(|row| row.purpose == EndpointPurpose::ControlGroup);
        assert_eq!(joined.count(), groups, "{room} places");
        assert_eq!(open(&driver).len(), with_socket, "{room} places");
        assert_eq!(driver.network_path_counters(), (0, 0));
        assert_eq!(driver.network_control_join_failures(), 0);
    }
}

/// A path without an address asks for the same address as the control endpoint of the
/// family, and still has a socket of its own, also while that endpoint is opened again.
#[test]
fn a_path_of_no_address_does_not_take_the_control_endpoint() {
    let (mut driver, device) = driver();
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    device.lock().unwrap().interfaces.push((any, 9));
    let _ = add(&mut driver, STREAM + 1, (path(3), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let old = subscription(&driver, STREAM + 1).solicit.unwrap();
    fail_for_good(&mut driver, &device, old);
    let _ = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(any, 9, 1), (on(2), 2, 1)]);
    assert_ne!(sockets(&driver, STREAM)[0], Some(old));
}

/// The receive endpoint of a path is reset while its interface is gone. The path alone
/// is away, and comes back when there is an interface again, on its new index.
#[test]
fn a_path_comes_back_with_its_interface() {
    for place in [0, 1] {
        let (mut driver, device) = driver();
        let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
        run_for(&mut driver, Duration::from_millis(5));
        let entry = subscription(&driver, STREAM);
        let receive = [Some(entry.endpoint), entry.later[0]][place].unwrap();
        let before = sockets(&driver, STREAM);
        device.lock().unwrap().busy = Some((Call::Reopen, Err(GONE)));
        let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
        endpoints.reset(links, receive).unwrap();
        // Longer than an address in use is waited for.
        run_for(&mut driver, Duration::from_millis(1_300));
        let net = driver.net.as_ref().unwrap();
        assert!(!net.endpoints.is_active(receive));
        assert_eq!(net.endpoints_failed(), 0);
        assert_eq!(sockets(&driver, STREAM)[1 - place], before[1 - place]);

        let mut now = vec![(on(1), 1), (on(2), 2)];
        now[place].1 = 7;
        let mut held = device.lock().unwrap();
        (held.busy, held.interfaces) = (None, now.clone());
        drop(held);
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.endpoints.is_active(receive) && open(&*drivers[0]).iter().any(|it| it.1 == 7)
        });
        run_for(&mut driver, Duration::from_millis(5));
        let mut expected: Vec<_> = now.iter().map(|(at, index)| (*at, *index, 1)).collect();
        expected.sort_unstable();
        assert_eq!(open(&driver), expected);
        assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    }
}

/// The sockets of the subscription, and whether its receive endpoints and NAK control
/// groups are active, with the interface that each reports.
type Places = (
    Vec<Option<EndpointId>>,
    Vec<(EndpointId, bool, Option<u32>)>,
);

fn places(driver: &Scripted) -> Places {
    let endpoints = &driver.net.as_ref().unwrap().endpoints;
    let entry = subscription(driver, STREAM);
    let receive = [Some(entry.endpoint), entry.later[0]];
    let groups = [entry.control, entry.later_controls[0]];
    let of = |id| (id, endpoints.is_active(id), endpoints.interface(id));
    let all = receive.into_iter().chain(groups).flatten().map(of);
    (sockets(driver, STREAM), all.collect())
}

/// An interface is made again with another number, and nothing resets an endpoint. The
/// driver sees it: the receive endpoint of the path and its NAK control group go to the
/// new interface, and so does its socket. The other path keeps all it has. An address
/// that no interface has for a moment costs nothing.
#[test]
fn a_path_finds_its_interface_that_was_made_again() {
    for place in [0, 1] {
        let (mut driver, device) = driver_with_groups(16);
        device.lock().unwrap().tells = true;
        let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), true, 1).unwrap();
        run_for(&mut driver, Duration::from_millis(5));
        let (sockets, before) = places(&driver);
        assert_eq!(before.len(), 4);
        // Another address keeps the interfaces there.
        device.lock().unwrap().interfaces = vec![(on(8), 1), (on(9), 2)];
        run_for(&mut driver, Duration::from_millis(1_200));
        assert_eq!(places(&driver), (sockets.clone(), before.clone()));

        let mut now = vec![(on(1), 1), (on(2), 2)];
        now[place].1 = 7;
        device.lock().unwrap().interfaces = now;
        let expected: Vec<_> = (0..4)
            .map(|at| {
                let (id, active, interface) = before[at];
                let moved = at % 2 == place;
                (id, active, if moved { Some(7) } else { interface })
            })
            .collect();
        pump(&mut [&mut driver], |drivers| {
            let (now, held) = places(&*drivers[0]);
            assert_eq!(now[1 - place], sockets[1 - place]);
            assert!(held[1 - place].1, "the other path stopped");
            held == expected && now[place] != sockets[place]
        });
        assert_eq!(driver.net.as_ref().unwrap().endpoints_failed(), 0);
    }
}

/// A path that names no address asks only whether its interface exists.
#[test]
fn a_path_of_no_address_finds_a_new_interface() {
    let (mut driver, device) = driver();
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut held = device.lock().unwrap();
    held.interfaces.push((any, 9));
    held.tells = true;
    drop(held);
    let _ = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(open(&driver), [(any, 9, 1), (on(2), 2, 1)]);
    device.lock().unwrap().interfaces = vec![(on(2), 2), (any, 8)];
    pump(&mut [&mut driver], |drivers| {
        open(&*drivers[0]) == [(any, 8, 1), (on(2), 2, 1)]
    });
}

/// The backend is asked about each endpoint once a second, one in a duty cycle. If it
/// does not know, nothing is reset. A channel that declares no paths is no question.
#[test]
fn a_look_at_the_interfaces_is_rare_and_unknown_changes_nothing() {
    let (mut driver, device) = driver_with_groups(16);
    let alone = add(&mut driver, STREAM + 1, (path(1), &[]), true, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(1_200));
    let looks = device.lock().unwrap().looks.clone();
    assert_eq!(looks, []);
    assert_eq!(driver.remove_network_subscription(alone), Ok(true));
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), true, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let before = places(&driver);
    device.lock().unwrap().interfaces = vec![(on(1), 6), (on(2), 7)];
    device.lock().unwrap().looks.clear();
    let begin = std::time::Instant::now();
    let mut seen = 0;
    while seen < 10 {
        let _ = driver.do_work().unwrap();
        let looks = device.lock().unwrap().looks.len();
        assert!(looks - seen <= 1, "two in one cycle");
        seen = looks;
        assert!(begin.elapsed() < Duration::from_secs(60), "{seen} looks");
        std::thread::sleep(Duration::from_micros(100));
    }
    // Four endpoints: after the first look, one each 250 ms.
    assert!(begin.elapsed() >= Duration::from_millis(2_200));
    let first: Vec<_> = device.lock().unwrap().looks[..4].to_vec();
    for interface in [(1, on(1)), (2, on(2))] {
        let of_it = first.iter().filter(|look| **look == interface).count();
        assert_eq!(of_it, 2, "{first:?}");
    }
    assert_eq!(places(&driver), before);

    let net = driver.net.as_mut().unwrap();
    let ((), allocations) =
        karyos_sys::alloc_count::count_allocations(|| net.watch_interfaces(u64::MAX));
    assert_eq!((allocations, device.lock().unwrap().looks.len()), (0, 11));
}

/// A removal does not wait for an interface that is gone.
#[test]
fn a_path_without_its_interface_can_be_removed() {
    let (mut driver, device) = driver();
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let receive = subscription(&driver, STREAM).endpoint;
    device.lock().unwrap().busy = Some((Call::Reopen, Err(GONE)));
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    run_for(&mut driver, Duration::from_millis(30));
    assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
}

/// The interface of a path without an address has none that a socket can have. The path
/// does not send from its receive endpoint, with an address that the kernel chooses: a
/// first path is refused by name, and a later one is counted.
#[test]
fn a_path_of_no_address_needs_one_on_its_interface() {
    let (mut driver, device) = driver();
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut held = device.lock().unwrap();
    held.interfaces.push((any, 9));
    held.bare = Some(9);
    drop(held);
    let refused = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1);
    let expected = DriverError::NoInterfaceAddress { interface: 9 };
    assert_eq!(refused, Err(expected), "it sends from its receive endpoint");
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    let _ = add(&mut driver, STREAM, (path(1), &[unnamed()]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(subscription(&driver, STREAM).later, [None; 3]);
    assert_eq!(driver.network_path_counters().1, 1);
}

/// A path whose receive endpoint could not open yet keeps its place in the table from the
/// sockets of the paths after it, in the add itself too.
#[test]
fn a_path_that_waits_in_an_add_keeps_its_place() {
    let (mut driver, device) = driver_with_room(5);
    let leaves = add(&mut driver, STREAM + 1, (path(2), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    run_for(&mut driver, Duration::from_millis(5));
    // Two endpoints close, and the first and the third path open theirs: one place.
    let paths = [path(2), path(3)];
    let _ = add(&mut driver, STREAM, (path(1), &paths), false, 1).unwrap();
    assert!(subscription(&driver, STREAM).waits());
    assert_eq!(open(&driver), [], "it took the place of the second path");
}

/// An interface that has no address for the path is a reason to refuse it, whether the
/// table has room for its socket or not.
#[test]
fn a_path_of_no_address_is_refused_with_a_full_table_too() {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    for room in [2, 16] {
        let (mut driver, device) = driver_with_room(room);
        let mut held = device.lock().unwrap();
        held.interfaces.push((any, 9));
        (held.bare, held.answers) = (Some(9), true);
        drop(held);
        let refused = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1);
        let expected = DriverError::NoInterfaceAddress { interface: 9 };
        assert_eq!(refused, Err(expected), "with room for {room}");
        pump(&mut [&mut driver], |drivers| {
            drivers[0].net.as_ref().unwrap().endpoints.is_empty()
        });
        let handle = add(&mut driver, STREAM, (path(1), &[unnamed()]), false, 1).unwrap();
        let later = driver.network_path_states(&handle)[1].controls;
        assert_eq!(later, PathControls::Missing(MissingPath::NoAddress));
        device.lock().unwrap().bare = None;
        run_for(&mut driver, Duration::from_millis(50));
        let later = driver.network_path_states(&handle)[1].controls;
        assert_eq!(later, PathControls::Missing(MissingPath::NoAddress));
    }
}

/// A path whose interface is gone leaves its port to a channel of another group. If that one
/// has the port when the interface is back, the path waits for it, for longer than a reset
/// does.
#[test]
fn a_path_without_its_interface_leaves_its_port() {
    let (mut driver, device) = driver();
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    device.lock().unwrap().interfaces.push((any, 9));
    let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let of = |driver: &Scripted| driver.network_path_states(&handle)[0].controls;
    let receive = subscription(&driver, STREAM).endpoint;
    device.lock().unwrap().busy = Some((Call::Reopen, Err(GONE)));
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    let gone = PathControls::Away(PathAway::InterfaceGone);
    pump(&mut [&mut driver], |drivers| of(&*drivers[0]) == gone);
    let other = path_to(group(97, 4001), 3);
    let _ = add(&mut driver, STREAM + 1, (other, &[]), false, 1).unwrap();

    let mut held = device.lock().unwrap();
    (held.busy, held.taken) = (None, Some(any));
    drop(held);
    let taken = PathControls::Away(PathAway::PortInUse);
    pump(&mut [&mut driver], |drivers| of(&*drivers[0]) == taken);
    run_for(&mut driver, Duration::from_millis(1_300));
    assert_eq!(of(&driver), taken);
    assert_eq!(driver.net.as_ref().unwrap().endpoints_failed(), 0);
    device.lock().unwrap().taken = None;
    pump(&mut [&mut driver], |drivers| {
        of(&*drivers[0]) == PathControls::Interface(9)
    });
}

/// However many paths wait for an address, a duty cycle asks for one of them, and without an
/// allocation.
#[test]
fn a_duty_cycle_tries_for_one_path_that_waits() {
    const PATHS: usize = 6;
    let (mut driver, device) = driver_with_room(32);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut held = device.lock().unwrap();
    held.interfaces.push((any, 9));
    held.answers = true;
    drop(held);
    for at in 0..PATHS {
        let at = u8::try_from(at).unwrap();
        let (bind, config) = path_to(group(100 + at, 4100 + u16::from(at)), 2);
        let config = config.unwrap();
        let nowhere = InterfaceSel::Address(Ipv4Addr::UNSPECIFIED);
        let first = (bind, Some(MulticastConfig::new(config.group, nowhere)));
        let paths = (first, &[(bind, Some(config))][..]);
        let _ = add(&mut driver, STREAM + i32::from(at), paths, false, 1).unwrap();
    }
    run_for(&mut driver, Duration::from_millis(5));
    // They share a socket, which fails, and the interface has no address any more.
    let socket = sockets(&driver, STREAM)[0].unwrap();
    device.lock().unwrap().bare = Some(9);
    fail_for_good(&mut driver, &device, socket);
    let gauge = |driver: &Scripted| {
        let net = driver.net.as_ref().unwrap();
        let first = net.subscriptions.iter().map(|entry| entry.sockets[0]);
        first.filter(|socket| socket.endpoint.is_none()).count()
    };
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let begin = std::time::Instant::now();
    while gauge(&driver) < PATHS {
        let _ = driver.do_work().unwrap();
        assert!(begin.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_micros(100));
    }
    device.lock().unwrap().asked_address = Vec::with_capacity(4096);
    let mut seen = 0;
    while seen < 3 * PATHS {
        let _ = driver.do_work().unwrap();
        let asked = device.lock().unwrap().asked_address.len();
        assert!(asked - seen <= 1, "two in one cycle");
        seen = asked;
        assert!(begin.elapsed() < Duration::from_secs(60), "{seen} tries");
    }
    let net = driver.net.as_mut().unwrap();
    let ((), allocations) =
        karyos_sys::alloc_count::count_allocations(|| net.retry_path_sockets(u64::MAX));
    let asked = device.lock().unwrap().asked_address.len();
    assert_eq!((allocations, asked), (0, seen + 1));
}

/// A later path that waited for its receive endpoint, and is then given up, leaves the entry
/// of its NAK control group, so that another channel can map the group anew. The entry of the
/// path that is there stays.
#[test]
fn a_path_that_is_given_up_leaves_its_control_group() {
    let (mut driver, device) = driver_with_room(16);
    // An endpoint at the port of the later path closes, so that path waits in the add.
    let leaves = add(&mut driver, STREAM + 1, (path(2), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    run_for(&mut driver, Duration::from_millis(5));

    let net = driver.net.as_mut().unwrap();
    let entry = |interface, port| crate::net::ControlGroup {
        data_group: group(95, 4001),
        interface,
        control_group: group(96, port),
    };
    let own = crate::net::control_group::merge(
        &mut net.control_groups,
        &mut net.control_group_uses,
        [entry(Some(on(1)), 4002), entry(Some(on(2)), 4003)],
    )
    .unwrap();
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), true, 1).unwrap();
    let net = driver.net.as_mut().unwrap();
    net.keep_control_groups(handle, own);
    assert_eq!(net.control_groups_in_use(), 2);
    let later = |driver: &Scripted| driver.network_path_states(&handle)[1].controls;
    assert_eq!(later(&driver), PathControls::Missing(MissingPath::Waits));
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let given_up = PathControls::Missing(MissingPath::Refused);
    pump(&mut [&mut driver], |drivers| {
        later(&*drivers[0]) == given_up
    });
    let net = driver.net.as_ref().unwrap();
    let left: Vec<_> = net.control_groups().iter().flatten().collect();
    assert_eq!(left, [&entry(Some(on(1)), 4002)]);
    assert_eq!(driver.remove_network_subscription(handle), Ok(true));
    assert_eq!(driver.net.as_ref().unwrap().control_groups_in_use(), 0);
}

/// A path that sends from its receive endpoint ends too when that moves to another interface.
/// A reset on the same one ends nothing, and neither does one of a channel that declares no
/// paths.
#[test]
fn a_path_without_a_socket_ends_when_it_moves() {
    let (mut driver, device) = driver_with_room(4);
    let alone = path_to(group(97, 4005), 3);
    let _ = add(&mut driver, STREAM + 1, (alone, &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(sockets(&driver, STREAM)[..2], [None; 2]);
    let ends = [
        subscription(&driver, STREAM).endpoint,
        subscription(&driver, STREAM + 1).endpoint,
    ];
    for (interface, expected) in [(1, 0), (7, 1)] {
        device.lock().unwrap().interfaces =
            vec![(on(1), interface), (on(2), 2), (on(3), interface + 2)];
        for endpoint in ends {
            let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
            endpoints.reset(links, endpoint).unwrap();
            run_for(&mut driver, Duration::from_millis(5));
            let endpoints = &driver.net.as_ref().unwrap().endpoints;
            assert!(endpoints.is_active(endpoint));
        }
        run_for(&mut driver, Duration::from_millis(50));
        let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
        assert_eq!(role.paths_moved, expected, "on interface {interface}");
    }
}

/// A path that waits for an address goes on waiting while the table has no place for its
/// socket: over a backend that does not say whether there is an address now, that says
/// nothing.
#[test]
fn a_full_table_does_not_end_the_wait_for_an_address() {
    let (mut driver, device) = driver_with_room(4);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    device.lock().unwrap().interfaces.push((any, 9));
    let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let mut held = device.lock().unwrap();
    held.interfaces = vec![(on(2), 2), (any, 8)];
    held.bare = Some(8);
    drop(held);
    let receive = subscription(&driver, STREAM).endpoint;
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    let of = |driver: &Scripted| driver.network_path_states(&handle)[0].controls;
    let waits = PathControls::Waits(NoPathSocket::NoAddress { interface: 8 });
    pump(&mut [&mut driver], |drivers| of(&*drivers[0]) == waits);
    run_for(&mut driver, Duration::from_millis(5));
    let (bind, config) = path_to(group(97, 4005), 3);
    let net = driver.net.as_mut().unwrap();
    let _ = net.hold_endpoint(bind, config).unwrap();
    assert_eq!(net.endpoints.free(), 0);
    let begin = std::time::Instant::now();
    while begin.elapsed() < Duration::from_millis(300) {
        let _ = driver.do_work().unwrap();
        assert_eq!(of(&driver), waits);
        std::thread::sleep(Duration::from_micros(100));
    }
}
