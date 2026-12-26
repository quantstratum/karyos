// SPDX-License-Identifier: Apache-2.0

//! The sender asks for completions before it closes or sends anything
//! (karyos#1588).

use std::sync::Arc;

use karyos_io::backend::driver::{EndpointRequest, TxHalf};
use karyos_io::backend::{Authority, InstanceId, TxQueueConfig};
use karyos_io::sockets::endpoint::SocketsEndpoint;
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;

use super::super::super::data::{OPENED_QUEUES, Opened};
use super::super::super::{CLOSE_IN_FLIGHT_TIMEOUT, Half, NetworkHalves};
use super::*;
use crate::agents::tests::any_backend::{Call, Local};

/// The frames of closed queues, of a control route and of a removed publication,
/// are done, but the sender reads that only after a pause longer than the bound
/// of a close. Neither close is late then, and the control that waited for the
/// route leaves in the same cycle, after the call for completions.
#[test]
fn completions_come_before_closes_and_sends() {
    let config = AgentConfig {
        control_routes: 1,
        ..AgentConfig::default()
    };
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let (mut agents, links) = network_agents::<Local>(config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&config, backend);
    let request = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 4001)));
    let socket = ScriptedSocket::new();
    for _ in 0..3 {
        let _ = socket.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let id = endpoints.open_over(&links, request, socket).unwrap();
    let mut opened = false;
    for _ in 0..100 {
        agents.do_work(&mut halves, 0).unwrap();
        endpoints.poll(
            &links,
            0,
            |event| opened |= event == EndpointEvent::Opened(id),
            |_| {},
        );
    }
    assert!(opened);

    device.lock().unwrap().in_flight = true;
    let sender = &mut agents.sender.role;
    let Some((_, Half::Tx(tx))) = halves.sender.halves.first_mut() else {
        panic!("a TX half");
    };
    let to = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let route = tx.add_route(to(5000)).unwrap();
    let queue = tx
        .open_queue(TxQueueConfig {
            authority: Authority::FIRST,
            route,
            max_pending: std::num::NonZeroU16::MIN,
            etf: None,
        })
        .unwrap();
    let mut queues = [None; OPENED_QUEUES];
    queues[0] = Some(queue);
    sender.closing.push(Opened {
        endpoint: id,
        epoch: tx.capabilities().epoch,
        route,
        queues,
    });
    let slot = &mut sender.routes[0];
    slot.endpoint = Some(id);
    let control = challenge_control();
    // Each route takes the place of the one before, which has frames in flight.
    // The cache keeps two of these, so the third control has to wait.
    for (port, sent) in [(5001, true), (5002, true), (5003, false)] {
        let result = slot.routes.send_or_wait(tx, to(port), &control);
        assert_eq!(result, Ok(sent), "to port {port}");
    }

    device.lock().unwrap().order.clear();
    agents.sender.do_work(&mut halves.sender, 0).unwrap();
    assert_eq!(device.lock().unwrap().order, [Call::PollCompletions]);
    assert_eq!(agents.sender.role.routes[0].routes.lingering(), 2);
    assert_eq!(agents.sender.counters().removed_close_deferred, 1);

    device.lock().unwrap().landed = true;
    device.lock().unwrap().order.clear();
    let later = CLOSE_IN_FLIGHT_TIMEOUT * 2;
    agents.sender.do_work(&mut halves.sender, later).unwrap();
    let order = device.lock().unwrap().order.clone();
    assert_eq!(order, [Call::PollCompletions, Call::Flush]);
    let routes = &agents.sender.role.routes[0].routes;
    assert_eq!((routes.lingering(), routes.close_timeouts), (0, 0));
    assert!(!routes.has_waiting(), "the control left");
    let counters = agents.sender.counters();
    assert_eq!(counters.removed_closed, 2, "the queue and its route");
    assert_eq!(counters.removed_close_timeouts, 0);
    assert_eq!(counters.removed_close_failed, 0);
}

/// They come before the short round of the controls too, which leaves ahead of
/// the repairs and the first sends (karyos#1624): each half is asked once, and
/// only then the path heartbeat that found no room in the last cycle takes the
/// only room of this one.
#[test]
fn completions_come_before_the_short_round() {
    let mut config = AgentConfig::default();
    config.repair.budget.bytes = FRAME;
    let mut rig = RepairRig::new(config, &[alias()], 4);
    rig.sender.path_heartbeat_interval = 0;
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let mut halves = Vec::new();
    for (endpoint, half) in rig.halves.drain(..) {
        let Half::Tx(tx) = half else {
            panic!("a TX half");
        };
        halves.push((endpoint, backend.tx_half(*tx)));
    }
    let second = InstanceId::FIRST.next().unwrap();
    let socket = SocketsEndpoint::open(&loopback(), second, ScriptedSocket::new()).unwrap();
    halves.push((EndpointId(2), backend.tx_half(socket.split().unwrap().0)));

    // The first repair takes all the room, so the path heartbeat has a place.
    rig.nak(alias(), SocketAddr::from(RECEIVER_SOURCE), 0, 4 * 1056);
    rig.script(1);
    let _ = rig.sender.duty(&mut halves, 3).unwrap();
    assert!(rig.sender.short_room.has_place(EndpointId(1)));
    let before = rig.sender.counters();
    assert_eq!((before.repairs, before.path_heartbeats_sent), (1, 0));

    device.lock().unwrap().order.clear();
    device.lock().unwrap().completed.clear();
    rig.script(1);
    let _ = rig.sender.duty(&mut halves, 4).unwrap();
    let after = rig.sender.counters();
    assert_eq!((after.repairs, after.path_heartbeats_sent), (1, 1));
    let asked: Vec<_> = {
        let device = device.lock().unwrap();
        device.completed.iter().map(|(half, _)| *half).collect()
    };
    assert_eq!(asked, [InstanceId::FIRST, second]);
    let order = device.lock().unwrap().order.clone();
    assert_eq!(order[..2], [Call::PollCompletions; 2]);
    assert!(order.len() > 2 && order[2..].iter().all(|call| *call == Call::Flush));
    // A repair still waits in the first half. Dropped with it, it would count
    // for the whole process (`tx_discarded_on_drop`).
    std::mem::forget(halves);
}
