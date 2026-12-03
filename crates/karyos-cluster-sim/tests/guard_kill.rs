// SPDX-License-Identifier: Apache-2.0

//! The guard kill on the public run surface (R-CORE-4's second phase,
//! karyos#748; owner decision D67), as a consumer outside the workspace
//! runs it: `karyos_cluster_sim::run` with replicated guards, and its own
//! port behind each server's agent.
//!
//! The port here is a recording one, not a driver: it keeps each managed
//! guard's word, latch, generation and cutoff as the control path shows
//! them, answers each request, and records it. So these tests follow a
//! kill **up to its delivery to the port**, which is where the published
//! check ends: that a driver stops sending once its word closed is
//! checked with the real driver in `crates/karyos-sim/tests/guard_kill.rs`.
//!
//! - the kill's close goes through the Cluster at one fence on every
//!   replica, and reaches every server's port;
//! - a follower isolated at the kill is reached once the partition heals;
//! - nothing reopens, a server restarted after the kill included;
//! - the same seed gives the same run;
//! - a kill that cannot act is skipped, guards the container cannot host
//!   fail the run, and `check` reports a kill that diverged, reopened or
//!   was not delivered.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use karyos_cluster::DedupConfig;
use karyos_cluster::guard_delivery::{ManagedPort, Outcome, Response};
use karyos_cluster::guard_follower::{CommandId, DRIVER_LOSS_REASON, DriverGuard, ManagedCommand};
use karyos_cluster::guards::{Guard, GuardBounds, GuardEntry, GuardTable, LAPSE_REASON, Profile};
use karyos_cluster::service::ContainerConfig;
use karyos_cluster_sim::delivery::AppendService;
use karyos_cluster_sim::net::NodeId;
use karyos_cluster_sim::run::{
    self, Event, Fault, GuardPorts, Guards, History, HostClock, LEADER_WAIT, NoGuards, NoPort,
    REOPEN_OPERATIONS, Scenario, Violation,
};

const SEEDS: [u64; 4] = [1, 2, 3, 4];
const SERVERS: u32 = 3;
/// The managed guard.
const GUARD: u64 = 7;
/// The lease a renewal grants and the renewal interval, in ticks.
const LIFETIME: u64 = 2_000;
const RENEW: u64 = 200;
/// The kill: its step, its operation and its reason.
const KILL_AT: u64 = 3_000;
const KILL: u64 = 2_001;
const REASON: u32 = 3;

/// A managed guard as a driver's control path shows it.
#[derive(Debug, Clone, Copy)]
struct Managed {
    word: u64,
    latched: bool,
    generation: u64,
    loss: u64,
    recovery: Option<u64>,
    /// The grant of the installed recovery cutoff.
    grant: Option<u64>,
    cutoff: Option<u64>,
}

impl Managed {
    /// A driver that just started: closed, nothing attached yet.
    const fn new() -> Self {
        Self {
            word: 1,
            latched: false,
            generation: 0,
            loss: 0,
            recovery: None,
            grant: None,
            cutoff: None,
        }
    }

    const fn open(&self) -> bool {
        self.word.is_multiple_of(2)
    }

    fn live(&self, now: u64) -> bool {
        self.cutoff.is_some_and(|cutoff| now < cutoff)
    }

    fn view(&self, now: u64) -> DriverGuard {
        DriverGuard::new(
            self.word,
            self.latched,
            self.generation,
            self.loss,
            self.recovery,
            self.cutoff,
            self.live(now),
        )
    }

    /// Applies `command` at `now` as the control path's rules say, or
    /// refuses it. It closes on a `Close` only: a real driver also closes
    /// itself at its cutoff, which is the driver's, not the port's.
    fn apply(&mut self, command: ManagedCommand, now: u64) -> Outcome {
        let applied = match command {
            ManagedCommand::Close { word } => {
                let applies = word == self.word && self.open();
                if applies {
                    self.word += 1;
                }
                applies
            }
            ManagedCommand::ExtendCutoff { generation, until } => {
                let applies = generation == self.generation
                    && !self.latched
                    && self.cutoff.is_none_or(|cutoff| until > cutoff)
                    && (!self.open() || self.live(now));
                if applies {
                    self.cutoff = Some(until);
                }
                applies
            }
            ManagedCommand::RecoveryCutoff {
                generation,
                token,
                until,
                grant,
            } => {
                let applies = generation == self.generation
                    && self.latched
                    && self.grant.is_none_or(|installed| grant > installed);
                if applies {
                    self.recovery = Some(token);
                    self.grant = Some(grant);
                    self.cutoff = Some(until);
                }
                applies
            }
            ManagedCommand::Reopen { word, generation } => {
                let applies = generation == self.generation
                    && !self.latched
                    && word == self.word
                    && !self.open()
                    && self.live(now);
                if applies {
                    self.word += 1;
                }
                applies
            }
            ManagedCommand::RecoveryReopen {
                word,
                generation,
                token,
            } => {
                let applies = generation == self.generation
                    && self.latched
                    && word == self.word
                    && !self.open()
                    && self.recovery == Some(token)
                    && self.live(now);
                if applies {
                    self.latched = false;
                    self.word += 1;
                }
                applies
            }
            ManagedCommand::Invalidate { generation } => {
                let applies = generation == self.generation;
                if applies {
                    self.generation += 1;
                }
                applies
            }
        };
        if applied {
            Outcome::Applied
        } else {
            Outcome::Refused
        }
    }
}

/// What the ports recorded, and the guards they stand for: these outlive
/// a server's crash, as a driver's process does.
#[derive(Debug, Default)]
struct Record {
    /// Each server's managed guards.
    guards: BTreeMap<(NodeId, u64), Managed>,
    /// Each attach: the server and its time.
    attached: Vec<(NodeId, u64)>,
    /// Each command a port took: the server, its time, the guard, the
    /// command and how it was answered.
    taken: Vec<(NodeId, u64, u64, ManagedCommand, Outcome)>,
    /// Attaches still to fail, per server.
    failing: BTreeMap<NodeId, u32>,
}

/// The consumer's ports: one recording port per server.
#[derive(Debug, Clone, Default)]
struct Ports(Rc<RefCell<Record>>);

impl Ports {
    /// Whether `server`'s guard is open at its port.
    fn open(&self, server: NodeId) -> bool {
        self.0
            .borrow()
            .guards
            .get(&(server, GUARD))
            .is_some_and(Managed::open)
    }
}

/// A server's port: it answers each request on the next poll.
struct Port {
    server: NodeId,
    clock: HostClock,
    record: Rc<RefCell<Record>>,
    correlation: u64,
    answers: Vec<Response>,
}

impl GuardPorts for Ports {
    type Port = Port;

    fn port(&mut self, server: NodeId, clock: &HostClock) -> Port {
        Port {
            server,
            clock: clock.clone(),
            record: Rc::clone(&self.0),
            correlation: 0,
            answers: Vec::new(),
        }
    }
}

impl ManagedPort for Port {
    type Error = &'static str;

    /// The driver latches every managed guard, closes it and raises its
    /// generation and its loss count.
    fn attach(&mut self) -> Result<(), &'static str> {
        let mut record = self.record.borrow_mut();
        if let Some(failing) = record.failing.get_mut(&self.server)
            && *failing > 0
        {
            *failing -= 1;
            return Err("the driver is not there yet");
        }
        let managed = record
            .guards
            .entry((self.server, GUARD))
            .or_insert_with(Managed::new);
        if managed.open() {
            managed.word += 1;
        }
        managed.latched = true;
        managed.generation += 1;
        managed.loss += 1;
        managed.recovery = None;
        record.attached.push((self.server, self.clock.now()));
        Ok(())
    }

    fn send(
        &mut self,
        guard: u64,
        _id: CommandId,
        command: Option<ManagedCommand>,
    ) -> Result<u64, &'static str> {
        let now = self.clock.now();
        let mut record = self.record.borrow_mut();
        let managed = record
            .guards
            .get_mut(&(self.server, guard))
            .ok_or("no such managed guard")?;
        let outcome = match command {
            None => Outcome::Read,
            Some(command) => managed.apply(command, now),
        };
        let view = managed.view(now);
        if let Some(command) = command {
            record
                .taken
                .push((self.server, now, guard, command, outcome));
        }
        self.correlation += 1;
        self.answers
            .push(Response::new(self.correlation, guard, outcome, view));
        Ok(self.correlation)
    }

    fn poll(&mut self) -> Vec<Response> {
        std::mem::take(&mut self.answers)
    }
}

fn values(first: u64, count: u64) -> Vec<Vec<u8>> {
    (first..first + count)
        .map(|value| value.to_le_bytes().to_vec())
        .collect()
}

fn config() -> ContainerConfig {
    ContainerConfig::default()
        .with_dedup(
            DedupConfig::default()
                .with_sessions(8)
                .with_window(8)
                .with_response_bytes(16),
        )
        .with_guards(GuardBounds::new(4, LIFETIME, RENEW, Profile::Durable).unwrap())
}

/// Three servers and two clients, with the managed guard behind `ports`
/// and `schedule`.
fn scenario(
    name: &'static str,
    ports: Ports,
    schedule: Vec<(u64, Fault)>,
) -> Scenario<AppendService, run::NoSidecar, Ports> {
    let mut scenario = Scenario::new(
        name,
        SERVERS,
        vec![values(100, 6), values(200, 6)],
        AppendService::default(),
    );
    scenario.config = config();
    scenario.steps = KILL_AT + 3_000;
    scenario.schedule = schedule;
    scenario.with_guards(Guards::new(vec![GUARD], ports))
}

fn kill() -> Fault {
    Fault::GuardKill {
        guard: GUARD,
        operation: KILL,
        reason: REASON,
    }
}

/// Where the kill acted: its step and the leader that took its close.
fn killed(history: &History<AppendService>) -> Option<(u64, NodeId)> {
    history.events.iter().find_map(|event| match event {
        Event::Fault {
            step,
            fault: Fault::GuardKill { .. },
            node,
        } => Some((*step, node.unwrap())),
        _ => None,
    })
}

/// Each time `server`'s table applied the kill's close: the step and the
/// guard after it.
fn closes(history: &History<AppendService>, server: NodeId) -> Vec<(u64, Guard)> {
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Guard { step, node, guard }
                if *node == server && guard.guard == GUARD && guard.last.operation == KILL =>
            {
                Some((*step, *guard))
            }
            _ => None,
        })
        .collect()
}

/// The commands `server`'s port was sent, with their steps.
fn commands(history: &History<AppendService>, server: NodeId) -> Vec<(u64, ManagedCommand)> {
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::GuardCommand {
                step,
                node,
                guard,
                command,
            } if *node == server && *guard == GUARD => Some((*step, *command)),
            _ => None,
        })
        .collect()
}

/// The changes of the word `server`'s port reported, with their steps.
fn words(history: &History<AppendService>, server: NodeId) -> Vec<(u64, bool)> {
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::GuardWord {
                step,
                node,
                guard,
                open,
            } if *node == server && *guard == GUARD => Some((*step, *open)),
            _ => None,
        })
        .collect()
}

const fn reopens(command: ManagedCommand) -> bool {
    matches!(
        command,
        ManagedCommand::Reopen { .. } | ManagedCommand::RecoveryReopen { .. }
    )
}

/// The kill held on `server`, up to its port: its table applied the close
/// at `fence`, its port was then sent a `Close` and reported the word
/// closed, and nothing reopened: no table state, no command, no word.
fn held(history: &History<AppendService>, server: NodeId, fence: u64, what: &str) {
    let closes = closes(history, server);
    let &(applied, close) = closes
        .first()
        .unwrap_or_else(|| panic!("{what}: server {server} never applied the kill"));
    assert!(!close.open(), "{what}: server {server}: {close:?}");
    assert_eq!(close.fence, fence, "{what}: server {server}'s fence");
    // Its table: closed at the end, and never open past the kill's entry.
    let table = history.guards[server as usize].as_ref().unwrap();
    let last = table.iter().find(|guard| guard.guard == GUARD).unwrap();
    assert!(!last.open(), "{what}: server {server} ended open: {last:?}");
    assert!(last.fence >= fence, "{what}: server {server}: {last:?}");
    for event in &history.events {
        if let Event::Guard { node, guard, .. } = event
            && *node == server
            && guard.guard == GUARD
        {
            assert!(
                !guard.open() || guard.last.index < close.last.index,
                "{what}: server {server} reopened: {guard:?}"
            );
        }
    }
    // Its port: a `Close` after its table applied the kill, no reopen
    // from then on, and the word closed for good.
    let commands = commands(history, server);
    assert!(
        commands
            .iter()
            .any(|&(step, command)| step >= applied
                && matches!(command, ManagedCommand::Close { .. })),
        "{what}: server {server}'s port was sent no close after step {applied}: {commands:?}"
    );
    assert!(
        commands
            .iter()
            .all(|&(step, command)| step < applied || !reopens(command)),
        "{what}: server {server}'s port was sent a reopen after step {applied}: {commands:?}"
    );
    let words = words(history, server);
    let closed = words
        .iter()
        .position(|&(step, open)| step >= applied && !open)
        .unwrap_or_else(|| panic!("{what}: server {server}'s port never closed: {words:?}"));
    assert!(
        words[closed..].iter().all(|&(_, open)| !open),
        "{what}: server {server}'s port reopened: {words:?}"
    );
}

/// The kill through the replicated guards, with nothing else wrong: the
/// guard is open at every port before it; its close goes through the
/// Cluster at one fence on every replica and reaches every port; nothing
/// reopens; the core's checks pass; and the same seed gives the same run.
#[test]
fn a_guard_kill_closes_every_replica_at_one_fence_and_reaches_every_port() {
    for seed in SEEDS {
        let what = format!("seed {seed}");
        let ports = Ports::default();
        let history = run::run(
            &scenario("guard kill", ports.clone(), vec![(KILL_AT, kill())]),
            seed,
        )
        .unwrap();
        assert!(history.done, "{what}");
        run::check(&history).unwrap_or_else(|violation| panic!("{what}: {violation}"));
        let (at, _) = killed(&history).unwrap_or_else(|| panic!("{what}: the kill never acted"));
        assert_eq!(at, KILL_AT, "{what}: a leader was there to take the kill");
        // Before the kill the run's operator had the guard open at every
        // port: the kill closes sending drivers, not idle ones.
        for server in 0..SERVERS {
            let words = words(&history, server);
            let before = words.iter().rfind(|&&(step, _)| step < at);
            assert_eq!(
                before.map(|&(_, open)| open),
                Some(true),
                "{what}: server {server}'s port before the kill: {words:?}"
            );
        }
        // One fence and one log index on every replica.
        let fence = closes(&history, 0)[0].1.fence;
        let index = closes(&history, 0)[0].1.last.index;
        for server in 0..SERVERS {
            held(&history, server, fence, &what);
            assert_eq!(closes(&history, server)[0].1.last.index, index, "{what}");
            assert!(!ports.open(server), "{what}: server {server}'s port");
        }
        // The tables agree at the end, and still show the kill.
        let tables: Vec<_> = history.guards.iter().flatten().collect();
        assert_eq!(tables.len(), 3, "{what}");
        assert!(tables.windows(2).all(|pair| pair[0] == pair[1]), "{what}");
        assert_eq!(tables[0][0].last.operation, KILL, "{what}: {:?}", tables[0]);
        // The kill's entry is a guard entry of the applied log.
        assert!(
            history.applied[0]
                .iter()
                .any(|entry| entry.index == index && entry.kind == "guard"),
            "{what}"
        );
        let again = run::run(
            &scenario("guard kill", Ports::default(), vec![(KILL_AT, kill())]),
            seed,
        )
        .unwrap();
        assert_eq!(history, again, "{what}: the run did not reproduce");
    }
}

/// The leader at step `at` of a healthy run under `seed`: a run is a
/// function of its seed, so a schedule that first acts at `at` meets the
/// same leader.
fn leader_at(seed: u64, at: u64) -> NodeId {
    let history = run::run(&scenario("probe", Ports::default(), Vec::new()), seed).unwrap();
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Leading { step, node, .. } if *step < at => Some(*node),
            _ => None,
        })
        .next_back()
        .unwrap()
}

/// A follower isolated at the kill: the connected servers close through
/// the Cluster while it hears nothing and its port stays open; once the
/// partition heals the close reaches its table at the same fence, and its
/// port. Nothing reopens, and the same seed gives the same run.
#[test]
fn an_isolated_follower_is_reached_by_the_kill_once_the_partition_heals() {
    const ISOLATE_AT: u64 = KILL_AT - 50;
    const HEAL_AT: u64 = KILL_AT + 600;
    for seed in SEEDS {
        let what = format!("seed {seed}");
        let leader = leader_at(seed, ISOLATE_AT);
        let isolated = (leader + 1) % SERVERS;
        let schedule = vec![
            (ISOLATE_AT, Fault::Isolate(isolated)),
            (KILL_AT, kill()),
            (HEAL_AT, Fault::Heal),
        ];
        let ports = Ports::default();
        let history =
            run::run(&scenario("isolated", ports.clone(), schedule.clone()), seed).unwrap();
        run::check(&history).unwrap_or_else(|violation| panic!("{what}: {violation}"));
        let (at, took) = killed(&history).unwrap_or_else(|| panic!("{what}: the kill never acted"));
        assert_eq!(
            (at, took),
            (KILL_AT, leader),
            "{what}: the leader took the kill"
        );
        let fence = closes(&history, leader)[0].1.fence;
        for server in 0..SERVERS {
            held(&history, server, fence, &what);
            let applied = closes(&history, server)[0].0;
            if server == isolated {
                // Cut off, it applied nothing and its port stayed open
                // until the heal; then the close reached both.
                assert!(applied > HEAL_AT, "{what}: applied at {applied}");
                let words = words(&history, server);
                let at_heal = words.iter().rfind(|&&(step, _)| step <= HEAL_AT);
                assert_eq!(
                    at_heal.map(|&(_, open)| open),
                    Some(true),
                    "{what}: the isolated port at the heal: {words:?}"
                );
                let closed = commands(&history, server)
                    .into_iter()
                    .find(|(_, command)| matches!(command, ManagedCommand::Close { .. }))
                    .map(|(step, _)| step);
                assert!(
                    closed.is_some_and(|step| step > HEAL_AT),
                    "{what}: the isolated port's close: {closed:?}"
                );
            } else {
                assert!(applied < HEAL_AT, "{what}: server {server} at {applied}");
            }
            assert!(!ports.open(server), "{what}: server {server}'s port");
        }
        let again = run::run(&scenario("isolated", Ports::default(), schedule), seed).unwrap();
        assert_eq!(history, again, "{what}: the run did not reproduce");
    }
}

/// A server restarted after the kill: its new agent attaches to a
/// latched driver and recovers through the Cluster, whose recovery close
/// moves the fence, and the killed guard stays closed everywhere: no
/// table, no command and no port reopens it.
#[test]
fn a_server_restarted_after_the_kill_reopens_nothing() {
    const RESTARTED: NodeId = 1;
    let schedule = vec![
        (KILL_AT, kill()),
        (KILL_AT + 300, Fault::Crash(RESTARTED)),
        (KILL_AT + 600, Fault::Restart(RESTARTED)),
    ];
    for seed in SEEDS {
        let what = format!("seed {seed}");
        let ports = Ports::default();
        let history =
            run::run(&scenario("restart", ports.clone(), schedule.clone()), seed).unwrap();
        run::check(&history).unwrap_or_else(|violation| panic!("{what}: {violation}"));
        let fence = closes(&history, 0)[0].1.fence;
        for server in 0..SERVERS {
            held(&history, server, fence, &what);
            assert!(!ports.open(server), "{what}: server {server}'s port");
        }
        // The restarted server replayed its log, the kill included, and
        // its new agent attached to the same driver.
        assert_eq!(closes(&history, RESTARTED).len(), 2, "{what}");
        let attaches = ports
            .0
            .borrow()
            .attached
            .iter()
            .filter(|(server, _)| *server == RESTARTED)
            .count();
        assert_eq!(attaches, 2, "{what}");
        // Its recovery close applied on every replica, after the kill's.
        let tables: Vec<_> = history.guards.iter().flatten().collect();
        assert_eq!(tables.len(), 3, "{what}");
        assert!(tables.windows(2).all(|pair| pair[0] == pair[1]), "{what}");
        assert_eq!(tables[0][0].last.reason, DRIVER_LOSS_REASON, "{what}");
        assert!(tables[0][0].fence > fence, "{what}: {:?}", tables[0]);
        let again = run::run(
            &scenario("restart", Ports::default(), schedule.clone()),
            seed,
        )
        .unwrap();
        assert_eq!(history, again, "{what}: the run did not reproduce");
    }
}

/// An attach that fails is tried again on the next step: the guard still
/// opens at that port, and the kill still reaches it.
#[test]
fn an_attach_that_fails_is_tried_again() {
    let ports = Ports::default();
    let _ = ports.0.borrow_mut().failing.insert(2, 5);
    let history = run::run(
        &scenario("late driver", ports.clone(), vec![(KILL_AT, kill())]),
        1,
    )
    .unwrap();
    run::check(&history).unwrap();
    assert_eq!(ports.0.borrow().failing[&2], 0);
    let fence = closes(&history, 0)[0].1.fence;
    for server in 0..SERVERS {
        held(&history, server, fence, "late driver");
    }
}

fn skipped(history: &History<AppendService>) -> Vec<(u64, Fault)> {
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Skipped { step, fault } => Some((*step, fault.clone())),
            _ => None,
        })
        .collect()
}

/// A kill that cannot act is skipped and recorded so: one without
/// replicated guards in the scenario, of a guard that is not managed, of
/// one already killed, and one whose operation or reason an operator's
/// close cannot carry.
#[test]
fn a_kill_that_cannot_act_is_skipped() {
    // No replicated guards.
    let mut plain = Scenario::new(
        "no guards",
        SERVERS,
        vec![values(1, 2)],
        AppendService::default(),
    );
    plain.config = config();
    plain.schedule = vec![(50, kill())];
    let history = run::run(&plain, 1).unwrap();
    run::check(&history).unwrap();
    assert_eq!(skipped(&history), vec![(50, kill())]);
    assert!(history.guards.iter().flatten().all(Vec::is_empty));

    let refused = |guard: u64, operation: u64, reason: u32| Fault::GuardKill {
        guard,
        operation,
        reason,
    };
    let schedule = vec![
        (2_000, refused(GUARD + 1, KILL, REASON)),
        (2_001, refused(GUARD, 0, REASON)),
        (2_002, refused(GUARD, REOPEN_OPERATIONS, REASON)),
        (2_003, refused(GUARD, 1 << 63, REASON)),
        (2_004, refused(GUARD, KILL, 0)),
        (2_005, refused(GUARD, KILL, DRIVER_LOSS_REASON)),
        (2_006, refused(GUARD, KILL, LAPSE_REASON)),
        (KILL_AT, kill()),
        // Killed already: a second kill, under another operation.
        (KILL_AT + 500, refused(GUARD, KILL + 1, REASON)),
    ];
    let history = run::run(
        &scenario("refused kills", Ports::default(), schedule.clone()),
        1,
    )
    .unwrap();
    run::check(&history).unwrap();
    let mut expected = schedule;
    let _ = expected.remove(7);
    assert_eq!(skipped(&history), expected);
    assert_eq!(killed(&history).map(|(step, _)| step), Some(KILL_AT));
    // Each refused kill changed nothing: the guard was open at every port
    // until the one that acted.
    let fence = closes(&history, 0)[0].1.fence;
    for server in 0..SERVERS {
        held(&history, server, fence, "refused kills");
        let words = words(&history, server);
        let before = words.iter().rfind(|&&(step, _)| step < KILL_AT);
        assert_eq!(before.map(|&(_, open)| open), Some(true), "{words:?}");
    }
}

/// A kill with no leader to take it waits [`LEADER_WAIT`] steps, then is
/// skipped: nothing was proposed, and the guard is not killed.
#[test]
fn a_kill_with_no_leader_in_time_is_skipped() {
    let schedule = vec![
        (1_500, Fault::Crash(0)),
        (1_500, Fault::Crash(1)),
        (1_500, Fault::Crash(2)),
        (1_600, kill()),
    ];
    let mut scenario = scenario("no leader", Ports::default(), schedule);
    scenario.steps = 1_600 + LEADER_WAIT + 100;
    scenario.quiet = 0;
    let history = run::run(&scenario, 1).unwrap();
    run::check(&history).unwrap();
    assert_eq!(skipped(&history), vec![(1_600 + LEADER_WAIT, kill())]);
    assert_eq!(killed(&history), None);
    for server in 0..SERVERS {
        assert!(closes(&history, server).is_empty());
    }
}

/// Replicated guards the container's bounds cannot host fail the run
/// before its first step: more guards than the table holds, an id an
/// entry cannot carry, a lease too short for the agents' margin.
#[test]
fn guards_the_container_cannot_host_fail_the_run() {
    let reason = |scenario: &Scenario<AppendService, run::NoSidecar, Ports>| {
        let failure = run::run(scenario, 1).unwrap_err();
        assert_eq!(failure.step, 0);
        failure.reason
    };
    let mut many = scenario("too many", Ports::default(), Vec::new());
    many.guards.as_mut().unwrap().guards = vec![1, 2, 3, 4, 5];
    assert!(
        reason(&many).contains("5 managed guards"),
        "{}",
        reason(&many)
    );

    let mut zero = scenario("guard 0", Ports::default(), Vec::new());
    zero.guards.as_mut().unwrap().guards = vec![0];
    assert!(reason(&zero).contains("guard 0"), "{}", reason(&zero));

    let mut nobody = scenario("operator 0", Ports::default(), Vec::new());
    nobody.guards.as_mut().unwrap().operator = 0;
    assert!(
        reason(&nobody).contains("operator 0"),
        "{}",
        reason(&nobody)
    );

    let mut short = scenario("short lease", Ports::default(), Vec::new());
    short.guards.as_mut().unwrap().slack = LIFETIME;
    assert!(
        reason(&short).contains("lease lifetime"),
        "{}",
        reason(&short)
    );
}

/// With no driver behind the ports ([`NoGuards`]) the kill still goes
/// through the Cluster at one fence, but no port ever reports its word:
/// `check` says the kill was not delivered.
#[test]
fn a_kill_no_port_reports_closed_is_not_delivered() {
    let mut port = NoPort;
    assert!(port.attach().is_err());
    assert!(port.send(GUARD, CommandId::new(1, 1), None).is_err());
    assert!(port.poll().is_empty());

    let mut scenario = Scenario::new(
        "no driver",
        SERVERS,
        vec![values(1, 2)],
        AppendService::default(),
    );
    scenario.config = config();
    scenario.steps = KILL_AT + 1_000;
    scenario.schedule = vec![(KILL_AT, kill())];
    let scenario = scenario.with_guards(Guards::new(vec![GUARD], NoGuards));
    let history = run::run(&scenario, 1).unwrap();
    for server in 0..SERVERS {
        let closes = closes(&history, server);
        assert_eq!(closes.len(), 1, "server {server}");
        assert_eq!(closes[0].1.fence, self::closes(&history, 0)[0].1.fence);
        assert!(words(&history, server).is_empty());
        assert!(commands(&history, server).is_empty());
    }
    assert_eq!(
        run::check(&history),
        Err(Violation::KillUndelivered {
            guard: GUARD,
            node: 0
        })
    );
}

/// The guard after each of `entries`, applied in order from index 1.
fn states(entries: &[GuardEntry]) -> Vec<Guard> {
    let bounds = GuardBounds::new(4, LIFETIME, RENEW, Profile::Durable).unwrap();
    let mut table = GuardTable::new(bounds);
    let _ = table.apply(GuardEntry::Bounds(bounds), 1, 0).unwrap();
    let _ = table.apply(GuardEntry::Renew { issued: 0 }, 2, 0).unwrap();
    let _ = table
        .apply(
            GuardEntry::Define {
                guard: GUARD,
                policy: 1,
            },
            3,
            0,
        )
        .unwrap();
    entries
        .iter()
        .zip(4..)
        .map(|(entry, index)| {
            let _ = table.apply(*entry, index, 0).unwrap();
            *table.guard(GUARD).unwrap()
        })
        .collect()
}

/// `check` on built histories: a kill two servers applied at different
/// fences, a guard open past its kill (in an event, or in a table at the
/// end), and a kill whose port last reported the word open, or nothing.
#[test]
fn check_reports_a_kill_that_diverged_reopened_or_was_not_delivered() {
    let reopen = |fence: u64, operation: u64| GuardEntry::Reopen {
        guard: GUARD,
        fence,
        operation,
        requester: 1,
        reason: 1,
    };
    let close = |operation: u64| GuardEntry::Close {
        guard: GUARD,
        operation,
        requester: 1,
        reason: REASON,
    };
    // Open at fence 1, the kill at fence 2, and a reopen past it.
    let [_, killed, reopened] = states(&[reopen(1, 9), close(KILL), reopen(2, 10)])[..] else {
        panic!("three states");
    };
    // The same kill behind another close: one fence later.
    let [_, _, late] = states(&[reopen(1, 9), close(8), close(KILL)])[..] else {
        panic!("three states");
    };
    assert!(!killed.open() && reopened.open());
    assert_eq!((killed.fence, late.fence), (2, 3));
    let fault = Event::Fault {
        step: 10,
        fault: kill(),
        node: Some(0),
    };
    let guard = |node: NodeId, guard: Guard| Event::Guard {
        step: 11,
        node,
        guard,
    };
    let word = |node: NodeId, open: bool| Event::GuardWord {
        step: 12,
        node,
        guard: GUARD,
        open,
    };
    let history = |events: Vec<Event>, tables: [Option<Guard>; 2]| History::<AppendService> {
        events,
        services: vec![None, None],
        guards: tables
            .iter()
            .map(|table| table.map(|guard| vec![guard]))
            .collect(),
        applied: vec![Vec::new(), Vec::new()],
        done: true,
        digest: 0,
    };
    let delivered = vec![
        fault.clone(),
        guard(0, killed),
        guard(1, killed),
        word(0, false),
        word(1, false),
    ];
    assert_eq!(
        run::check(&history(delivered.clone(), [Some(killed), Some(killed)])),
        Ok(())
    );
    // Without the kill's fault nothing is judged as a kill.
    assert_eq!(
        run::check(&history(
            vec![guard(0, killed), guard(1, late)],
            [Some(killed), Some(late)]
        )),
        Ok(())
    );
    // A server the close never reached, or down at the end, is not judged.
    assert_eq!(
        run::check(&history(
            vec![
                fault.clone(),
                guard(0, killed),
                word(0, false),
                word(1, true)
            ],
            [Some(killed), None]
        )),
        Ok(())
    );
    assert_eq!(
        run::check(&history(
            vec![fault.clone(), guard(0, killed), guard(1, late)],
            [None, None]
        )),
        Err(Violation::KillDiverged {
            guard: GUARD,
            first: 0,
            second: 1
        })
    );
    let mut events = delivered.clone();
    events.push(guard(1, reopened));
    assert_eq!(
        run::check(&history(events, [Some(killed), None])),
        Err(Violation::Reopened {
            guard: GUARD,
            node: 1
        })
    );
    assert_eq!(
        run::check(&history(delivered.clone(), [Some(killed), Some(reopened)])),
        Err(Violation::Reopened {
            guard: GUARD,
            node: 1
        })
    );
    let mut events = delivered.clone();
    events.push(word(1, true));
    assert_eq!(
        run::check(&history(events, [Some(killed), Some(killed)])),
        Err(Violation::KillUndelivered {
            guard: GUARD,
            node: 1
        })
    );
    let unreported = vec![fault, guard(0, killed), guard(1, killed), word(1, false)];
    assert_eq!(
        run::check(&history(unreported, [Some(killed), Some(killed)])),
        Err(Violation::KillUndelivered {
            guard: GUARD,
            node: 0
        })
    );
}
