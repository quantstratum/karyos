// SPDX-License-Identifier: Apache-2.0

//! Replicated guards end to end (karyos#683, C9 part b;
//! quantstratum-docs: karyos/design/replicated-guards-delivery.md §9):
//! the agent's delivery loop over a real driver's control path, against
//! a guard table that stands in for the product's Cluster (each proposed
//! entry is applied at the next index, on host time).
//!
//! These are the semantic (unauthenticated) forms of item 36's tests:
//! stale reopen rejection, epoch application and bounded authority loss.
//! Their authenticated forms and audit import are karyos#075's.

#![cfg(all(target_os = "linux", feature = "replicated-guards"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use karyos_agent::replicated_guards::{
    AttachState, CommandId, DriverPort, FollowerConfig, GuardDelivery, GuardFollower,
    ManagedCommand, ManagedPort, Outcome, PortError, Proposer, ReplicatedGuards,
    check_operator_close,
};
use karyos_client::OfferOutcome;
use karyos_client::ipc::{RemoteClient, attach};
use karyos_cluster::guards::{GuardBounds, GuardEntry, GuardTable, Profile};
use karyos_cluster::ingress::{Candidate, Ingress, IngressConfig, Publication, Route, Verdict};
use karyos_driver::{
    DriverConfig, EmbeddedDriver, GuardHandle, IpcConfig, StreamConfig, StreamHandle, SystemClock,
};
use karyos_protocol::cnc::{ManagedId, ManagedOutcome, ManagedRequest, ManagedView};
use karyos_sys::frame::Lane;
use karyos_sys::host_clock::host_monotonic_ns;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;
use karyos_sys::term_bytes::SharedTerms;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

type IpcDriver = EmbeddedDriver<SharedTerms>;

const MS: u64 = 1_000_000;
/// The lease a renewal grants, and the renewal interval.
const LIFETIME: u64 = 2_000 * MS;
const RENEW: u64 = 200 * MS;
/// `δ`, `θ` and `σ`: `σ` is the driver's default `managed_handoff_bound`.
const SKEW: u64 = MS;
const SLACK: u64 = 50 * MS;
const HANDOFF: u64 = MS;
/// A command unanswered this long is timed out.
const TIMEOUT: u64 = 500 * MS;
const REQUESTER: u64 = 77;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-rg-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn driver(dir: &Path) -> IpcDriver {
    EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        IpcConfig {
            dir: dir.to_path_buf(),
            max_pending_hellos: 4,
            hello_timeout: 5_000_000_000,
            max_outbound_per_client: 8,
            fetch_deadline: 5_000_000_000,
            max_exports_per_client: 16,
            max_fetches_per_client: 4,
            max_regions_per_fetch: 4,
            max_fetch_bytes: 1 << 30,
            max_tools: 2,
            client_send_buffer: None,
        },
        Box::new(SystemClock::new()),
    )
    .unwrap()
}

/// A port for an agent that pays the driver's `σ`.
fn connect(driver: &mut IpcDriver, dir: &Path) -> DriverPort {
    DriverPort::new(client(driver, dir), HANDOFF, SLACK)
}

/// Attaches a client on another thread while serving `driver` here.
fn client(driver: &mut IpcDriver, dir: &Path) -> RemoteClient {
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| attach(dir, Duration::from_secs(5), 64));
        let start = Instant::now();
        while !handle.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(30), "stuck");
            let _ = driver.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        handle.join().unwrap().unwrap()
    })
}

/// The Cluster's side: entries proposed by the follower, applied by the
/// test.
#[derive(Debug, Clone, Default)]
struct Proposals(Arc<Mutex<Vec<GuardEntry>>>);

impl Proposer for Proposals {
    type Error = ();

    fn propose(&mut self, entry: GuardEntry) -> Result<(), ()> {
        self.0.lock().unwrap().push(entry);
        Ok(())
    }
}

/// A one-replica Cluster: the guard table, its log index, and when it
/// last renewed the lease.
struct Cluster {
    table: GuardTable,
    index: u64,
    renewed: u64,
    renewing: bool,
    proposals: Proposals,
}

impl Cluster {
    fn new(guard: u64) -> Self {
        let bounds = GuardBounds::new(4, LIFETIME, RENEW, Profile::Durable).unwrap();
        let mut cluster = Self {
            table: GuardTable::new(bounds),
            index: 0,
            renewed: 0,
            renewing: true,
            proposals: Proposals::default(),
        };
        cluster.apply_quiet(GuardEntry::Bounds(bounds));
        cluster.apply_quiet(GuardEntry::Define { guard, policy: 1 });
        cluster
    }

    fn apply_quiet(&mut self, entry: GuardEntry) {
        self.index += 1;
        self.table
            .apply(entry, self.index, host_monotonic_ns())
            .unwrap();
    }

    /// Applies `entry` and hands its effects to the delivery loop.
    fn apply<P: ManagedPort>(&mut self, d: &mut GuardDelivery<P, Proposals>, entry: GuardEntry) {
        self.apply_quiet(entry);
        for &effect in self.table.effects() {
            d.effect(effect);
        }
    }

    fn fence(&self, guard: u64) -> u64 {
        self.table.guard(guard).unwrap().fence
    }

    fn open(&self, guard: u64) -> bool {
        self.table.guard(guard).unwrap().epoch.is_multiple_of(2)
    }

    /// The proposals, then a renewal when due.
    fn serve<P: ManagedPort>(&mut self, d: &mut GuardDelivery<P, Proposals>) {
        let proposed: Vec<GuardEntry> = std::mem::take(&mut *self.proposals.0.lock().unwrap());
        for entry in proposed {
            self.apply(d, entry);
        }
        let now = host_monotonic_ns();
        if self.renewing && now.saturating_sub(self.renewed) >= RENEW {
            self.renewed = now;
            self.apply(d, GuardEntry::Renew { issued: now });
        }
    }
}

fn delivery(
    port: DriverPort,
    cluster: &Cluster,
    guard: u64,
    session: u64,
) -> ReplicatedGuards<Proposals> {
    let config = FollowerConfig::new(REQUESTER, session, SKEW, SLACK, HANDOFF);
    let follower = GuardFollower::new(config, &[guard], LIFETIME, RENEW).unwrap();
    let mut d = GuardDelivery::new(follower, port, cluster.proposals.clone(), &[guard], TIMEOUT);
    d.install(cluster.index, cluster.table.clone());
    d
}

/// The driver's view of `guard`, read in process.
fn view(driver: &mut IpcDriver, guard: GuardHandle) -> ManagedView {
    let id = ManagedId {
        session: 0,
        sequence: 0,
    };
    driver
        .managed_guard(guard, id, ManagedRequest::Read)
        .unwrap()
        .1
}

/// Attaches `port` while serving `driver`.
fn attached(driver: &mut IpcDriver, port: &mut DriverPort) {
    port.attach().unwrap();
    let start = Instant::now();
    while port.attach_state() == AttachState::Pending {
        let _ = driver.do_work().unwrap();
        let _ = port.poll();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "attach unanswered"
        );
    }
    assert_eq!(port.attach_state(), AttachState::Attached);
}

/// Serves the driver, the Cluster and the loop until `done`, at most 10 s.
fn run(
    driver: &mut IpcDriver,
    cluster: &mut Cluster,
    d: &mut ReplicatedGuards<Proposals>,
    guard: GuardHandle,
    done: impl Fn(&Cluster, ManagedView) -> bool,
) {
    let start = Instant::now();
    loop {
        let _ = driver.do_work().unwrap();
        let _ = d.step(host_monotonic_ns());
        cluster.serve(d);
        if done(cluster, view(driver, guard)) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "stuck: {:?}",
            view(driver, guard)
        );
        std::thread::sleep(Duration::from_micros(500));
    }
}

/// A started driver recovers through the Cluster and opens; a close
/// decided by the Cluster closes the driver's word (epoch application);
/// a reopen decided by the Cluster opens it again; and once the agent
/// stops, with no renewal, the driver closes the word itself at the
/// cutoff, before the lease ends (bounded authority loss).
#[test]
fn a_cluster_close_closes_the_driver_and_a_lost_agent_closes_it_at_the_cutoff() {
    let _serial = serial();
    let dir = dir("close");
    let mut driver = driver(&dir);
    let handle = driver.add_managed_guard("replicated").unwrap();
    let g = handle.id();
    let mut cluster = Cluster::new(g);
    let port = connect(&mut driver, &dir);
    let mut d = delivery(port, &cluster, g, 5);
    d.attach().unwrap();

    // Recovery: the follower's token close is applied, then a grant after
    // it, then the operator's reopen; the driver opens.
    // The define is the first close; the token's close is the next.
    let defined = cluster.fence(g);
    run(&mut driver, &mut cluster, &mut d, handle, |c, _| {
        c.fence(g) > defined
    });
    assert_eq!(d.port().attach_state(), AttachState::Attached);
    let fence = cluster.fence(g);
    cluster.apply(
        &mut d,
        GuardEntry::Reopen {
            guard: g,
            fence,
            operation: 1001,
            requester: 1,
            reason: 2,
        },
    );
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        v.word.is_multiple_of(2)
    });
    let opened = view(&mut driver, handle);
    assert!(!opened.latched && opened.live, "{opened:?}");

    // A close decided by the Cluster closes the driver's word.
    let close = GuardEntry::Close {
        guard: g,
        operation: 2001,
        requester: 1,
        reason: 3,
    };
    check_operator_close(&close).unwrap();
    cluster.apply(&mut d, close);
    assert!(!cluster.open(g));
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        v.word == opened.word + 1
    });
    assert!(!driver.guard_state(handle).unwrap().open);

    // A reopen decided by the Cluster opens it again.
    let fence = cluster.fence(g);
    cluster.apply(
        &mut d,
        GuardEntry::Reopen {
            guard: g,
            fence,
            operation: 3001,
            requester: 1,
            reason: 2,
        },
    );
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        v.word == opened.word + 2
    });

    // The agent stops and the Cluster stops renewing: the driver closes
    // the word itself at the cutoff, with nothing from the agent, before
    // the lease's last grant ends.
    let reopened = view(&mut driver, handle);
    let cutoff = reopened.cutoff.unwrap();
    let last_until = cutoff + SKEW + SLACK + HANDOFF;
    drop(d);
    let start = Instant::now();
    loop {
        let _ = driver.do_work().unwrap();
        let v = view(&mut driver, handle);
        if v.latched {
            assert_eq!(v.word, reopened.word + 1, "the latch closed the word");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "never latched: {v:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let latched_at = host_monotonic_ns();
    assert!(
        latched_at <= last_until + SLACK,
        "latched {} ns after the lease ended",
        latched_at.saturating_sub(last_until)
    );
    assert!(!driver.guard_state(handle).unwrap().open);
}

/// A command a previous agent decided is refused once a new agent
/// attaches: its generation is stale (stale reopen rejection).
#[test]
fn a_previous_agents_reopen_is_refused_after_a_new_agent_attaches() {
    let _serial = serial();
    let dir = dir("stale");
    let mut driver = driver(&dir);
    let handle = driver.add_managed_guard("replicated").unwrap();
    let g = handle.id();
    let mut cluster = Cluster::new(g);
    let port = connect(&mut driver, &dir);
    let mut d = delivery(port, &cluster, g, 5);
    d.attach().unwrap();
    // The define is the first close; the token's close is the next.
    let defined = cluster.fence(g);
    run(&mut driver, &mut cluster, &mut d, handle, |c, _| {
        c.fence(g) > defined
    });
    let fence = cluster.fence(g);
    cluster.apply(
        &mut d,
        GuardEntry::Reopen {
            guard: g,
            fence,
            operation: 1001,
            requester: 1,
            reason: 2,
        },
    );
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        v.word.is_multiple_of(2)
    });
    let open = view(&mut driver, handle);

    // The previous agent: attached, it has read the open guard.
    let mut old = connect(&mut driver, &dir);
    attached(&mut driver, &mut old);
    // A new agent attaches: the driver latches and closes the word, and
    // raises the generation.
    let mut new = connect(&mut driver, &dir);
    attached(&mut driver, &mut new);
    let latched = view(&mut driver, handle);
    assert!(
        latched.latched && latched.word == open.word + 1,
        "{latched:?}"
    );
    assert!(latched.generation > open.generation);

    // The previous agent's reopen, decided on the generation it read
    // before the attach, is refused stale and opens nothing.
    let correlation = old
        .send(
            g,
            CommandId::new(5, 1_000),
            Some(ManagedCommand::Reopen {
                word: latched.word,
                generation: open.generation,
            }),
        )
        .unwrap();
    let start = Instant::now();
    let answer = loop {
        let _ = driver.do_work().unwrap();
        if let Some(r) = old
            .poll()
            .into_iter()
            .find(|r| r.correlation == correlation)
        {
            break r;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "unanswered");
    };
    assert_eq!(answer.outcome, Outcome::Refused);
    let after = view(&mut driver, handle);
    assert!(after.latched && !after.word.is_multiple_of(2), "{after:?}");
    let (outcome, _) = driver
        .managed_guard(
            handle,
            ManagedId {
                session: 5,
                sequence: 1_001,
            },
            ManagedRequest::Command(karyos_protocol::cnc::ManagedCommand::Reopen {
                word: latched.word,
                generation: open.generation,
            }),
        )
        .unwrap();
    assert_eq!(outcome, ManagedOutcome::Stale);
}

/// An agent whose `σ` differs from the driver's sends no command: every
/// managed guard stays latched (design §4, the agent reads the driver's
/// `σ` at attach).
#[test]
fn an_agent_with_another_handoff_bound_sends_no_command() {
    let _serial = serial();
    let dir = dir("sigma");
    let mut driver = driver(&dir);
    let handle = driver.add_managed_guard("replicated").unwrap();
    // An agent that pays twice the driver's σ.
    let mut port = DriverPort::new(client(&mut driver, &dir), 2 * HANDOFF, SLACK);
    port.attach().unwrap();
    let start = Instant::now();
    while port.attach_state() == AttachState::Pending {
        let _ = driver.do_work().unwrap();
        let _ = port.poll();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "attach unanswered"
        );
    }
    assert_eq!(
        port.attach_state(),
        AttachState::HandoffMismatch { driver: HANDOFF }
    );
    let refused = port.send(
        handle.id(),
        CommandId::new(5, 1),
        Some(ManagedCommand::Invalidate { generation: 1 }),
    );
    assert!(
        matches!(refused, Err(PortError::NotAttached)),
        "{refused:?}"
    );
    assert!(view(&mut driver, handle).latched);
}

/// An agent whose `θ` is below the driver's sends no command: its cutoff
/// margin would not pay for the driver's latch delay (design §2, the agent
/// reads the driver's `θ` at attach, karyos#683 stage 2c).
#[test]
fn an_agent_with_a_smaller_cutoff_slack_sends_no_command() {
    let _serial = serial();
    let dir = dir("theta");
    let mut driver = driver(&dir);
    let handle = driver.add_managed_guard("replicated").unwrap();
    let theta = DriverConfig::default().guard_cutoff_slack;
    let mut port = DriverPort::new(client(&mut driver, &dir), HANDOFF, theta - 1);
    port.attach().unwrap();
    let start = Instant::now();
    while port.attach_state() == AttachState::Pending {
        let _ = driver.do_work().unwrap();
        let _ = port.poll();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "attach unanswered"
        );
    }
    assert_eq!(
        port.attach_state(),
        AttachState::SlackMismatch { driver: theta }
    );
    let refused = port.send(
        handle.id(),
        CommandId::new(5, 1),
        Some(ManagedCommand::Invalidate { generation: 1 }),
    );
    assert!(
        matches!(refused, Err(PortError::NotAttached)),
        "{refused:?}"
    );
    assert!(view(&mut driver, handle).latched);
}

/// A member's ingress stream: an exclusive stream guarded by `guard`,
/// the guarded publication a gateway reaches the leader over (SPEC.md
/// §20.1, one per gateway instance, member and destination).
fn ingress_stream(driver: &mut IpcDriver, stream_id: i32, guard: GuardHandle) -> StreamHandle {
    let handle = driver
        .add_stream(StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 6,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: karyos_sys::log_buffer::LossPolicy::Hold,
            conflation: None,
        })
        .unwrap();
    driver.guard_stream(handle, guard, 4, None).unwrap();
    handle
}

/// R-CORE-6a (karyos#743): a guard close the Cluster decides on a
/// member's ingress publication cuts that member's traffic end to end.
/// Two members each reach the leader over their own guarded publication,
/// with two ingress sessions on the first; the Cluster's close of the
/// first member's replicated guard reaches its driver through the agent's
/// delivery loop, which gates that publication, the one both its
/// sessions share, and keeps it gated, while the other member's traffic still flows.
#[test]
fn a_replicated_close_on_the_ingress_publication_cuts_the_members_traffic() {
    let _serial = serial();
    let dir = dir("ingress");
    let mut driver = driver(&dir);
    let handle = driver.add_managed_guard("member-a").unwrap();
    let g = handle.id();
    let a = ingress_stream(&mut driver, 2, handle);
    // The other member's publication, under its own (local) guard.
    let other = driver.add_guard("member-b").unwrap();
    let b = ingress_stream(&mut driver, 3, other);
    driver.reopen_guard(other, 1, 1).unwrap();

    // The ingress sessions: two on member A's publication, one on B's.
    let config = IngressConfig {
        sessions: 4,
        lanes: 2,
    };
    let mut ingress = Ingress::new(config, |_: &Candidate<'_>| Verdict::Admit).unwrap();
    let pa = Publication(2);
    let pb = Publication(3);
    for (route, client) in [
        (
            Route {
                publication: pa,
                session: 1,
            },
            11,
        ),
        (
            Route {
                publication: pa,
                session: 2,
            },
            12,
        ),
        (
            Route {
                publication: pb,
                session: 1,
            },
            21,
        ),
    ] {
        ingress.open(route, client, 2).unwrap();
    }
    assert_eq!(ingress.sessions(pa).count(), 2);

    // The Cluster recovers the guard and reopens it: member A may send.
    let mut cluster = Cluster::new(g);
    let port = connect(&mut driver, &dir);
    let mut d = delivery(port, &cluster, g, 5);
    d.attach().unwrap();
    let defined = cluster.fence(g);
    run(&mut driver, &mut cluster, &mut d, handle, |c, _| {
        c.fence(g) > defined
    });
    let fence = cluster.fence(g);
    cluster.apply(
        &mut d,
        GuardEntry::Reopen {
            guard: g,
            fence,
            operation: 1001,
            requester: 1,
            reason: 2,
        },
    );
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        v.word.is_multiple_of(2)
    });
    let mut member_a = driver.publication(a).unwrap();
    let mut member_b = driver.publication(b).unwrap();
    for publication in [&mut member_a, &mut member_b] {
        assert!(matches!(
            publication.offer(b"order").unwrap(),
            OfferOutcome::Accepted { .. }
        ));
    }

    // The Cluster closes member A's guard: the close reaches the driver
    // through the agent and gates A's publication, every session on it.
    let close = GuardEntry::Close {
        guard: g,
        operation: 2001,
        requester: 1,
        reason: 3,
    };
    check_operator_close(&close).unwrap();
    cluster.apply(&mut d, close);
    run(&mut driver, &mut cluster, &mut d, handle, |_, v| {
        !v.word.is_multiple_of(2)
    });
    assert!(!driver.guard_state(handle).unwrap().open);
    // Each of A's sessions sends over the publication they share, so the
    // gate cuts both: a request on either route is refused by the transport.
    let sessions_a: Vec<u64> = ingress.sessions(pa).collect();
    assert_eq!(sessions_a, [1, 2]);
    for _session in &sessions_a {
        assert_eq!(member_a.offer(b"order").unwrap(), OfferOutcome::Gated);
    }
    // The gate holds: further delivery rounds bring no stale reopen.
    for _ in 0..50 {
        let _ = driver.do_work().unwrap();
        let _ = d.step(host_monotonic_ns());
        cluster.serve(&mut d);
        std::thread::sleep(Duration::from_micros(500));
    }
    assert!(!driver.guard_state(handle).unwrap().open);
    assert!(!view(&mut driver, handle).word.is_multiple_of(2));
    assert_eq!(member_a.offer(b"order").unwrap(), OfferOutcome::Gated);
    // Member B's traffic still flows, and its session still routes.
    assert!(matches!(
        member_b.offer(b"order").unwrap(),
        OfferOutcome::Accepted { .. }
    ));
    assert!(
        ingress
            .route_response(
                21,
                Route {
                    publication: pb,
                    session: 1
                }
            )
            .is_ok()
    );
}
