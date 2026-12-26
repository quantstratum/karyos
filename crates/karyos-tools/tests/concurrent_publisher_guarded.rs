// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for guarded concurrent publisher controls
//! through the public `karyos` facade (`ConcurrentPublisher`,
//! `ConcurrentPublisherClaim`, `Client`) with `karyos_driver` used only on the
//! driver side for setup and independent observation (karyos#1480).
//!
//! Coverage and honest limits:
//! - In-process `EmbeddedDriver` + `Client::with_conductor` refuses guarded
//!   publications (`ErrorCode::InvalidPublicationMode`), because in-process
//!   command-ring hand-over does not grant the guard binding regions (G-x2 /
//!   G-x3). The embedded tests verify that refusal directly, contrast unguarded
//!   `P` slot reuse across explicit removals, and exercise expired and
//!   forgotten claims with a manual `MonotonicClock` under default liveness.
//! - On Linux, `EmbeddedDriver::<SharedTerms>::with_ipc` + public
//!   `Client::connect` supports guarded concurrent streams end to end over the
//!   real admission socket: `H` writer quota exhaustion across explicit
//!   removals, refusal to switch client (`GC-7-client`), outcome isolation and
//!   guard close via `poll_outcomes_on`, expired and forgotten claims
//!   (distinguishing genuine client abort from driver deadline), and actual
//!   driver-side export/detach counts (4 per guarded handle, 1 per subscriber).
//! - `karyosd --stream` currently configures exclusive streams only and has no
//!   public CLI flag for concurrent streams, so guarded concurrent IPC tests
//!   run against `EmbeddedDriver::<SharedTerms>::with_ipc`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use karyos::{
    Accepted, Client, ClientError, ConcurrentPublisher, ConcurrentPublisherClaim, Context,
    ErrorCode, IdleStrategy, Lane, MessageLength, MessageLimit, OfferError, StreamId, Subscription,
    TermBytes,
};
use karyos_driver::{
    DriverConfig, DriverError, EmbeddedDriver, LocalPublication, LocalStreamConfig, LossPolicy,
    MonotonicClock,
};
use karyos_sys::alloc_count::{CountingAllocator, count};
use karyos_sys::counters::{CellRead, CountersReader};

/// Counts the calling thread's allocations in the no allocation tests.
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const MIN_TERM: u32 = 65_536;
const MTU: u32 = 1408;
/// Well below `DriverConfig::default().client_liveness_timeout` (10 s), so
/// advancing the manual clock past a claim deadline preserves configured
/// liveness while exceeding `heartbeat_interval` (100 ms).
const CLAIM_DEADLINE_NS: u64 = 100_000_000;
const INITIAL_CLOCK_NS: u64 = 1_000_000;
const CONTEXT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Deterministic monotonic clock shared between the test thread and the
/// background driver thread. Time advances only when the test asks for it.
#[derive(Debug, Clone)]
struct ManualClock(Arc<AtomicU64>);

impl ManualClock {
    fn new() -> Self {
        Self(Arc::new(AtomicU64::new(INITIAL_CLOCK_NS)))
    }

    fn advance(&self, delta: u64) -> u64 {
        self.0.fetch_add(delta, Ordering::AcqRel) + delta
    }
}

impl MonotonicClock for ManualClock {
    fn now(&mut self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

fn concurrent_config(stream_id: i32, publishers: u8) -> LocalStreamConfig {
    LocalStreamConfig {
        stream_id: StreamId::new(stream_id),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: MIN_TERM,
        spare_slots: publishers.saturating_add(4),
        max_subscribers: 4,
        mtu: MTU,
        max_reserved: MIN_TERM / 16,
        claim_deadline: CLAIM_DEADLINE_NS,
        publication: LocalPublication::Concurrent {
            publishers,
            allow_non_lse: true,
        },
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

fn context() -> Context {
    Context::builder()
        .idle_strategy(IdleStrategy::Yield)
        .timeout(CONTEXT_TIMEOUT)
        .build()
        .unwrap()
}

fn invalid_lane() -> Lane {
    Lane::try_new(1).unwrap()
}

fn counter(reader: &CountersReader, label: &str) -> u64 {
    (0..reader.capacity())
        .find_map(|index| match reader.read(index) {
            CellRead::Allocated {
                metadata, value, ..
            } if metadata.label() == label.as_bytes() => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("driver counter {label:?} not found"))
}

fn wait_counter(
    reader: &CountersReader,
    label: &str,
    mut predicate: impl FnMut(u64) -> bool,
) -> u64 {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let value = counter(reader, label);
        if predicate(value) {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for driver counter {label:?} (last value: {value})"
        );
        std::thread::yield_now();
    }
}

fn retry_offer<T: TermBytes>(publisher: &mut ConcurrentPublisher<T>, payload: &[u8]) -> Accepted {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match publisher.offer(payload) {
            Ok(accepted) => return accepted,
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(Instant::now() < deadline, "offer timed out");
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected offer error: {other:?}"),
        }
    }
}

fn with_claim<T: TermBytes, R>(
    publisher: &mut ConcurrentPublisher<T>,
    length: MessageLength,
    mut use_claim: impl FnMut(ConcurrentPublisherClaim<'_, T>) -> R,
) -> R {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match publisher.try_claim(length) {
            Ok(claim) => return use_claim(claim),
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(Instant::now() < deadline, "claim timed out");
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected claim error: {other:?}"),
        }
    }
}

fn poll_exact<T: TermBytes>(
    sub: &mut Subscription<T>,
    count: usize,
    mut on_idle: impl FnMut(),
) -> Vec<Vec<u8>> {
    let mut received = Vec::with_capacity(count);
    let deadline = Instant::now() + TIMEOUT;
    while received.len() < count {
        on_idle();
        let _ = sub
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                MessageLimit::new(32),
            )
            .unwrap();
        if received.len() < count {
            assert!(
                Instant::now() < deadline,
                "poll timed out after {}/{} messages",
                received.len(),
                count
            );
            std::thread::yield_now();
        }
    }
    received
}

/// Panic-safe RAII runner for an in-process `EmbeddedDriver` with a manual
/// clock and lock-free counter observation. Uses no pause mutex or condvar so
/// unwinding cannot double-panic or deadlock.
struct EmbeddedFixture {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<(), DriverError>>>,
    clock: ManualClock,
    counters: CountersReader,
}

impl EmbeddedFixture {
    fn start<R: Send + 'static>(
        init: impl FnOnce(&mut EmbeddedDriver) -> Result<R, DriverError> + Send + 'static,
    ) -> (Self, R) {
        let clock = ManualClock::new();
        let driver_clock = clock.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::sync_channel(1);

        let handle = std::thread::spawn(move || {
            let mut driver =
                EmbeddedDriver::with_clock(DriverConfig::default(), Box::new(driver_clock))?;
            let counters = driver.counters();
            let result = init(&mut driver)?;
            if tx.send((counters, result)).is_err() {
                return Ok(());
            }
            while !flag.load(Ordering::Acquire) {
                if driver.do_work()? == 0 {
                    std::thread::yield_now();
                }
            }
            Ok(())
        });

        match rx.recv_timeout(TIMEOUT) {
            Ok((counters, result)) => (
                Self {
                    stop,
                    handle: Some(handle),
                    clock,
                    counters,
                },
                result,
            ),
            Err(err) => {
                stop.store(true, Ordering::Release);
                match handle.join() {
                    Ok(Ok(())) => panic!("driver thread exited before sending ready: {err}"),
                    Ok(Err(driver_err)) => panic!("driver init failed: {driver_err}"),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            match handle.join() {
                Ok(res) => res.unwrap(),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    }
}

impl Drop for EmbeddedFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let joined = handle.join();
            if !std::thread::panicking() {
                match joined {
                    Ok(res) => res.unwrap(),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        }
    }
}

/// In-process command-ring hand-over has no guard binding grant (G-x2 / G-x3),
/// so `EmbeddedDriver` refuses `add_concurrent_publisher` on a guarded stream
/// with `InvalidPublicationMode`. Guarded concurrent publishing requires Linux
/// IPC admission (`linux_ipc` module below).
#[test]
fn embedded_guarded_concurrent_stream_is_refused_for_in_process_client() {
    let stream_id = StreamId::new(2001);
    let (fixture, conductor) = EmbeddedFixture::start(move |driver| {
        let stream = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let guard = driver.add_guard("orders")?;
        driver.guard_stream(stream, guard, 4, None)?;
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        driver.connect()
    });

    let mut client = Client::with_conductor(conductor, context());
    let err = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Refused {
                code: ErrorCode::InvalidPublicationMode,
                ..
            }
        ),
        "expected InvalidPublicationMode for in-process guarded concurrent stream, got {err:?}"
    );
    assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

    drop(client);
    fixture.stop();
}

/// Unguarded concurrent streams reuse raw `P` publisher slots across explicit
/// removals and allow another client to take a freed slot, contrasting with
/// guarded `H` quota exhaustion and `GC-7-client` policy on Linux IPC.
#[test]
fn embedded_unguarded_concurrent_publisher_reuses_p_slot_across_explicit_removals() {
    let stream_id = StreamId::new(2002);
    let (fixture, (c1, c2)) = EmbeddedFixture::start(move |driver| {
        let _stream = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        Ok((driver.connect()?, driver.connect()?))
    });

    let mut client1 = Client::with_conductor(c1, context());
    let mut client2 = Client::with_conductor(c2, context());
    let mut sub = client1.add_subscription("karyos:ipc", stream_id).unwrap();

    let pub_a = client1
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let pub_b = client1
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    assert!(matches!(
        client1.add_concurrent_publisher("karyos:ipc", stream_id),
        Err(ClientError::Refused {
            code: ErrorCode::PublicationTaken,
            ..
        })
    ));

    // Explicit removal frees the raw `P` slot for reuse on the same client.
    client1.remove_concurrent_publisher(pub_b);
    assert_eq!(client1.publication_releases_failed(), 0);
    let deadline = Instant::now() + TIMEOUT;
    let mut pub_c = loop {
        match client1.add_concurrent_publisher("karyos:ipc", stream_id) {
            Ok(publisher) => break publisher,
            Err(ClientError::Refused {
                code: ErrorCode::PublicationTaken,
                ..
            }) => {
                assert!(Instant::now() < deadline, "P slot never freed after remove");
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected reacquire error: {other:?}"),
        }
    };
    let _ = retry_offer(&mut pub_c, b"reused-p-same-client");

    // Another client can also take a freed unguarded slot.
    client1.remove_concurrent_publisher(pub_a);
    assert_eq!(client1.publication_releases_failed(), 0);
    let deadline = Instant::now() + TIMEOUT;
    let mut pub_other = loop {
        match client2.add_concurrent_publisher("karyos:ipc", stream_id) {
            Ok(publisher) => break publisher,
            Err(ClientError::Refused {
                code: ErrorCode::PublicationTaken,
                ..
            }) => {
                assert!(Instant::now() < deadline, "P slot never freed for client2");
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected client2 acquire error: {other:?}"),
        }
    };
    let _ = retry_offer(&mut pub_other, b"reused-p-other-client");

    let received = poll_exact(&mut sub, 2, || {
        let _ = client1.poll();
        let _ = client2.poll();
    });
    assert_eq!(received.len(), 2);
    assert!(received.iter().any(|m| m == b"reused-p-same-client"));
    assert!(received.iter().any(|m| m == b"reused-p-other-client"));
    assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

    client1.remove_concurrent_publisher(pub_c);
    client2.remove_concurrent_publisher(pub_other);
    assert_eq!(client1.publication_releases_failed(), 0);
    assert_eq!(client2.publication_releases_failed(), 0);
    drop(sub);
    drop(client1);
    drop(client2);
    fixture.stop();
}

/// Uses a manual `MonotonicClock` with default liveness to distinguish genuine
/// client-side aborts of forgotten claims from driver deadline aborts, and
/// checks an expired claim plus a forgotten claim after driver abort before
/// invalid lane, zero poll, and nonzero poll.
#[test]
fn embedded_expired_and_forgotten_claims_distinguish_client_abort_from_driver_deadline() {
    let stream_id = StreamId::new(2003);
    let (fixture, conductor) = EmbeddedFixture::start(move |driver| {
        let _stream = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        driver.connect()
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let mut publisher = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let len = MessageLength::try_new(16).unwrap();

    // 1. Expired claim: observe outstanding claim before advancing clock, then
    //    advance past claim_deadline so the driver aborts it.
    with_claim(&mut publisher, len, |mut claim| {
        let expired_pos = claim.position();
        claim.payload().fill(0xAA);
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
        assert_eq!(counter(&fixture.counters, "claims aborted at deadline"), 0);

        fixture.clock.advance(CLAIM_DEADLINE_NS + 1);
        let _ = wait_counter(&fixture.counters, "claims aborted at deadline", |v| v == 1);
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);
        assert_eq!(
            claim.commit(),
            Err(OfferError::Aborted {
                lane: Lane::ZERO,
                position: expired_pos,
            })
        );
    });
    let _ = client.poll();

    // 2. Genuine client abort of forgotten claims (clock NOT advanced) before
    //    invalid lane, zero poll, and nonzero poll.
    for trigger in 0..3 {
        with_claim(&mut publisher, len, |claim| {
            std::mem::forget(claim);
        });
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
        let aborts_before = counter(&fixture.counters, "claims aborted at deadline");

        let mut invoked = 0usize;
        match trigger {
            0 => assert_eq!(
                publisher.poll_outcomes_on(invalid_lane(), 8, |_, _| invoked += 1),
                Err(OfferError::InvalidLane {
                    lane: invalid_lane()
                })
            ),
            1 => assert_eq!(
                publisher.poll_outcomes_on(Lane::ZERO, 0, |_, _| invoked += 1),
                Ok(0)
            ),
            2 => assert_eq!(
                publisher.poll_outcomes_on(Lane::ZERO, 8, |_, _| invoked += 1),
                Ok(0)
            ),
            _ => unreachable!(),
        }
        assert_eq!(invoked, 0);
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);
        assert_eq!(
            counter(&fixture.counters, "claims aborted at deadline"),
            aborts_before,
            "forgotten claim abort must come from client, not driver deadline"
        );
    }

    // 3. Forgotten claims AFTER driver deadline abort, directly before invalid
    //    lane, zero poll, and nonzero poll.
    for trigger in 0..3 {
        with_claim(&mut publisher, len, |claim| {
            std::mem::forget(claim);
        });
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
        let aborts_before = counter(&fixture.counters, "claims aborted at deadline");
        fixture.clock.advance(CLAIM_DEADLINE_NS + 1);
        let _ = wait_counter(&fixture.counters, "claims aborted at deadline", |v| {
            v == aborts_before + 1
        });
        let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);

        let mut invoked = 0usize;
        match trigger {
            0 => assert_eq!(
                publisher.poll_outcomes_on(invalid_lane(), 8, |_, _| invoked += 1),
                Err(OfferError::InvalidLane {
                    lane: invalid_lane()
                })
            ),
            1 => assert_eq!(
                publisher.poll_outcomes_on(Lane::ZERO, 0, |_, _| invoked += 1),
                Ok(0)
            ),
            2 => assert_eq!(
                publisher.poll_outcomes_on(Lane::ZERO, 8, |_, _| invoked += 1),
                Ok(0)
            ),
            _ => unreachable!(),
        }
        assert_eq!(invoked, 0);
        assert_eq!(
            counter(&fixture.counters, "claims aborted at deadline"),
            aborts_before + 1
        );
        let _ = client.poll();
    }

    // 4. Subsequent offer delivers cleanly and no aborted/forgotten claim leaked.
    let _ = retry_offer(&mut publisher, b"still-healthy");
    let received = poll_exact(&mut sub, 1, || {
        let _ = client.poll();
    });
    assert_eq!(received, vec![b"still-healthy".to_vec()]);
    assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

    client.remove_concurrent_publisher(publisher);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    fixture.stop();
}

/// Runs `call` and fails if this thread allocated or freed in it.
fn without_allocating<R>(what: &str, call: impl FnOnce() -> R) -> R {
    let (result, operations) = count(call);
    assert_eq!(operations, 0, "{what} allocated or freed");
    result
}

/// Every publishing operation of `publisher`, connected and warm, with none
/// allocating or freeing: an offer, a commit, an abort, a drop and a
/// forgotten claim with the refusal that resolves it. Four blocks and one
/// message more than it is called with.
fn publish_without_allocating<T: TermBytes>(publisher: &mut ConcurrentPublisher<T>) {
    let length = MessageLength::try_new(8).unwrap();
    let _ = without_allocating("an offer", || publisher.offer(b"no alloc")).unwrap();
    let _ = without_allocating("a commit", || {
        let mut claim = publisher.try_claim(length)?;
        claim.payload().fill(1);
        claim.commit()
    })
    .unwrap();
    without_allocating("an abort", || {
        publisher
            .try_claim(length)
            .map(ConcurrentPublisherClaim::abort)
    })
    .unwrap();
    without_allocating("a dropped claim", || publisher.try_claim(length).map(drop)).unwrap();
    without_allocating("a forgotten claim", || {
        publisher.try_claim(length).map(std::mem::forget)
    })
    .unwrap();
    assert_eq!(
        without_allocating("its resolution", || publisher
            .offer_on(invalid_lane(), b"no")),
        Err(OfferError::InvalidLane {
            lane: invalid_lane()
        })
    );
}

/// ADR-0140, "Consequences": the data path of a granted publisher allocates
/// nothing, counted apart from its registration.
#[test]
fn embedded_data_path_allocates_nothing_after_registration() {
    let stream_id = StreamId::new(2004);
    let (fixture, conductor) = EmbeddedFixture::start(move |driver| {
        let _ = driver.declare_stream(concurrent_config(stream_id.get(), 1))?;
        driver.connect()
    });
    let mut client = Client::with_conductor(conductor, context());
    let mut publisher = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    assert_eq!(
        without_allocating("an unconnected offer", || publisher.offer(b"no")),
        Err(OfferError::NotConnected)
    );
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let _ = retry_offer(&mut publisher, b"warm");
    publish_without_allocating(&mut publisher);
    assert_eq!(
        without_allocating("an unguarded poll", || publisher.poll_outcomes_on(
            Lane::ZERO,
            8,
            |_, _| {}
        )),
        Ok(0)
    );
    assert_eq!(
        poll_exact(&mut sub, 3, || {}),
        [b"warm".to_vec(), b"no alloc".to_vec(), vec![1; 8]]
    );
    client.remove_concurrent_publisher(publisher);
    drop(sub);
    drop(client);
    fixture.stop();
}

#[cfg(unix)]
#[path = "support/private_ipc_dir.rs"]
mod private_dir;

#[cfg(target_os = "linux")]
mod linux_ipc {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use karyos::{
        Client, ClientError, ConcurrentPublisher, Context, ErrorCode, IdleStrategy, Lane,
        MessageLength, OfferError, OutcomeKind, OutcomeRecord, RemoteClient, SharedTerms, StreamId,
        Subscription,
    };
    use karyos_driver::{
        DEFAULT_MAX_TOOLS, DriverConfig, DriverError, EmbeddedDriver, GuardHandle, GuardRate,
        IpcConfig,
    };
    use karyos_sys::counters::CountersReader;
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    use super::private_dir::IpcDir;
    use super::{
        CLAIM_DEADLINE_NS, CONTEXT_TIMEOUT, ManualClock, TIMEOUT, concurrent_config, counter,
        invalid_lane, poll_exact, publish_without_allocating, retry_offer, wait_counter,
        with_claim, without_allocating,
    };

    const EXPORTS_PER_GUARDED_HANDLE: u64 = 4;
    const EXPORTS_PER_SUBSCRIBER: u64 = 1;
    /// Two guarded handles (4 exports each) plus one subscriber (1 export) = 9
    /// exports minimum; 16 gives clean headroom while staying bounded.
    const IPC_MAX_EXPORTS_PER_CLIENT: usize = 16;
    const GUARD_EPOCH: u64 = 2;
    /// `AbortReason::GUARD_CLOSED` (guards-and-abort.md, G4).
    const REASON_GUARD_CLOSED: u64 = 1;
    /// `AbortReason::WRITER_ABORTED` (guards-and-abort.md, G4).
    const REASON_WRITER_ABORTED: u64 = 6;
    /// 32-byte frame header plus 1..=32-byte payload, aligned to 32-byte
    /// `FRAME_ALIGNMENT` = 64 bytes.
    const ALIGNED_EXTENT: u64 = 64;
    const EXTRA_OUTCOME_POLLS: usize = 4;

    enum DriverAction {
        CloseGuard {
            guard: GuardHandle,
            operation: u64,
            reply: mpsc::SyncSender<Result<(), DriverError>>,
        },
        /// Answered between two cycles of the driver.
        BetweenCycles { reply: mpsc::SyncSender<()> },
    }

    /// Panic-safe RAII runner for a Linux IPC `EmbeddedDriver<SharedTerms>`
    /// with a manual clock, lock-free counter observation, and a channel for
    /// driver-side guard control.
    struct IpcFixture {
        stop: Arc<AtomicBool>,
        actions: mpsc::Sender<DriverAction>,
        handle: Option<JoinHandle<Result<(), DriverError>>>,
        clock: ManualClock,
        counters: CountersReader,
        dir: IpcDir,
        guard: GuardHandle,
    }

    impl IpcFixture {
        fn start_guarded(tag: &str, stream_id: StreamId, publishers: u8, messages: u64) -> Self {
            Self::start_rated(tag, stream_id, publishers, messages, None)
        }

        /// As [`Self::start_guarded`], with a rate limit on the publication.
        fn start_rated(
            tag: &str,
            stream_id: StreamId,
            publishers: u8,
            messages: u64,
            rate: Option<GuardRate>,
        ) -> Self {
            let dir = IpcDir::new(tag);
            let driver_path = dir.path().to_path_buf();
            let clock = ManualClock::new();
            let driver_clock = clock.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let (action_tx, action_rx) = mpsc::channel::<DriverAction>();
            let (ready_tx, ready_rx) = mpsc::sync_channel(1);

            let handle = std::thread::spawn(move || {
                let mut driver: EmbeddedDriver<SharedTerms> = EmbeddedDriver::with_ipc(
                    DriverConfig::default(),
                    IpcConfig {
                        dir: driver_path,
                        max_pending_hellos: 4,
                        hello_timeout: 5_000_000_000,
                        max_outbound_per_client: 16,
                        fetch_deadline: 5_000_000_000,
                        max_exports_per_client: IPC_MAX_EXPORTS_PER_CLIENT,
                        max_fetches_per_client: 4,
                        max_regions_per_fetch: 4,
                        max_fetch_bytes: 1 << 30,
                        max_tools: DEFAULT_MAX_TOOLS,
                        client_send_buffer: None,
                    },
                    Box::new(driver_clock),
                )?;
                let stream =
                    driver.declare_stream(concurrent_config(stream_id.get(), publishers))?;
                // Add a second guard first so the stream's guard is not word 0.
                let _other = driver.add_guard("other")?;
                let guard = driver.add_guard("orders")?;
                driver.guard_stream(stream, guard, messages, rate)?;
                assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
                let counters = driver.counters();
                if ready_tx.send((counters, guard)).is_err() {
                    return Ok(());
                }
                while !flag.load(Ordering::Acquire) {
                    while let Ok(action) = action_rx.try_recv() {
                        match action {
                            DriverAction::CloseGuard {
                                guard,
                                operation,
                                reply,
                            } => {
                                let res = driver.close_guard(guard, operation).map(|_| ());
                                let _ = reply.send(res);
                            }
                            DriverAction::BetweenCycles { reply } => {
                                let _ = reply.send(());
                            }
                        }
                    }
                    if driver.do_work()? == 0 {
                        std::thread::yield_now();
                    }
                }
                Ok(())
            });

            match ready_rx.recv_timeout(TIMEOUT) {
                Ok((counters, guard)) => Self {
                    stop,
                    actions: action_tx,
                    handle: Some(handle),
                    clock,
                    counters,
                    dir,
                    guard,
                },
                Err(err) => {
                    stop.store(true, Ordering::Release);
                    match handle.join() {
                        Ok(Ok(())) => panic!("IPC driver exited before ready: {err}"),
                        Ok(Err(driver_err)) => panic!("IPC driver init failed: {driver_err}"),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            }
        }

        fn connect(&self) -> Client<RemoteClient> {
            let ctx = Context::builder()
                .dir(self.dir.path())
                .idle_strategy(IdleStrategy::Yield)
                .timeout(CONTEXT_TIMEOUT)
                .build()
                .unwrap();
            Client::connect(ctx).unwrap()
        }

        fn close_guard(&self, operation: u64) {
            let (tx, rx) = mpsc::sync_channel(1);
            self.actions
                .send(DriverAction::CloseGuard {
                    guard: self.guard,
                    operation,
                    reply: tx,
                })
                .unwrap();
            rx.recv_timeout(TIMEOUT).unwrap().unwrap();
        }

        /// Waits until the driver has ended the cycle it was in, so that its
        /// gauges tell all it has seen so far.
        fn wait_cycle_end(&self) {
            let (reply, ended) = mpsc::sync_channel(1);
            self.actions
                .send(DriverAction::BetweenCycles { reply })
                .unwrap();
            ended.recv_timeout(TIMEOUT).unwrap();
        }

        fn stop(mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                match handle.join() {
                    Ok(res) => res.unwrap(),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        }
    }

    impl Drop for IpcFixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let joined = handle.join();
                if !std::thread::panicking() {
                    match joined {
                        Ok(res) => res.unwrap(),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            }
        }
    }

    fn poll_outcomes_checked(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        limit: usize,
        out: &mut Vec<(u64, OutcomeRecord)>,
    ) -> usize {
        let before = out.len();
        let delivered = publisher
            .poll_outcomes_on(Lane::ZERO, limit, |seq, record| out.push((seq, record)))
            .unwrap();
        assert_eq!(
            delivered,
            out.len() - before,
            "poll_outcomes_on return count must match callback invocations"
        );
        assert!(
            delivered <= limit,
            "poll_outcomes_on delivered {delivered} > limit {limit}"
        );
        delivered
    }

    fn outcomes_until(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        client: &mut Client<RemoteClient>,
        mut done: impl FnMut(&[(u64, OutcomeRecord)]) -> bool,
    ) -> Vec<(u64, OutcomeRecord)> {
        let mut records = Vec::new();
        let deadline = Instant::now() + TIMEOUT;
        while !done(&records) {
            let _ = client.poll();
            let _ = poll_outcomes_checked(publisher, 64, &mut records);
            if !done(&records) {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for outcome records (saw {records:?})"
                );
                std::thread::yield_now();
            }
        }
        records
    }

    fn assert_no_extra_outcomes(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        client: &mut Client<RemoteClient>,
    ) {
        let mut unexpected = Vec::new();
        for _ in 0..EXTRA_OUTCOME_POLLS {
            let _ = client.poll();
            let count = poll_outcomes_checked(publisher, 8, &mut unexpected);
            assert_eq!(count, 0, "unexpected extra outcomes: {unexpected:?}");
            assert!(unexpected.is_empty());
            std::thread::yield_now();
        }
    }

    fn assert_submitted_record(
        actual: (u64, OutcomeRecord),
        expected_seq: u64,
        expected_start: u64,
        expected_end: u64,
        expected_epoch: u64,
    ) {
        let (seq, record) = actual;
        assert_eq!(seq, expected_seq, "unexpected Submitted sequence");
        assert_eq!(record.kind, OutcomeKind::Submitted);
        assert_eq!(record.lane, 0);
        assert_eq!(record.receiver, 0);
        assert_eq!(record.start, expected_start);
        assert_eq!(record.end, expected_end);
        assert_eq!(record.epoch, expected_epoch);
        assert_eq!(record.reason, 0);
        assert_eq!(record.lost, 0);
    }

    fn assert_aborted_record(
        actual: (u64, OutcomeRecord),
        expected_seq: u64,
        expected_start: u64,
        expected_end: u64,
        expected_epoch: u64,
        expected_reason: u64,
    ) {
        let (seq, record) = actual;
        assert_eq!(seq, expected_seq, "unexpected Aborted sequence");
        assert_eq!(record.kind, OutcomeKind::Aborted);
        assert_eq!(record.lane, 0);
        assert_eq!(record.receiver, 0);
        assert_eq!(record.start, expected_start);
        assert_eq!(record.end, expected_end);
        assert_eq!(record.epoch, expected_epoch);
        assert_eq!(record.reason, expected_reason);
        assert_eq!(record.lost, 0);
    }

    fn assert_ended_record(
        actual: (u64, OutcomeRecord),
        expected_seq: u64,
        expected_pos: u64,
        expected_epoch: u64,
        expected_reason: u64,
    ) {
        let (seq, record) = actual;
        assert_eq!(seq, expected_seq, "unexpected Ended sequence");
        assert_eq!(record.kind, OutcomeKind::Ended);
        assert_eq!(record.lane, 0);
        assert_eq!(record.receiver, 0);
        assert_eq!(record.start, expected_pos);
        assert_eq!(record.end, expected_pos);
        assert_eq!(record.epoch, expected_epoch);
        assert_eq!(record.reason, expected_reason);
        assert_eq!(record.lost, 0);
    }

    fn wait_guard_handles_exhausted(
        client: &mut Client<RemoteClient>,
        stream_id: StreamId,
        expected_detail: u64,
    ) {
        let deadline = Instant::now() + TIMEOUT;
        let exhausted = loop {
            match client.add_concurrent_publisher("karyos:ipc", stream_id) {
                Err(ClientError::Refused {
                    code: ErrorCode::PublicationTaken,
                    ..
                }) => {
                    assert!(
                        Instant::now() < deadline,
                        "raw P slot never freed after grants detached"
                    );
                    std::thread::yield_now();
                }
                Err(other) => break other,
                Ok(_) => {
                    panic!("guarded H = {expected_detail} quota must not allow another handle")
                }
            }
        };
        assert_eq!(
            exhausted,
            ClientError::Refused {
                code: ErrorCode::GuardHandlesExhausted,
                detail: expected_detail,
            }
        );
    }

    /// Guarded concurrent writer quota `H` exhausts across explicit removals
    /// on the same client (distinct from unguarded `P` reuse), another client
    /// is refused under guard policy (`GC-7-client`) even while slots are free,
    /// outcomes stay isolated per handle with exact sequences and skipped-record
    /// budget accounting, guard close emits a single `Ended` record, and actual
    /// grants detach at the driver (4 per guarded handle, 1 per subscriber).
    #[test]
    fn ipc_guarded_concurrent_quota_h_exhausts_across_removals_and_refuses_client_switch() {
        let stream_id = StreamId::new(2101);
        let fixture = IpcFixture::start_guarded("quota", stream_id, 2, 4);

        let mut client1 = fixture.connect();
        let mut client2 = fixture.connect();

        let mut sub: Subscription<SharedTerms> =
            client1.add_subscription("karyos:ipc", stream_id).unwrap();
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == EXPORTS_PER_SUBSCRIBER
        });

        let mut pub_a: ConcurrentPublisher<SharedTerms> = client1
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == EXPORTS_PER_SUBSCRIBER + EXPORTS_PER_GUARDED_HANDLE
        });

        // While a P slot and an H slot are still free on this incarnation,
        // switching to a second client is refused under guard policy (GC-7-client).
        let switch_err = client2
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap_err();
        assert!(
            matches!(
                switch_err,
                ClientError::Refused {
                    code: ErrorCode::InvalidPublicationMode,
                    ..
                }
            ),
            "expected GC-7-client refusal for second client, got {switch_err:?}"
        );

        // Second guarded handle on client1 consumes the remaining H = 2 slot
        // (total exports: 1 subscriber + 2 * 4 guarded handles = 9).
        let mut pub_b: ConcurrentPublisher<SharedTerms> = client1
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let expected_exports = EXPORTS_PER_SUBSCRIBER + 2 * EXPORTS_PER_GUARDED_HANDLE;
        assert_eq!(expected_exports, 9);
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == expected_exports
        });

        // Offer three messages in strict order on this thread so the walker
        // writes sequences 1 (pub_a), 2 (pub_b), and 3 (pub_a), each with
        // aligned 64-byte extent.
        let acc_a1 = retry_offer(&mut pub_a, b"from-a-1");
        let end_a1 = acc_a1.position() + ALIGNED_EXTENT;
        let acc_b1 = retry_offer(&mut pub_b, b"from-b-1");
        assert_eq!(acc_b1.position(), end_a1);
        let end_b1 = acc_b1.position() + ALIGNED_EXTENT;
        let acc_a2 = retry_offer(&mut pub_a, b"from-a-2");
        assert_eq!(acc_a2.position(), end_b1);
        let end_a2 = acc_a2.position() + ALIGNED_EXTENT;

        // Waiting for pub_a to observe both of its records (seqs 1 and 3)
        // proves sequences 1, 2, and 3 are all published in the shared ring.
        let rec_a = outcomes_until(&mut pub_a, &mut client1, |r| r.len() >= 2);
        let [first_a, second_a] = rec_a.as_slice() else {
            panic!("expected exactly 2 Submitted records for pub_a, got {rec_a:?}");
        };
        assert_submitted_record(*first_a, 1, acc_a1.position(), end_a1, GUARD_EPOCH);
        assert_submitted_record(*second_a, 3, acc_a2.position(), end_a2, GUARD_EPOCH);
        assert_no_extra_outcomes(&mut pub_a, &mut client1);

        // Distinguish budget consumed by skipped foreign records from returned
        // matching count on pub_b:
        // - limit 1 examines seq 1 (pub_a), skips it, consumes budget 1 -> Ok(0)
        //   even though seq 2 (pub_b) is already published in the ring.
        // - limit 1 examines seq 2 (pub_b), delivers (2, rec_b) -> Ok(1).
        // - limit 1 examines seq 3 (pub_a), skips it -> Ok(0).
        let mut rec_b = Vec::new();
        assert_eq!(poll_outcomes_checked(&mut pub_b, 1, &mut rec_b), 0);
        assert!(rec_b.is_empty());
        assert_eq!(poll_outcomes_checked(&mut pub_b, 1, &mut rec_b), 1);
        let [only_b] = rec_b.as_slice() else {
            panic!("expected exactly 1 Submitted record for pub_b, got {rec_b:?}");
        };
        assert_submitted_record(*only_b, 2, acc_b1.position(), end_b1, GUARD_EPOCH);
        assert_eq!(poll_outcomes_checked(&mut pub_b, 1, &mut rec_b), 0);
        assert_eq!(rec_b.len(), 1);
        assert_no_extra_outcomes(&mut pub_b, &mut client1);

        let delivered = poll_exact(&mut sub, 3, || {
            let _ = client1.poll();
        });
        assert_eq!(
            delivered,
            vec![
                b"from-a-1".to_vec(),
                b"from-b-1".to_vec(),
                b"from-a-2".to_vec(),
            ]
        );

        // Explicit removal detaches pub_b's 4 grants at the driver and frees
        // its raw P slot, without requiring Remove acceptance if Detach
        // overtakes it. H = 2 is still exhausted for the incarnation.
        client1.remove_concurrent_publisher(pub_b);
        assert_eq!(client1.publication_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == EXPORTS_PER_GUARDED_HANDLE
        });

        wait_guard_handles_exhausted(&mut client1, stream_id, 2);

        // Second client is still refused after pub_b's removal.
        assert!(matches!(
            client2.add_concurrent_publisher("karyos:ipc", stream_id),
            Err(ClientError::Refused {
                code: ErrorCode::InvalidPublicationMode,
                ..
            })
        ));

        // Guard close gates offers and emits a single Ended record (seq 4,
        // reason GUARD_CLOSED = 1, epoch 2, start = end = final submitted end).
        fixture.close_guard(GUARD_EPOCH);
        assert_eq!(pub_a.offer(b"late"), Err(OfferError::Gated));
        let ended = outcomes_until(&mut pub_a, &mut client1, |r| !r.is_empty());
        let [only_ended] = ended.as_slice() else {
            panic!("expected exact single Ended record on guard close, got {ended:?}");
        };
        assert_ended_record(*only_ended, 4, end_a2, GUARD_EPOCH, REASON_GUARD_CLOSED);
        assert_no_extra_outcomes(&mut pub_a, &mut client1);

        // Independently observe pub_a's 4 detached grants before removing the
        // subscriber, then observe the subscriber's own detach before dropping
        // the clients.
        client1.remove_concurrent_publisher(pub_a);
        assert_eq!(client1.publication_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == 2 * EXPORTS_PER_GUARDED_HANDLE
        });
        assert_eq!(
            counter(&fixture.counters, "grants detached"),
            2 * EXPORTS_PER_GUARDED_HANDLE
        );

        client1.remove_subscription(sub);
        assert_eq!(client1.subscription_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == expected_exports
        });

        drop(client1);
        drop(client2);
        let _ = wait_counter(&fixture.counters, "clients connected", |v| v == 0);
        assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

        fixture.stop();
    }

    /// After ALL attached writers depart while the guard remains open, `H`
    /// remains consumed and the owning client stays pinned to the incarnation:
    /// both when one `H` slot is still free (foreign client refused
    /// `InvalidPublicationMode` while original owner can still take the second
    /// slot) and after the last withdrawal with `H` full (eligible original
    /// owner refused `GuardHandlesExhausted` with detail `H`). Each
    /// publisher's 4 detached grants are observed independently before
    /// subscriber removal, followed by the subscriber's own detach.
    #[test]
    fn ipc_guarded_all_writers_depart_with_guard_open_keeps_owner_pinned_and_h_consumed() {
        let stream_id = StreamId::new(2103);
        let fixture = IpcFixture::start_guarded("depart", stream_id, 2, 4);

        let mut client1 = fixture.connect();
        let mut client2 = fixture.connect();

        let mut sub: Subscription<SharedTerms> =
            client1.add_subscription("karyos:ipc", stream_id).unwrap();
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == EXPORTS_PER_SUBSCRIBER
        });

        // First handle on client1 consumes 1 of H = 2 slots.
        let mut pub_1: ConcurrentPublisher<SharedTerms> = client1
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == EXPORTS_PER_SUBSCRIBER + EXPORTS_PER_GUARDED_HANDLE
        });

        let acc_1 = retry_offer(&mut pub_1, b"owner-first");
        let end_1 = acc_1.position() + ALIGNED_EXTENT;
        let rec_1 = outcomes_until(&mut pub_1, &mut client1, |r| !r.is_empty());
        let [only_1] = rec_1.as_slice() else {
            panic!("expected 1 Submitted record for pub_1, got {rec_1:?}");
        };
        assert_submitted_record(*only_1, 1, acc_1.position(), end_1, GUARD_EPOCH);
        assert_no_extra_outcomes(&mut pub_1, &mut client1);

        let delivered_1 = poll_exact(&mut sub, 1, || {
            let _ = client1.poll();
        });
        assert_eq!(delivered_1, vec![b"owner-first".to_vec()]);

        // Remove pub_1 so ALL attached writers have departed while the guard
        // stays open and one H slot is still free. Observe pub_1's 4 detached
        // grants independently.
        client1.remove_concurrent_publisher(pub_1);
        assert_eq!(client1.publication_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == EXPORTS_PER_GUARDED_HANDLE
        });

        // With 0 writers attached and 1 H slot free, a foreign client is still
        // refused with InvalidPublicationMode (owning client remains pinned).
        let foreign_err = client2
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap_err();
        assert!(
            matches!(
                foreign_err,
                ClientError::Refused {
                    code: ErrorCode::InvalidPublicationMode,
                    ..
                }
            ),
            "expected InvalidPublicationMode for foreign client after all writers departed, got {foreign_err:?}"
        );

        // Eligible original owner can still attach the remaining H slot.
        let mut pub_2: ConcurrentPublisher<SharedTerms> = client1
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let expected_exports = EXPORTS_PER_SUBSCRIBER + 2 * EXPORTS_PER_GUARDED_HANDLE;
        assert_eq!(expected_exports, 9);
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == expected_exports
        });

        let acc_2 = retry_offer(&mut pub_2, b"owner-second");
        assert_eq!(acc_2.position(), end_1);
        let end_2 = acc_2.position() + ALIGNED_EXTENT;
        let rec_2 = outcomes_until(&mut pub_2, &mut client1, |r| !r.is_empty());
        let [only_2] = rec_2.as_slice() else {
            panic!("expected 1 Submitted record for pub_2, got {rec_2:?}");
        };
        assert_submitted_record(*only_2, 2, acc_2.position(), end_2, GUARD_EPOCH);
        assert_no_extra_outcomes(&mut pub_2, &mut client1);

        let delivered_2 = poll_exact(&mut sub, 1, || {
            let _ = client1.poll();
        });
        assert_eq!(delivered_2, vec![b"owner-second".to_vec()]);

        // Remove pub_2 so ALL attached writers have departed again while the
        // guard is still open and H = 2 is full. Observe pub_2's 4 detached
        // grants independently before subscriber removal.
        client1.remove_concurrent_publisher(pub_2);
        assert_eq!(client1.publication_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == 2 * EXPORTS_PER_GUARDED_HANDLE
        });
        assert_eq!(
            counter(&fixture.counters, "grants detached"),
            2 * EXPORTS_PER_GUARDED_HANDLE
        );

        // Eligible original owner is refused with GuardHandlesExhausted (detail 2).
        wait_guard_handles_exhausted(&mut client1, stream_id, 2);

        // Foreign client is still refused with InvalidPublicationMode.
        assert!(matches!(
            client2.add_concurrent_publisher("karyos:ipc", stream_id),
            Err(ClientError::Refused {
                code: ErrorCode::InvalidPublicationMode,
                ..
            })
        ));

        // Subscriber is still attached (8 detached so far); removing it
        // detaches its own 1 grant (total 9) before clients drop.
        assert_eq!(
            counter(&fixture.counters, "grants detached"),
            2 * EXPORTS_PER_GUARDED_HANDLE
        );
        client1.remove_subscription(sub);
        assert_eq!(client1.subscription_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == expected_exports
        });

        drop(client1);
        drop(client2);
        let _ = wait_counter(&fixture.counters, "clients connected", |v| v == 0);
        assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

        fixture.stop();
    }

    /// Guarded IPC concurrent publisher with manual `MonotonicClock`: verifies
    /// an expired claim, genuine client aborts of forgotten claims (clock not
    /// advanced) before invalid lane / zero poll / nonzero poll, a forgotten
    /// claim after driver deadline abort before those same polls, exact
    /// `Aborted` and `Submitted` outcome sequences/extents/reasons, and
    /// independent grant detachment.
    #[test]
    fn ipc_guarded_expired_and_forgotten_claims_emit_aborted_outcomes_and_detach_grants() {
        let stream_id = StreamId::new(2102);
        let fixture = IpcFixture::start_guarded("claims", stream_id, 2, 4);

        let mut client = fixture.connect();
        let mut sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();
        let mut publisher: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let expected_exports = EXPORTS_PER_SUBSCRIBER + EXPORTS_PER_GUARDED_HANDLE;
        let _ = wait_counter(&fixture.counters, "grants exported", |v| {
            v == expected_exports
        });
        let len = MessageLength::try_new(16).unwrap();
        let mut next_seq: u64 = 1;

        // 1. Expired claim via driver deadline.
        let expired_pos = with_claim(&mut publisher, len, |mut claim| {
            let expired_pos = claim.position();
            claim.payload().fill(0x55);
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
            assert_eq!(counter(&fixture.counters, "claims aborted at deadline"), 0);

            fixture.clock.advance(CLAIM_DEADLINE_NS + 1);
            let _ = wait_counter(&fixture.counters, "claims aborted at deadline", |v| v == 1);
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);
            assert_eq!(
                claim.commit(),
                Err(OfferError::Aborted {
                    lane: Lane::ZERO,
                    position: expired_pos,
                })
            );
            expired_pos
        });
        let records = outcomes_until(&mut publisher, &mut client, |r| !r.is_empty());
        let [only_expired] = records.as_slice() else {
            panic!("expected 1 Aborted record for expired claim, got {records:?}");
        };
        assert_aborted_record(
            *only_expired,
            next_seq,
            expired_pos,
            expired_pos + ALIGNED_EXTENT,
            GUARD_EPOCH,
            REASON_WRITER_ABORTED,
        );
        next_seq += 1;
        assert_no_extra_outcomes(&mut publisher, &mut client);

        // 2. Genuine client abort of forgotten claims (clock NOT advanced)
        //    before invalid lane, zero poll, and nonzero poll.
        for trigger in 0..3 {
            let forgotten_pos = with_claim(&mut publisher, len, |claim| {
                let pos = claim.position();
                std::mem::forget(claim);
                pos
            });
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
            let aborts_before = counter(&fixture.counters, "claims aborted at deadline");

            let mut seen_immediately = Vec::new();
            match trigger {
                0 => assert_eq!(
                    publisher.poll_outcomes_on(invalid_lane(), 8, |seq, rec| {
                        seen_immediately.push((seq, rec));
                    }),
                    Err(OfferError::InvalidLane {
                        lane: invalid_lane()
                    })
                ),
                1 => assert_eq!(
                    publisher.poll_outcomes_on(Lane::ZERO, 0, |seq, rec| {
                        seen_immediately.push((seq, rec));
                    }),
                    Ok(0)
                ),
                2 => {
                    let count = poll_outcomes_checked(&mut publisher, 8, &mut seen_immediately);
                    assert_eq!(count, seen_immediately.len());
                }
                _ => unreachable!(),
            }
            if trigger != 2 {
                assert!(seen_immediately.is_empty());
            }

            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);
            assert_eq!(
                counter(&fixture.counters, "claims aborted at deadline"),
                aborts_before,
                "forgotten claim abort must come from client, not driver deadline"
            );

            let records = if seen_immediately.is_empty() {
                outcomes_until(&mut publisher, &mut client, |r| !r.is_empty())
            } else {
                seen_immediately
            };
            let [only_aborted] = records.as_slice() else {
                panic!("expected 1 Aborted record for client-aborted claim, got {records:?}");
            };
            assert_aborted_record(
                *only_aborted,
                next_seq,
                forgotten_pos,
                forgotten_pos + ALIGNED_EXTENT,
                GUARD_EPOCH,
                REASON_WRITER_ABORTED,
            );
            next_seq += 1;
            assert_no_extra_outcomes(&mut publisher, &mut client);
        }

        // 3. Forgotten claims AFTER driver deadline abort, directly before
        //    invalid lane, zero poll, and nonzero poll.
        for trigger in 0..3 {
            let drv_forgotten_pos = with_claim(&mut publisher, len, |claim| {
                let pos = claim.position();
                std::mem::forget(claim);
                pos
            });
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
            let aborts_before = counter(&fixture.counters, "claims aborted at deadline");

            fixture.clock.advance(CLAIM_DEADLINE_NS + 1);
            let _ = wait_counter(&fixture.counters, "claims aborted at deadline", |v| {
                v == aborts_before + 1
            });
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);

            let mut seen_immediately = Vec::new();
            match trigger {
                0 => assert_eq!(
                    publisher.poll_outcomes_on(invalid_lane(), 8, |seq, rec| {
                        seen_immediately.push((seq, rec));
                    }),
                    Err(OfferError::InvalidLane {
                        lane: invalid_lane()
                    })
                ),
                1 => assert_eq!(
                    publisher.poll_outcomes_on(Lane::ZERO, 0, |seq, rec| {
                        seen_immediately.push((seq, rec));
                    }),
                    Ok(0)
                ),
                2 => {
                    let count = poll_outcomes_checked(&mut publisher, 8, &mut seen_immediately);
                    assert_eq!(count, seen_immediately.len());
                }
                _ => unreachable!(),
            }
            if trigger != 2 {
                assert!(seen_immediately.is_empty());
            }

            let records = if seen_immediately.is_empty() {
                outcomes_until(&mut publisher, &mut client, |r| !r.is_empty())
            } else {
                seen_immediately
            };
            let [only_aborted] = records.as_slice() else {
                panic!("expected 1 Aborted record for deadline-aborted claim, got {records:?}");
            };
            assert_aborted_record(
                *only_aborted,
                next_seq,
                drv_forgotten_pos,
                drv_forgotten_pos + ALIGNED_EXTENT,
                GUARD_EPOCH,
                REASON_WRITER_ABORTED,
            );
            next_seq += 1;
            assert_no_extra_outcomes(&mut publisher, &mut client);
            assert_eq!(
                counter(&fixture.counters, "claims aborted at deadline"),
                aborts_before + 1
            );
        }

        // 4. Subsequent offer delivers cleanly with exact Submitted outcome.
        let accepted = retry_offer(&mut publisher, b"guarded-alive");
        let delivered = poll_exact(&mut sub, 1, || {
            let _ = client.poll();
        });
        assert_eq!(delivered, vec![b"guarded-alive".to_vec()]);
        let submitted = outcomes_until(&mut publisher, &mut client, |r| !r.is_empty());
        let [only_submitted] = submitted.as_slice() else {
            panic!("expected 1 Submitted record for final offer, got {submitted:?}");
        };
        assert_submitted_record(
            *only_submitted,
            next_seq,
            accepted.position(),
            accepted.position() + ALIGNED_EXTENT,
            GUARD_EPOCH,
        );
        assert_no_extra_outcomes(&mut publisher, &mut client);

        // Clean teardown: independently observe publisher's 4 detached grants
        // before subscriber removal, then subscriber's own 1 detached grant
        // before dropping client.
        client.remove_concurrent_publisher(publisher);
        assert_eq!(client.publication_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == EXPORTS_PER_GUARDED_HANDLE
        });
        assert_eq!(
            counter(&fixture.counters, "grants detached"),
            EXPORTS_PER_GUARDED_HANDLE
        );

        client.remove_subscription(sub);
        assert_eq!(client.subscription_releases_failed(), 0);
        let _ = wait_counter(&fixture.counters, "grants detached", |v| {
            v == expected_exports
        });

        drop(client);
        let _ = wait_counter(&fixture.counters, "clients connected", |v| v == 0);
        assert_eq!(counter(&fixture.counters, "clients timed out"), 0);

        fixture.stop();
    }

    /// Polls until a record's callback panics, and returns that record. A
    /// poll that finds none yet is repeated.
    fn panic_on_next_record(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        client: &mut Client<RemoteClient>,
        limit: usize,
    ) -> (u64, OutcomeRecord) {
        struct CallbackPanic;

        let deadline = Instant::now() + TIMEOUT;
        loop {
            let _ = client.poll();
            let mut seen = None;
            let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                publisher.poll_outcomes_on(Lane::ZERO, limit, |sequence, record| {
                    seen = Some((sequence, record));
                    std::panic::panic_any(CallbackPanic);
                })
            }));
            match polled {
                Err(payload) => {
                    assert!(payload.is::<CallbackPanic>());
                    return seen.unwrap();
                }
                Ok(delivered) => assert_eq!(delivered, Ok(0)),
            }
            assert!(Instant::now() < deadline, "no outcome record");
            std::thread::yield_now();
        }
    }

    /// The next record, which a panic left to be delivered again.
    fn next_record(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        limit: usize,
    ) -> (u64, OutcomeRecord) {
        let mut seen = Vec::new();
        assert_eq!(poll_outcomes_checked(publisher, limit, &mut seen), 1);
        seen[0]
    }

    /// ADR-0140 across processes: a callback that panics leaves its record to
    /// the next poll, for a message's final record and for `Ended`, the
    /// terminal record of a guard close.
    #[test]
    fn ipc_guarded_records_are_delivered_again_after_a_callback_panic() {
        let stream_id = StreamId::new(2103);
        let fixture = IpcFixture::start_guarded("panic", stream_id, 1, 4);
        let mut client = fixture.connect();
        let sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
        let mut publisher = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        let start = retry_offer(&mut publisher, b"message").position();
        let end = start + ALIGNED_EXTENT;
        let panicked = panic_on_next_record(&mut publisher, &mut client, 8);
        assert_submitted_record(panicked, 1, start, end, GUARD_EPOCH);
        assert_eq!(next_record(&mut publisher, 8), panicked);
        assert_no_extra_outcomes(&mut publisher, &mut client);

        fixture.close_guard(GUARD_EPOCH);
        let panicked = panic_on_next_record(&mut publisher, &mut client, 8);
        assert_ended_record(panicked, 2, end, GUARD_EPOCH, REASON_GUARD_CLOSED);
        assert_eq!(next_record(&mut publisher, 8), panicked);
        assert_no_extra_outcomes(&mut publisher, &mut client);
        assert_eq!(publisher.offer(b"late"), Err(OfferError::Gated));

        client.remove_concurrent_publisher(publisher);
        drop(sub);
        drop(client);
        fixture.stop();
    }

    /// A publisher that never polls its outcomes while another one of the
    /// ring goes round it loses them: its `OutcomesLost` is delivered again
    /// after a panic, and only then do its offers and claims fail, with
    /// `ClientError::OutcomesLost`. The other publisher is not affected.
    #[test]
    fn ipc_guarded_lost_outcomes_end_the_publisher_once_its_callback_returns() {
        let stream_id = StreamId::new(2104);
        let fixture = IpcFixture::start_guarded("lost", stream_id, 2, 4);
        let mut client = fixture.connect();
        let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
        let mut idle = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let mut busy = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        // More records than the ring of two handles of four messages holds.
        for _ in 0..64 {
            let _ = retry_offer(&mut busy, b"busy");
            let _ = poll_exact(&mut sub, 1, || {});
            let _ = outcomes_until(&mut busy, &mut client, |records| !records.is_empty());
        }

        let panicked = panic_on_next_record(&mut idle, &mut client, 64);
        assert_eq!(panicked.1.kind, OutcomeKind::OutcomesLost);
        // Not read yet: it still publishes.
        let _ = retry_offer(&mut idle, b"idle");
        assert_eq!(next_record(&mut idle, 64), panicked);
        assert_eq!(
            idle.offer(b"late"),
            Err(OfferError::Client(ClientError::OutcomesLost))
        );
        assert_eq!(
            idle.try_claim(MessageLength::try_new(8).unwrap()).err(),
            Some(OfferError::Client(ClientError::OutcomesLost))
        );
        assert_no_extra_outcomes(&mut idle, &mut client);
        let _ = retry_offer(&mut busy, b"busy");

        client.remove_concurrent_publisher(idle);
        client.remove_concurrent_publisher(busy);
        drop(sub);
        drop(client);
        fixture.stop();
    }

    /// One message a second with a burst of one: `action` publishes with the
    /// one token, and the next offer is refused for its want. A host so slow
    /// that the second passed in between earns the token again, so the
    /// attempt is repeated.
    fn spends_the_token(
        publisher: &mut ConcurrentPublisher<SharedTerms>,
        client: &mut Client<RemoteClient>,
        mut action: impl FnMut(&mut ConcurrentPublisher<SharedTerms>) -> Result<(), OfferError>,
    ) {
        let deadline = Instant::now() + 3 * TIMEOUT;
        loop {
            assert!(Instant::now() < deadline, "the token never stayed spent");
            let _ = client.poll();
            let _ = poll_outcomes_checked(publisher, 64, &mut Vec::new());
            let start = Instant::now();
            match action(publisher) {
                Ok(()) => {}
                Err(
                    OfferError::RateLimited | OfferError::BackPressured | OfferError::AdminAction,
                ) => {
                    std::thread::yield_now();
                    continue;
                }
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
            match publisher.offer(b"over") {
                Err(OfferError::RateLimited) => return,
                Ok(_) => assert!(
                    start.elapsed() >= Duration::from_secs(1),
                    "a spent token was given back"
                ),
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        }
    }

    /// ADR-0140 across processes: the one token of the burst returns on an
    /// explicit abort, a drop and a deadline abort the commit observes, and
    /// stays spent for an accepted message and a forgotten claim.
    #[test]
    fn ipc_guarded_rate_token_returns_only_for_a_claim_never_sent() {
        let stream_id = StreamId::new(2105);
        let one_a_second = GuardRate::publication(RatePolicy {
            messages: Rate {
                per_second: 1,
                burst: 1,
            },
            bytes: None,
        });
        let fixture = IpcFixture::start_rated("rate", stream_id, 1, 8, Some(one_a_second));
        let mut client = fixture.connect();
        let sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
        let mut publisher = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let length = MessageLength::try_new(8).unwrap();

        // Each claim after the first needs the token the one before it gave
        // back: `with_claim` fails on `RateLimited`. A clock that earned it
        // meanwhile would hide a lost token, so the whole must fit a second.
        let deadline = Instant::now() + 3 * TIMEOUT;
        loop {
            let start = Instant::now();
            with_claim(&mut publisher, length, |claim| claim.abort());
            with_claim(&mut publisher, length, |claim| drop(claim));
            // The gauge must count nothing but the next claim, whose deadline
            // must expire (#1530). A cycle that saw the dropped claim may not
            // have written the gauge yet: it ends first, then 0 means that
            // the driver waits for no claim.
            fixture.wait_cycle_end();
            let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 0);
            let aborted = counter(&fixture.counters, "claims aborted at deadline");
            with_claim(&mut publisher, length, |claim| {
                let position = claim.position();
                let _ = wait_counter(&fixture.counters, "claims waiting", |v| v == 1);
                let _ = fixture.clock.advance(CLAIM_DEADLINE_NS + 1);
                let _ = wait_counter(&fixture.counters, "claims aborted at deadline", |v| {
                    v == aborted + 1
                });
                assert_eq!(
                    claim.commit(),
                    Err(OfferError::Aborted {
                        lane: Lane::ZERO,
                        position,
                    })
                );
            });
            with_claim(&mut publisher, length, |claim| claim.abort());
            if start.elapsed() < Duration::from_secs(1) {
                break;
            }
            assert!(Instant::now() < deadline, "the host is too slow to tell");
            let _ = outcomes_until(&mut publisher, &mut client, |records| records.len() == 4);
        }

        spends_the_token(&mut publisher, &mut client, |publisher| {
            publisher.offer(b"accepted").map(drop)
        });
        spends_the_token(&mut publisher, &mut client, |publisher| {
            publisher.try_claim(length)?.commit().map(drop)
        });
        spends_the_token(&mut publisher, &mut client, |publisher| {
            std::mem::forget(publisher.try_claim(length)?);
            assert_eq!(publisher.poll_outcomes_on(Lane::ZERO, 0, |_, _| {}), Ok(0));
            Ok(())
        });

        client.remove_concurrent_publisher(publisher);
        drop(sub);
        drop(client);
        fixture.stop();
    }

    /// The message quota of a remote guarded publisher back pressures it
    /// until it reads its outcomes, and neither those refusals nor any other
    /// operation of its data path allocates or frees.
    #[test]
    fn ipc_guarded_quota_back_pressures_and_the_data_path_allocates_nothing() {
        let stream_id = StreamId::new(2106);
        let fixture = IpcFixture::start_guarded("alloc", stream_id, 1, 6);
        let mut client = fixture.connect();
        let mut publisher = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        assert_eq!(
            without_allocating("an unconnected offer", || publisher.offer(b"no")),
            Err(OfferError::NotConnected)
        );
        let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();

        // Six blocks: the quota.
        let _ = retry_offer(&mut publisher, b"warm");
        publish_without_allocating(&mut publisher);
        let length = MessageLength::try_new(8).unwrap();
        assert_eq!(
            without_allocating("a refused offer", || publisher.offer(b"over")),
            Err(OfferError::BackPressured)
        );
        assert_eq!(
            without_allocating("a refused claim", || publisher.try_claim(length).err()),
            Some(OfferError::BackPressured)
        );
        let mut kinds = [None; 6];
        let mut read = 0;
        let deadline = Instant::now() + TIMEOUT;
        while read < kinds.len() {
            read += without_allocating("an outcome poll", || {
                publisher.poll_outcomes_on(Lane::ZERO, 1, |sequence, record| {
                    let index = usize::try_from(sequence - 1).unwrap();
                    kinds[index] = Some(record.kind);
                })
            })
            .unwrap();
            assert!(Instant::now() < deadline, "read {read} outcomes");
        }
        assert_eq!(
            kinds,
            [
                OutcomeKind::Submitted,
                OutcomeKind::Submitted,
                OutcomeKind::Submitted,
                OutcomeKind::Aborted,
                OutcomeKind::Aborted,
                OutcomeKind::Aborted,
            ]
            .map(Some)
        );
        let _ = retry_offer(&mut publisher, b"admitted");
        assert_eq!(
            poll_exact(&mut sub, 4, || {}),
            [
                b"warm".to_vec(),
                b"no alloc".to_vec(),
                vec![1; 8],
                b"admitted".to_vec()
            ]
        );
        fixture.close_guard(GUARD_EPOCH);
        assert_eq!(
            without_allocating("a gated offer", || publisher.offer(b"late")),
            Err(OfferError::Gated)
        );

        client.remove_concurrent_publisher(publisher);
        drop(sub);
        drop(client);
        fixture.stop();
    }
}
