// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the public `ConcurrentPublisher` and
//! `ConcurrentPublisherClaim` wrappers on a local `EmbeddedDriver`
//! (karyos#1480).
//!
//! Uses only `std`, `karyos`, `karyos_driver`, and `karyos_sys::counters`
//! public paths.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use karyos::{
    Accepted, Client, ClientError, ConcurrentPublisher, ConcurrentPublisherClaim, ConductorError,
    Context, ErrorCode, IdleStrategy, Lane, MessageLength, MessageLimit, MessageTrace, OfferError,
    OfferOptions, OutcomeRecord, StreamId, Subscription, TermBytes, TraceExtension,
};
use karyos_driver::{DriverError, EmbeddedDriver, LocalPublication, LocalStreamConfig, LossPolicy};
use karyos_sys::counters::{CellRead, CountersReader};

const MIN_TERM: u32 = 65_536;
const MTU: u32 = 1408;
const CLAIM_DEADLINE_NS: u64 = 1_000_000_000;
const CONTEXT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(10);
const MSG_LEN: usize = 16;

fn stream_config(stream_id: i32, publication: LocalPublication) -> LocalStreamConfig {
    let spare_slots = match publication {
        LocalPublication::Exclusive => 3,
        LocalPublication::Concurrent { publishers, .. } => publishers.saturating_add(2),
    };
    let max_reserved = match publication {
        LocalPublication::Exclusive => MIN_TERM / 8,
        LocalPublication::Concurrent { .. } => 4096,
    };
    LocalStreamConfig {
        stream_id: StreamId::new(stream_id),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: MIN_TERM,
        spare_slots,
        max_subscribers: 4,
        mtu: MTU,
        max_reserved,
        claim_deadline: CLAIM_DEADLINE_NS,
        publication,
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

fn concurrent_config(stream_id: i32, publishers: u8) -> LocalStreamConfig {
    stream_config(
        stream_id,
        LocalPublication::Concurrent {
            publishers,
            allow_non_lse: true,
        },
    )
}

fn context() -> Context {
    Context::builder()
        .idle_strategy(IdleStrategy::Yield)
        .timeout(CONTEXT_TIMEOUT)
        .build()
        .unwrap()
}

#[derive(Default)]
struct PauseState {
    pause_requested: bool,
    paused: bool,
    stopped: bool,
}

/// Deterministic pause/resume handshake for a background driver thread.
///
/// While a `PauseGuard` is held, the driver thread is parked outside
/// `driver.do_work()`, so the driver's 1s claim-deadline scanner cannot run.
/// Any abort observed by a subscriber while paused must therefore come
/// immediately from the client handle itself, without wall-clock races.
struct PauseControl {
    requested: AtomicBool,
    state: Mutex<PauseState>,
    cv: Condvar,
}

struct PauseGuard<'a> {
    control: &'a PauseControl,
}

struct StopNotifier(Arc<PauseControl>);

impl Drop for StopNotifier {
    fn drop(&mut self) {
        self.0.mark_stopped();
    }
}

impl PauseControl {
    fn new() -> Self {
        Self {
            requested: AtomicBool::new(false),
            state: Mutex::new(PauseState::default()),
            cv: Condvar::new(),
        }
    }

    fn lock_state(&self) -> (MutexGuard<'_, PauseState>, bool) {
        match self.state.lock() {
            Ok(guard) => (guard, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        }
    }

    fn pause(&self) -> PauseGuard<'_> {
        self.pause_with_timeout(TIMEOUT)
    }

    fn pause_with_timeout(&self, timeout: Duration) -> PauseGuard<'_> {
        let (mut state, poisoned) = self.lock_state();
        if poisoned {
            state.pause_requested = false;
            self.requested.store(false, Ordering::Release);
            self.cv.notify_all();
            drop(state);
            panic!("pause control lock poisoned before pausing");
        }
        if state.pause_requested {
            drop(state);
            panic!("driver runner is already paused");
        }
        if state.stopped {
            drop(state);
            panic!("driver thread stopped before pausing");
        }
        state.pause_requested = true;
        self.requested.store(true, Ordering::Release);
        self.cv.notify_all();
        let deadline = Instant::now() + timeout;
        while !state.paused {
            if state.stopped {
                state.pause_requested = false;
                self.requested.store(false, Ordering::Release);
                self.cv.notify_all();
                drop(state);
                panic!("driver thread stopped before pausing");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.pause_requested = false;
                self.requested.store(false, Ordering::Release);
                self.cv.notify_all();
                drop(state);
                panic!("timed out waiting for driver thread to pause");
            }
            match self.cv.wait_timeout(state, remaining) {
                Ok((next, _)) => state = next,
                Err(poisoned) => {
                    let (mut next, _) = poisoned.into_inner();
                    next.pause_requested = false;
                    self.requested.store(false, Ordering::Release);
                    self.cv.notify_all();
                    drop(next);
                    panic!("pause control lock poisoned while waiting for driver thread to pause");
                }
            }
        }
        PauseGuard { control: self }
    }

    fn park_if_requested(&self, stop: &AtomicBool) {
        if !self.requested.load(Ordering::Acquire) {
            return;
        }
        let (mut state, poisoned) = self.lock_state();
        if poisoned {
            state.paused = false;
            self.cv.notify_all();
            return;
        }
        if !state.pause_requested || stop.load(Ordering::Acquire) {
            return;
        }
        state.paused = true;
        self.cv.notify_all();
        while state.pause_requested && !stop.load(Ordering::Acquire) {
            match self.cv.wait(state) {
                Ok(next) => state = next,
                Err(poisoned) => {
                    let mut next = poisoned.into_inner();
                    next.paused = false;
                    self.cv.notify_all();
                    return;
                }
            }
        }
        state.paused = false;
        self.cv.notify_all();
    }

    fn notify_stop(&self) -> bool {
        let (mut state, poisoned) = self.lock_state();
        state.pause_requested = false;
        self.requested.store(false, Ordering::Release);
        self.cv.notify_all();
        poisoned
    }

    fn mark_stopped(&self) {
        let (mut state, _poisoned) = self.lock_state();
        state.stopped = true;
        state.paused = false;
        self.cv.notify_all();
    }
}

impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
        let (mut state, poisoned) = self.control.lock_state();
        state.pause_requested = false;
        self.control.requested.store(false, Ordering::Release);
        self.control.cv.notify_all();
        drop(state);
        if poisoned && !std::thread::panicking() {
            panic!("pause control lock poisoned while releasing pause guard");
        }
    }
}

fn read_counter(reader: &CountersReader, label: &str) -> u64 {
    (0..reader.capacity())
        .find_map(|index| match reader.read(index) {
            CellRead::Allocated {
                metadata, value, ..
            } if metadata.label() == label.as_bytes() => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("driver counter {label:?} not found"))
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}

fn poison_pause_control(control: &PauseControl) {
    let err = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = control.state.lock().unwrap();
        panic!("injected mutex poison");
    }))
    .unwrap_err();
    assert!(panic_message(err).contains("injected mutex poison"));
    assert!(control.state.is_poisoned());
}

/// RAII guard for a local `EmbeddedDriver` running on a background thread.
///
/// Uses a bounded startup channel and cooperative yielding, and always stops
/// and joins its own thread on drop.
struct DriverRunner {
    stop: Arc<AtomicBool>,
    pause: Arc<PauseControl>,
    handle: Option<JoinHandle<Result<(), DriverError>>>,
    counters: Option<CountersReader>,
}

impl DriverRunner {
    fn start<C: Send + 'static>(
        init: impl FnOnce() -> Result<(EmbeddedDriver, C), DriverError> + Send + 'static,
    ) -> (Self, C) {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let pause = Arc::new(PauseControl::new());
        let pause_thread = Arc::clone(&pause);
        let (tx, rx) = mpsc::sync_channel(1);

        let handle = std::thread::spawn(move || {
            let _stop_notifier = StopNotifier(Arc::clone(&pause_thread));
            let (mut driver, conductor) = init()?;
            let counters = driver.counters();
            if tx.send((conductor, counters)).is_err() {
                return Ok(());
            }
            while !flag.load(Ordering::Acquire) {
                pause_thread.park_if_requested(&flag);
                if flag.load(Ordering::Acquire) {
                    break;
                }
                if driver.do_work()? == 0 {
                    std::thread::yield_now();
                }
            }
            Ok(())
        });

        let mut runner = Self {
            stop,
            pause,
            handle: Some(handle),
            counters: None,
        };
        match rx.recv_timeout(TIMEOUT) {
            Ok((conductor, counters)) => {
                runner.counters = Some(counters);
                (runner, conductor)
            }
            Err(err) => {
                runner.stop.store(true, Ordering::Release);
                let poisoned = runner.pause.notify_stop();
                if let Some(h) = runner.handle.take() {
                    match h.join() {
                        Ok(Ok(())) => {
                            panic!(
                                "driver thread exited without sending conductor: {err} (pause_poisoned={poisoned})"
                            )
                        }
                        Ok(Err(driver_err)) => {
                            panic!("driver thread failed during init: {driver_err}")
                        }
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
                panic!("driver thread timed out before ready: {err} (pause_poisoned={poisoned})");
            }
        }
    }

    fn counters(&self) -> &CountersReader {
        self.counters.as_ref().unwrap()
    }

    fn pause(&self) -> PauseGuard<'_> {
        self.pause.pause()
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let poisoned = self.pause.notify_stop();
        if let Some(handle) = self.handle.take() {
            match handle.join() {
                Ok(res) => res.unwrap(),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        assert!(!poisoned, "driver runner pause control lock was poisoned");
    }
}

impl Drop for DriverRunner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let poisoned = self.pause.notify_stop();
        if let Some(handle) = self.handle.take() {
            let joined = handle.join();
            if !std::thread::panicking() {
                match joined {
                    Ok(res) => res.unwrap(),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
        }
        if poisoned && !std::thread::panicking() {
            panic!("driver runner pause control lock was poisoned");
        }
    }
}

/// Encodes a unique distinguishable 16-byte message for `(writer_id, seq, tag)`.
fn encode_msg(writer_id: u8, seq: u32, tag: u8) -> [u8; MSG_LEN] {
    let mut buf = [0u8; MSG_LEN];
    buf[0] = writer_id;
    buf[1] = tag;
    let seq_bytes = seq.to_le_bytes();
    buf[2..6].copy_from_slice(&seq_bytes);
    let check = (u64::from(writer_id) << 40) ^ (u64::from(tag) << 32) ^ u64::from(seq);
    buf[8..16].copy_from_slice(&check.to_le_bytes());
    buf
}

fn decode_msg(bytes: &[u8]) -> (u8, u32, u8) {
    let raw: [u8; MSG_LEN] = bytes
        .try_into()
        .unwrap_or_else(|_| panic!("unexpected message length: {}", bytes.len()));
    let [writer_id, tag, s0, s1, s2, s3, ..] = raw;
    let seq = u32::from_le_bytes([s0, s1, s2, s3]);
    assert_eq!(raw, encode_msg(writer_id, seq, tag), "payload mismatch");
    (writer_id, seq, tag)
}

fn retry_offer<T>(mut op: impl FnMut() -> Result<T, OfferError>) -> T {
    let deadline = Instant::now() + TIMEOUT;
    let mut aborted_positions = Vec::new();
    loop {
        match op() {
            Ok(value) => return value,
            Err(OfferError::Aborted { lane, position }) => {
                assert_eq!(lane, Lane::ZERO);
                aborted_positions.push(position);
                assert!(
                    Instant::now() < deadline,
                    "offer aborted past deadline (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(
                    Instant::now() < deadline,
                    "offer timed out (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected offer error: {other:?}"),
        }
    }
}

fn claim_and_commit<T: TermBytes>(
    publisher: &mut ConcurrentPublisher<T>,
    payload: &[u8],
    options: Option<OfferOptions>,
) -> Accepted {
    let length = MessageLength::try_new(u32::try_from(payload.len()).unwrap()).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let mut aborted_positions = Vec::new();
    loop {
        let claim_res = match options {
            Some(opts) => publisher.try_claim_on_with(Lane::ZERO, length, opts),
            None => publisher.try_claim_on(Lane::ZERO, length),
        };
        match claim_res {
            Ok(mut claim) => {
                assert_eq!(claim.lane(), Lane::ZERO);
                let claim_pos = claim.position();
                let slot = claim.payload();
                assert_eq!(slot.len(), payload.len());
                assert!(slot.iter().all(|&b| b == 0), "claimed slot must be zeroed");
                slot.copy_from_slice(payload);
                match claim.commit() {
                    Ok(accepted) => {
                        assert_eq!(accepted.lane(), Lane::ZERO);
                        assert_eq!(accepted.position(), claim_pos);
                        return accepted;
                    }
                    Err(OfferError::Aborted { lane, position }) => {
                        assert_eq!(lane, Lane::ZERO);
                        assert_eq!(position, claim_pos);
                        aborted_positions.push(position);
                        assert!(
                            Instant::now() < deadline,
                            "claim commit aborted past deadline (aborted_positions={aborted_positions:?})"
                        );
                        std::thread::yield_now();
                    }
                    Err(other) => panic!("unexpected commit error: {other:?}"),
                }
            }
            Err(OfferError::Aborted { lane, position }) => {
                assert_eq!(lane, Lane::ZERO);
                aborted_positions.push(position);
                assert!(
                    Instant::now() < deadline,
                    "claim aborted past deadline (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(
                    Instant::now() < deadline,
                    "claim timed out (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected claim error: {other:?}"),
        }
    }
}

fn poll_exact_count<T: TermBytes>(
    sub: &mut Subscription<T>,
    count: usize,
) -> Vec<(Vec<u8>, i64, Lane)> {
    let mut received = Vec::with_capacity(count);
    let deadline = Instant::now() + TIMEOUT;
    while received.len() < count {
        let _ = sub
            .poll(
                |bytes, info| {
                    received.push((bytes.to_vec(), info.reserved_value, info.lane));
                },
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

/// Bounded, failure-safe start gate for coordinating concurrent worker threads.
///
/// Unlike `std::sync::Barrier`, if a worker panics before arriving or while
/// running, its drop guard marks the gate aborted so peer workers and any
/// polling thread exit instead of hanging.
struct StartGate {
    expected: usize,
    arrived: AtomicUsize,
    aborted: AtomicBool,
}

struct StartGateGuard<'a>(&'a StartGate);

impl Drop for StartGateGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.abort();
        }
    }
}

impl StartGate {
    fn new(expected: usize) -> Self {
        Self {
            expected,
            arrived: AtomicUsize::new(0),
            aborted: AtomicBool::new(false),
        }
    }

    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    fn guard(&self) -> StartGateGuard<'_> {
        StartGateGuard(self)
    }

    /// Arrives at the gate and waits up to `TIMEOUT` for all peers, returning
    /// `false` if a peer aborted so the caller can return cleanly instead of
    /// hanging.
    fn arrive_and_wait(&self) -> bool {
        self.arrived.fetch_add(1, Ordering::AcqRel);
        let deadline = Instant::now() + TIMEOUT;
        while self.arrived.load(Ordering::Acquire) < self.expected {
            if self.is_aborted() {
                return false;
            }
            assert!(
                Instant::now() < deadline,
                "worker start gate timed out waiting for peer"
            );
            std::thread::yield_now();
        }
        !self.is_aborted()
    }
}

fn with_claimed_block<T: TermBytes, R>(
    publisher: &mut ConcurrentPublisher<T>,
    len: MessageLength,
    use_lane_method: bool,
    label: &str,
    mut use_claim: impl FnMut(ConcurrentPublisherClaim<'_, T>) -> R,
) -> R {
    let deadline = Instant::now() + TIMEOUT;
    let mut aborted_positions = Vec::new();
    loop {
        let claim_res = if use_lane_method {
            publisher.try_claim_on(Lane::ZERO, len)
        } else {
            publisher.try_claim(len)
        };
        match claim_res {
            Ok(claim) => return use_claim(claim),
            Err(OfferError::Aborted { lane, position }) => {
                assert_eq!(lane, Lane::ZERO);
                aborted_positions.push(position);
                assert!(
                    Instant::now() < deadline,
                    "{label} claim aborted past deadline (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(
                    Instant::now() < deadline,
                    "{label} claim timed out (aborted_positions={aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected {label} claim error: {other:?}"),
        }
    }
}

/// Negative control: asserts that `sub.poll` observes neither a message nor a
/// stop while a forgotten claim is still live and the driver is paused.
fn assert_no_delivery_or_abort<T: TermBytes>(sub: &mut Subscription<T>) {
    let mut delivered = 0usize;
    let poll = sub
        .poll(|_, _| delivered += 1, MessageLimit::new(8))
        .unwrap();
    assert_eq!(poll.delivered, 0);
    assert_eq!(delivered, 0);
    assert!(
        poll.stopped.is_none(),
        "unexpected stop before resolving forgotten claim: {:?}",
        poll.stopped
    );
}

/// Asserts that `sub.poll` immediately observes an aborted block at
/// `expected_pos` via `SubscriptionPoll.stopped.summary.aborted`.
fn assert_immediate_abort<T: TermBytes>(sub: &mut Subscription<T>, expected_pos: u64) {
    let mut delivered = 0usize;
    let poll = sub
        .poll(|_, _| delivered += 1, MessageLimit::new(8))
        .unwrap();
    assert_eq!(poll.delivered, 0);
    assert_eq!(delivered, 0);
    let Some(stopped) = poll.stopped else {
        panic!("resolved claim must report an immediate abort via SubscriptionPoll.stopped");
    };
    let Some(aborted) = stopped.summary.aborted else {
        panic!("SubscriptionPoll.stopped.summary.aborted must be populated");
    };
    assert_eq!(aborted.position, expected_pos);
    assert!(aborted.extent > 0);
}

fn send_two_writer_pattern<T: TermBytes>(
    mut publisher: ConcurrentPublisher<T>,
    writer_id: u8,
    per_writer: u32,
    start_gate: &StartGate,
) -> ConcurrentPublisher<T> {
    let _guard = start_gate.guard();
    if !start_gate.arrive_and_wait() {
        return publisher;
    }
    for seq in 0..per_writer {
        let tag = u8::try_from(seq % 4).unwrap();
        let payload = encode_msg(writer_id, seq, tag);
        let reserved = i64::from(writer_id) * 1_000 + i64::from(seq);
        let accepted = match tag {
            0 => retry_offer(|| publisher.offer(&payload)),
            1 => retry_offer(|| publisher.offer_on(Lane::ZERO, &payload)),
            2 => retry_offer(|| {
                publisher.offer_on_with(
                    Lane::ZERO,
                    &payload,
                    OfferOptions::new().with_reserved_value(reserved),
                )
            }),
            _ => claim_and_commit(
                &mut publisher,
                &payload,
                Some(OfferOptions::new().with_reserved_value(reserved)),
            ),
        };
        assert_eq!(accepted.lane(), Lane::ZERO);
    }
    publisher
}

fn verify_two_writer_delivery(received: Vec<(Vec<u8>, i64, Lane)>, per_writer: u32) {
    let total = usize::try_from(per_writer).unwrap() * 2;
    assert_eq!(received.len(), total);

    let mut seen: BTreeSet<(u8, u32)> = BTreeSet::new();
    let mut per_writer_seqs: [Vec<u32>; 2] = [Vec::new(), Vec::new()];

    for (bytes, reserved_value, lane) in received {
        assert_eq!(lane, Lane::ZERO);
        let (writer_id, seq, tag) = decode_msg(&bytes);
        assert!(writer_id < 2, "unexpected writer_id {writer_id}");
        assert_eq!(tag, u8::try_from(seq % 4).unwrap());
        let expected_reserved = if tag >= 2 {
            i64::from(writer_id) * 1_000 + i64::from(seq)
        } else {
            0
        };
        assert_eq!(reserved_value, expected_reserved);
        assert!(
            seen.insert((writer_id, seq)),
            "duplicate message from writer {writer_id} seq {seq}"
        );
        per_writer_seqs
            .get_mut(usize::from(writer_id))
            .unwrap()
            .push(seq);
    }

    let expected_seqs: Vec<u32> = (0..per_writer).collect();
    assert_eq!(per_writer_seqs[0], expected_seqs);
    assert_eq!(per_writer_seqs[1], expected_seqs);
    assert_eq!(seen.len(), total);
}

#[test]
fn two_concurrent_publishers_deliver_unique_messages_once_and_in_per_writer_order() {
    let stream_id = StreamId::new(1001);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let pub0 = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let pub1 = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    assert_eq!(pub0.lane_count(), 1);
    assert_eq!(pub1.lane_count(), 1);
    assert!(pub0.max_message_length(Lane::ZERO).is_some_and(|n| n >= 64));
    assert!(pub1.max_message_length(Lane::ZERO).is_some_and(|n| n >= 64));

    let per_writer: u32 = 32;
    let start_gate = StartGate::new(2);

    // One publisher per thread; both writers start concurrently on the gate.
    let (pub0, pub1) = std::thread::scope(|scope| {
        let _main_guard = start_gate.guard();
        let h0 = scope.spawn(|| send_two_writer_pattern(pub0, 0, per_writer, &start_gate));
        let h1 = scope.spawn(|| send_two_writer_pattern(pub1, 1, per_writer, &start_gate));
        (h0.join().unwrap(), h1.join().unwrap())
    });

    let total = usize::try_from(per_writer).unwrap() * 2;
    let received = poll_exact_count(&mut sub, total);
    verify_two_writer_delivery(received, per_writer);

    client.remove_concurrent_publisher(pub0);
    client.remove_concurrent_publisher(pub1);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn slot_exhaustion_explicit_remove_and_reacquire_keep_live_subscriber_delivering() {
    let stream_id = StreamId::new(1002);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();

    let mut pub_a = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let mut pub_b = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    // Capacity is 2: a third concurrent publisher is refused with PublicationTaken.
    let refused = client.add_concurrent_publisher("karyos:ipc", stream_id);
    assert!(matches!(
        refused,
        Err(ClientError::Refused {
            code: ErrorCode::PublicationTaken,
            ..
        })
    ));

    // Initial delivery from both live publishers.
    let m_a0 = encode_msg(0, 0, 1);
    let m_b0 = encode_msg(1, 0, 1);
    let _ = retry_offer(|| pub_a.offer(&m_a0));
    let _ = retry_offer(|| pub_b.offer(&m_b0));
    let first_batch = poll_exact_count(&mut sub, 2);
    let first_keys: BTreeSet<(u8, u32)> = first_batch
        .iter()
        .map(|(b, _, _)| {
            let (w, s, _) = decode_msg(b);
            (w, s)
        })
        .collect();
    assert_eq!(first_keys, BTreeSet::from([(0, 0), (1, 0)]));

    // Explicit removal on the granting client submits removal asynchronously
    // (publication_releases_failed == 0 records submission, not driver
    // completion) and drops the handle, freeing its raw log-buffer publisher
    // slot P; this does not promise immediate driver release, completed
    // Detach, return of a shared outcome-ring handle slot H, or a new
    // identity.
    client.remove_concurrent_publisher(pub_a);
    assert_eq!(client.publication_releases_failed(), 0);

    // Surviving publisher continues delivering after the peer's removal.
    let m_b1 = encode_msg(1, 1, 2);
    let _ = retry_offer(|| pub_b.offer(&m_b1));
    let after_remove = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&after_remove[0].0), (1, 1, 2));

    // Reacquiring the freed capacity slot succeeds and fills capacity again.
    let mut pub_c = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let refused_again = client.add_concurrent_publisher("karyos:ipc", stream_id);
    assert!(matches!(
        refused_again,
        Err(ClientError::Refused {
            code: ErrorCode::PublicationTaken,
            ..
        })
    ));

    // Both surviving and reacquired publishers deliver concurrently to the same live subscriber.
    let per_writer: u32 = 16;
    let gate = StartGate::new(2);
    let (pub_b, pub_c) = std::thread::scope(|scope| {
        let _main_guard = gate.guard();
        let h_b = scope.spawn(|| {
            let _guard = gate.guard();
            if !gate.arrive_and_wait() {
                return pub_b;
            }
            for seq in 2..(2 + per_writer) {
                let payload = encode_msg(1, seq, 3);
                let _ = retry_offer(|| pub_b.offer(&payload));
            }
            pub_b
        });
        let h_c = scope.spawn(|| {
            let _guard = gate.guard();
            if !gate.arrive_and_wait() {
                return pub_c;
            }
            for seq in 0..per_writer {
                let payload = encode_msg(2, seq, 4);
                let _ = claim_and_commit(&mut pub_c, &payload, None);
            }
            pub_c
        });
        (h_b.join().unwrap(), h_c.join().unwrap())
    });

    let total = usize::try_from(per_writer).unwrap() * 2;
    let received = poll_exact_count(&mut sub, total);
    let mut seqs_b = Vec::new();
    let mut seqs_c = Vec::new();
    for (bytes, _, lane) in received {
        assert_eq!(lane, Lane::ZERO);
        let (writer, seq, _) = decode_msg(&bytes);
        match writer {
            1 => seqs_b.push(seq),
            2 => seqs_c.push(seq),
            other => panic!("unexpected writer_id {other}"),
        }
    }
    assert_eq!(seqs_b, (2..(2 + per_writer)).collect::<Vec<_>>());
    assert_eq!(seqs_c, (0..per_writer).collect::<Vec<_>>());

    client.remove_concurrent_publisher(pub_b);
    client.remove_concurrent_publisher(pub_c);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn invalid_lane_is_refused_before_mutation_or_connection_checks() {
    let stream_id = StreamId::new(1003);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut publisher = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    let bad_lane = Lane::try_new(1).unwrap();
    let len = MessageLength::try_new(8).unwrap();
    let opts = OfferOptions::new().with_reserved_value(42);

    assert_eq!(publisher.lane_count(), 1);
    let max_len = publisher.max_message_length(Lane::ZERO).unwrap();
    assert!(max_len >= 64);
    assert_eq!(publisher.max_message_length(bad_lane), None);

    // Without a subscriber, lane 0 is NotConnected while a non-zero lane is
    // refused with InvalidLane before any connection or payload length check.
    assert_eq!(publisher.offer(b"unconn"), Err(OfferError::NotConnected));
    assert_eq!(
        publisher.offer_on(bad_lane, b"bad"),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    let oversized = vec![0u8; usize::try_from(max_len).unwrap() + 1];
    assert_eq!(
        publisher.offer_on(bad_lane, &oversized),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert_eq!(
        publisher.offer_on_with(bad_lane, b"bad", opts),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert!(matches!(
        publisher.try_claim_on(bad_lane, len),
        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
    ));
    assert!(matches!(
        publisher.try_claim_on_with(bad_lane, len, opts),
        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
    ));
    let mut callback_calls = 0usize;
    assert_eq!(
        publisher.poll_outcomes_on(bad_lane, 4, |_, _| callback_calls += 1),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert_eq!(callback_calls, 0);

    // With a live subscriber, refused non-zero lane calls produce no data.
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let m1 = encode_msg(0, 1, 1);
    let _ = retry_offer(|| publisher.offer(&m1));
    let first = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&first[0].0), (0, 1, 1));

    assert_eq!(
        publisher.offer_on(bad_lane, b"nope"),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert_eq!(
        publisher.offer_on_with(bad_lane, b"nope", opts),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert!(matches!(
        publisher.try_claim_on(bad_lane, len),
        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
    ));
    assert!(matches!(
        publisher.try_claim_on_with(bad_lane, len, opts),
        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
    ));

    let mut stray = 0usize;
    let summary = sub.poll(|_, _| stray += 1, MessageLimit::new(16)).unwrap();
    assert_eq!(summary.delivered, 0);
    assert_eq!(stray, 0);

    // Valid follow-up on lane 0 still delivers cleanly.
    let m2 = encode_msg(0, 2, 1);
    let _ = retry_offer(|| publisher.offer(&m2));
    let second = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&second[0].0), (0, 2, 1));

    client.remove_concurrent_publisher(publisher);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn wrong_publication_mode_and_udp_channel_are_refused_with_typed_errors() {
    let exclusive_id = StreamId::new(1004);
    let concurrent_id = StreamId::new(1005);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _ex = driver.declare_stream(stream_config(
            exclusive_id.get(),
            LocalPublication::Exclusive,
        ))?;
        let _co = driver.declare_stream(concurrent_config(concurrent_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());

    // Concurrent publisher on an exclusive stream is refused with InvalidPublicationMode.
    assert!(matches!(
        client.add_concurrent_publisher("karyos:ipc", exclusive_id),
        Err(ClientError::Refused {
            code: ErrorCode::InvalidPublicationMode,
            ..
        })
    ));

    // Exclusive publication on a concurrent stream is refused with InvalidPublicationMode.
    assert!(matches!(
        client.add_exclusive_publication("karyos:ipc", concurrent_id),
        Err(ClientError::Refused {
            code: ErrorCode::InvalidPublicationMode,
            ..
        })
    ));

    // Valid UDP publication URI on the concurrent route is refused with UnsupportedChannel.
    let udp_err = client
        .add_concurrent_publisher(
            "karyos:udp?endpoint=127.0.0.1:40123|interface=127.0.0.1",
            concurrent_id,
        )
        .unwrap_err();
    assert_eq!(
        udp_err,
        ClientError::UnsupportedChannel {
            detail: u64::from(concurrent_id.get().cast_unsigned()),
        }
    );

    // Malformed publication URIs are refused through the public facade before
    // consuming any writer slot on the concurrent stream.
    assert_eq!(
        client
            .add_concurrent_publisher("", concurrent_id)
            .unwrap_err(),
        ClientError::Conductor(ConductorError::EmptyUri)
    );
    assert!(matches!(
        client.add_concurrent_publisher("not-a-uri", concurrent_id),
        Err(ClientError::Conductor(
            ConductorError::InvalidChannel { .. }
        ))
    ));
    assert!(matches!(
        client.add_concurrent_publisher("karyos:udp?endpoint=127.0.0.1:0", concurrent_id),
        Err(ClientError::Conductor(
            ConductorError::InvalidChannel { .. }
        ))
    ));

    // Concurrent stream remains healthy and all configured writer slots (2)
    // are still available after the refusals above.
    let mut sub = client
        .add_subscription("karyos:ipc", concurrent_id)
        .unwrap();
    let mut publisher_a = client
        .add_concurrent_publisher("karyos:ipc", concurrent_id)
        .unwrap();
    let mut publisher_b = client
        .add_concurrent_publisher("karyos:ipc", concurrent_id)
        .unwrap();
    assert!(matches!(
        client.add_concurrent_publisher("karyos:ipc", concurrent_id),
        Err(ClientError::Refused {
            code: ErrorCode::PublicationTaken,
            ..
        })
    ));

    let payload_a = encode_msg(0, 7, 1);
    let payload_b = encode_msg(1, 8, 2);
    let _ = retry_offer(|| publisher_a.offer(&payload_a));
    let _ = retry_offer(|| publisher_b.offer(&payload_b));
    let got = poll_exact_count(&mut sub, 2);
    assert_eq!(decode_msg(&got[0].0), (0, 7, 1));
    assert_eq!(decode_msg(&got[1].0), (1, 8, 2));

    client.remove_concurrent_publisher(publisher_a);
    client.remove_concurrent_publisher(publisher_b);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn claim_abort_drop_commit_and_unguarded_outcome_poll_follow_documented_contract() {
    let stream_id = StreamId::new(1006);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let mut publisher = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    // Documented contract: an unguarded handle has no outcome records.
    let mut outcome_calls = 0usize;
    let polled_before = publisher
        .poll_outcomes_on(Lane::ZERO, 8, |_seq, _rec: OutcomeRecord| {
            outcome_calls += 1;
        })
        .unwrap();
    assert_eq!(polled_before, 0);
    assert_eq!(outcome_calls, 0);
    assert_eq!(
        publisher
            .poll_outcomes_on(Lane::ZERO, 0, |_seq, _rec: OutcomeRecord| {
                outcome_calls += 1;
            })
            .unwrap(),
        0
    );
    assert_eq!(outcome_calls, 0);

    let len = MessageLength::try_new(u32::try_from(MSG_LEN).unwrap()).unwrap();

    // 1. Explicit claim abort: payload is zeroed at claim time, written with
    //    sentinels, then aborted so subscribers skip it.
    let deadline = Instant::now() + TIMEOUT;
    let mut explicit_aborted_positions = Vec::new();
    loop {
        match publisher.try_claim(len) {
            Ok(mut claim) => {
                let claim: ConcurrentPublisherClaim<'_, _> = {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    let _pos = claim.position();
                    assert!(claim.payload().iter().all(|&b| b == 0));
                    claim.payload().fill(0xAA);
                    claim
                };
                claim.abort();
                break;
            }
            Err(OfferError::Aborted { lane, position }) => {
                assert_eq!(lane, Lane::ZERO);
                explicit_aborted_positions.push(position);
                assert!(
                    Instant::now() < deadline,
                    "explicit abort claim aborted past deadline (aborted_positions={explicit_aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(
                    Instant::now() < deadline,
                    "explicit abort claim timed out (aborted_positions={explicit_aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected try_claim error: {other:?}"),
        }
    }

    // 2. Implicit abort by dropping an uncommitted claim.
    let deadline = Instant::now() + TIMEOUT;
    let mut drop_aborted_positions = Vec::new();
    loop {
        match publisher.try_claim_on(Lane::ZERO, len) {
            Ok(mut claim) => {
                assert_eq!(claim.lane(), Lane::ZERO);
                claim.payload().fill(0xBB);
                drop(claim);
                break;
            }
            Err(OfferError::Aborted { lane, position }) => {
                assert_eq!(lane, Lane::ZERO);
                drop_aborted_positions.push(position);
                assert!(
                    Instant::now() < deadline,
                    "drop abort claim aborted past deadline (aborted_positions={drop_aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(
                    Instant::now() < deadline,
                    "drop abort claim timed out (aborted_positions={drop_aborted_positions:?})"
                );
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected try_claim_on error: {other:?}"),
        }
    }

    // 3. Committed claims: one plain, one with OfferOptions reserved_value.
    let msg_plain = encode_msg(0, 10, 1);
    let _ = claim_and_commit(&mut publisher, &msg_plain, None);

    let msg_opts = encode_msg(0, 11, 2);
    let _ = claim_and_commit(
        &mut publisher,
        &msg_opts,
        Some(OfferOptions::new().with_reserved_value(9001)),
    );

    // Subscriber skips both aborted blocks and receives only the two committed claims.
    let received = poll_exact_count(&mut sub, 2);
    assert_eq!(decode_msg(&received[0].0), (0, 10, 1));
    assert_eq!(received[0].1, 0);
    assert_eq!(received[0].2, Lane::ZERO);

    assert_eq!(decode_msg(&received[1].0), (0, 11, 2));
    assert_eq!(received[1].1, 9001);
    assert_eq!(received[1].2, Lane::ZERO);

    // Unguarded outcome poll still yields 0 after traffic, and invalid lane is refused.
    assert_eq!(
        publisher
            .poll_outcomes_on(Lane::ZERO, 8, |_seq, _rec: OutcomeRecord| {
                outcome_calls += 1;
            })
            .unwrap(),
        0
    );
    let bad_lane = Lane::try_new(1).unwrap();
    assert_eq!(
        publisher.poll_outcomes_on(bad_lane, 8, |_seq, _rec: OutcomeRecord| {
            outcome_calls += 1;
        }),
        Err(OfferError::InvalidLane { lane: bad_lane })
    );
    assert_eq!(outcome_calls, 0);

    client.remove_concurrent_publisher(publisher);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

/// Deterministic paused-driver control on `EmbeddedDriver`: while the driver
/// thread is parked outside `do_work()`, the 1s claim-deadline scanner cannot
/// run, so observing `SubscriptionPoll.stopped.summary.aborted` proves that
/// each mutable `ConcurrentPublisher` entry point and removal aborts a
/// forgotten claim immediately.
#[test]
fn paused_embedded_driver_proves_immediate_forgotten_claim_abort_on_all_paths() {
    let stream_id = StreamId::new(1007);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let mut pub_a = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let mut pub_b = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    // Establish initial delivery before pausing the driver.
    let warmup = encode_msg(0, 0, 1);
    let _ = retry_offer(|| pub_a.offer(&warmup));
    let got = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&got[0].0), (0, 0, 1));

    let len = MessageLength::try_new(u32::try_from(MSG_LEN).unwrap()).unwrap();
    let bad_lane = Lane::try_new(1).unwrap();
    let opts = OfferOptions::new().with_reserved_value(77);

    // Park the driver thread so the 1s claim-deadline timeout cannot fire.
    let paused = runner.pause();

    // 1. Forgotten claim resolved by offer.
    let pos = with_claimed_block(&mut pub_a, len, false, "embedded forget offer", |mut c| {
        let p = c.position();
        c.payload().fill(0xA1);
        std::mem::forget(c);
        p
    });
    assert_no_delivery_or_abort(&mut sub);
    let msg1 = encode_msg(0, 1, 1);
    pub_a.offer(&msg1).unwrap();
    assert_immediate_abort(&mut sub, pos);
    let d1 = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&d1[0].0), (0, 1, 1));

    // 2. Forgotten claim resolved by try_claim + commit.
    let pos = with_claimed_block(&mut pub_a, len, true, "embedded forget claim", |mut c| {
        let p = c.position();
        c.payload().fill(0xA2);
        std::mem::forget(c);
        p
    });
    assert_no_delivery_or_abort(&mut sub);
    let msg2 = encode_msg(0, 2, 2);
    let _ = claim_and_commit(&mut pub_a, &msg2, Some(opts));
    assert_immediate_abort(&mut sub, pos);
    let d2 = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&d2[0].0), (0, 2, 2));
    assert_eq!(d2[0].1, 77);

    // 3. Forgotten claim resolved by poll_outcomes_on(Lane::ZERO, 0, ...).
    let pos = with_claimed_block(&mut pub_a, len, false, "embedded forget poll", |mut c| {
        let p = c.position();
        c.payload().fill(0xA3);
        std::mem::forget(c);
        p
    });
    assert_no_delivery_or_abort(&mut sub);
    let mut cb = 0usize;
    assert_eq!(
        pub_a
            .poll_outcomes_on(Lane::ZERO, 0, |_, _| cb += 1)
            .unwrap(),
        0
    );
    assert_eq!(cb, 0);
    assert_immediate_abort(&mut sub, pos);

    // 4. All five invalid-lane mutable entry points resolve a forgotten claim
    //    immediately before returning InvalidLane.
    for step in 0u32..5 {
        let pos = with_claimed_block(
            &mut pub_a,
            len,
            step % 2 == 1,
            "embedded invalid-lane forget",
            |mut c| {
                let p = c.position();
                c.payload().fill(0xB0 + u8::try_from(step).unwrap());
                std::mem::forget(c);
                p
            },
        );
        assert_no_delivery_or_abort(&mut sub);
        match step {
            0 => assert_eq!(
                pub_a.offer_on(bad_lane, b"nope"),
                Err(OfferError::InvalidLane { lane: bad_lane })
            ),
            1 => assert_eq!(
                pub_a.offer_on_with(bad_lane, b"nope", opts),
                Err(OfferError::InvalidLane { lane: bad_lane })
            ),
            2 => assert!(matches!(
                pub_a.try_claim_on(bad_lane, len),
                Err(OfferError::InvalidLane { lane }) if lane == bad_lane
            )),
            3 => assert!(matches!(
                pub_a.try_claim_on_with(bad_lane, len, opts),
                Err(OfferError::InvalidLane { lane }) if lane == bad_lane
            )),
            _ => {
                assert_eq!(
                    pub_a.poll_outcomes_on(bad_lane, 4, |_, _| cb += 1),
                    Err(OfferError::InvalidLane { lane: bad_lane })
                );
                assert_eq!(cb, 0);
            }
        }
        assert_immediate_abort(&mut sub, pos);
    }

    // 5. Forgotten claim resolved immediately when pub_a is removed (dropped),
    //    allowing peer pub_b to deliver while the driver is still paused.
    let pos = with_claimed_block(&mut pub_a, len, true, "embedded forget remove", |mut c| {
        let p = c.position();
        c.payload().fill(0xA5);
        std::mem::forget(c);
        p
    });
    assert_no_delivery_or_abort(&mut sub);
    client.remove_concurrent_publisher(pub_a);
    assert_eq!(client.publication_releases_failed(), 0);
    assert_immediate_abort(&mut sub, pos);

    let peer_msg = encode_msg(1, 9, 1);
    pub_b.offer(&peer_msg).unwrap();
    let d_peer = poll_exact_count(&mut sub, 1);
    assert_eq!(decode_msg(&d_peer[0].0), (1, 9, 1));

    drop(paused);

    client.remove_concurrent_publisher(pub_b);
    assert_eq!(client.publication_releases_failed(), 0);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn embedded_explicit_remove_is_served_by_driver_without_refusal_or_sweep() {
    let stream_id = StreamId::new(1008);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(concurrent_config(stream_id.get(), 2))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });
    let counters = runner.counters().clone();

    let mut client = Client::with_conductor(conductor, context());
    let sub = client.add_subscription("karyos:ipc", stream_id).unwrap();
    let pub_a = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    let pub_b = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();

    // Positive control for `commands refused`: a third registration at capacity
    // is refused by the driver and increments `commands refused` by 1.
    let refused_before_ctrl = {
        let _paused = runner.pause();
        read_counter(&counters, "commands refused")
    };
    assert!(matches!(
        client.add_concurrent_publisher("karyos:ipc", stream_id),
        Err(ClientError::Refused {
            code: ErrorCode::PublicationTaken,
            ..
        })
    ));
    {
        let _paused = runner.pause();
        assert_eq!(
            read_counter(&counters, "commands refused"),
            refused_before_ctrl + 1
        );
    }

    // Isolated quiescent before/after for a single explicit unguarded remove.
    let paused = runner.pause();
    let before_served = read_counter(&counters, "commands served");
    let before_responses = read_counter(&counters, "responses sent");
    let before_refused = read_counter(&counters, "commands refused");
    let before_swept = read_counter(&counters, "registrations swept");

    client.remove_concurrent_publisher(pub_a);
    assert_eq!(client.publication_releases_failed(), 0);

    // Negative control while paused: queuing the removal has not yet been
    // served by the driver.
    assert_eq!(read_counter(&counters, "commands served"), before_served);
    assert_eq!(read_counter(&counters, "responses sent"), before_responses);
    assert_eq!(read_counter(&counters, "commands refused"), before_refused);
    assert_eq!(read_counter(&counters, "registrations swept"), before_swept);

    drop(paused);

    let deadline = Instant::now() + TIMEOUT;
    while read_counter(&counters, "commands served") < before_served + 1
        || read_counter(&counters, "responses sent") < before_responses + 1
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for driver to serve explicit RemovePublication"
        );
        std::thread::yield_now();
    }

    // Quiescent after snapshot: exactly one served command and one response,
    // with no refusal and no registration sweep, proved independently of slot
    // reacquisition or live_leases.
    let paused_after = runner.pause();
    assert_eq!(
        read_counter(&counters, "commands served"),
        before_served + 1
    );
    assert_eq!(
        read_counter(&counters, "responses sent"),
        before_responses + 1
    );
    assert_eq!(read_counter(&counters, "commands refused"), before_refused);
    assert_eq!(read_counter(&counters, "registrations swept"), before_swept);

    // Positive control for `registrations swept`: dropping pub_b without
    // explicit remove causes the driver to sweep its registration without
    // serving a command or sending a response.
    drop(pub_b);
    drop(paused_after);

    let deadline = Instant::now() + TIMEOUT;
    while read_counter(&counters, "registrations swept") < before_swept + 1 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for driver to sweep unremoved publisher drop"
        );
        std::thread::yield_now();
    }

    {
        let _paused_swept = runner.pause();
        assert_eq!(
            read_counter(&counters, "registrations swept"),
            before_swept + 1
        );
        assert_eq!(
            read_counter(&counters, "commands served"),
            before_served + 1
        );
        assert_eq!(
            read_counter(&counters, "responses sent"),
            before_responses + 1
        );
        assert_eq!(read_counter(&counters, "commands refused"), before_refused);
    }

    drop(sub);
    drop(client);
    runner.stop();
}

/// ADR-0140: the stream's policy for unconnected offers holds with no
/// subscriber, the size limits are those of the actual encoding (the untraced
/// one is `max_message_length`, a trace lowers it, and a claim holds one
/// fragment), and a subscriber that does not poll back pressures the writer,
/// which appends nothing until there is room again.
#[test]
fn unconnected_policy_size_limits_and_back_pressure_are_the_streams() {
    let stream_id = StreamId::new(1020);
    let open_id = StreamId::new(1021);
    let (runner, conductor) = DriverRunner::start(move || {
        let mut driver = EmbeddedDriver::new()?;
        let _ = driver.declare_stream(concurrent_config(stream_id.get(), 1))?;
        let mut open = concurrent_config(open_id.get(), 1);
        open.allow_unconnected = true;
        let _ = driver.declare_stream(open)?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });
    let mut client = Client::with_conductor(conductor, context());

    let mut open = client
        .add_concurrent_publisher("karyos:ipc", open_id)
        .unwrap();
    let first = open.offer(b"nobody reads").unwrap();
    assert!(open.offer(b"still accepted").unwrap().position() > first.position());
    client.remove_concurrent_publisher(open);

    let mut publisher = client
        .add_concurrent_publisher("karyos:ipc", stream_id)
        .unwrap();
    assert_eq!(publisher.offer(b"nobody"), Err(OfferError::NotConnected));
    let one = MessageLength::try_new(1).unwrap();
    assert_eq!(
        publisher.try_claim(one).err(),
        Some(OfferError::NotConnected)
    );
    let mut sub = client.add_subscription("karyos:ipc", stream_id).unwrap();

    let trace = MessageTrace::try_new(TraceExtension {
        trace_id: [1, 2],
        span_id: 3,
        message_id: 4,
        ..TraceExtension::default()
    })
    .unwrap();
    let traced = OfferOptions::new().with_trace(trace);
    let refused_at = |result: Result<(), OfferError>| match result {
        Err(OfferError::MessageTooLarge { length, max }) => {
            assert!(length > max);
            max
        }
        other => panic!("expected MessageTooLarge, got {other:?}"),
    };
    let size = |length: u32| usize::try_from(length).unwrap();
    let max = publisher.max_message_length(Lane::ZERO).unwrap();
    let too_long = vec![7u8; size(max) + 1];
    assert_eq!(refused_at(publisher.offer(&too_long).map(drop)), max);
    let traced_max = refused_at(
        publisher
            .offer_on_with(Lane::ZERO, &too_long[1..], traced)
            .map(drop),
    );
    assert!(traced_max < max);
    let whole = MessageLength::try_new(max).unwrap();
    let claim_max = refused_at(publisher.try_claim(whole).map(drop));
    let traced_claim_max = refused_at(
        publisher
            .try_claim_on_with(
                Lane::ZERO,
                MessageLength::try_new(claim_max).unwrap(),
                traced,
            )
            .map(drop),
    );
    assert!(claim_max < MTU && traced_claim_max < claim_max);

    // The limits themselves are accepted, whole.
    let _ = retry_offer(|| publisher.offer(&too_long[1..]));
    let _ =
        retry_offer(|| publisher.offer_on_with(Lane::ZERO, &too_long[..size(traced_max)], traced));
    let _ = claim_and_commit(&mut publisher, &too_long[..size(claim_max)], None);
    let _ = claim_and_commit(
        &mut publisher,
        &too_long[..size(traced_claim_max)],
        Some(traced),
    );
    let lengths: Vec<usize> = poll_exact_count(&mut sub, 4)
        .iter()
        .map(|(bytes, _, _)| bytes.len())
        .collect();
    assert_eq!(
        lengths,
        [max, traced_max, claim_max, traced_claim_max].map(size)
    );

    // Nobody polls: the writer fills the window, then is back pressured.
    let mut accepted = 0u32;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        assert!(Instant::now() < deadline, "never back pressured");
        match publisher.offer(&encode_msg(0, accepted, 1)) {
            Ok(_) => accepted += 1,
            Err(OfferError::AdminAction) => std::thread::yield_now(),
            Err(OfferError::BackPressured) => break,
            Err(other) => panic!("unexpected refusal: {other:?}"),
        }
    }
    assert!(accepted > 0);
    let seqs: Vec<u32> = poll_exact_count(&mut sub, usize::try_from(accepted).unwrap())
        .iter()
        .map(|(bytes, _, _)| decode_msg(bytes).1)
        .collect();
    assert_eq!(seqs, (0..accepted).collect::<Vec<_>>());
    let _ = retry_offer(|| publisher.offer(&encode_msg(0, accepted, 1)));
    assert_eq!(decode_msg(&poll_exact_count(&mut sub, 1)[0].0).1, accepted);

    client.remove_concurrent_publisher(publisher);
    drop(sub);
    drop(client);
    runner.stop();
}

#[test]
fn pause_control_releases_lock_before_panicking_on_stopped_repeated_or_timeout() {
    // 1. Explicit stopped before pause: reports stopped without poisoning the lock.
    let stopped_before = Arc::new(PauseControl::new());
    drop(StopNotifier(Arc::clone(&stopped_before)));
    let err = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = stopped_before.pause();
    }))
    .unwrap_err();
    assert!(
        panic_message(err).contains("driver thread stopped before pausing"),
        "unexpected panic message"
    );
    assert!(!stopped_before.state.is_poisoned());

    // 2. Runner thread exits via StopNotifier while pause() is waiting:
    //    wakes pause() cleanly without poisoning the lock.
    let stopped_during = Arc::new(PauseControl::new());
    let worker_control = Arc::clone(&stopped_during);
    let worker = std::thread::spawn(move || {
        let _notifier = StopNotifier(Arc::clone(&worker_control));
        let deadline = Instant::now() + TIMEOUT;
        while !worker_control.requested.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for pause request"
            );
            std::thread::yield_now();
        }
    });
    let err = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = stopped_during.pause();
    }))
    .unwrap_err();
    worker.join().unwrap();
    assert!(panic_message(err).contains("driver thread stopped before pausing"));
    assert!(!stopped_during.state.is_poisoned());
    assert!(!stopped_during.requested.load(Ordering::Acquire));

    // 3. Timeout clears pause request and does not poison the lock or leave a
    //    subsequent park_if_requested blocked.
    let timeout_control = PauseControl::new();
    let err = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = timeout_control.pause_with_timeout(Duration::ZERO);
    }))
    .unwrap_err();
    assert!(panic_message(err).contains("timed out waiting for driver thread to pause"));
    assert!(!timeout_control.state.is_poisoned());
    assert!(!timeout_control.requested.load(Ordering::Acquire));
    let stop = AtomicBool::new(false);
    timeout_control.park_if_requested(&stop);

    // 4. Repeated pause on a real DriverRunner releases the lock before
    //    panicking, so unwinding drops the first PauseGuard and joins the
    //    driver thread cleanly without double-panic.
    let (runner, _conductor) = DriverRunner::start(|| {
        let mut driver = EmbeddedDriver::new()?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });
    let err = std::panic::catch_unwind(AssertUnwindSafe(move || {
        let _first = runner.pause();
        let _second = runner.pause();
    }))
    .unwrap_err();
    assert!(panic_message(err).contains("driver runner is already paused"));
}

#[test]
fn pause_control_and_driver_runner_handle_poisoned_lock_without_masking_or_double_panic() {
    // 1. Direct poisoned PauseControl: pause() reports poison, park_if_requested
    //    does not block or panic, and StopNotifier::drop marks stopped cleanly.
    let control = Arc::new(PauseControl::new());
    poison_pause_control(&control);
    let err = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = control.pause();
    }))
    .unwrap_err();
    assert!(panic_message(err).contains("pause control lock poisoned"));
    let stop = AtomicBool::new(false);
    control.park_if_requested(&stop);
    drop(StopNotifier(Arc::clone(&control)));
    let (state, poisoned) = control.lock_state();
    assert!(poisoned);
    assert!(state.stopped);
    drop(state);

    // 2. Poisoned while a real DriverRunner is paused:
    //    normal PauseGuard drop reports poison while unparking the driver
    //    thread, and runner.stop() joins cleanly and reports poison too.
    let (runner, _conductor) = DriverRunner::start(|| {
        let mut driver = EmbeddedDriver::new()?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });
    let guard = runner.pause();
    poison_pause_control(&runner.pause);
    let guard_err = std::panic::catch_unwind(AssertUnwindSafe(move || {
        drop(guard);
    }))
    .unwrap_err();
    assert!(panic_message(guard_err).contains("pause control lock poisoned"));
    let stop_err = std::panic::catch_unwind(AssertUnwindSafe(move || {
        runner.stop();
    }))
    .unwrap_err();
    assert!(panic_message(stop_err).contains("driver runner pause control lock was poisoned"));

    // 3. Panic while paused with a poisoned PauseControl:
    //    unwinding drops both PauseGuard and DriverRunner without double-panic
    //    and preserves the original failure message.
    let (runner, _conductor) = DriverRunner::start(|| {
        let mut driver = EmbeddedDriver::new()?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });
    let err = std::panic::catch_unwind(AssertUnwindSafe(move || {
        let _guard = runner.pause();
        poison_pause_control(&runner.pause);
        panic!("original test failure");
    }))
    .unwrap_err();
    assert_eq!(panic_message(err), "original test failure");
}

#[cfg(unix)]
#[path = "support/private_ipc_dir.rs"]
mod private_dir;

#[cfg(target_os = "linux")]
mod linux_ipc {
    use std::panic::AssertUnwindSafe;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use karyos::{
        Client, ClientError, ConcurrentPublisher, ConcurrentPublisherClaim, Context, ErrorCode,
        IdleStrategy, Lane, MessageLength, MessageLimit, OfferError, OfferOptions, OutcomeRecord,
        RemoteClient, SharedTerms, StreamId, Subscription,
    };
    use karyos_driver::{
        DEFAULT_MAX_TOOLS, DriverConfig, DriverError, EmbeddedDriver, IpcConfig, SystemClock,
    };
    use karyos_sys::counters::CountersReader;

    use super::private_dir::IpcDir;
    use super::{
        CONTEXT_TIMEOUT, MSG_LEN, PauseControl, PauseGuard, StartGate, StopNotifier, TIMEOUT,
        assert_immediate_abort, assert_no_delivery_or_abort, claim_and_commit, concurrent_config,
        decode_msg, encode_msg, panic_message, poison_pause_control, read_counter, retry_offer,
        send_two_writer_pattern, verify_two_writer_delivery, with_claimed_block,
    };

    /// RAII guard for a real local IPC driver running on a background thread.
    struct IpcDriverRunner {
        stop: Arc<AtomicBool>,
        pause: Arc<PauseControl>,
        handle: Option<JoinHandle<Result<(), DriverError>>>,
        counters: Option<CountersReader>,
        _dir: IpcDir,
    }

    impl IpcDriverRunner {
        fn start(tag: &str, stream_id: StreamId, publishers: u8) -> (Self, PathBuf) {
            let dir = IpcDir::new(tag);
            let path = dir.path().to_path_buf();
            let driver_path = path.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let pause = Arc::new(PauseControl::new());
            let pause_thread = Arc::clone(&pause);
            let (tx, rx) = mpsc::sync_channel(1);

            let handle = std::thread::spawn(move || {
                let _stop_notifier = StopNotifier(Arc::clone(&pause_thread));
                let mut driver: EmbeddedDriver<SharedTerms> = EmbeddedDriver::with_ipc(
                    DriverConfig::default(),
                    IpcConfig {
                        dir: driver_path,
                        max_pending_hellos: 4,
                        hello_timeout: 5_000_000_000,
                        max_outbound_per_client: 8,
                        fetch_deadline: 5_000_000_000,
                        max_exports_per_client: 8,
                        max_fetches_per_client: 4,
                        max_regions_per_fetch: 4,
                        max_fetch_bytes: 1 << 30,
                        max_tools: DEFAULT_MAX_TOOLS,
                        client_send_buffer: None,
                    },
                    Box::new(SystemClock::new()),
                )?;
                let _stream =
                    driver.declare_stream(concurrent_config(stream_id.get(), publishers))?;
                let counters = driver.counters();
                if tx.send(counters).is_err() {
                    return Ok(());
                }
                while !flag.load(Ordering::Acquire) {
                    pause_thread.park_if_requested(&flag);
                    if flag.load(Ordering::Acquire) {
                        break;
                    }
                    if driver.do_work()? == 0 {
                        std::thread::yield_now();
                    }
                }
                Ok(())
            });

            let mut runner = Self {
                stop,
                pause,
                handle: Some(handle),
                counters: None,
                _dir: dir,
            };
            match rx.recv_timeout(TIMEOUT) {
                Ok(counters) => {
                    runner.counters = Some(counters);
                    (runner, path)
                }
                Err(err) => {
                    runner.stop.store(true, Ordering::Release);
                    let poisoned = runner.pause.notify_stop();
                    if let Some(h) = runner.handle.take() {
                        match h.join() {
                            Ok(Ok(())) => {
                                panic!(
                                    "IPC driver thread exited before ready: {err} (pause_poisoned={poisoned})"
                                )
                            }
                            Ok(Err(driver_err)) => {
                                panic!("IPC driver thread failed during init: {driver_err}")
                            }
                            Err(payload) => std::panic::resume_unwind(payload),
                        }
                    }
                    panic!(
                        "IPC driver thread timed out before ready: {err} (pause_poisoned={poisoned})"
                    );
                }
            }
        }

        fn counters(&self) -> &CountersReader {
            self.counters.as_ref().unwrap()
        }

        fn pause(&self) -> PauseGuard<'_> {
            self.pause.pause()
        }

        fn stop(mut self) {
            self.stop.store(true, Ordering::Release);
            let poisoned = self.pause.notify_stop();
            if let Some(handle) = self.handle.take() {
                match handle.join() {
                    Ok(res) => res.unwrap(),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            assert!(
                !poisoned,
                "IPC driver runner pause control lock was poisoned"
            );
        }
    }

    impl Drop for IpcDriverRunner {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let poisoned = self.pause.notify_stop();
            if let Some(handle) = self.handle.take() {
                let joined = handle.join();
                if !std::thread::panicking() {
                    match joined {
                        Ok(res) => res.unwrap(),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            }
            if poisoned && !std::thread::panicking() {
                panic!("IPC driver runner pause control lock was poisoned");
            }
        }
    }

    fn connect_remote_client(dir: &Path) -> Client<RemoteClient> {
        let context = Context::builder()
            .dir(dir)
            .idle_strategy(IdleStrategy::Yield)
            .timeout(CONTEXT_TIMEOUT)
            .build()
            .unwrap();
        Client::connect(context).unwrap()
    }

    fn poll_exact_count_remote_while(
        client: &mut Client<RemoteClient>,
        sub: &mut Subscription<SharedTerms>,
        count: usize,
        gate: Option<&StartGate>,
    ) -> Vec<(Vec<u8>, i64, Lane)> {
        let mut received = Vec::with_capacity(count);
        let deadline = Instant::now() + TIMEOUT;
        while received.len() < count {
            if gate.is_some_and(StartGate::is_aborted) {
                return received;
            }
            let _ = client.poll();
            let _ = sub
                .poll(
                    |bytes, info| {
                        received.push((bytes.to_vec(), info.reserved_value, info.lane));
                    },
                    MessageLimit::new(32),
                )
                .unwrap();
            if received.len() < count {
                assert!(
                    Instant::now() < deadline,
                    "remote poll timed out after {}/{} messages",
                    received.len(),
                    count
                );
                std::thread::yield_now();
            }
        }
        received
    }

    fn poll_exact_count_remote(
        client: &mut Client<RemoteClient>,
        sub: &mut Subscription<SharedTerms>,
        count: usize,
    ) -> Vec<(Vec<u8>, i64, Lane)> {
        poll_exact_count_remote_while(client, sub, count, None)
    }

    /// Live Linux IPC test for public `Client::connect` with
    /// `ConcurrentPublisher<SharedTerms>` using only top-level `karyos`
    /// names on the client side and `EmbeddedDriver::<SharedTerms>::with_ipc`
    /// for local stream setup (karyos#1480).
    ///
    /// Note on `karyosd`: `karyosd --stream` currently exposes exclusive
    /// stream configuration only and has no public CLI option to declare a
    /// concurrent stream, so this test runs the real IPC admission socket
    /// through `EmbeddedDriver::<SharedTerms>::with_ipc` and
    /// `declare_stream` rather than assuming `karyosd`'s internal archive
    /// request stream.
    #[test]
    fn remote_ipc_client_connect_bounds_concurrent_publishers_and_reacquires_after_remove() {
        let stream_id = StreamId::new(1101);
        let (runner, dir) = IpcDriverRunner::start("rb", stream_id, 2);

        let mut client = connect_remote_client(&dir);
        let mut sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();

        // Two bounded registrations succeed; a third is refused with PublicationTaken.
        let mut pub_a: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let mut pub_b: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        assert_eq!(pub_a.lane_count(), 1);
        assert_eq!(pub_b.lane_count(), 1);
        assert!(matches!(
            client.add_concurrent_publisher("karyos:ipc", stream_id),
            Err(ClientError::Refused {
                code: ErrorCode::PublicationTaken,
                ..
            })
        ));

        // Both publishers deliver over SharedTerms via offer and claim+commit.
        let m_a0 = encode_msg(0, 0, 1);
        let m_b0 = encode_msg(1, 0, 2);
        let _ = retry_offer(|| pub_a.offer(&m_a0));
        let _ = claim_and_commit(
            &mut pub_b,
            &m_b0,
            Some(OfferOptions::new().with_reserved_value(101)),
        );
        let first_batch = poll_exact_count_remote(&mut client, &mut sub, 2);
        assert_eq!(decode_msg(&first_batch[0].0), (0, 0, 1));
        assert_eq!(first_batch[0].1, 0);
        assert_eq!(first_batch[0].2, Lane::ZERO);
        assert_eq!(decode_msg(&first_batch[1].0), (1, 0, 2));
        assert_eq!(first_batch[1].1, 101);
        assert_eq!(first_batch[1].2, Lane::ZERO);

        // Explicit removal on the granting client submits the removal command
        // asynchronously (publication_releases_failed == 0 records successful
        // submission, not driver completion) and drops the handle, freeing its
        // raw log-buffer publisher slot P.
        client.remove_concurrent_publisher(pub_a);
        assert_eq!(client.publication_releases_failed(), 0);

        // The protocol response and any export detach are asynchronous; there
        // is no promise of immediate driver release. Polling until a third
        // publisher is admitted checks only that raw publisher capacity P
        // admits another handle within the deadline, not that Detach has
        // completed, nor that a shared outcome-ring handle slot H was returned
        // or a new publication identity was created.
        let deadline = Instant::now() + TIMEOUT;
        let mut pub_c: ConcurrentPublisher<SharedTerms> = loop {
            let _ = client.poll();
            match client.add_concurrent_publisher("karyos:ipc", stream_id) {
                Ok(publisher) => break publisher,
                Err(ClientError::Refused {
                    code: ErrorCode::PublicationTaken,
                    ..
                }) => {
                    assert!(
                        Instant::now() < deadline,
                        "freed concurrent publisher slot was not admitted before deadline"
                    );
                    std::thread::yield_now();
                }
                Err(other) => panic!("unexpected add_concurrent_publisher error: {other:?}"),
            }
        };

        // Capacity of 2 is full again.
        assert!(matches!(
            client.add_concurrent_publisher("karyos:ipc", stream_id),
            Err(ClientError::Refused {
                code: ErrorCode::PublicationTaken,
                ..
            })
        ));

        // Both surviving and newly registered publishers deliver cleanly.
        let m_b1 = encode_msg(1, 1, 1);
        let m_c0 = encode_msg(2, 0, 2);
        let _ = retry_offer(|| pub_b.offer(&m_b1));
        let _ = claim_and_commit(
            &mut pub_c,
            &m_c0,
            Some(OfferOptions::new().with_reserved_value(202)),
        );
        let second_batch = poll_exact_count_remote(&mut client, &mut sub, 2);
        assert_eq!(decode_msg(&second_batch[0].0), (1, 1, 1));
        assert_eq!(second_batch[0].1, 0);
        assert_eq!(second_batch[0].2, Lane::ZERO);
        assert_eq!(decode_msg(&second_batch[1].0), (2, 0, 2));
        assert_eq!(second_batch[1].1, 202);
        assert_eq!(second_batch[1].2, Lane::ZERO);

        client.remove_concurrent_publisher(pub_b);
        client.remove_concurrent_publisher(pub_c);
        assert_eq!(client.publication_releases_failed(), 0);
        drop(sub);
        drop(client);
        runner.stop();
    }

    #[test]
    fn remote_ipc_two_threads_deliver_unique_messages_once_and_in_per_writer_order() {
        let stream_id = StreamId::new(1102);
        let (runner, dir) = IpcDriverRunner::start("mt", stream_id, 2);

        let mut client = connect_remote_client(&dir);
        let mut sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();
        let pub0: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let pub1: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        assert_eq!(pub0.lane_count(), 1);
        assert_eq!(pub1.lane_count(), 1);
        assert!(pub0.max_message_length(Lane::ZERO).is_some_and(|n| n >= 64));
        assert!(pub1.max_message_length(Lane::ZERO).is_some_and(|n| n >= 64));

        let per_writer: u32 = 32;
        let total = usize::try_from(per_writer).unwrap() * 2;
        let start_gate = StartGate::new(2);

        let (received, pub0, pub1) = std::thread::scope(|scope| {
            let _main_guard = start_gate.guard();
            let h0 = scope.spawn(|| send_two_writer_pattern(pub0, 0, per_writer, &start_gate));
            let h1 = scope.spawn(|| send_two_writer_pattern(pub1, 1, per_writer, &start_gate));
            let received =
                poll_exact_count_remote_while(&mut client, &mut sub, total, Some(&start_gate));
            let pub0 = h0.join().unwrap();
            let pub1 = h1.join().unwrap();
            (received, pub0, pub1)
        });

        verify_two_writer_delivery(received, per_writer);

        client.remove_concurrent_publisher(pub0);
        client.remove_concurrent_publisher(pub1);
        assert_eq!(client.publication_releases_failed(), 0);
        drop(sub);
        drop(client);
        runner.stop();
    }

    #[test]
    fn remote_ipc_claim_commit_abort_drop_and_forgotten_resolution_keep_stream_delivering() {
        let stream_id = StreamId::new(1103);
        let (runner, dir) = IpcDriverRunner::start("cl", stream_id, 2);

        let mut client = connect_remote_client(&dir);
        let mut sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();
        let mut pub_a: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let mut pub_b: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        let mut outcome_calls = 0usize;
        assert_eq!(
            pub_a
                .poll_outcomes_on(Lane::ZERO, 8, |_seq, _rec: OutcomeRecord| {
                    outcome_calls += 1;
                })
                .unwrap(),
            0
        );
        assert_eq!(
            pub_a
                .poll_outcomes_on(Lane::ZERO, 0, |_seq, _rec: OutcomeRecord| {
                    outcome_calls += 1;
                })
                .unwrap(),
            0
        );
        assert_eq!(outcome_calls, 0);

        let len = MessageLength::try_new(u32::try_from(MSG_LEN).unwrap()).unwrap();

        // 1. Explicit claim abort via try_claim.
        let explicit_pos = with_claimed_block(
            &mut pub_a,
            len,
            false,
            "remote explicit abort",
            |mut claim| {
                let claim: ConcurrentPublisherClaim<'_, SharedTerms> = {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    assert!(claim.payload().iter().all(|&b| b == 0));
                    claim.payload().fill(0xAA);
                    claim
                };
                let pos = claim.position();
                claim.abort();
                pos
            },
        );
        assert_immediate_abort(&mut sub, explicit_pos);

        // 2. Implicit abort by dropping an uncommitted claim via try_claim_on.
        let drop_pos =
            with_claimed_block(&mut pub_a, len, true, "remote drop abort", |mut claim| {
                assert_eq!(claim.lane(), Lane::ZERO);
                assert!(claim.payload().iter().all(|&b| b == 0));
                claim.payload().fill(0xBB);
                let pos = claim.position();
                drop(claim);
                pos
            });
        assert_immediate_abort(&mut sub, drop_pos);

        // 3. Forgotten claim resolved immediately by the publisher's next offer
        //    while the IPC driver thread is paused (so its 1s claim-deadline
        //    scanner cannot mask a regression).
        let mut first_batch = Vec::with_capacity(3);
        {
            let _paused = runner.pause();
            let pos = with_claimed_block(
                &mut pub_a,
                len,
                false,
                "remote forget offer",
                |mut claim| {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    let pos = claim.position();
                    claim.payload().fill(0xCC);
                    std::mem::forget(claim);
                    pos
                },
            );
            assert_no_delivery_or_abort(&mut sub);
            let msg_after_offer = encode_msg(0, 10, 1);
            let _ = retry_offer(|| pub_a.offer(&msg_after_offer));
            assert_immediate_abort(&mut sub, pos);
        }
        first_batch.extend(poll_exact_count_remote(&mut client, &mut sub, 1));

        // 4. Forgotten claim resolved immediately by the publisher's next
        //    claim + commit while the IPC driver thread is paused.
        {
            let _paused = runner.pause();
            let pos =
                with_claimed_block(&mut pub_a, len, true, "remote forget claim", |mut claim| {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    let pos = claim.position();
                    claim.payload().fill(0xCD);
                    std::mem::forget(claim);
                    pos
                });
            assert_no_delivery_or_abort(&mut sub);
            let msg_after_claim = encode_msg(0, 11, 2);
            let _ = claim_and_commit(
                &mut pub_a,
                &msg_after_claim,
                Some(OfferOptions::new().with_reserved_value(9001)),
            );
            assert_immediate_abort(&mut sub, pos);
        }
        first_batch.extend(poll_exact_count_remote(&mut client, &mut sub, 1));

        // 5. Forgotten claim resolved immediately by poll_outcomes_on(Lane::ZERO, 0, ...)
        //    while the IPC driver thread is paused, then verified by peer pub_b
        //    delivering past the aborted block.
        {
            let _paused = runner.pause();
            let pos =
                with_claimed_block(&mut pub_a, len, false, "remote forget poll", |mut claim| {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    let pos = claim.position();
                    claim.payload().fill(0xCE);
                    std::mem::forget(claim);
                    pos
                });
            assert_no_delivery_or_abort(&mut sub);
            assert_eq!(
                pub_a
                    .poll_outcomes_on(Lane::ZERO, 0, |_seq, _rec: OutcomeRecord| {
                        outcome_calls += 1;
                    })
                    .unwrap(),
                0
            );
            assert_eq!(outcome_calls, 0);
            assert_immediate_abort(&mut sub, pos);
        }
        let msg_peer_after_poll = encode_msg(1, 20, 1);
        let _ = retry_offer(|| pub_b.offer(&msg_peer_after_poll));
        first_batch.extend(poll_exact_count_remote(&mut client, &mut sub, 1));

        assert_eq!(decode_msg(&first_batch[0].0), (0, 10, 1));
        assert_eq!(first_batch[0].1, 0);
        assert_eq!(first_batch[0].2, Lane::ZERO);
        assert_eq!(decode_msg(&first_batch[1].0), (0, 11, 2));
        assert_eq!(first_batch[1].1, 9001);
        assert_eq!(first_batch[1].2, Lane::ZERO);
        assert_eq!(decode_msg(&first_batch[2].0), (1, 20, 1));
        assert_eq!(first_batch[2].1, 0);
        assert_eq!(first_batch[2].2, Lane::ZERO);

        // 6. Forgotten claim resolved immediately when pub_a is explicitly
        //    removed (dropped) while the IPC driver thread is paused, then
        //    verified by peer pub_b delivering offer and claim+commit.
        {
            let _paused = runner.pause();
            let pos = with_claimed_block(
                &mut pub_a,
                len,
                true,
                "remote forget remove",
                |mut claim| {
                    assert_eq!(claim.lane(), Lane::ZERO);
                    let pos = claim.position();
                    claim.payload().fill(0xCF);
                    std::mem::forget(claim);
                    pos
                },
            );
            assert_no_delivery_or_abort(&mut sub);
            client.remove_concurrent_publisher(pub_a);
            assert_eq!(client.publication_releases_failed(), 0);
            assert_immediate_abort(&mut sub, pos);
        }

        let msg_peer_offer = encode_msg(1, 21, 1);
        let _ = retry_offer(|| pub_b.offer(&msg_peer_offer));
        let msg_peer_claim = encode_msg(1, 22, 2);
        let _ = claim_and_commit(
            &mut pub_b,
            &msg_peer_claim,
            Some(OfferOptions::new().with_reserved_value(9002)),
        );

        let second_batch = poll_exact_count_remote(&mut client, &mut sub, 2);
        assert_eq!(decode_msg(&second_batch[0].0), (1, 21, 1));
        assert_eq!(second_batch[0].1, 0);
        assert_eq!(second_batch[0].2, Lane::ZERO);
        assert_eq!(decode_msg(&second_batch[1].0), (1, 22, 2));
        assert_eq!(second_batch[1].1, 9002);
        assert_eq!(second_batch[1].2, Lane::ZERO);

        client.remove_concurrent_publisher(pub_b);
        assert_eq!(client.publication_releases_failed(), 0);
        drop(sub);
        drop(client);
        runner.stop();
    }

    #[test]
    fn remote_ipc_invalid_lane_cleans_up_forgotten_claim_and_continues_with_live_subscriber() {
        let stream_id = StreamId::new(1104);
        let (runner, dir) = IpcDriverRunner::start("il", stream_id, 2);

        let mut client = connect_remote_client(&dir);
        let mut pub_a: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();
        let mut pub_b: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        let bad_lane = Lane::try_new(1).unwrap();
        let len = MessageLength::try_new(u32::try_from(MSG_LEN).unwrap()).unwrap();
        let opts = OfferOptions::new().with_reserved_value(42);

        assert_eq!(pub_a.lane_count(), 1);
        let max_len = pub_a.max_message_length(Lane::ZERO).unwrap();
        assert!(max_len >= 64);
        assert_eq!(pub_a.max_message_length(bad_lane), None);

        // Before any subscriber attaches, lane 0 is NotConnected while invalid
        // lane calls return InvalidLane before connection or length checks.
        assert_eq!(pub_a.offer(b"unconn"), Err(OfferError::NotConnected));
        assert_eq!(
            pub_a.offer_on(bad_lane, b"bad"),
            Err(OfferError::InvalidLane { lane: bad_lane })
        );
        let oversized = vec![0u8; usize::try_from(max_len).unwrap() + 1];
        assert_eq!(
            pub_a.offer_on(bad_lane, &oversized),
            Err(OfferError::InvalidLane { lane: bad_lane })
        );
        assert_eq!(
            pub_a.offer_on_with(bad_lane, b"bad", opts),
            Err(OfferError::InvalidLane { lane: bad_lane })
        );
        assert!(matches!(
            pub_a.try_claim_on(bad_lane, len),
            Err(OfferError::InvalidLane { lane }) if lane == bad_lane
        ));
        assert!(matches!(
            pub_a.try_claim_on_with(bad_lane, len, opts),
            Err(OfferError::InvalidLane { lane }) if lane == bad_lane
        ));
        let mut callback_calls = 0usize;
        assert_eq!(
            pub_a.poll_outcomes_on(bad_lane, 4, |_, _| callback_calls += 1),
            Err(OfferError::InvalidLane { lane: bad_lane })
        );
        assert_eq!(callback_calls, 0);

        // Attach a live subscriber and verify initial lane 0 delivery.
        let mut sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();
        let initial = encode_msg(0, 0, 1);
        let _ = retry_offer(|| pub_a.offer(&initial));
        let first = poll_exact_count_remote(&mut client, &mut sub, 1);
        assert_eq!(decode_msg(&first[0].0), (0, 0, 1));

        // Each invalid-lane mutable entry point must resolve a forgotten claim
        // immediately (verified while the IPC driver thread is paused so its
        // 1s claim-deadline scanner cannot mask a regression) before returning
        // InvalidLane, produce no stray delivery, and allow both peer pub_b
        // and pub_a itself to continue delivering cleanly.
        for step in 0u32..5 {
            {
                let _paused = runner.pause();
                let pos = with_claimed_block(
                    &mut pub_a,
                    len,
                    step % 2 == 1,
                    "remote invalid-lane forgotten claim",
                    |mut claim| {
                        assert_eq!(claim.lane(), Lane::ZERO);
                        let pos = claim.position();
                        claim.payload().fill(0xD0 + u8::try_from(step).unwrap());
                        std::mem::forget(claim);
                        pos
                    },
                );
                assert_no_delivery_or_abort(&mut sub);

                match step {
                    0 => assert_eq!(
                        pub_a.offer_on(bad_lane, b"nope"),
                        Err(OfferError::InvalidLane { lane: bad_lane })
                    ),
                    1 => assert_eq!(
                        pub_a.offer_on_with(bad_lane, b"nope", opts),
                        Err(OfferError::InvalidLane { lane: bad_lane })
                    ),
                    2 => assert!(matches!(
                        pub_a.try_claim_on(bad_lane, len),
                        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
                    )),
                    3 => assert!(matches!(
                        pub_a.try_claim_on_with(bad_lane, len, opts),
                        Err(OfferError::InvalidLane { lane }) if lane == bad_lane
                    )),
                    _ => {
                        assert_eq!(
                            pub_a.poll_outcomes_on(bad_lane, 4, |_, _| callback_calls += 1),
                            Err(OfferError::InvalidLane { lane: bad_lane })
                        );
                        assert_eq!(callback_calls, 0);
                    }
                }

                assert_immediate_abort(&mut sub, pos);
            }

            let mut stray = 0usize;
            let _ = client.poll();
            let summary = sub.poll(|_, _| stray += 1, MessageLimit::new(16)).unwrap();
            assert_eq!(summary.delivered, 0);
            assert_eq!(stray, 0);

            // Peer pub_b immediately advances past pub_a's resolved block.
            let peer_msg = encode_msg(1, step + 1, 1);
            let _ = retry_offer(|| pub_b.offer(&peer_msg));
            let peer_got = poll_exact_count_remote(&mut client, &mut sub, 1);
            assert_eq!(decode_msg(&peer_got[0].0), (1, step + 1, 1));
            assert_eq!(peer_got[0].1, 0);
            assert_eq!(peer_got[0].2, Lane::ZERO);

            // pub_a itself continues cleanly on lane 0 via offer and claim+commit.
            let cont_msg = encode_msg(0, step + 1, 2);
            let expected_reserved = if step % 2 == 0 {
                let _ = retry_offer(|| pub_a.offer(&cont_msg));
                0
            } else {
                let reserved = 500 + i64::from(step);
                let _ = claim_and_commit(
                    &mut pub_a,
                    &cont_msg,
                    Some(OfferOptions::new().with_reserved_value(reserved)),
                );
                reserved
            };
            let cont_got = poll_exact_count_remote(&mut client, &mut sub, 1);
            assert_eq!(decode_msg(&cont_got[0].0), (0, step + 1, 2));
            assert_eq!(cont_got[0].1, expected_reserved);
            assert_eq!(cont_got[0].2, Lane::ZERO);
        }

        client.remove_concurrent_publisher(pub_a);
        client.remove_concurrent_publisher(pub_b);
        assert_eq!(client.publication_releases_failed(), 0);
        drop(sub);
        drop(client);
        runner.stop();
    }

    #[test]
    fn remote_ipc_explicit_remove_detaches_single_export_at_driver() {
        let stream_id = StreamId::new(1105);
        let (runner, dir) = IpcDriverRunner::start("rm", stream_id, 2);
        let counters = runner.counters().clone();

        let mut client = connect_remote_client(&dir);
        let sub: Subscription<SharedTerms> =
            client.add_subscription("karyos:ipc", stream_id).unwrap();
        let pub_b: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        // Positive control for one unguarded export: adding pub_a increases
        // driver `grants exported` by exactly 1.
        let exported_before_pub_a = {
            let _paused = runner.pause();
            read_counter(&counters, "grants exported")
        };
        let pub_a: ConcurrentPublisher<SharedTerms> = client
            .add_concurrent_publisher("karyos:ipc", stream_id)
            .unwrap();

        // Quiescent before snapshot: no detach has occurred yet and pub_a
        // accounts for one unguarded export.
        let (exported_after_pub_a, detached_before) = {
            let _paused = runner.pause();
            (
                read_counter(&counters, "grants exported"),
                read_counter(&counters, "grants detached"),
            )
        };
        assert_eq!(exported_after_pub_a, exported_before_pub_a + 1);
        assert_eq!(detached_before, 0);

        // Explicit removal of pub_a alone, before any other registration or
        // drop of sub/pub_b/client. A legal Detach on the admission socket can
        // beat RemovePublication on the CnC ring, so we check `grants detached`
        // (+1) rather than `grants ended` or `commands refused`.
        client.remove_concurrent_publisher(pub_a);
        assert_eq!(client.publication_releases_failed(), 0);

        let deadline = Instant::now() + TIMEOUT;
        while read_counter(&counters, "grants detached") < detached_before + 1 {
            let _ = client.poll();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for driver `grants detached` after explicit remove"
            );
            std::thread::yield_now();
        }

        // Quiescent after snapshot: exactly one export detached.
        {
            let _paused_after = runner.pause();
            assert_eq!(
                read_counter(&counters, "grants detached"),
                detached_before + 1
            );
        }

        // Positive control: removing the second publisher advances
        // `grants detached` by 1 more.
        client.remove_concurrent_publisher(pub_b);
        assert_eq!(client.publication_releases_failed(), 0);

        let deadline = Instant::now() + TIMEOUT;
        while read_counter(&counters, "grants detached") < detached_before + 2 {
            let _ = client.poll();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for driver `grants detached` after second remove"
            );
            std::thread::yield_now();
        }

        {
            let _paused_second = runner.pause();
            assert_eq!(
                read_counter(&counters, "grants detached"),
                detached_before + 2
            );
        }

        drop(sub);
        drop(client);
        runner.stop();
    }

    #[test]
    fn ipc_driver_runner_unwind_after_poison_and_repeated_pause_cleans_up_ipc_dir() {
        let (runner, dir) = IpcDriverRunner::start("uw", StreamId::new(1198), 2);
        assert!(dir.exists());
        let err = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _guard = runner.pause();
            poison_pause_control(&runner.pause);
            panic!("original ipc test failure");
        }))
        .unwrap_err();
        assert_eq!(panic_message(err), "original ipc test failure");
        assert!(
            !dir.exists(),
            "IPC fixture directory {} was leaked after poisoned unwind",
            dir.display()
        );

        let (runner, dir2) = IpcDriverRunner::start("rp", StreamId::new(1199), 2);
        assert!(dir2.exists());
        let err = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _first = runner.pause();
            let _second = runner.pause();
        }))
        .unwrap_err();
        assert!(panic_message(err).contains("driver runner is already paused"));
        assert!(
            !dir2.exists(),
            "IPC fixture directory {} was leaked after repeated pause unwind",
            dir2.display()
        );
    }
}
