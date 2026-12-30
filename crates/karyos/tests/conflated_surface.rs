// SPDX-License-Identifier: Apache-2.0

//! A crate on the `karyos` facade and `karyos-archive` alone names every
//! type the conflated view's signatures name, and implements the live
//! Gateway's [`ConflatedSource`] for a view of its own (karyos#1350).
//! This file names no path of `karyos-sys` or `karyos-client`: it
//! compiles only while the two crates re-export those types, and
//! `crates/karyos-tools/tests/supported_paths.rs` fails if a word of it
//! is another Karyos crate.
//!
//! The source here is a double: the unit level of a product's tests
//! (owner decision D81 of 2026-12-05). A real view cannot be built from
//! these two crates alone: it comes from a client of a driver that
//! conflates the stream, and
//! `crates/karyos-tools/tests/karyosd_product_harness.rs` reads one of a
//! `karyosd` process, the acceptance level.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use karyos::{
    Client, ClientCounterHandle, ClientError, ConflatedPollReport, ConflatedSubscription,
    ConflationConfig, ConflationError, ConflationShape, Connection, CounterError, CounterKind,
    Freshness, Lane, ReaderCounts, ViewClosed, ViewTerminal,
};
use karyos_archive::disk::StdDisk;
use karyos_archive::group::capture::{CaptureConfig, CaptureJob, capture};
use karyos_archive::group::gateway::live::{ConflatedSource, Gateway, Port, ValueHandler};
use karyos_archive::group::gateway::{
    ClaimCommit, ConflatedId, DeliveryOutcome, Dispatched, Effects, Event, GatewayError,
    GroupGateway, Handler, PublicationId, TimerId,
};
use karyos_archive::group::journal::{GroupJournal, JournalConfig, MIN_SEGMENT_LENGTH};
use karyos_archive::group::prefix::Coverage;
use karyos_archive::group::record::{self, Capture, Clock, JournalHeader, MAX_INLINE, Outcome};
use karyos_archive::segment::SyncPolicy;

/// A view of the test's own: one value per poll, then the view's close
/// if it has one. It counts the polls it answers.
struct Scripted {
    config: ConflationConfig,
    values: VecDeque<(u32, Vec<u8>, u64, Freshness)>,
    close: Option<ViewTerminal>,
    polls: Arc<AtomicU32>,
}

impl Scripted {
    fn of(config: ConflationConfig) -> Self {
        Self {
            config,
            values: VecDeque::new(),
            close: None,
            polls: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl ConflatedSource for Scripted {
    fn config(&self) -> ConflationConfig {
        self.config
    }

    fn poll_one(&mut self, handler: &mut ValueHandler<'_>) -> Result<u32, ClientError> {
        let _ = self.polls.fetch_add(1, Ordering::Relaxed);
        match (self.values.pop_front(), self.close) {
            (Some((key, value, version, freshness)), _) => {
                handler(key, &value, version, freshness);
                Ok(1)
            }
            (None, Some(terminal)) => Err(ClientError::ViewClosed(ViewClosed::of(terminal))),
            (None, None) => Ok(0),
        }
    }
}

/// The table configuration the live Gateway names is the facade's.
fn as_the_gateway_names_it(
    config: ConflationConfig,
) -> karyos_archive::group::gateway::live::ConflationConfig {
    config
}

struct Nothing;

impl Coverage for Nothing {
    fn positions(&self, _: u64) -> Option<(u64, u64)> {
        None
    }
    fn ended(&self, _: u64) -> Option<u64> {
        None
    }
}

/// A Port no handler of this file calls.
struct Unused;

impl Port for Unused {
    fn publication(&self, _: PublicationId) -> (i32, i32) {
        (1, 1)
    }
    fn offer(&mut self, _: PublicationId, _: &[u8]) -> Outcome {
        Outcome::BackPressured
    }
    fn claim(
        &mut self,
        _: PublicationId,
        _: usize,
        _: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> ClaimCommit {
        ClaimCommit::new(Outcome::BackPressured, None)
    }
    fn poll_outcomes(
        &mut self,
        _: PublicationId,
        _: u32,
        _: &mut dyn FnMut(&DeliveryOutcome),
    ) -> u32 {
        0
    }
    fn schedule(&mut self, _: TimerId, _: u64) {}
    fn cancel(&mut self, _: TimerId) {}
}

fn now() -> u64 {
    10
}

/// The Gateway of these tests: its clock is [`now`].
type TestGateway = Gateway<Unused, fn() -> u64>;

/// A strict Gateway over a journal of its own in a fresh directory.
fn gateway(name: &str) -> (TestGateway, CaptureJob<StdDisk>, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "karyos-facade-conflated-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let header = JournalHeader {
        group_id: 1,
        first_group_seq: 1,
        inline_threshold: 64,
        contract_version: 1,
        clock: Clock::HostMonotonic,
        capture: Capture::Strict,
        reopen_hold: 0,
        manifest: b"m",
    };
    let config = JournalConfig::new(MIN_SEGMENT_LENGTH, SyncPolicy::PerSegment);
    let journal = GroupJournal::create(StdDisk, &dir, &header, config).unwrap();
    let (sender, job) = capture(CaptureConfig::new(1 << 16, 4096, 64), journal, &Nothing).unwrap();
    let clock: fn() -> u64 = now;
    let gateway = Gateway::new(Unused, clock, sender, Capture::Strict, 1, 4096, 8).unwrap();
    (gateway, job, dir)
}

/// What a handler saw of a conflated value.
type Seen = (ConflatedId, u32, u64, record::Freshness, Vec<u8>);

struct Collect(Vec<Seen>);

impl Handler for Collect {
    fn on_event(&mut self, event: &Event<'_>, _: &mut dyn Effects) {
        match event {
            Event::Conflated {
                source,
                key,
                version,
                freshness,
                value,
            } => self
                .0
                .push((*source, *key, *version, *freshness, value.to_vec())),
            other => panic!("not a conflated value: {other:?}"),
        }
    }
}

/// A source written against the two supported crates feeds a real
/// Gateway: each value reaches the handler as an event of the group with
/// its key, version and freshness. Once the source answers that its view
/// closed, the Gateway does not poll it again: of six dispatches, three
/// reach the source, the two values and the close.
#[test]
fn an_external_conflated_source_feeds_the_live_gateway() {
    let (mut gateway, mut job, dir) = gateway("feeds");
    let mut source = Scripted::of(ConflationConfig::new(4, 64, 4096));
    source.values.extend([
        (1, b"one".to_vec(), 1, Freshness::Fresh),
        (3, b"three".to_vec(), 2, Freshness::Stale { since: 64 }),
    ]);
    source.close = Some(ViewTerminal {
        start: 96,
        end: 128,
        reason: 99,
    });
    let polls = Arc::clone(&source.polls);
    let view = gateway.add_conflated(Box::new(source), 5, 1).unwrap();

    let mut handler = Collect(Vec::new());
    let mut events = Vec::new();
    for _ in 0..6 {
        match gateway.dispatch(&mut handler).unwrap() {
            Dispatched::Event { group_seq, .. } => events.push(group_seq),
            Dispatched::Idle => {}
            other => panic!("unexpected dispatch: {other:?}"),
        }
        while job.duty(0, 64, &Nothing).unwrap() {}
    }

    assert_eq!(events, [1, 2], "one event of the group per value");
    assert_eq!(
        polls.load(Ordering::Relaxed),
        3,
        "a closed view was polled again"
    );
    assert_eq!(
        handler.0,
        [
            (view, 1, 1, record::Freshness::Fresh, b"one".to_vec()),
            (
                view,
                3,
                2,
                record::Freshness::Stale { since: 64 },
                b"three".to_vec()
            ),
        ]
    );
    let _ = job.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The Gateway reads the configuration the source reports: a view whose
/// largest value it could not record is refused when added, and so is a
/// second view of one stream and session.
#[test]
fn the_gateway_reads_an_external_sources_configuration() {
    let (mut gateway, job, dir) = gateway("config");
    let too_large = Scripted::of(ConflationConfig::new(4, MAX_INLINE + 1, 4096));
    assert!(matches!(
        gateway.add_conflated(Box::new(too_large), 5, 1),
        Err(GatewayError::TooLarge(largest)) if largest == MAX_INLINE + 1
    ));

    let fits = ConflationConfig::new(4, 64, 4096);
    assert_eq!(as_the_gateway_names_it(fits), fits);
    let _ = gateway
        .add_conflated(Box::new(Scripted::of(fits)), 5, 1)
        .unwrap();
    assert!(matches!(
        gateway.add_conflated(Box::new(Scripted::of(fits)), 5, 1),
        Err(GatewayError::DuplicateSource {
            stream_id: 5,
            session_id: 1,
            lane,
        }) if lane == Lane::ZERO
    ));
    let _ = job.close().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A table's configuration, the shape its publications check and the
/// table's errors, by name.
#[test]
fn a_tables_configuration_shape_and_errors_are_named_through_the_facade() {
    let config = ConflationConfig::new(4, 64, 4096);
    assert_eq!(
        (config.keys, config.value_capacity, config.journal_capacity),
        (4, 64, 4096)
    );
    assert!(!config.refresh);

    let shape: ConflationShape = config.shape().unwrap();
    assert_eq!(
        (shape.keys, shape.value_capacity, shape.refresh),
        (4, 64, false)
    );
    assert!(config.with_refresh().shape().unwrap().refresh);

    assert_eq!(config.validate_publication(3, 64), Ok(()));
    assert_eq!(
        config.validate_publication(4, 1),
        Err(ConflationError::KeyOutOfRange { key: 4 })
    );
    assert_eq!(
        shape.validate_publication(3, 65),
        Err(ConflationError::ValueTooLarge {
            length: 65,
            max: 64
        })
    );
    let refused: ClientError = ConflationError::Closed.into();
    assert_eq!(refused, ClientError::Conflation(ConflationError::Closed));
}

/// A view's close, what one poll did and the reader's counts, by name.
#[test]
fn a_views_close_poll_report_and_counts_are_named_through_the_facade() {
    let terminal = ViewTerminal {
        start: 96,
        end: 128,
        reason: 99,
    };
    // A reason code this client does not know keeps its interval.
    assert_eq!(
        ViewClosed::of(terminal),
        ViewClosed::Other {
            reason: 99,
            since: 96
        }
    );

    let report = ConflatedPollReport {
        delivered: 1,
        terminal: Some(terminal),
        ..ConflatedPollReport::default()
    };
    assert_eq!(report.terminal.map(|terminal| terminal.end), Some(128));
    assert!(!report.finished);

    let counts = ReaderCounts::default();
    assert_eq!((counts.skips, counts.budgets_exhausted), (0, 0));
    assert_ne!(CounterKind::Event, CounterKind::Gauge);
}

/// Uses a view and its counters by name; compiling is the test. A real
/// view and a real counter come from a client of a running driver.
#[allow(
    dead_code,
    reason = "compiled, never called: no supported path builds a real view here"
)]
fn a_view_and_its_counters_through_the_facade<C: Connection>(
    client: &mut Client<C>,
    view: ConflatedSubscription,
) -> Result<(ConflatedPollReport, ReaderCounts, ConflationConfig), ClientError> {
    let skips: ClientCounterHandle = client.add_counter("view skips", CounterKind::Event)?;
    let exhausted: ClientCounterHandle = client.add_counter("view budgets", CounterKind::Event)?;
    let bumped: Result<u64, CounterError> = skips.increment(1);
    if matches!(bumped, Err(CounterError::Overflow)) {
        skips.set(0);
    }
    let mut view = view.with_counters(skips, exhausted);
    let report = view.poll_changed(|_, _| {})?;
    Ok((report, view.counts(), view.config()))
}
