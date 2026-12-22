// SPDX-License-Identifier: Apache-2.0

//! Public-surface integration tests for [`LocalStreamConfig`] and
//! [`EmbeddedDriver::declare_stream`] (karyos#1476).
//!
//! Uses only `karyos-driver` and `karyos-client` (no storage or protocol
//! crate imports and no private module paths).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use karyos_client::{
    Client, ClientError, ConcurrentOfferOutcome, ConflationConfig, Context, IdleStrategy, Lane,
    LayoutError, MessageLimit, OfferError, OfferOptions, StreamId, SysError,
};
use karyos_driver::diagnostics::ErrorCode;
use karyos_driver::{
    DriverConfig, DriverError, EmbeddedDriver, LocalPublication, LocalStreamConfig, LossPolicy,
    StreamState,
};

const MIN_TERM: u32 = 65_536;
const MAX_TERM: u32 = 1_073_741_824;
const MTU: u32 = 1408;
const CLAIM_DEADLINE_NS: u64 = 1_000_000_000;
const CONTEXT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(10);

fn local_config(stream_id: i32) -> LocalStreamConfig {
    LocalStreamConfig {
        stream_id: StreamId::new(stream_id),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: MIN_TERM,
        spare_slots: 3,
        max_subscribers: 4,
        mtu: MTU,
        max_reserved: MIN_TERM / 8,
        claim_deadline: CLAIM_DEADLINE_NS,
        publication: LocalPublication::Exclusive,
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

fn context() -> Context {
    Context::builder()
        .idle_strategy(IdleStrategy::Sleep(Duration::from_micros(100)))
        .timeout(CONTEXT_TIMEOUT)
        .build()
        .unwrap()
}

/// Runs `work` on a scoped thread while the caller drives `driver.do_work()`
/// (invoker pattern), bounded by `TIMEOUT`.
fn serve<R: Send>(driver: &mut EmbeddedDriver, work: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|scope| {
        let handle = scope.spawn(work);
        let start = Instant::now();
        while !handle.is_finished() {
            assert!(
                start.elapsed() < TIMEOUT,
                "invoker serve loop timed out waiting for client work"
            );
            let _ = driver.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(50));
        }
        match handle.join() {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    })
}

/// RAII guard for a background `EmbeddedDriver` thread.
///
/// Ensures bounded startup receiving and deterministic shutdown and join even
/// when the test panics before calling [`Self::stop`].
struct ThreadedDriver {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<(), DriverError>>>,
}

impl ThreadedDriver {
    fn start<C: Send + 'static>(
        init: impl FnOnce() -> Result<(EmbeddedDriver, C), DriverError> + Send + 'static,
    ) -> (Self, C) {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::sync_channel(1);

        let handle = std::thread::spawn(move || {
            let (mut driver, conductor) = init()?;
            if tx.send(conductor).is_err() {
                return Ok(());
            }
            while !flag.load(Ordering::Acquire) {
                let _ = driver.do_work()?;
                std::thread::sleep(Duration::from_micros(50));
            }
            Ok(())
        });

        let mut guard = Self {
            stop,
            handle: Some(handle),
        };
        match rx.recv_timeout(TIMEOUT) {
            Ok(conductor) => (guard, conductor),
            Err(err) => {
                guard.stop.store(true, Ordering::Release);
                if let Some(h) = guard.handle.take() {
                    match h.join() {
                        Ok(Ok(())) => {
                            panic!("driver thread exited without sending conductor: {err}")
                        }
                        Ok(Err(driver_err)) => {
                            panic!("driver thread failed during init: {driver_err}")
                        }
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
                panic!("driver thread failed to send conductor within timeout: {err}");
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

impl Drop for ThreadedDriver {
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

fn offer_until_accepted<T>(
    mut driver: Option<&mut EmbeddedDriver>,
    mut try_offer: impl FnMut() -> Result<T, OfferError>,
) {
    let start = Instant::now();
    loop {
        match try_offer() {
            Ok(_) => return,
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                assert!(start.elapsed() < TIMEOUT, "offer timed out");
                if let Some(drv) = driver.as_deref_mut() {
                    let _ = drv.do_work().unwrap();
                }
                std::thread::yield_now();
            }
            Err(other) => panic!("unexpected offer error: {other:?}"),
        }
    }
}

fn error_log_entries(driver: &EmbeddedDriver) -> Vec<(u32, [u64; 2], u64)> {
    let mut entries = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        entries.push((record.code, record.key, record.occurrences))
    });
    entries
}

fn send_and_receive_exclusive(driver: &mut EmbeddedDriver, stream_id: i32, messages: &[&[u8]]) {
    let mut client = Client::with_conductor(driver.connect().unwrap(), context());
    let (mut pub_handle, mut sub_handle) = serve(driver, || {
        let sub = client
            .add_subscription("karyos:ipc", StreamId::new(stream_id))
            .unwrap();
        let pub_h = client
            .add_exclusive_publication("karyos:ipc", StreamId::new(stream_id))
            .unwrap();
        (pub_h, sub)
    });

    // Caller runs do_work directly on its own thread (invoker data path).
    let mut received: Vec<Vec<u8>> = Vec::with_capacity(messages.len());
    for payload in messages {
        offer_until_accepted(Some(driver), || pub_handle.offer(payload));
        let start = Instant::now();
        while received.len() < messages.len() {
            let _ = driver.do_work().unwrap();
            let summary = sub_handle
                .poll(
                    |bytes, _info| received.push(bytes.to_vec()),
                    MessageLimit::new(16),
                )
                .unwrap();
            if summary.delivered > 0 {
                break;
            }
            assert!(start.elapsed() < TIMEOUT, "poll timed out");
            std::thread::yield_now();
        }
    }
    let expected: Vec<Vec<u8>> = messages.iter().map(|m| m.to_vec()).collect();
    assert_eq!(received, expected);
}

/// Strips Rust line/block comments and string/char literals so path checks
/// inspect actual code tokens rather than prose or test string literals.
fn code_only(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        // Line comment.
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Nested block comment.
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r"..." or r#"..."# (with optional leading b).
        let raw_start = if bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else if bytes[i] == b'r' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let hashes_start = j;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let hashes = j - hashes_start;
                j += 1;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < len
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                out.push(' ');
                continue;
            }
        }
        // Normal string literal.
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Char literal (distinguished from lifetimes like 'static).
        if bytes[i] == b'\'' {
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                out.push(' ');
                continue;
            }
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                out.push(' ');
                continue;
            }
        }
        let b = bytes[i];
        out.push(if b.is_ascii() { char::from(b) } else { ' ' });
        i += 1;
    }
    out
}

fn forbidden_code_paths(source: &str, allowed_crates: &[&str]) -> Vec<String> {
    let code = code_only(source);
    let mut found: Vec<String> = code
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| {
            let is_karyos_crate = *word == "karyos" || word.starts_with("karyos_");
            (is_karyos_crate && !allowed_crates.contains(word)) || *word == "embedded"
        })
        .map(str::to_owned)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

#[test]
fn source_imports_only_permitted_crates_and_public_paths() {
    let allowed = ["karyos_driver", "karyos_client"];

    // Controls: comments and string literals do not trigger false positives;
    // actual code references to forbidden crates or private modules are caught.
    assert_eq!(
        forbidden_code_paths(
            "// embedded driver comment mentioning karyos_sys\nlet s = \"karyos_protocol\";\nuse karyos_driver::EmbeddedDriver;\nuse karyos_client::Lane;",
            &allowed,
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        forbidden_code_paths("use karyos_sys::frame::Lane;", &allowed),
        vec!["karyos_sys"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos_protocol::cnc::StreamId;", &allowed),
        vec!["karyos_protocol"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos_driver::embedded::StreamConfig;", &allowed),
        vec!["embedded"]
    );
    assert_eq!(
        forbidden_code_paths(
            "let _ = \"/*\"; /* nested /* comment */ */ use karyos_io::backend;",
            &allowed,
        ),
        vec!["karyos_io"]
    );

    let source = include_str!("local_stream_config.rs");
    assert_eq!(
        forbidden_code_paths(source, &allowed),
        Vec::<String>::new(),
        "local_stream_config.rs must name only karyos_driver and karyos_client public paths"
    );
}

#[test]
fn invoker_mode_declares_stream_and_delivers_genuine_traffic() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let _handle = driver.declare_stream(local_config(101)).unwrap();

    send_and_receive_exclusive(
        &mut driver,
        101,
        &[b"hello invoker", b"second frame", b"exact-bytes-check-42"],
    );
}

#[test]
fn threaded_mode_declares_stream_and_delivers_genuine_traffic() {
    let (driver_guard, conductor) = ThreadedDriver::start(|| {
        let mut driver = EmbeddedDriver::new()?;
        let _handle = driver.declare_stream(local_config(102))?;
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client
        .add_subscription("karyos:ipc", StreamId::new(102))
        .unwrap();
    let mut pub_handle = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(102))
        .unwrap();

    let payloads: Vec<Vec<u8>> = (0..32u32)
        .map(|i| format!("threaded-msg-{i:04}").into_bytes())
        .collect();
    for payload in &payloads {
        offer_until_accepted(None, || pub_handle.offer(payload));
    }

    let mut received = Vec::with_capacity(payloads.len());
    let start = Instant::now();
    while received.len() < payloads.len() {
        let _ = sub
            .poll(
                |bytes, _info| received.push(bytes.to_vec()),
                MessageLimit::new(16),
            )
            .unwrap();
        assert!(start.elapsed() < TIMEOUT, "threaded poll timed out");
        std::thread::yield_now();
    }
    assert_eq!(received, payloads);

    drop(pub_handle);
    drop(sub);
    drop(client);
    driver_guard.stop();
}

#[test]
fn duplicate_key_is_refused_logged_and_preserves_existing_stream() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let _first = driver.declare_stream(local_config(201)).unwrap();

    let err = driver.declare_stream(local_config(201)).unwrap_err();
    assert_eq!(
        err,
        DriverError::DuplicateStream {
            stream_id: 201,
            session_id: 0,
        }
    );

    let entries = error_log_entries(&driver);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, ErrorCode::StreamConfigRejected as u32);
    assert_eq!(entries[0].1, [201, 0]);
    assert_eq!(entries[0].2, 1);

    send_and_receive_exclusive(&mut driver, 201, &[b"still-delivering-after-duplicate"]);
}

#[test]
fn capacity_refusals_preserve_existing_stream_and_allow_valid_follow_up() {
    // 1. max_streams cap.
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        max_streams: 2,
        ..DriverConfig::default()
    })
    .unwrap();
    let first = driver.declare_stream(local_config(301)).unwrap();
    let second = driver.declare_stream(local_config(302)).unwrap();
    assert_eq!(
        driver.declare_stream(local_config(303)).unwrap_err(),
        DriverError::TooManyStreams
    );
    let entries = error_log_entries(&driver);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, ErrorCode::StreamConfigRejected as u32);
    assert_eq!(entries[0].1, [303, 0]);

    send_and_receive_exclusive(&mut driver, 301, &[b"stream-301-ok"]);

    // Removing the second stream frees capacity for a valid declare.
    driver.remove_stream(second).unwrap();
    let _ = driver.do_work().unwrap();
    assert_eq!(driver.stream_state(first).unwrap(), StreamState::Active);
    let _third = driver.declare_stream(local_config(303)).unwrap();
    send_and_receive_exclusive(&mut driver, 303, &[b"stream-303-ok"]);

    // 2. max_stream_bytes cap.
    let small_cap = 512 * 1024;
    let mut capped = EmbeddedDriver::with_config(DriverConfig {
        max_stream_bytes: Some(small_cap),
        ..DriverConfig::default()
    })
    .unwrap();
    let _small = capped.declare_stream(local_config(310)).unwrap();
    let too_big = LocalStreamConfig {
        term_length: MIN_TERM * 4,
        max_reserved: (MIN_TERM * 4) / 8,
        ..local_config(311)
    };
    assert!(matches!(
        capped.declare_stream(too_big),
        Err(DriverError::StreamTooLarge { max, .. }) if max == small_cap
    ));
    let entries = error_log_entries(&capped);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, ErrorCode::StreamConfigRejected as u32);
    assert_eq!(entries[0].1, [311, 0]);

    send_and_receive_exclusive(&mut capped, 310, &[b"small-stream-ok"]);
    let _another_small = capped.declare_stream(local_config(312)).unwrap();
    send_and_receive_exclusive(&mut capped, 312, &[b"follow-up-small-ok"]);
}

#[test]
fn invalid_configurations_are_refused_logged_and_preserve_driver_health() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let _existing = driver.declare_stream(local_config(400)).unwrap();

    let invalid_term_cases = [
        (401, 0u32),
        (402, MIN_TERM / 2),
        (403, MIN_TERM + 1),
        (404, 96 * 1024),
        (405, MAX_TERM.saturating_mul(2)),
    ];
    let mut expected_log_count = 0usize;
    for (id, bad_term) in invalid_term_cases {
        let cfg = LocalStreamConfig {
            term_length: bad_term,
            ..local_config(id)
        };
        assert_eq!(
            driver.declare_stream(cfg).unwrap_err(),
            DriverError::Sys(SysError::Layout(LayoutError::InvalidTermLength {
                value: bad_term,
            }))
        );
        expected_log_count += 1;
        let entries = error_log_entries(&driver);
        assert_eq!(entries.len(), expected_log_count);
        assert_eq!(
            entries.last().unwrap().0,
            ErrorCode::StreamConfigRejected as u32
        );
        assert_eq!(
            entries.last().unwrap().1,
            [u64::from(id.cast_unsigned()), 0]
        );
    }

    let other_invalid_cases: Vec<(i32, LocalStreamConfig)> = vec![
        (
            410,
            LocalStreamConfig {
                mtu: 0,
                ..local_config(410)
            },
        ),
        (
            411,
            LocalStreamConfig {
                mtu: 16,
                ..local_config(411)
            },
        ),
        (
            412,
            LocalStreamConfig {
                mtu: 32,
                ..local_config(412)
            },
        ),
        (
            419,
            LocalStreamConfig {
                spare_slots: 0,
                ..local_config(419)
            },
        ),
        (
            413,
            LocalStreamConfig {
                max_reserved: MIN_TERM / 8 + 1,
                ..local_config(413)
            },
        ),
        (
            414,
            LocalStreamConfig {
                spare_slots: u8::MAX,
                ..local_config(414)
            },
        ),
        (
            415,
            LocalStreamConfig {
                claim_deadline: 0,
                ..local_config(415)
            },
        ),
        (
            416,
            LocalStreamConfig {
                publication: LocalPublication::Concurrent {
                    publishers: 0,
                    allow_non_lse: true,
                },
                ..local_config(416)
            },
        ),
        (
            417,
            LocalStreamConfig {
                publication: LocalPublication::Concurrent {
                    publishers: 5,
                    allow_non_lse: true,
                },
                max_reserved: MIN_TERM / 8,
                ..local_config(417)
            },
        ),
        (
            418,
            LocalStreamConfig {
                conflation: Some(ConflationConfig {
                    keys: 0,
                    value_capacity: 8,
                    journal_capacity: 1024,
                    refresh: false,
                }),
                ..local_config(418)
            },
        ),
    ];

    for (id, cfg) in other_invalid_cases {
        assert!(driver.declare_stream(cfg).is_err(), "id {id} should fail");
        expected_log_count += 1;
        let entries = error_log_entries(&driver);
        assert_eq!(entries.len(), expected_log_count);
        assert_eq!(
            entries.last().unwrap().0,
            ErrorCode::StreamConfigRejected as u32
        );
        assert_eq!(
            entries.last().unwrap().1,
            [u64::from(id.cast_unsigned()), 0]
        );
    }

    // Existing stream still delivers and a later valid declare succeeds.
    send_and_receive_exclusive(&mut driver, 400, &[b"existing-after-refusals"]);
    let _later = driver.declare_stream(local_config(499)).unwrap();
    send_and_receive_exclusive(&mut driver, 499, &[b"later-valid-declare-ok"]);
}

#[test]
fn exclusivity_and_concurrent_publishers_enforced_with_real_traffic() {
    let mut driver = EmbeddedDriver::new().unwrap();

    // Exclusive stream: second publication is refused.
    let _exclusive = driver.declare_stream(local_config(501)).unwrap();
    let mut client = Client::with_conductor(driver.connect().unwrap(), context());
    serve(&mut driver, || {
        let _first = client
            .add_exclusive_publication("karyos:ipc", StreamId::new(501))
            .unwrap();
        let second = client.add_exclusive_publication("karyos:ipc", StreamId::new(501));
        assert!(matches!(second, Err(ClientError::Refused { .. })));
    });
    drop(client);

    // Concurrent stream: 3 publishers on separate threads deliver; a 4th is refused.
    let publishers = 3u8;
    let concurrent_cfg = LocalStreamConfig {
        spare_slots: publishers + 2,
        publication: LocalPublication::Concurrent {
            publishers,
            allow_non_lse: true,
        },
        max_reserved: 4096,
        ..local_config(502)
    };
    let _concurrent = driver.declare_stream(concurrent_cfg).unwrap();

    let (driver_guard, conductor) = ThreadedDriver::start(move || {
        let conductor = driver.connect()?;
        Ok((driver, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client
        .add_subscription("karyos:ipc", StreamId::new(502))
        .unwrap();

    let mut pub_handles = Vec::new();
    for _ in 0..publishers {
        pub_handles.push(
            client
                .add_concurrent_publication("karyos:ipc", StreamId::new(502))
                .unwrap(),
        );
    }
    let extra = client.add_concurrent_publication("karyos:ipc", StreamId::new(502));
    assert!(matches!(extra, Err(ClientError::Refused { .. })));

    let per_publisher = 16usize;
    let mut expected = BTreeMap::new();
    for writer_id in 0..usize::from(publishers) {
        for seq in 0..per_publisher {
            let msg = format!("w{writer_id}-s{seq:02}").into_bytes();
            expected.insert(msg, false);
        }
    }

    std::thread::scope(|scope| {
        for (writer_id, mut pub_h) in pub_handles.into_iter().enumerate() {
            scope.spawn(move || {
                for seq in 0..per_publisher {
                    let msg = format!("w{writer_id}-s{seq:02}").into_bytes();
                    let start = Instant::now();
                    loop {
                        match pub_h.offer(&msg).unwrap() {
                            ConcurrentOfferOutcome::Accepted { .. } => break,
                            ConcurrentOfferOutcome::NotConnected
                            | ConcurrentOfferOutcome::BackPressured
                            | ConcurrentOfferOutcome::AdminAction => {
                                assert!(start.elapsed() < TIMEOUT, "concurrent offer timed out");
                                std::thread::yield_now();
                            }
                            other => panic!("unexpected concurrent offer outcome: {other:?}"),
                        }
                    }
                }
            });
        }
    });

    let total = usize::from(publishers) * per_publisher;
    let mut seen_count = 0usize;
    let start = Instant::now();
    while seen_count < total {
        let _ = sub
            .poll(
                |bytes, _info| {
                    let entry = expected
                        .get_mut(bytes)
                        .unwrap_or_else(|| panic!("unexpected payload: {bytes:?}"));
                    assert!(!*entry, "duplicate payload received: {bytes:?}");
                    *entry = true;
                    seen_count += 1;
                },
                MessageLimit::new(32),
            )
            .unwrap();
        assert!(start.elapsed() < TIMEOUT, "concurrent poll timed out");
        std::thread::yield_now();
    }
    assert!(expected.values().all(|&seen| seen));

    drop(sub);
    drop(client);
    driver_guard.stop();
}

#[test]
fn conflation_enabled_serves_latest_keyed_values_and_none_refuses() {
    let mut driver = EmbeddedDriver::new().unwrap();

    // Without conflation: subscribe_conflated is refused with NotConflated.
    let plain = driver.declare_stream(local_config(601)).unwrap();
    assert!(matches!(
        driver.subscribe_conflated(plain),
        Err(DriverError::NotConflated)
    ));

    // With conflation: subscribe_conflated delivers the latest value per key.
    let conflated_cfg = LocalStreamConfig {
        conflation: Some(ConflationConfig {
            keys: 8,
            value_capacity: 16,
            journal_capacity: 1024,
            refresh: false,
        }),
        ..local_config(602)
    };
    let conflated = driver.declare_stream(conflated_cfg).unwrap();
    let mut view = driver.subscribe_conflated(conflated).unwrap();

    let mut client = Client::with_conductor(driver.connect().unwrap(), context());
    let mut pub_handle = serve(&mut driver, || {
        client
            .add_exclusive_publication("karyos:ipc", StreamId::new(602))
            .unwrap()
    });

    let updates: &[(i64, &[u8])] = &[(1, b"k1-old"), (2, b"k2-v1"), (1, b"k1-new"), (3, b"k3-v1")];
    for &(key, value) in updates {
        let opts = OfferOptions::default().with_reserved_value(key);
        offer_until_accepted(Some(&mut driver), || {
            pub_handle.offer_on_with(Lane::ZERO, value, opts)
        });
    }

    let mut latest = BTreeMap::new();
    let start = Instant::now();
    while latest.get(&1).map(Vec::as_slice) != Some(b"k1-new".as_slice())
        || latest.get(&2).map(Vec::as_slice) != Some(b"k2-v1".as_slice())
        || latest.get(&3).map(Vec::as_slice) != Some(b"k3-v1".as_slice())
    {
        let _ = driver.do_work().unwrap();
        let _ = view
            .poll_changed(|key, val| {
                latest.insert(key, val.payload().to_vec());
            })
            .unwrap();
        assert!(
            start.elapsed() < TIMEOUT,
            "conflated view poll timed out: {latest:?}"
        );
        std::thread::yield_now();
    }
    assert_eq!(latest.get(&1).unwrap(), b"k1-new");
    assert_eq!(latest.get(&2).unwrap(), b"k2-v1");
    assert_eq!(latest.get(&3).unwrap(), b"k3-v1");
}

#[test]
fn lifecycle_remove_redeclare_and_foreign_handle_refusal() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let first = driver.declare_stream(local_config(701)).unwrap();
    send_and_receive_exclusive(&mut driver, 701, &[b"first-incarnation"]);

    // Foreign handle from another driver is refused.
    let mut other_driver = EmbeddedDriver::new().unwrap();
    let foreign = other_driver.declare_stream(local_config(701)).unwrap();
    assert!(matches!(
        driver.remove_stream(foreign),
        Err(DriverError::UnknownStream { .. })
    ));

    // Remove and run duty until freed, then redeclare the same key.
    driver.remove_stream(first).unwrap();
    let start = Instant::now();
    while driver.stream_state(first).unwrap() != StreamState::Freed {
        let _ = driver.do_work().unwrap();
        assert!(start.elapsed() < TIMEOUT, "removed stream never freed");
        std::thread::yield_now();
    }

    let second = driver.declare_stream(local_config(701)).unwrap();
    assert_ne!(first, second);
    send_and_receive_exclusive(&mut driver, 701, &[b"second-incarnation"]);
}
