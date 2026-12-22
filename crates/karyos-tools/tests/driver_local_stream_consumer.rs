// SPDX-License-Identifier: Apache-2.0

//! External-facing integration test using only `karyos` and `karyos-driver`
//! (karyos#1476).
//!
//! Stands for an external consumer such as the Python binding that depends
//! solely on `karyos` and `karyos-driver` without importing any storage,
//! protocol or client crate directly and without naming `karyos::embedded`.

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

use karyos::{
    Client, ClientError, ConflationConfig, Context, IdleStrategy, Lane, LayoutError, MessageLimit,
    OfferError, OfferOptions, StreamId, SysError,
};
use karyos_driver::{
    DriverConfig, DriverError, EmbeddedDriver, LocalPublication, LocalStreamConfig, LossPolicy,
    StreamState,
};

const MIN_TERM: u32 = 65_536;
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
/// Guarantees bounded startup receiving and deterministic shutdown and join
/// even if the test panics before calling [`Self::stop`].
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

/// Strips Rust line/block comments and string/char literals so path checks
/// inspect actual code tokens rather than prose or test string literals.
fn code_only(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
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

/// Verifies this file names only `karyos` and `karyos_driver` in actual code
/// and never uses `karyos::embedded` or `karyos_driver::embedded`.
#[test]
fn consumer_test_names_only_karyos_and_karyos_driver() {
    let allowed = ["karyos", "karyos_driver"];

    // Positive controls: prose comments and string literals do not false-fail.
    assert_eq!(
        forbidden_code_paths(
            "// embedded driver comment mentioning karyos::embedded and karyos_client\n\
             let uri = \"karyos:ipc\";\n\
             use karyos::{Client, Lane, StreamId};\n\
             use karyos_driver::{EmbeddedDriver, LocalStreamConfig};",
            &allowed,
        ),
        Vec::<String>::new()
    );

    // Negative controls: disallowed crates and `karyos::embedded` in actual uses.
    assert_eq!(
        forbidden_code_paths("use karyos::embedded::CommitOutcome;", &allowed),
        vec!["embedded"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos::{Client, embedded};", &allowed),
        vec!["embedded"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos_driver::embedded::StreamConfig;", &allowed),
        vec!["embedded"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos_client::Lane;", &allowed),
        vec!["karyos_client"]
    );
    assert_eq!(
        forbidden_code_paths("use karyos_sys::frame::Lane;", &allowed),
        vec!["karyos_sys"]
    );
    assert_eq!(
        forbidden_code_paths(
            "let _ = \"/*\"; /* nested /* comment */ */ use karyos::embedded::RemoteClient;",
            &allowed,
        ),
        vec!["embedded"]
    );

    let source = include_str!("driver_local_stream_consumer.rs");
    assert_eq!(
        forbidden_code_paths(source, &allowed),
        Vec::<String>::new(),
        "driver_local_stream_consumer.rs must use only karyos and karyos_driver public paths"
    );
}

/// Exercises the `karyos-driver` README example verbatim using only `karyos`
/// and `karyos_driver`.
fn setup_local_stream() -> Result<(), Box<dyn std::error::Error>> {
    let mut driver = EmbeddedDriver::new()?;
    let handle = driver.declare_stream(LocalStreamConfig {
        stream_id: StreamId::new(1001),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: 65_536,
        spare_slots: 3,
        max_subscribers: 4,
        mtu: 1408,
        max_reserved: 8_192,
        claim_deadline: 1_000_000_000,
        publication: LocalPublication::Exclusive,
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    })?;
    let _client = Client::with_conductor(driver.connect()?, Context::builder().build()?);
    driver.remove_stream(handle)?;
    Ok(())
}

#[test]
fn consumer_declares_and_exchanges_bytes_in_invoker_and_threaded_modes() {
    // 0. README setup example runs cleanly.
    setup_local_stream().unwrap();

    // 1. Invoker mode: caller drives do_work().
    let mut driver = EmbeddedDriver::new().unwrap();
    let handle = driver.declare_stream(local_config(1001)).unwrap();
    let mut client = Client::with_conductor(driver.connect().unwrap(), context());
    let (mut pub_h, mut sub_h) = serve(&mut driver, || {
        let sub = client
            .add_subscription("karyos:ipc", StreamId::new(1001))
            .unwrap();
        let pub_h = client
            .add_exclusive_publication("karyos:ipc", StreamId::new(1001))
            .unwrap();
        (pub_h, sub)
    });

    let payloads: &[&[u8]] = &[b"alpha-1476", b"beta-1476", b"gamma-1476"];
    let mut received = Vec::with_capacity(payloads.len());
    for payload in payloads {
        offer_until_accepted(Some(&mut driver), || pub_h.offer(payload));
    }
    let start = Instant::now();
    while received.len() < payloads.len() {
        let _ = driver.do_work().unwrap();
        let _ = sub_h
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                MessageLimit::new(16),
            )
            .unwrap();
        assert!(start.elapsed() < TIMEOUT, "invoker poll timed out");
        std::thread::yield_now();
    }
    let expected: Vec<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
    assert_eq!(received, expected);

    // Drop handles, remove stream, wait until freed, redeclare same key.
    drop(pub_h);
    drop(sub_h);
    drop(client);
    driver.remove_stream(handle).unwrap();
    let start = Instant::now();
    while driver.stream_state(handle).unwrap() != StreamState::Freed {
        let _ = driver.do_work().unwrap();
        assert!(start.elapsed() < TIMEOUT, "stream did not free");
        std::thread::yield_now();
    }
    let _redeclared = driver.declare_stream(local_config(1001)).unwrap();

    // 2. Threaded mode: driver runs on its own thread with RAII cleanup.
    let (driver_guard, conductor) = ThreadedDriver::start(|| {
        let mut drv = EmbeddedDriver::new()?;
        let _ = drv.declare_stream(local_config(1002))?;
        let conductor = drv.connect()?;
        Ok((drv, conductor))
    });

    let mut client = Client::with_conductor(conductor, context());
    let mut sub = client
        .add_subscription("karyos:ipc", StreamId::new(1002))
        .unwrap();
    let mut pub_h = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(1002))
        .unwrap();
    offer_until_accepted(None, || pub_h.offer(b"threaded-1476"));

    let mut got = Vec::new();
    let start = Instant::now();
    while got.is_empty() {
        let _ = sub
            .poll(|bytes, _| got.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert!(start.elapsed() < TIMEOUT, "threaded poll timed out");
        std::thread::yield_now();
    }
    assert_eq!(got, vec![b"threaded-1476".to_vec()]);

    drop(pub_h);
    drop(sub);
    drop(client);
    driver_guard.stop();
}

#[test]
fn consumer_observes_refusals_conflation_and_concurrency_bounds() {
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        max_streams: 3,
        ..DriverConfig::default()
    })
    .unwrap();

    // Invalid term length refused early with typed error.
    let bad = LocalStreamConfig {
        term_length: 96 * 1024,
        ..local_config(2001)
    };
    assert_eq!(
        driver.declare_stream(bad).unwrap_err(),
        DriverError::Sys(SysError::Layout(LayoutError::InvalidTermLength {
            value: 96 * 1024,
        }))
    );

    // Valid conflated stream declared and serves latest keyed value.
    let conflated_cfg = LocalStreamConfig {
        conflation: Some(ConflationConfig {
            keys: 4,
            value_capacity: 16,
            journal_capacity: 1024,
            refresh: false,
        }),
        ..local_config(2002)
    };
    let conflated = driver.declare_stream(conflated_cfg).unwrap();
    assert_eq!(
        driver.declare_stream(conflated_cfg).unwrap_err(),
        DriverError::DuplicateStream {
            stream_id: 2002,
            session_id: 0,
        }
    );

    let mut view = driver.subscribe_conflated(conflated).unwrap();
    let mut client = Client::with_conductor(driver.connect().unwrap(), context());
    let mut pub_h = serve(&mut driver, || {
        client
            .add_exclusive_publication("karyos:ipc", StreamId::new(2002))
            .unwrap()
    });
    for &(key, value) in &[(1i64, b"v1".as_slice()), (1, b"v2")] {
        let opts = OfferOptions::default().with_reserved_value(key);
        offer_until_accepted(Some(&mut driver), || {
            pub_h.offer_on_with(Lane::ZERO, value, opts)
        });
    }
    let mut latest = BTreeMap::new();
    let start = Instant::now();
    while latest.get(&1).map(Vec::as_slice) != Some(b"v2".as_slice()) {
        let _ = driver.do_work().unwrap();
        let _ = view
            .poll_changed(|key, val| {
                latest.insert(key, val.payload().to_vec());
            })
            .unwrap();
        assert!(start.elapsed() < TIMEOUT);
        std::thread::yield_now();
    }

    // Concurrent stream enforces publisher cap through the facade Client.
    let concurrent_cfg = LocalStreamConfig {
        spare_slots: 4,
        publication: LocalPublication::Concurrent {
            publishers: 2,
            allow_non_lse: true,
        },
        max_reserved: 4096,
        ..local_config(2003)
    };
    let _concurrent = driver.declare_stream(concurrent_cfg).unwrap();
    serve(&mut driver, || {
        let _p1 = client
            .add_concurrent_publication("karyos:ipc", StreamId::new(2003))
            .unwrap();
        let _p2 = client
            .add_concurrent_publication("karyos:ipc", StreamId::new(2003))
            .unwrap();
        let p3 = client.add_concurrent_publication("karyos:ipc", StreamId::new(2003));
        assert!(matches!(p3, Err(ClientError::Refused { .. })));
    });
}
