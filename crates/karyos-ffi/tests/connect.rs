// SPDX-License-Identifier: Apache-2.0

//! `karyos_client_connect` against a driver in this process, over its
//! admission socket (Linux, F2): a real driver admits the client; a fake
//! one refuses its version or admits it at another, which the C ABI
//! reports as `KARYOS_E_INCOMPATIBLE_DRIVER` (SPEC.md §10.2, §13).

// The cross-process client: shared mappings, descriptors and real files
// are outside Miri (MIRI.md, "What Miri does not cover"; karyos#1117).
#![cfg(all(target_os = "linux", not(miri)))]
// Test helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::ffi::CString;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use karyos_driver::{DriverConfig, EmbeddedDriver, IpcConfig, SystemClock};
use karyos_ffi as _;
use karyos_protocol::admission::{MAX_MESSAGE_LENGTH, Message, VERSION, refusal};
use karyos_sys::ipc::{self, PidFd, Recv, Sent};
use karyos_sys::term_bytes::SharedTerms;

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
}

use support::abi;

/// `KARYOS_E_INCOMPATIBLE_DRIVER`.
const INCOMPATIBLE_DRIVER: i32 = 400;
/// `KARYOS_E_CLOSED`.
const CLOSED: i32 = 200;
/// `KARYOS_E_SYSTEM`.
const SYSTEM: i32 = 307;

/// The tests share the process's descriptors and threads: one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-ffi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn c_path(dir: &Path) -> CString {
    CString::new(dir.to_str().unwrap()).unwrap()
}

/// Accepts one client on `dir`, reads its `Hello`, and answers `answer`.
fn fake_driver(dir: &Path, answer: &Message) -> (i32, u64, abi::Detail) {
    let listener = ipc::listen(dir, 4).unwrap();
    let path = c_path(dir);
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let start = Instant::now();
            let socket = loop {
                assert!(start.elapsed() < Duration::from_secs(5), "no connection");
                if let Some(socket) = ipc::accept(listener.as_fd()).unwrap() {
                    break socket;
                }
                std::thread::sleep(Duration::from_micros(100));
            };
            let mut buffer = [0u8; MAX_MESSAGE_LENGTH];
            loop {
                assert!(start.elapsed() < Duration::from_secs(5), "no Hello");
                match ipc::recv(socket.as_fd(), &mut buffer).unwrap() {
                    Recv::Message(received) => {
                        assert_eq!(
                            Message::decode(&buffer[..received.len]),
                            Ok(Message::Hello { version: VERSION })
                        );
                        break;
                    }
                    Recv::WouldBlock => std::thread::sleep(Duration::from_micros(100)),
                    Recv::PeerClosed => panic!("the client closed first"),
                }
            }
            let mut out = [0u8; MAX_MESSAGE_LENGTH];
            let length = answer.encode(&mut out).unwrap();
            let _ = ipc::send(socket.as_fd(), &out[..length], None);
            // Keep the connection until the client has read the answer.
            std::thread::sleep(Duration::from_millis(100));
        });
        let connected = abi::client_connect(&path);
        server.join().unwrap();
        connected
    })
}

#[test]
fn a_driver_that_refuses_the_version_is_incompatible() {
    let _serial = serial();
    let refused_dir = dir("refused");
    let refused = Message::Refused {
        fetch: 0,
        code: refusal::INCOMPATIBLE_VERSION,
    };
    let (status, client, detail) = fake_driver(&refused_dir, &refused);
    assert_eq!(status, INCOMPATIBLE_DRIVER);
    assert_eq!(client, 0);
    // A refusal that states no version (0.1.0-alpha.2 and earlier) names
    // none.
    assert_eq!((detail.code, detail.value), (0, 0));
    let _ = std::fs::remove_dir_all(&refused_dir);
    // One that states it (karyos#879) gives it in detail->value.
    let stating_dir = dir("refused-stating");
    let stating = Message::incompatible_version(core::num::NonZeroU64::new(9).unwrap());
    let (status, client, detail) = fake_driver(&stating_dir, &stating);
    assert_eq!(status, INCOMPATIBLE_DRIVER);
    assert_eq!(client, 0);
    assert_eq!((detail.code, detail.value), (0, 9));
    let _ = std::fs::remove_dir_all(&stating_dir);
}

#[test]
fn a_driver_that_admits_at_another_version_is_incompatible() {
    let _serial = serial();
    let dir = dir("other-version");
    let admitted = Message::Admitted {
        instance: 1,
        version: VERSION + 1,
        client: 1,
        records: Vec::new(),
    };
    let (status, client, detail) = fake_driver(&dir, &admitted);
    assert_eq!(status, INCOMPATIBLE_DRIVER);
    assert_eq!(client, 0);
    assert_eq!(detail.value, VERSION + 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// SPEC.md §13, C ABI boundary row (karyos#637): an alpha.2 driver speaks
/// admission version 2 and this client version 9 (3 until karyos#740, 4 until karyos#844, 5 until karyos#738, 6 until karyos#683, 7 until karyos#1497, 8 until karyos#1726), so the pair is
/// incompatible whichever way the driver answers: `Admitted` at version 2
/// here, and a `Refused` with `INCOMPATIBLE_VERSION` above.
#[test]
fn an_alpha2_driver_is_incompatible() {
    let _serial = serial();
    assert_eq!(VERSION, 9);
    let dir = dir("alpha2");
    let admitted = Message::Admitted {
        instance: 1,
        version: 2,
        client: 1,
        records: Vec::new(),
    };
    let (status, client, detail) = fake_driver(&dir, &admitted);
    assert_eq!(status, INCOMPATIBLE_DRIVER);
    assert_eq!(client, 0);
    assert_eq!(detail.value, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#683: a driver from before the managed guard commands speaks
/// admission version 6, and this client version 9:
/// `Hello` needs the exact version, so the client refuses the pair and
/// sends nothing more.
#[test]
fn a_version_6_driver_is_incompatible() {
    let _serial = serial();
    let dir = dir("version6");
    let admitted = Message::Admitted {
        instance: 1,
        version: 6,
        client: 1,
        records: Vec::new(),
    };
    let (status, client, detail) = fake_driver(&dir, &admitted);
    assert_eq!(status, INCOMPATIBLE_DRIVER);
    assert_eq!(client, 0);
    assert_eq!(detail.value, 6);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1497 (SPEC.md §10.2): an alpha.5 through alpha.8 driver speaks
/// admission version 7, an alpha.9 or alpha.10 driver version 8
/// (karyos#1726), and this C ABI client speaks version 9. Whether
/// the older driver refuses `Hello` stating its version or replies
/// `Admitted` at it, `karyos_client_connect` fails before any
/// mapping with `KARYOS_E_INCOMPATIBLE_DRIVER`, issues no handle, names
/// the driver's version in `detail->value`, and sends no fallback message.
#[test]
fn an_older_driver_is_incompatible_before_mapping_with_no_fallback() {
    let _serial = serial();
    assert_eq!(VERSION, 9);
    let refused = |old| Message::incompatible_version(core::num::NonZeroU64::new(old).unwrap());
    let admitted = |version| Message::Admitted {
        instance: 1,
        version,
        client: 1,
        records: Vec::new(),
    };
    let cases = [
        ("version7-refused", 7, refused(7)),
        ("version7-admitted", 7, admitted(7)),
        ("version8-refused", 8, refused(8)),
        ("version8-admitted", 8, admitted(8)),
    ];
    for (name, old, answer) in cases {
        let dir = dir(name);
        let listener = ipc::listen(&dir, 4).unwrap();
        let path = c_path(&dir);
        let (status, client, detail) = std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let start = Instant::now();
                let socket = loop {
                    assert!(start.elapsed() < Duration::from_secs(5), "no connection");
                    if let Some(socket) = ipc::accept(listener.as_fd()).unwrap() {
                        break socket;
                    }
                    std::thread::sleep(Duration::from_micros(100));
                };
                let mut buffer = [0u8; MAX_MESSAGE_LENGTH];
                loop {
                    assert!(start.elapsed() < Duration::from_secs(5), "no Hello");
                    match ipc::recv(socket.as_fd(), &mut buffer).unwrap() {
                        Recv::Message(received) => {
                            assert!(received.fd.is_some(), "client Hello must carry pidfd");
                            assert_eq!(
                                Message::decode(&buffer[..received.len]),
                                Ok(Message::Hello { version: 9 })
                            );
                            break;
                        }
                        Recv::WouldBlock => std::thread::sleep(Duration::from_micros(100)),
                        Recv::PeerClosed => panic!("the client closed first"),
                    }
                }
                let mut out = [0u8; MAX_MESSAGE_LENGTH];
                let length = answer.encode(&mut out).unwrap();
                assert_eq!(
                    ipc::send(socket.as_fd(), &out[..length], None).unwrap(),
                    Sent::Sent
                );
                // On bootstrap failure the client deliberately sends a
                // single Leave cleanup message with no descriptor before
                // closing (ipc::attach_with); assert that cleanup alone,
                // with no downgrade, retry, extra message or new
                // connection attempt.
                let mut leaves = 0u32;
                loop {
                    assert!(
                        start.elapsed() < Duration::from_secs(5),
                        "{name}: client stayed open"
                    );
                    assert!(
                        ipc::accept(listener.as_fd()).unwrap().is_none(),
                        "{name}: client must not open a new connection"
                    );
                    match ipc::recv(socket.as_fd(), &mut buffer).unwrap() {
                        Recv::PeerClosed => break,
                        Recv::WouldBlock => std::thread::sleep(Duration::from_micros(100)),
                        Recv::Message(received) => {
                            assert!(
                                received.fd.is_none(),
                                "{name}: cleanup message must not carry a descriptor"
                            );
                            let decoded =
                                Message::decode(&buffer[..received.len]).unwrap_or_else(|error| {
                                    panic!(
                                        "{name}: undecodable message after refusal (len={}, error={error:?})",
                                        received.len
                                    )
                                });
                            assert_eq!(
                                decoded,
                                Message::Leave,
                                "{name}: unexpected message after version mismatch"
                            );
                            leaves += 1;
                            assert_eq!(leaves, 1, "{name}: extra cleanup message after Leave");
                        }
                    }
                }
                assert_eq!(
                    leaves, 1,
                    "{name}: expected exactly one Leave cleanup message before close"
                );
            });
            let connected = abi::client_connect(&path);
            server.join().unwrap();
            connected
        });
        assert!(
            ipc::accept(listener.as_fd()).unwrap().is_none(),
            "{name}: client must not retry with a new connection"
        );
        assert_eq!(status, INCOMPATIBLE_DRIVER, "{name}");
        assert_eq!(client, 0, "{name}");
        assert_eq!((detail.code, detail.value), (0, old), "{name}");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// karyos#1497, karyos#1726 (SPEC.md §10.2): an older v7 or v8 client
/// connecting to a real production v9 driver is refused at `Hello` with
/// `INCOMPATIBLE_VERSION` stating version 9 and no region grant or fallback; an empty directory
/// with no driver answers `KARYOS_E_SYSTEM` through `karyos_client_connect`.
#[test]
fn an_older_client_is_refused_by_a_new_driver_and_no_driver_is_system() {
    let _serial = serial();
    assert_eq!(VERSION, 9);
    let driver_dir = dir("older-to-v9-real");
    let config = IpcConfig {
        dir: driver_dir.clone(),
        max_pending_hellos: 4,
        hello_timeout: 5_000_000_000,
        max_outbound_per_client: 8,
        fetch_deadline: 5_000_000_000,
        max_exports_per_client: 16,
        max_fetches_per_client: 4,
        max_regions_per_fetch: 4,
        max_fetch_bytes: 1 << 30,
        max_tools: 1,
        client_send_buffer: None,
    };
    let mut driver: EmbeddedDriver<SharedTerms> = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        config,
        Box::new(SystemClock::new()),
    )
    .unwrap();
    for old in [7, 8] {
        let socket = ipc::connect(&driver_dir, Duration::from_millis(20)).unwrap();
        let pidfd = PidFd::of_self().unwrap();
        let mut out = [0u8; MAX_MESSAGE_LENGTH];
        let length = Message::Hello { version: old }.encode(&mut out).unwrap();
        assert_eq!(
            ipc::send(socket.as_fd(), &out[..length], Some(pidfd.as_fd())).unwrap(),
            Sent::Sent
        );
        let expected_refusal =
            Message::incompatible_version(core::num::NonZeroU64::new(VERSION).unwrap());
        let mut expected_out = [0u8; MAX_MESSAGE_LENGTH];
        let expected_len = expected_refusal.encode(&mut expected_out).unwrap();
        let start = Instant::now();
        let mut buffer = [0u8; MAX_MESSAGE_LENGTH];
        let refusal = loop {
            let _ = driver.do_work().unwrap();
            match ipc::recv(socket.as_fd(), &mut buffer).unwrap() {
                Recv::Message(received) => {
                    assert!(
                        received.fd.is_none(),
                        "version refusal must not carry a region descriptor"
                    );
                    assert_eq!(
                        &buffer[..received.len],
                        &expected_out[..expected_len],
                        "version refusal must match exact production encoding"
                    );
                    break Message::decode(&buffer[..received.len]).unwrap();
                }
                Recv::WouldBlock => {
                    assert!(start.elapsed() < Duration::from_secs(5), "timed out");
                }
                Recv::PeerClosed => panic!("driver closed without refusal"),
            }
        };
        assert_eq!(refusal, expected_refusal);
        assert_eq!(
            refusal.refuser_version().map(core::num::NonZeroU64::get),
            Some(9)
        );
        loop {
            let _ = driver.do_work().unwrap();
            match ipc::recv(socket.as_fd(), &mut buffer).unwrap() {
                Recv::PeerClosed => break,
                Recv::WouldBlock => {
                    assert!(start.elapsed() < Duration::from_secs(5), "timed out");
                }
                Recv::Message(unexpected) => {
                    panic!("driver sent message after refusal (len={})", unexpected.len);
                }
            }
        }
        assert_eq!(driver.clients(), 0);
    }
    drop(driver);
    let _ = std::fs::remove_dir_all(&driver_dir);

    // No-driver negative check through C ABI: ENOENT (2) from stat(socket).
    let empty_dir = dir("no-driver");
    std::fs::create_dir_all(&empty_dir).unwrap();
    std::fs::set_permissions(
        &empty_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let (status, client, detail) = abi::client_connect(&c_path(&empty_dir));
    assert_eq!(status, SYSTEM);
    assert_eq!(client, 0);
    assert_eq!((detail.code, detail.value), (0, 2));
    let _ = std::fs::remove_dir_all(&empty_dir);
}

#[test]
fn a_driver_admits_the_client_until_it_is_closed() {
    let _serial = serial();
    let dir = dir("admitted");
    let config = IpcConfig {
        dir: dir.clone(),
        max_pending_hellos: 4,
        hello_timeout: 5_000_000_000,
        max_outbound_per_client: 8,
        fetch_deadline: 5_000_000_000,
        max_exports_per_client: 16,
        max_fetches_per_client: 4,
        max_regions_per_fetch: 4,
        max_fetch_bytes: 1 << 30,
        max_tools: 1,
        client_send_buffer: None,
    };
    let mut driver: EmbeddedDriver<SharedTerms> = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        config,
        Box::new(SystemClock::new()),
    )
    .unwrap();
    let path = c_path(&dir);
    let (status, client, _) = std::thread::scope(|scope| {
        let connecting = scope.spawn(|| abi::client_connect(&path));
        let start = Instant::now();
        while !connecting.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(30), "stuck");
            let _ = driver.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        connecting.join().unwrap()
    });
    assert_eq!(status, 0);
    assert_ne!(client, 0);
    assert_eq!(abi::client_poll(client).0, 0);
    assert_eq!(abi::client_close(client), 0);
    assert_eq!(abi::client_close(client), CLOSED);
    assert_eq!(abi::client_poll(client), (CLOSED, u32::MAX));
    let _ = driver.do_work().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs the control call `call` on another thread while this one serves
/// `driver`.
fn serve(
    driver: &mut EmbeddedDriver<SharedTerms>,
    call: &(dyn Fn() -> (i32, u64) + Sync),
) -> (i32, u64) {
    std::thread::scope(|scope| {
        let calling = scope.spawn(call);
        let start = Instant::now();
        while !calling.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(30), "stuck");
            let _ = driver.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        calling.join().unwrap()
    })
}

/// F7b-2c: a remote client's conflated view over the C ABI reads the
/// table's latest values; it is the client's, so the client's close
/// closes it (its handle then answers `KARYOS_E_CLOSED`) and sends its
/// `Detach`, which ends the grant.
#[test]
fn a_remote_client_reads_a_conflated_view_until_its_close() {
    let _serial = serial();
    let dir = dir("conflated");
    let config = IpcConfig {
        dir: dir.clone(),
        max_pending_hellos: 4,
        hello_timeout: 5_000_000_000,
        max_outbound_per_client: 8,
        fetch_deadline: 5_000_000_000,
        max_exports_per_client: 16,
        max_fetches_per_client: 4,
        max_regions_per_fetch: 4,
        max_fetch_bytes: 1 << 30,
        max_tools: 1,
        client_send_buffer: None,
    };
    let mut driver: EmbeddedDriver<SharedTerms> = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        config,
        Box::new(SystemClock::new()),
    )
    .unwrap();
    let mut stream = karyos_driver::StreamConfig {
        buffer: karyos_sys::log_buffer::LogBufferConfig {
            term_length: karyos_sys::sizing::TermLength::try_new(
                karyos_sys::sizing::MIN_TERM_LENGTH,
            )
            .unwrap(),
            spare_slots: 3,
            max_subscribers: 4,
            mtu: karyos_sys::sizing::DEFAULT_MTU,
            max_reserved: karyos_sys::sizing::MIN_TERM_LENGTH / 8,
            initial_term_id: karyos_sys::term::TermId::new(7),
            lane: karyos_sys::frame::Lane::ZERO,
            session_id: 1,
            stream_id: 5,
            claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
            publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
            schedule_capacity: 0,
        },
        allow_unconnected: true,
        on_required_loss: karyos_driver::LossPolicy::Hold,
        conflation: Some(karyos_sys::conflation::ConflationConfig {
            keys: 4,
            value_capacity: 8,
            journal_capacity: 1024,
            refresh: false,
        }),
    };
    let handle = driver.add_stream(stream).unwrap();
    stream.buffer.stream_id = 6;
    stream.conflation = None;
    let _ = driver.add_stream(stream).unwrap();
    let path = c_path(&dir);
    let (status, client) = serve(&mut driver, &|| {
        let (status, client, _) = abi::client_connect(&path);
        (status, client)
    });
    assert_eq!(status, 0);
    // A stream without a table is refused (KARYOS_E_REFUSED).
    let (status, _) = serve(&mut driver, &|| {
        abi::client_add_conflated_subscription(client, c"karyos:ipc", 6)
    });
    assert_eq!(status, 304);
    let (status, view) = serve(&mut driver, &|| {
        abi::client_add_conflated_subscription(client, c"karyos:ipc", 5)
    });
    assert_eq!(status, 0);
    let mut publication = driver.publication(handle).unwrap();
    let options = karyos_sys::log_buffer::AppendOptions {
        reserved_value: 2,
        ..karyos_sys::log_buffer::AppendOptions::default()
    };
    let start = Instant::now();
    while !matches!(
        publication.offer_with(b"two", options).unwrap(),
        karyos_client::OfferOutcome::Accepted { .. }
    ) {
        assert!(start.elapsed() < Duration::from_secs(5), "never accepted");
        let _ = driver.do_work().unwrap();
    }
    let mut delivered = 0;
    while delivered == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "nothing delivered"
        );
        let _ = driver.do_work().unwrap();
        let (status, count, counted) = abi::conflated_poll(view, 8);
        assert_eq!((status, count), (0, counted));
        delivered = count;
    }
    assert_eq!(delivered, 1);
    assert_eq!(abi::client_close(client), 0);
    assert_eq!(abi::conflated_poll(view, 8).0, CLOSED);
    assert_eq!(abi::conflated_close(view), CLOSED);
    let _ = driver.do_work().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1421: a client whose driver directory is too long for its
/// socket's path gets `KARYOS_E_SYSTEM` with `ENAMETOOLONG`, 36, in
/// detail->value. The detail was 2 (`ENOENT`, from the stat of a socket
/// that cannot be there), which hid the cause; the status is unchanged.
#[test]
fn a_directory_too_long_for_its_socket_path_is_system_with_enametoolong() {
    let _serial = serial();
    let long = dir(&"long-".repeat(18));
    // The listener makes the private directory, then refuses the path.
    assert!(
        matches!(
            ipc::listen(&long, 4),
            Err(karyos_sys::SysError::SocketPath { .. })
        ),
        "{}",
        long.display()
    );
    let (status, client, detail) = abi::client_connect(&c_path(&long));
    assert_eq!(status, SYSTEM);
    assert_eq!(client, 0);
    assert_eq!((detail.code, detail.value), (0, 36));
    let _ = std::fs::remove_dir_all(&long);
}
