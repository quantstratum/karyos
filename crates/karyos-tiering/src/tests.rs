// SPDX-License-Identifier: Apache-2.0

//! Tests of the S3 client against a TLS 1.3 stand-in on this host
//! (karyos#965). The stand-in uses `karyos-control`'s test certificates
//! (`localhost`, signed by its test CA).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::*;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../karyos-control/tests/fixtures")
        .join(name)
}

fn certificates(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(fixture(name))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

/// What the stand-in saw.
#[derive(Default)]
struct Seen {
    objects: HashMap<String, Vec<u8>>,
    lock_headers: Vec<String>,
    /// PUTs refused for a missing or wrong `x-amz-checksum-sha256`.
    bad_checksums: usize,
    /// The body of a 404, as S3's error document.
    not_found_body: Vec<u8>,
    /// Each object's version and the lock headers its PUT carried.
    versions: HashMap<String, (String, Vec<(String, String)>)>,
    /// PUTs answered, numbering the versions.
    puts: u64,
    /// The lock mode answered instead of the one put, if set.
    answer_mode: Option<String>,
    /// HEADs answered, with their version.
    heads: Vec<String>,
    /// The query of each GET.
    gets: Vec<String>,
    /// PUTs answered before every later one fails with a 500, if set.
    fail_puts_after: Option<u64>,
}

/// An S3 stand-in: PUT stores (only with the right SHA-256 checksum, as
/// S3 checks it and requires one under object lock), GET answers, over
/// TLS 1.3. Returns its port.
fn stand_in(seen: Arc<Mutex<Seen>>) -> u16 {
    serve(seen, Arc::default()).0
}

/// [`stand_in`], ending once `stop` is set and a connection wakes it:
/// its port and its thread.
fn serve(
    seen: Arc<Mutex<Seen>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> (u16, std::thread::JoinHandle<()>) {
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                certificates("server.pem"),
                PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap(),
            )
            .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let Ok(mut tcp) = stream else { return };
            let mut tls = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                request.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&request).to_string();
            let mut lines = head.lines();
            let first = lines.next().unwrap_or_default().to_owned();
            let mut length = 0usize;
            let mut checksum = None;
            let mut locks: Vec<(String, String)> = Vec::new();
            let mut seen = seen.lock().unwrap();
            for line in lines {
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("x-amz-checksum-sha256:") {
                    checksum = line
                        .split_once(':')
                        .map(|(_, value)| value.trim().to_owned());
                }
                if lower.starts_with("x-amz-object-lock") {
                    seen.lock_headers.push(lower.clone());
                    if let Some((name, value)) = line.split_once(':') {
                        locks.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
                    }
                }
            }
            let mut body = vec![0u8; length];
            stream.read_exact(&mut body).unwrap();
            let mut parts = first.split(' ');
            let method = parts.next().unwrap_or_default();
            let full = parts.next().unwrap_or_default();
            let path = full.split('?').next().unwrap_or_default().to_owned();
            let query = full
                .split_once('?')
                .map_or("", |(_, query)| query)
                .to_owned();
            let mut extra = String::new();
            let (status, answer) = match method {
                "PUT" if checksum.as_deref() != Some(checksum_sha256(&body).as_str()) => {
                    seen.bad_checksums += 1;
                    ("400 Bad Request", Vec::new())
                }
                "PUT" if seen.fail_puts_after.is_some_and(|after| seen.puts >= after) => {
                    ("500 Internal Server Error", Vec::new())
                }
                "PUT" => {
                    seen.puts += 1;
                    let version = format!("v{}", seen.puts);
                    extra = format!("x-amz-version-id: {version}\r\n");
                    seen.versions.insert(path.clone(), (version, locks));
                    seen.objects.insert(path, body);
                    ("200 OK", Vec::new())
                }
                "HEAD" => {
                    let asked = query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("versionId="))
                        .unwrap_or_default()
                        .to_owned();
                    match seen.versions.get(&path).cloned() {
                        Some((version, locks)) if version == asked => {
                            seen.heads.push(version.clone());
                            extra = format!("x-amz-version-id: {version}\r\n");
                            for (name, value) in locks {
                                let value = match (&seen.answer_mode, name.as_str()) {
                                    (Some(mode), "x-amz-object-lock-mode") => mode.clone(),
                                    _ => value,
                                };
                                extra.push_str(&format!("{name}: {value}\r\n"));
                            }
                            ("200 OK", Vec::new())
                        }
                        _ => ("404 Not Found", Vec::new()),
                    }
                }
                "GET" => {
                    seen.gets.push(query.clone());
                    match seen.objects.get(&path) {
                        Some(object) => ("200 OK", object.clone()),
                        None => ("404 Not Found", seen.not_found_body.clone()),
                    }
                }
                _ => ("400 Bad Request", Vec::new()),
            };
            drop(seen);
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                answer.len()
            );
            let _ = stream.write_all(reply.as_bytes());
            if method != "HEAD" {
                let _ = stream.write_all(&answer);
            }
            let _ = stream.flush();
            tls.send_close_notify();
            let _ = tls.complete_io(&mut tcp);
        }
    });
    (port, thread)
}

/// A stand-in that ends when dropped (the Linux tests' only).
#[cfg(target_os = "linux")]
struct StandIn {
    port: u16,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl StandIn {
    fn start(seen: Arc<Mutex<Seen>>) -> Self {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (port, thread) = serve(seen, Arc::clone(&stop));
        Self {
            port,
            stop,
            thread: Some(thread),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for StandIn {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        // The connection that wakes its accept.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn config(port: u16, object_lock: bool) -> S3Config {
    S3Config {
        endpoint: format!("https://localhost:{port}"),
        path_style: true,
        bucket: "archive".to_owned(),
        region: "test-1".to_owned(),
        access_key: "AKIDEXAMPLE".to_owned(),
        secret_key: "secret".to_owned(),
        roots: certificates("ca.pem"),
        object_lock,
        timeout: Duration::from_secs(10),
        max_object: 1 << 20,
    }
}

fn key(recording: u64) -> ObjectKey {
    ObjectKey {
        archive: [10; 32],
        recording,
        start: 0,
        end: 16,
        kind: karyos_archive::integrity::tiering::ObjectKind::Range,
    }
}

#[test]
fn an_object_is_put_under_object_lock_and_read_back() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = stand_in(Arc::clone(&seen));
    let mut store = S3Store::new(config(port, true)).unwrap();
    let enforcement = store
        .put(&key(3), b"sealed range....", 1_700_000_000_000_000_000)
        .unwrap();
    assert_eq!(enforcement, Enforcement::ObjectLock);
    assert_eq!(store.get(&key(3)).unwrap(), b"sealed range....");
    let seen = seen.lock().unwrap();
    assert!(
        seen.lock_headers
            .contains(&"x-amz-object-lock-mode: compliance".to_owned())
    );
    assert!(
        seen.lock_headers
            .contains(&"x-amz-object-lock-retain-until-date: 2023-11-14t22:13:20z".to_owned())
    );
    // Path style: the bucket, then the archive-scoped key.
    assert!(
        seen.objects
            .contains_key(&format!("/archive/{}", key(3).name()))
    );
}

#[test]
fn without_object_lock_the_copy_records_no_enforcement() {
    let port = stand_in(Arc::default());
    let mut store = S3Store::new(config(port, false)).unwrap();
    assert_eq!(
        store.put(&key(4), b"x", 0).unwrap(),
        Enforcement::Unsupported
    );
}

#[test]
fn a_missing_object_is_not_found() {
    let port = stand_in(Arc::default());
    let mut store = S3Store::new(config(port, false)).unwrap();
    assert_eq!(
        store.get(&key(9)).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn a_server_the_roots_do_not_trust_is_refused() {
    let port = stand_in(Arc::default());
    let mut untrusting = config(port, false);
    untrusting.roots = certificates("rogue.pem");
    let mut store = S3Store::new(untrusting).unwrap();
    assert!(store.put(&key(5), b"x", 0).is_err());
}

#[test]
fn only_https_endpoints_are_accepted() {
    let mut plain = config(1, false);
    plain.endpoint = "http://localhost:1".to_owned();
    assert!(matches!(S3Store::new(plain), Err(S3Error::Endpoint(_))));
}

#[test]
fn retention_dates_are_rfc3339_rounded_up() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(1_700_000_000_000_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(rfc3339(1), "1970-01-01T00:00:01Z");
    assert_eq!(rfc3339(951_782_400_000_000_000), "2000-02-29T00:00:00Z");
}

/// karyos#965 review P1: every PUT carries the SHA-256 checksum S3
/// requires under object lock, in standard base64.
#[test]
fn a_put_carries_its_sha256_checksum() {
    assert_eq!(
        checksum_sha256(b"abc"),
        "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
    );
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = stand_in(Arc::clone(&seen));
    let mut store = S3Store::new(config(port, true)).unwrap();
    store.put(&key(6), b"checked bytes", 0).unwrap();
    assert_eq!(seen.lock().unwrap().bad_checksums, 0);
}

/// karyos#965 review P2: the configuration's `Debug` output never shows
/// the credentials.
#[test]
fn the_configuration_debug_redacts_credentials() {
    let shown = format!("{:?}", config(1, false));
    assert!(!shown.contains("AKIDEXAMPLE"), "{shown}");
    assert!(!shown.contains("secret\""), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

/// karyos#965 review P2: called from inside a Tokio runtime, the
/// synchronous store returns an error instead of panicking.
#[test]
fn a_call_from_a_tokio_runtime_is_an_error() {
    let port = stand_in(Arc::default());
    let mut store = S3Store::new(config(port, false)).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let result = runtime.block_on(async { store.get(&key(1)) });
    assert!(result.is_err());
}

/// karyos#965 review P3: a 404 whose error document is larger than
/// `max_object` is still `NotFound`.
#[test]
fn a_large_not_found_document_is_still_not_found() {
    let seen = Arc::new(Mutex::new(Seen {
        not_found_body: vec![b'x'; 256],
        ..Seen::default()
    }));
    let port = stand_in(seen);
    let mut small = config(port, false);
    small.max_object = 8;
    let mut store = S3Store::new(small).unwrap();
    assert_eq!(
        store.get(&key(9)).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn the_retention_of_the_exact_version_put_is_read_back() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = stand_in(Arc::clone(&seen));
    let mut store = S3Store::new(config(port, true)).unwrap();
    let until = 1_900_000_000_000_000_000;
    let _ = store.put(&key(1), b"first", until).unwrap();
    let _ = store.put(&key(1), b"second", until).unwrap();
    let retention = store.retention(&key(1)).unwrap().unwrap();
    assert_eq!(retention.mode, LockMode::Compliance);
    assert!(retention.retain_until_ns >= until);
    assert!(retention.enforces(until));
    assert!(!retention.enforces(until + 2_000_000_000));
    // The HEAD named the second PUT's version, never the first.
    assert_eq!(seen.lock().unwrap().heads, vec!["v2".to_owned()]);
    // A mode the store does not know is refused.
    seen.lock().unwrap().answer_mode = Some("LEGAL".to_owned());
    assert!(store.retention(&key(1)).is_err());
    // Without object lock, nothing is read back.
    let mut plain = S3Store::new(config(port, false)).unwrap();
    let _ = plain.put(&key(2), b"plain", 0).unwrap();
    assert_eq!(plain.retention(&key(3)).unwrap(), None);
    assert_eq!(plain.retention(&key(2)).unwrap(), None);
}

#[test]
fn rfc3339_dates_parse_back_to_their_nanoseconds() {
    for ns in [
        0,
        1_000_000_000,
        1_700_000_000_000_000_000,
        4_102_444_800_000_000_000,
    ] {
        assert_eq!(parse_rfc3339(&rfc3339(ns)), Some(ns));
    }
    assert_eq!(
        parse_rfc3339("2030-01-01T00:00:00.5Z"),
        Some(1_893_456_000_500_000_000)
    );
    for bad in [
        "",
        "2030-01-01",
        "2030-13-01T00:00:00Z",
        "2030-01-01T00:00:00+01:00",
        "1969-12-31T23:59:59Z",
    ] {
        assert_eq!(parse_rfc3339(bad), None, "{bad}");
    }
}

#[test]
fn an_absurd_year_is_refused_not_wrapped() {
    assert_eq!(parse_rfc3339("18446744073709551615-01-01T00:00:00Z"), None);
    assert_eq!(parse_rfc3339("10000-01-01T00:00:00Z"), None);
    // Within the year bound but past u64 nanoseconds (about 2554): none,
    // never a wrapped value.
    assert_eq!(parse_rfc3339("9999-12-31T23:59:59Z"), None);
    assert!(parse_rfc3339("2500-12-31T23:59:59Z").is_some());
}

#[test]
fn a_read_back_names_the_version_the_put_wrote() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = stand_in(Arc::clone(&seen));
    let mut store = S3Store::new(config(port, true)).unwrap();
    let _ = store.put(&key(1), b"first", 1).unwrap();
    let _ = store.get(&key(1)).unwrap();
    let gets = seen.lock().unwrap().gets.clone();
    assert_eq!(gets.len(), 1);
    assert!(
        gets[0].split('&').any(|pair| pair == "versionId=v1"),
        "{gets:?}"
    );
}

/// karyos#1407: `karyos-tiering offload` and `restore` of a recording
/// whose segment data files carry the immutable attribute, as a sealed
/// close leaves them, and one that needs a recovery write. The tool runs
/// in this process, from its command line through [`tool::run`] to the S3
/// stand-in: not the binary. Ignored by default: run them with
/// `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE scripts/linux-test.sh -p
/// karyos-tiering --lib -- --ignored immutable`. They fail, rather than
/// skip, without the capability or on a file system with no immutable
/// flag (ext4, xfs and btrfs have it; tmpfs does not).
#[cfg(target_os = "linux")]
mod immutable {
    use std::num::NonZeroU32;
    use std::path::Path;

    use karyos_archive::catalog::{
        Catalog, NewRecording, SourceIncarnation, StopReason, StreamFormat,
    };
    use karyos_archive::disk::{Disk as _, StdDisk};
    use karyos_archive::integrity::SealKind;
    use karyos_archive::integrity::copies::{
        ArrivalProfile, CopyCatalog, CopyRecord, CopyState, Enforcement, ImmutabilityBackend as _,
        ImmutableAttribute,
    };
    use karyos_archive::integrity::journal::IntegrityJournal;
    use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

    use super::*;

    const LOCAL: [u8; 32] = [10; 32];
    const REPLICA: [u8; 32] = [30; 32];

    /// Releases every file's attribute and removes the directory and the
    /// credentials, whether the test passes or fails.
    struct Cleanup(PathBuf);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(entries) = std::fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _ = ImmutableAttribute.release(&entry.path());
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
            let _ = std::fs::remove_file(self.0.with_extension("credentials"));
        }
    }

    /// An Archive in a new directory with one stopped recording of six
    /// 64-byte writes over three 128-byte segments, each sealed, its
    /// local copy at [`LOCAL`] and one replica, as `karyos-archive`'s
    /// offline tests build it, on the operating system's files. `damage`
    /// puts bytes past the last write, which a recovery cuts. Each data
    /// file then takes the immutable attribute, as a sealed close gives
    /// it. The directory and the recording's id.
    fn archive(name: &str, damage: bool) -> (PathBuf, u64) {
        archive_with(name, damage, true)
    }

    /// The archive of [`archive`], its segments' attribute set only with
    /// `attribute` (which needs `CAP_LINUX_IMMUTABLE`).
    fn archive_with(name: &str, damage: bool, attribute: bool) -> (PathBuf, u64) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "karyos-tiering-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let geometry = Geometry::new(64, 128).unwrap();
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let id = catalog
            .start(NewRecording {
                stream_id: 1,
                session_id: 7,
                channel: b"tiering",
                start: 0,
                start_time_ns: 5,
                geometry,
                policy: SyncPolicy::PerSegment,
                format: StreamFormat {
                    lane: Default::default(),
                    initial_term_id: -3,
                    mtu: NonZeroU32::new(1408).unwrap(),
                    source: SourceIncarnation {
                        driver: [1, 2],
                        registration: 3,
                        incarnation: 1,
                    },
                },
                required: false,
            })
            .unwrap();
        let mut store =
            SegmentStore::create(StdDisk, &dir, id, geometry, SyncPolicy::None, 0).unwrap();
        for index in 0..6u8 {
            store.append(u64::from(index) * 64, &[index; 64]).unwrap();
        }
        store.close_synced().unwrap();
        catalog.stop(id, 384, 9, StopReason::Normal, false).unwrap();
        drop(catalog);
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        for segment in 0..3u8 {
            let mut bytes = vec![segment * 2; 64];
            bytes.extend([segment * 2 + 1; 64]);
            journal
                .seal_segment(id, u64::from(segment) * 128, &bytes, true)
                .unwrap();
        }
        let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
        for (location, enforcement) in [
            (LOCAL, Enforcement::ImmutableAttribute),
            (REPLICA, Enforcement::Unsupported),
        ] {
            copies
                .record(
                    CopyRecord {
                        sequence: 0,
                        recording: id,
                        start: 0,
                        end: 384,
                        location,
                        digest: [1; 32],
                        retain_until_ns: 0,
                        state: CopyState::Verified,
                        enforcement,
                        profile: ArrivalProfile::Local,
                    },
                    &mut journal,
                )
                .unwrap();
        }
        drop(copies);
        drop(journal);
        if damage {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(segment(&dir, id, 256))
                .unwrap();
            file.write_all(&[9u8; 8]).unwrap();
        }
        for base in [0, 128, 256].into_iter().filter(|_| attribute) {
            assert_eq!(
                ImmutableAttribute
                    .enforce(&segment(&dir, id, base), 0)
                    .unwrap(),
                Enforcement::ImmutableAttribute,
                "the process needs CAP_LINUX_IMMUTABLE and {} on a file system with the immutable flag",
                dir.display()
            );
        }
        std::fs::write(dir.with_extension("credentials"), "AKIDEXAMPLE\nsecret\n").unwrap();
        (dir, id)
    }

    /// The data file of `id`'s segment at `base`.
    fn segment(dir: &Path, id: u64, base: u64) -> PathBuf {
        dir.join(format!("{id:016x}-{base:016x}.seg"))
    }

    /// The tool's command line for `command` on `dir`'s recording `id`,
    /// against the stand-in on `port`.
    fn line(command: &str, dir: &Path, id: u64, port: u16) -> Vec<String> {
        vec![
            command.to_owned(),
            "--dir".to_owned(),
            dir.display().to_string(),
            "--recording".to_owned(),
            id.to_string(),
            "--location".to_owned(),
            "0a".repeat(32),
            "--endpoint".to_owned(),
            format!("https://localhost:{port}"),
            "--path-style".to_owned(),
            "--bucket".to_owned(),
            "archive".to_owned(),
            "--region".to_owned(),
            "test-1".to_owned(),
            "--roots".to_owned(),
            fixture("ca.pem").display().to_string(),
            "--credentials".to_owned(),
            dir.with_extension("credentials").display().to_string(),
            "--min-copies".to_owned(),
            "2".to_owned(),
            "--accept-downgrade-break".to_owned(),
        ]
    }

    /// The tool's exit status and report.
    fn run(args: &[String]) -> (i32, String) {
        let mut out = Vec::new();
        let code = tool::run(args, &mut out);
        (code, String::from_utf8(out).unwrap())
    }

    /// `id`'s records of `kind`, as ranges.
    fn records(dir: &Path, id: u64, kind: SealKind) -> Vec<(u64, u64)> {
        let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
        let mut ranges: Vec<(u64, u64)> = journal
            .records()
            .unwrap()
            .iter()
            .filter(|record| record.kind == kind && record.subject == id)
            .map(|record| (record.start, record.end))
            .collect();
        ranges.sort_unstable();
        ranges
    }

    /// Every file of `dir`: its name, its bytes and whether it carries
    /// the immutable attribute.
    fn directory(dir: &Path) -> Vec<(String, Vec<u8>, Option<bool>)> {
        let mut files: Vec<(String, Vec<u8>, Option<bool>)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_str().unwrap().to_owned(),
                    std::fs::read(&path).unwrap(),
                    StdDisk.immutable(&path).unwrap(),
                )
            })
            .collect();
        files.sort();
        files
    }

    /// `id`'s segment files in `dir`, by name.
    fn segment_files(dir: &Path, id: u64) -> Vec<String> {
        let prefix = format!("{id:016x}-");
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| {
                name.starts_with(&prefix) && (name.ends_with(".seg") || name.ends_with(".idx"))
            })
            .collect();
        names.sort();
        names
    }

    /// Conditions 2 and 3: the offload works, chains one offload record
    /// per segment it moved, removes those segments' files and leaves the
    /// attribute on the segment that stays; the restore brings them back,
    /// without the attribute, and leaves it on the segment that stayed.
    #[test]
    #[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
    fn the_tool_offloads_and_restores_a_recording_whose_segments_are_immutable() {
        let (dir, id) = archive("offload-immutable", false);
        let _cleanup = Cleanup(dir.clone());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let stand_in = StandIn::start(Arc::clone(&seen));

        let (code, text) = run(&line("offload", &dir, id, stand_in.port));
        assert_eq!(code, 0, "{text}");
        assert_eq!(text.matches(NOTE).count(), 1, "{text}");
        for (start, end) in [(0, 128), (128, 256)] {
            assert!(
                text.contains(&format!("offloaded recording {id} [{start}, {end})")),
                "{text}"
            );
        }
        assert_eq!(records(&dir, id, SealKind::Offload), [(0, 128), (128, 256)]);
        assert_eq!(records(&dir, id, SealKind::Restore), []);
        assert_eq!(
            segment_files(&dir, id),
            [
                format!("{id:016x}-{:016x}.idx", 256),
                format!("{id:016x}-{:016x}.seg", 256)
            ]
        );
        assert_eq!(
            StdDisk.immutable(&segment(&dir, id, 256)).unwrap(),
            Some(true)
        );
        assert!(seen.lock().unwrap().puts > 0);

        let (code, text) = run(&line("restore", &dir, id, stand_in.port));
        assert_eq!(code, 0, "{text}");
        for (start, end) in [(0, 128), (128, 256)] {
            assert!(
                text.contains(&format!("restored recording {id} [{start}, {end})")),
                "{text}"
            );
        }
        assert_eq!(records(&dir, id, SealKind::Restore), [(0, 128), (128, 256)]);
        assert_eq!(segment_files(&dir, id).len(), 6);
        for (base, set) in [(0, false), (128, false), (256, true)] {
            assert_eq!(
                StdDisk.immutable(&segment(&dir, id, base)).unwrap(),
                Some(set),
                "{base}"
            );
        }
    }

    /// The tool's note that the directory is now tiered.
    const NOTE: &str =
        "note: this directory becomes unreadable by builds before ADR-0104 (seal kinds 9 and 10)\n";

    /// karyos#1407 review: an offload that chains its first segment and then
    /// fails an upload is refused, and its report still says the directory
    /// became tiered. Needs no capability: no attribute is set.
    #[test]
    fn an_offload_that_tiers_the_directory_and_then_fails_still_prints_the_note() {
        let (dir, id) = archive_with("offload-fails-after-one", false, false);
        let _cleanup = Cleanup(dir.clone());
        // Two PUTs a segment: the second segment's fail.
        let seen = Arc::new(Mutex::new(Seen {
            fail_puts_after: Some(2),
            ..Seen::default()
        }));
        let stand_in = StandIn::start(Arc::clone(&seen));

        let (code, text) = run(&line("offload", &dir, id, stand_in.port));
        assert_eq!(code, tool::EXIT_REFUSED, "{text}");
        assert!(text.starts_with(NOTE), "{text}");
        assert_eq!(text.matches(NOTE).count(), 1, "{text}");
        assert!(text.contains("karyos-tiering: refused: "), "{text}");
        assert_eq!(records(&dir, id, SealKind::Offload), [(0, 128)]);
        assert_eq!(seen.lock().unwrap().puts, 2);
    }

    /// Condition 4, in the tool: a recording that needs a recovery write
    /// and whose data files are immutable is refused, named with what was
    /// read of the attribute, and its report is that refusal alone;
    /// nothing is put, and the directory is as it was, every name, byte
    /// and attribute (once the first open has created the empty ledgers a
    /// karyosd start leaves).
    #[test]
    #[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
    fn the_tool_refuses_a_recovery_write_on_immutable_segments_and_keeps_the_attribute() {
        let (dir, id) = archive("offload-immutable-damaged", true);
        let _cleanup = Cleanup(dir.clone());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let stand_in = StandIn::start(Arc::clone(&seen));
        let length = std::fs::metadata(segment(&dir, id, 256)).unwrap().len();
        // The first open of a directory no karyosd has run in creates the
        // retention ledgers it reads, empty: what a karyosd start leaves.
        let fixture = directory(&dir);
        drop(
            karyos_archive::integrity::tiering_offline::Offline::open(
                StdDisk,
                &dir,
                Box::new(ImmutableAttribute),
            )
            .unwrap(),
        );
        let opened = directory(&dir);
        let created: Vec<(String, Vec<u8>, Option<bool>)> = opened
            .iter()
            .filter(|file| !fixture.contains(file))
            .cloned()
            .collect();
        assert_eq!(
            created,
            [
                ("holds.kyp".to_owned(), Vec::new(), Some(false)),
                ("operations.kyo".to_owned(), Vec::new(), Some(false)),
                ("policies.kyl".to_owned(), Vec::new(), Some(false)),
            ]
        );
        assert_eq!(opened.len(), fixture.len() + 3);

        let (code, text) = run(&line("offload", &dir, id, stand_in.port));
        assert_eq!(code, tool::EXIT_REFUSED, "{text}");
        assert_eq!(
            text,
            format!(
                "karyos-tiering: refused: recording {id} needs a recovery write, which was refused (Operation not permitted (os error 1)): the immutable attribute is set on {} and 2 other segment files; nothing was changed\n",
                segment(&dir, id, 0).display()
            )
        );
        assert_eq!(seen.lock().unwrap().puts, 0);
        // Nothing in the directory changed: every name, byte and attribute.
        assert_eq!(directory(&dir), opened);
        assert_eq!(records(&dir, id, SealKind::Offload), []);
        assert_eq!(segment_files(&dir, id).len(), 6);
        assert_eq!(
            std::fs::metadata(segment(&dir, id, 256)).unwrap().len(),
            length
        );
        for base in [0, 128, 256] {
            assert_eq!(
                StdDisk.immutable(&segment(&dir, id, base)).unwrap(),
                Some(true),
                "{base}"
            );
        }
    }
}
