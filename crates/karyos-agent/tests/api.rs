// SPDX-License-Identifier: Apache-2.0

//! API v1 on its Unix socket (Linux; quantstratum-docs:
//! karyos/design/management-agent-gap-analysis.md, M7): a v1 client reads
//! the view; another version, a uid without a role and a malformed request
//! are refused with a JSON error; the socket's directory must be private,
//! a live agent's socket is never taken over and a stale one is.

#![cfg(target_os = "linux")]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use karyos_agent::server::{ApiConfig, Role, ServeError, Served, Server};
use karyos_agent::{Agent, AgentConfig};
use karyos_driver::{DriverConfig, EmbeddedDriver, IpcConfig, SystemClock};
use karyos_sys::term_bytes::SharedTerms;

use common::Spawned;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

type IpcDriver = EmbeddedDriver<SharedTerms>;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-api-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn driver(dir: &Path) -> IpcDriver {
    driver_with(dir, DriverConfig::default())
}

fn driver_with(dir: &Path, config: DriverConfig) -> IpcDriver {
    EmbeddedDriver::with_ipc(
        config,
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
            max_tools: 4,
            client_send_buffer: None,
        },
        Box::new(SystemClock::new()),
    )
    .unwrap()
}

/// An agent attached to a running driver in `name`'s directory.
fn attached(name: &str) -> (IpcDriver, Agent, PathBuf) {
    attached_with(name, DriverConfig::default())
}

/// As [`attached`], the driver configured with `config`.
fn attached_with(name: &str, config: DriverConfig) -> (IpcDriver, Agent, PathBuf) {
    let dir = dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut driver = driver_with(&dir.join("driver"), config);
    let mut agent = Agent::new(
        AgentConfig::new(vec![dir.join("driver")]).with_attach_timeout(Duration::from_secs(5)),
    );
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| agent.refresh());
        let start = Instant::now();
        while !handle.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(30), "stuck");
            let _ = driver.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        handle.join().unwrap();
    });
    (driver, agent, dir)
}

fn own() -> u32 {
    karyos_sys::ipc::own_uid()
}

/// Sends `request` from another thread and serves it; the answer, and how
/// the server says it served it.
fn ask(server: &mut Server, agent: &mut Agent, request: &str) -> (String, Vec<Served>) {
    let path = server.path().to_path_buf();
    std::thread::scope(|scope| {
        let client = scope.spawn(move || {
            let mut stream = UnixStream::connect(path).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).unwrap();
            answer
        });
        let mut served = Vec::new();
        let start = Instant::now();
        while served.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "never served");
            served = server.poll(agent).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        (client.join().unwrap(), served)
    })
}

/// ADR-0055's compatibility test, over the socket: a client that speaks
/// v1 gets the view, whose fields are those of `json::tests::V1`.
#[test]
fn a_v1_client_reads_the_view() {
    let _serial = serial();
    let (driver, mut agent, dir) = attached("view");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    assert_eq!(served, [Served::View]);
    let instance = format!("{:032x}", driver.instance().unwrap());
    let expected = format!(
        r#"{{"version":1,"drivers":[{{"dir":"{}","state":{{"state":"attached"}},"instance":"{instance}","sample":{{"consistent":"#,
        dir.join("driver").display()
    );
    assert!(answer.starts_with(&expected), "{answer}");
    // No journal configured: `journal` is null (M10b). Then the agent's
    // identity, added after it (R-CORE-24): no id configured here.
    let agent_field = format!(
        r#"}}],"journal":null,"agent":{{"id":null,"pid":{},"started_ns":"#,
        std::process::id()
    );
    assert!(answer.contains(&agent_field), "{answer}");
    assert!(
        answer.contains(r#""catalog":null,"attachment":{"since_ns":"#),
        "{answer}"
    );
    assert!(answer.contains(r#""label":"driver pid""#));
}

/// R-CORE-24: capability discovery, answered per role. What the deployment
/// does not offer is `unavailable`, whatever the role; what it offers but
/// the role lacks is `forbidden`. A known request with stray arguments gets
/// its own typed error; a request this agent does not know is `bad
/// request`, which is what an agent without discovery answers.
#[test]
fn capabilities_tell_unavailable_from_forbidden() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("capabilities");
    let answer = |role: Role, agent: &mut Agent| {
        let mut server =
            Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), role)])).unwrap();
        let (answer, served) = ask(&mut server, agent, "KARYOS-AGENT 1 capabilities\n");
        assert_eq!(served, [Served::Capabilities]);
        answer
    };
    // No journal and no Archive configured.
    let viewer = answer(Role::Viewer, &mut agent);
    assert_eq!(
        viewer,
        concat!(
            r#"{"capabilities":[{"name":"view","state":"served","reason":null},"#,
            r#"{"name":"guard-close","state":"forbidden","reason":"role"},"#,
            r#"{"name":"guard-reopen","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"gap-ack","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"catalog","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"trace-window","state":"served","reason":null},"#,
            r#"{"name":"limits","state":"served","reason":null},{"name":"trace-buckets","state":"served","reason":null},"#,
            r#"{"name":"trace-export","state":"served","reason":null},"#,
            r#"{"name":"join-registry","state":"served","reason":null},"#,
            r#"{"name":"join-put","state":"forbidden","reason":"role"},"#,
            r#"{"name":"rate-change","state":"forbidden","reason":"role"},"#,
            r#"{"name":"guard-preview","state":"forbidden","reason":"role"},"#,
            r#"{"name":"submit","state":"forbidden","reason":"role"},"#,
            r#"{"name":"clocks","state":"served","reason":null},"#,
            r#"{"name":"rate-limits","state":"served","reason":null},"#,
            r#"{"name":"cluster-command","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"journal-history","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"journal-append","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"cluster-view","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"trace-calibrations","state":"served","reason":null},"#,
            r#"{"name":"cluster-state","state":"unavailable","reason":"not_configured"},"#,
            r#"{"name":"archive-state","state":"unavailable","reason":"not_configured"}]}"#,
            "\n"
        )
    );
    // An operator may close: served. Reopening needs a journal this
    // deployment does not have: unavailable, not forbidden.
    let operator = answer(Role::Operator, &mut agent);
    assert!(operator.contains(r#"{"name":"guard-close","state":"served","reason":null}"#));
    assert!(
        operator
            .contains(r#"{"name":"guard-reopen","state":"unavailable","reason":"not_configured"}"#)
    );
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 capabilities all\n");
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        "{\"error\":\"bad arguments\",\"request\":\"capabilities\"}\n"
    );
    let (answer, _) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 capabilities-v2\n");
    assert_eq!(answer, "{\"error\":\"bad request\"}\n");
}

/// R-CORE-24: a configured journal turns reopen and acknowledgement into
/// role questions, and a catalog configured for a driver is served.
#[test]
fn a_configured_journal_and_catalog_are_served_by_role() {
    let _serial = serial();
    let dir = dir("capabilities-configured");
    std::fs::create_dir_all(&dir).unwrap();
    // A regular file where the journal's directory should be: it cannot
    // open.
    std::fs::write(dir.join("not-a-journal"), b"x").unwrap();
    let _driver = driver(&dir.join("driver"));
    let agent = Agent::new(
        AgentConfig::new(vec![dir.join("driver")])
            .with_attach_timeout(Duration::from_secs(5))
            .with_journal(dir.join("not-a-journal"))
            .with_archive(
                dir.join("driver"),
                karyos_agent::catalog::CatalogConfig::new(
                    karyos_agent::catalog::ArchiveStreams::new(1, 2),
                ),
            ),
    );
    let caps = agent.capabilities(false, false, false, false, false);
    let state = |name: &str| {
        caps.iter()
            .find(|capability| capability.name == name)
            .map(|capability| capability.state)
            .unwrap()
    };
    use karyos_agent::api::CapabilityState;
    // A journal configured but not opened: reopens need it; the
    // acknowledgement of its unknown interval does not.
    assert_eq!(
        state("guard-reopen"),
        CapabilityState::Unavailable {
            reason: "journal_unavailable"
        }
    );
    assert_eq!(
        state("gap-ack"),
        CapabilityState::Forbidden { reason: "role" }
    );
    assert_eq!(state("catalog"), CapabilityState::Served);
}

#[test]
fn other_versions_uids_without_a_role_and_bad_requests_are_refused() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("refused");
    let mut server = Server::bind(ApiConfig::new(
        dir.join("api"),
        vec![(own(), Role::Operator)],
    ))
    .unwrap();
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 2 view\n");
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        "{\"error\":\"unsupported version\",\"supported\":[1]}\n"
    );
    let (answer, _) = ask(&mut server, &mut agent, "GET / HTTP/1.1\r\n");
    assert_eq!(answer, "{\"error\":\"bad request\"}\n");
    drop(server);
    // This uid has no role here.
    let mut server = Server::bind(ApiConfig::new(
        dir.join("api"),
        vec![(own().wrapping_add(1), Role::Administrator)],
    ))
    .unwrap();
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    assert_eq!(served, [Served::Refused]);
    assert_eq!(answer, "{\"error\":\"not authorized\"}\n");
}

/// R-CORE-38 over the socket: `limits` answers every dimension with one of
/// the three answers, a proposal within a fixed bound gets the bound, and
/// one above it is refused with the bound. No bound changed.
#[test]
fn a_client_negotiates_the_limits() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("limits");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let all = concat!(
        r#"{"limits":{"read.request_bytes":{"value":256,"negotiable":true},"#,
        r#""read.timeout_ms":{"value":100,"negotiable":false},"#,
        r#""read.deadline_ms":{"value":250,"negotiable":false},"#,
        r#""write.timeout_ms":{"value":100,"negotiable":false},"#,
        r#""write.deadline_ms":{"value":250,"negotiable":false},"#,
        r#""write.response_bytes":{"value":null},"#,
        r#""connection.accepts_per_poll":{"value":16,"negotiable":false},"#,
        r#""connection.requests":{"value":1,"negotiable":false},"#,
        r#""trace.point_ids":{"value":65535,"negotiable":false},"#,
        r#""trace.points_per_client":{"value":16,"negotiable":false},"#,
        r#""trace.point_registrations_per_client":{"value":256,"negotiable":false},"#,
        r#""join.request_bytes":{"value":1024,"negotiable":false},"#,
        r#""join.keys":{"value":1024,"negotiable":false},"#,
        r#""join.keys_per_driver":{"value":1024,"negotiable":false},"#,
        r#""join.versions_per_key":{"value":4,"negotiable":false},"#,
        r#""join.attributes_per_entry":{"value":16,"negotiable":false},"#,
        r#""join.name_bytes":{"value":32,"negotiable":false},"#,
        r#""join.value_bytes":{"value":64,"negotiable":false},"#,
        r#""join.key_bytes":{"value":64,"negotiable":false},"#,
        r#""join.list_page":{"value":64,"negotiable":false},"#,
        r#""join.memory_bytes":{"value":7241728,"negotiable":false},"#,
        r#""journal.history_records":{"value":256,"negotiable":false}}}"#,
        "\n"
    );
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 limits\n");
    assert_eq!(served, [Served::Limits]);
    assert_eq!(answer, all);
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits read.timeout_ms=50 write.response_bytes=4096\n",
    );
    assert_eq!(served, [Served::Limits]);
    assert_eq!(answer, all);
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits write.timeout_ms=1000\n",
    );
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        "{\"error\":\"above bound\",\"dimension\":\"write.timeout_ms\",\"bound\":100}\n"
    );
    let (answer, _) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits page.rows=10\n",
    );
    assert_eq!(
        answer,
        "{\"error\":\"unknown dimension\",\"dimension\":\"page.rows\"}\n"
    );
    // The one negotiable dimension, downwards only, applied to the request.
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits read.request_bytes=200\n",
    );
    assert_eq!(served, [Served::Limits]);
    assert_eq!(
        answer,
        all.replace(
            r#""read.request_bytes":{"value":256,"#,
            r#""read.request_bytes":{"value":200,"#
        )
    );
    let (answer, _) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits read.request_bytes=257\n",
    );
    assert_eq!(
        answer,
        "{\"error\":\"above bound\",\"dimension\":\"read.request_bytes\",\"bound\":256}\n"
    );
    let (answer, _) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 limits read.request_bytes=20\n",
    );
    assert_eq!(
        answer,
        "{\"error\":\"above bound\",\"dimension\":\"read.request_bytes\",\"bound\":20}\n"
    );
    // `limits` without proposals is never `bad request` from an agent that
    // serves it, so that answer alone means "limits not supported".
    let (answer, _) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 limits\n");
    assert!(answer.starts_with("{\"limits\":"), "{answer}");
    // A client that never negotiates is served as before.
    let (_, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    assert_eq!(served, [Served::View]);
}

#[test]
fn the_socket_is_private_never_taken_over_and_cleaned_up() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = serial();
    let dir = dir("bind");
    let config = || ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
    // A directory others may read is refused.
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Server::bind(config()),
        Err(ServeError::NotPrivate(_))
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let server = Server::bind(config()).unwrap();
    let mode = std::fs::metadata(server.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // A live agent's socket is never taken over.
    assert!(matches!(Server::bind(config()), Err(ServeError::Live(_))));
    // Dropping the server removes its socket.
    let path = server.path().to_path_buf();
    drop(server);
    assert!(!path.exists());
    // A stale socket (nothing listening) is replaced.
    let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(stale);
    let _server = Server::bind(config()).unwrap();
}

/// karyos#1629: an agent that died at any step of its start does not keep
/// the next one from starting, with or without a relay group. The steps
/// leave the directory in either mode and the socket, on which nobody
/// listens, with the mode of the umask, closed, or opened to the group.
#[test]
fn a_start_goes_on_from_whatever_a_dead_start_left() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let _serial = serial();
    let dir = dir("dead-start");
    let path = dir.join("agent.sock");
    let set = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let mut failed = Vec::new();
    for dir_mode in [0o700, 0o710] {
        for socket_mode in [
            None,
            Some(0o755),
            Some(0o775),
            Some(0o777),
            Some(0o700),
            Some(0o600),
            Some(0o660),
        ] {
            for relay in [false, true] {
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir(&dir).unwrap();
                set(&dir, dir_mode);
                if let Some(socket_mode) = socket_mode {
                    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
                    set(&path, socket_mode);
                }
                let gid = std::fs::metadata(&dir).unwrap().gid();
                let mut config = ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
                let mut modes = (0o700, 0o600);
                if relay {
                    config = config.with_relay_group(gid);
                    modes = (0o710, 0o660);
                }
                match Server::bind(config) {
                    Ok(server) => {
                        assert_eq!((mode(&dir), mode(server.path())), modes);
                        let _ = UnixStream::connect(&path).unwrap();
                    }
                    Err(error) => {
                        let socket = socket_mode.map(|mode| format!("{mode:o}"));
                        failed.push(format!("{dir_mode:o} {socket:?} relay {relay}: {error}"));
                    }
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A socket at `path` as an agent that was killed leaves it.
fn stale(path: &Path) {
    drop(std::os::unix::net::UnixListener::bind(path).unwrap());
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// karyos#1629: of several agents that start at once, with or without a
/// stale socket, exactly one serves, it is the one that clients reach, and
/// the others name it.
#[test]
fn of_agents_that_start_at_once_exactly_one_serves() {
    const AGENTS: usize = 8;
    let _serial = serial();
    let dir = dir("at-once");
    let path = dir.join("agent.sock");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    for round in 0..200 {
        if round % 2 == 0 {
            stale(&path);
        }
        let gate = std::sync::Barrier::new(AGENTS);
        let start = || {
            let config = ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
            let _ = gate.wait();
            Server::bind(config)
        };
        let started: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..AGENTS).map(|_| scope.spawn(start)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let live = started.iter().filter(|s| s.is_ok()).count();
        assert_eq!(live, 1, "round {round}: {started:?}");
        assert!(
            started
                .iter()
                .all(|s| matches!(s, Ok(_) | Err(ServeError::Live(_)))),
            "round {round}: {started:?}"
        );
        let _ = UnixStream::connect(&path).unwrap();
        drop(started);
        assert!(!path.exists(), "round {round}");
    }
}

/// karyos#1629: an agent that ends removes its socket, and it does that
/// without the lock. A start that meets it then finds the live agent or no
/// socket: it never fails for a socket that is gone.
#[test]
fn a_start_while_the_agent_before_ends_finds_it_or_no_socket() {
    let _serial = serial();
    let dir = dir("handover");
    let start = || Server::bind(ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]));
    let spin = |turns: u32| (0..turns).for_each(|_| std::hint::spin_loop());
    for round in 0..4000u32 {
        let old = start().unwrap();
        let gate = std::sync::Barrier::new(2);
        let new = std::thread::scope(|scope| {
            let new = scope.spawn(|| {
                let _ = gate.wait();
                spin(round % 40 * 10);
                start()
            });
            let _ = gate.wait();
            spin(round / 40 % 50 * 40);
            drop(old);
            new.join().unwrap()
        });
        match new {
            Ok(server) => {
                let _ = UnixStream::connect(server.path()).unwrap();
            }
            Err(ServeError::Live(_)) => {}
            Err(error) => panic!("round {round}: {error:?}"),
        }
    }
}

/// karyos#1629: a start waits for another one that has the directory's
/// lock. If the lock does not come, it fails, names the live agent if
/// there is one, and leaves the socket alone.
#[test]
fn a_start_waits_for_the_lock_of_the_directory() {
    let _serial = serial();
    let dir = dir("locked");
    let config = || ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
    drop(Server::bind(config()).unwrap());
    let path = dir.join("agent.sock");
    let lock = std::fs::File::open(&dir).unwrap();

    // Locked for good over a stale socket: refused, and it stays.
    stale(&path);
    lock.lock().unwrap();
    match Server::bind(config()) {
        Err(ServeError::Io(error)) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
        other => panic!("{other:?}"),
    }
    assert!(path.exists());

    // Locked for a moment: the start goes on once it is free.
    std::thread::scope(|scope| {
        let start = scope.spawn(|| Server::bind(config()));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!start.is_finished());
        lock.unlock().unwrap();
        let server = start.join().unwrap().unwrap();
        // Locked for good while an agent serves: the agent is named.
        lock.lock().unwrap();
        assert!(matches!(Server::bind(config()), Err(ServeError::Live(_))));
        drop(server);
    });
}

/// karyos#1640: an agent that does not accept, and whose queue is full, is
/// named by a start at once, and also by one that does not get the lock of
/// the directory. Neither waits for it.
#[test]
fn a_start_names_an_agent_whose_queue_is_full() {
    let _serial = serial();
    let dir = dir("full-queue");
    let live = Server::bind(ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)])).unwrap();
    // The queue holds one connection more than the kernel's limit, to which
    // the standard library's backlog is cut. A closed one keeps its place.
    let limit = std::fs::read_to_string("/proc/sys/net/core/somaxconn").unwrap();
    for _ in 0..=limit.trim().parse::<u32>().unwrap() {
        drop(UnixStream::connect(live.path()).unwrap());
    }
    // Not joined: without the fix it never ends.
    let start = || {
        let (ended, end) = std::sync::mpsc::channel();
        let config = ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
        let _ = std::thread::spawn(move || ended.send(Server::bind(config)));
        end.recv_timeout(Duration::from_secs(10))
    };
    let free = start();
    assert!(matches!(free, Ok(Err(ServeError::Live(_)))), "{free:?}");
    let lock = std::fs::File::open(&dir).unwrap();
    lock.lock().unwrap();
    let locked = start();
    assert!(matches!(locked, Ok(Err(ServeError::Live(_)))), "{locked:?}");
    assert!(live.path().exists());
}

/// karyos#1629: whatever its mode, only a socket of this uid is replaced: a
/// file, a symbolic link, also one to a stale socket, and a socket of
/// another uid stay as they are. The last needs root, as in the Docker
/// runs, and is left out elsewhere.
#[test]
fn what_is_not_a_socket_of_this_uid_is_left_alone() {
    let _serial = serial();
    let dir = dir("foreign");
    let config = || ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
    drop(Server::bind(config()).unwrap());
    let path = dir.join("agent.sock");
    let refused = |what: &str| {
        let before = std::fs::symlink_metadata(&path).unwrap();
        assert!(
            matches!(Server::bind(config()), Err(ServeError::NotPrivate(_))),
            "{what}"
        );
        let after = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&before),
            std::os::unix::fs::MetadataExt::ino(&after),
            "{what}"
        );
        std::fs::remove_file(&path).unwrap();
    };
    std::fs::write(&path, b"kept").unwrap();
    refused("file");
    let stale = dir.join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    std::os::unix::fs::symlink(&stale, &path).unwrap();
    refused("link");
    assert!(stale.exists());
    if own() == 0 {
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        std::os::unix::fs::chown(&path, Some(64_000), None).unwrap();
        refused("socket of another uid");
    }
}

/// karyos#708: an API directory left by a run without a relay group is
/// brought to the group's modes when the next run has one, and back when
/// it has none; a mode neither run uses is still refused.
#[test]
fn an_existing_directory_follows_the_relay_group_setting() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let _serial = serial();
    let dir = dir("regroup");
    let plain = || ApiConfig::new(dir.clone(), vec![(own(), Role::Viewer)]);
    // A group this process is in: the one its new directories get.
    let server = Server::bind(plain()).unwrap();
    let gid = std::fs::metadata(&dir).unwrap().gid();
    drop(server);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    let server = Server::bind(plain().with_relay_group(gid)).unwrap();
    assert_eq!((mode(&dir), mode(server.path())), (0o710, 0o660));
    assert_eq!(std::fs::metadata(server.path()).unwrap().gid(), gid);
    drop(server);
    let server = Server::bind(plain()).unwrap();
    assert_eq!((mode(&dir), mode(server.path())), (0o700, 0o600));
    // A second agent that starts with the other setting while this one
    // serves fails, and changes nothing of the live agent's.
    assert!(matches!(
        Server::bind(plain().with_relay_group(gid)),
        Err(ServeError::Live(_))
    ));
    assert_eq!((mode(&dir), mode(server.path())), (0o700, 0o600));
    drop(server);
    let server = Server::bind(plain().with_relay_group(gid)).unwrap();
    assert!(matches!(Server::bind(plain()), Err(ServeError::Live(_))));
    assert_eq!((mode(&dir), mode(server.path())), (0o710, 0o660));
    drop(server);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        Server::bind(plain().with_relay_group(gid)),
        Err(ServeError::NotPrivate(_))
    ));
}

/// The binary: a bad command line exits 2; a good one serves the view of a
/// running driver until it is killed.
#[test]
fn the_binary_serves_the_view() {
    let _serial = serial();
    let binary = env!("CARGO_BIN_EXE_karyos-agent");
    let status = std::process::Command::new(binary)
        .arg("--api-dir")
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    let dir = dir("binary");
    std::fs::create_dir_all(&dir).unwrap();
    let mut driver = driver(&dir.join("driver"));
    let mut child = Spawned(
        std::process::Command::new(binary)
            .args(["--api-dir", dir.join("api").to_str().unwrap()])
            .args(["--driver", dir.join("driver").to_str().unwrap()])
            .args(["--role", &format!("{}=viewer", own())])
            .args(["--refresh-ms", "20"])
            .spawn()
            .unwrap(),
    );
    let socket = dir.join("api").join("agent.sock");
    let start = Instant::now();
    let answer = loop {
        assert!(start.elapsed() < Duration::from_secs(30), "never attached");
        let _ = driver.do_work().unwrap();
        let answer = UnixStream::connect(&socket).ok().and_then(|mut stream| {
            stream.write_all(b"KARYOS-AGENT 1 view\n").ok()?;
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).ok()?;
            Some(answer)
        });
        if let Some(answer) = answer.filter(|answer| answer.contains(r#""state":"attached""#)) {
            break answer;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    child.kill().unwrap();
    let _ = child.wait().unwrap();
    assert!(
        answer.starts_with(r#"{"version":1,"drivers":[{"dir":"#),
        "{answer}"
    );
}

/// IMPLEMENT's F3 on #477: one poll serves at most `MAX_ACCEPTS`
/// connections; the rest wait for the next poll, and every one is answered.
#[test]
fn a_poll_serves_at_most_max_accepts() {
    use karyos_agent::server::MAX_ACCEPTS;
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("accepts");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let extra = 4;
    let mut clients: Vec<UnixStream> = (0..MAX_ACCEPTS + extra)
        .map(|_| {
            let mut stream = UnixStream::connect(server.path()).unwrap();
            stream.write_all(b"KARYOS-AGENT 1 view\n").unwrap();
            stream
        })
        .collect();
    assert_eq!(server.poll(&mut agent).unwrap().len(), MAX_ACCEPTS);
    assert_eq!(server.poll(&mut agent).unwrap().len(), extra);
    for client in &mut clients {
        let mut answer = String::new();
        let _ = client.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with(r#"{"version":1,"#), "{answer}");
    }
}

/// R-CORE-23: `trace-buckets` over the socket: the window's run as the
/// epoch and the buckets read; a cursor of another run gets the typed
/// refusal, served as a refusal; bad arguments their own error.
#[test]
fn trace_buckets_are_served_over_the_socket() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("buckets");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let driver_dir = dir.join("driver");
    // Number 0 is before this run's first slice: expired, with the oldest.
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!("KARYOS-AGENT 1 trace-buckets {} 0\n", driver_dir.display()),
    );
    assert_eq!(served, [Served::Refused]);
    let prefix = r#"{"error":"buckets expired","oldest":"#;
    assert!(answer.starts_with(prefix), "{answer}");
    let oldest: u64 = answer[prefix.len()..]
        .trim_end_matches("}\n")
        .parse()
        .unwrap();
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 trace-buckets {} {oldest}\n",
            driver_dir.display()
        ),
    );
    assert_eq!(served, [Served::TraceBuckets]);
    assert!(answer.starts_with(r#"{"epoch":"#), "{answer}");
    assert!(answer.contains(r#","buckets":["#), "{answer}");
    let epoch: u64 = answer[r#"{"epoch":"#.len()..]
        .split(',')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 trace-buckets {} {oldest} 6 {}\n",
            driver_dir.display(),
            epoch ^ 1
        ),
    );
    assert_eq!(served, [Served::Refused]);
    assert!(
        answer.starts_with(&format!(r#"{{"error":"epoch changed","epoch":{epoch},"#)),
        "{answer}"
    );
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 trace-buckets {} 0 0\n",
            driver_dir.display()
        ),
    );
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        "{\"error\":\"bad arguments\",\"request\":\"trace-buckets\"}\n"
    );
}

/// R-CORE-40 (karyos#741): `clocks` and `rate-limits` over the socket,
/// for a viewer. A driver with no trace journal and no network publication
/// has no clock and no limiter to list, and says why no calibration is
/// listed; an unknown directory gets the guard operations' answer, and
/// stray arguments the request's own error. The view a v1 client reads is
/// unchanged by them.
#[test]
fn clocks_and_rate_limits_are_served_over_the_socket() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("clocks");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let driver_dir = dir.join("driver");
    let view_before = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!("KARYOS-AGENT 1 clocks {}\n", driver_dir.display()),
    );
    assert_eq!(served, [Served::Clocks]);
    assert!(
        answer.starts_with(&format!(r#"{{"dir":"{}","driver":""#, driver_dir.display())),
        "{answer}"
    );
    assert!(
        answer.ends_with(
            r#","clocks":[],"calibrations":[],"calibrations_unavailable":"no_producer"}
"#
        ),
        "{answer}"
    );
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!("KARYOS-AGENT 1 rate-limits {}\n", driver_dir.display()),
    );
    assert_eq!(served, [Served::RateLimits]);
    assert!(
        answer.starts_with(&format!(r#"{{"dir":"{}","read_ns":"#, driver_dir.display())),
        "{answer}"
    );
    assert!(
        answer.ends_with(
            r#","publications":[]}
"#
        ),
        "{answer}"
    );
    for request in ["clocks", "rate-limits"] {
        let (answer, served) = ask(
            &mut server,
            &mut agent,
            &format!("KARYOS-AGENT 1 {request} /nowhere\n"),
        );
        assert_eq!(served, [Served::Refused]);
        assert_eq!(answer, "{\"error\":\"unknown driver\"}\n");
        let (answer, served) = ask(
            &mut server,
            &mut agent,
            &format!("KARYOS-AGENT 1 {request}\n"),
        );
        assert_eq!(served, [Served::Refused]);
        assert_eq!(
            answer,
            format!("{{\"error\":\"bad arguments\",\"request\":\"{request}\"}}\n")
        );
    }
    // Reads change nothing the view reports, but its read times.
    let view_after = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    assert_eq!(view_before.1, view_after.1);
    let fields = |view: &str| {
        view.split(',')
            .map(|field| field.split(':').next().unwrap_or("").to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(fields(&view_before.0), fields(&view_after.0));
}

/// R-CORE-13: `trace-export` over the socket: a page of the attached
/// driver's mirror, with its instance as the epoch; a cursor of another
/// instance gets the typed refusal; an unknown directory, the guard
/// operations' answer.
#[test]
fn trace_export_is_served_over_the_socket() {
    let _serial = serial();
    let (driver, mut agent, dir) = attached("export");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let epoch = format!("{:032x}", driver.instance().unwrap());
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 trace-export {} 0 16 {epoch}\n",
            dir.join("driver").display()
        ),
    );
    assert_eq!(served, [Served::TraceExport]);
    assert!(
        answer.starts_with(&format!(
            r#"{{"epoch":"{epoch}","from":0,"lost":[],"records":["#
        )),
        "{answer}"
    );
    let other = format!("{:032x}", driver.instance().unwrap() ^ 1);
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 trace-export {} 0 16 {other}\n",
            dir.join("driver").display()
        ),
    );
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        format!("{{\"error\":\"epoch changed\",\"epoch\":\"{epoch}\"}}\n")
    );
    let (_, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 trace-export /nowhere 0\n",
    );
    assert_eq!(served, [Served::Refused]);
}

/// karyos#1726: `trace-calibrations` over the socket: a page of the attached
/// driver's own measurement, with its instance as the epoch, and the
/// refusals of `trace-export`.
#[test]
fn trace_calibrations_are_served_over_the_socket() {
    let _serial = serial();
    let (driver, mut agent, dir) = attached("calibrations");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let mut request = |arguments: &str| {
        ask(
            &mut server,
            &mut agent,
            &format!("KARYOS-AGENT 1 trace-calibrations {arguments}\n"),
        )
    };
    let driver_dir = dir.join("driver");
    let driver_dir = driver_dir.display();
    let epoch = format!("{:032x}", driver.instance().unwrap());
    let (answer, served) = request(&format!("{driver_dir} 0 16 {epoch}"));
    assert_eq!(served, [Served::TraceCalibrations]);
    assert!(
        answer.starts_with(&format!(
            r#"{{"epoch":"{epoch}","version":1,"from":0,"lost":[],"records":["#
        )),
        "{answer}"
    );
    assert!(answer.contains(r#""collection":"running""#), "{answer}");
    let other = format!("{:032x}", driver.instance().unwrap() ^ 1);
    let (answer, served) = request(&format!("{driver_dir} 0 16 {other}"));
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer,
        format!("{{\"error\":\"epoch changed\",\"epoch\":\"{epoch}\"}}\n")
    );
    let (answer, served) = request(&format!("{driver_dir} 4000000000"));
    assert_eq!(served, [Served::Refused]);
    assert!(answer.starts_with(r#"{"error":"cursor ahead","next":"#));
    let (answer, _) = request("/nowhere 0");
    assert_eq!(answer, "{\"error\":\"unknown driver\"}\n");
    let (answer, _) = request("/nowhere");
    assert_eq!(
        answer,
        "{\"error\":\"bad arguments\",\"request\":\"trace-calibrations\"}\n"
    );
}

/// QS-COORDINATOR, ACS 33663 (F2): a client that sends half a request
/// and stops is dropped, unanswered and counted, and the poll comes back
/// within the read deadline.
#[test]
fn a_half_request_is_dropped_within_the_read_deadline() {
    use karyos_agent::server::{IO_TIMEOUT, READ_DEADLINE};

    let _serial = serial();
    let (_driver, mut agent, dir) = attached("half");
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let mut client = UnixStream::connect(server.path()).unwrap();
    client.write_all(b"KARYOS-AGENT 1 vi").unwrap();
    let start = Instant::now();
    let mut served = Vec::new();
    while served.is_empty() {
        served = server.poll(&mut agent).unwrap();
        assert!(start.elapsed() < Duration::from_secs(5), "never served");
    }
    assert!(
        start.elapsed() < READ_DEADLINE + IO_TIMEOUT * 2,
        "{:?}",
        start.elapsed()
    );
    assert_eq!(served, [Served::Dropped]);
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).unwrap();
    assert!(answer.is_empty());
}

/// karyos#708: a relay under a uid of its own, as `--relay UID=ID`
/// allows, reaches the socket through the relay group and only through
/// it: without the group the kernel refuses it before the agent sees it;
/// with it, it is served; a uid outside the group still cannot connect.
/// The agent runs as root and the relay as other uids, so it runs where
/// the tests are root (the Docker runs) and passes trivially elsewhere.
#[test]
fn a_relay_under_its_own_uid_reaches_the_socket_through_its_group() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    use karyos_agent::server::Principal;

    const RELAY: u32 = 64_000;
    const GROUP: u32 = 64_000;
    const OTHER: u32 = 64_001;
    if own() != 0 {
        return;
    }
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("relay-uid");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    for (group, uid, gid, served) in [
        (None, RELAY, GROUP, false),
        (Some(GROUP), RELAY, GROUP, true),
        (Some(GROUP), OTHER, OTHER, false),
    ] {
        let api = dir.join("api");
        let _ = std::fs::remove_dir_all(&api);
        let mut config = ApiConfig::new(api, vec![(own(), Role::Viewer)]).with_relays(
            vec![(RELAY, 7), (OTHER, 8)],
            vec![Principal::new("svc.ops", 50_001, Role::Viewer).unwrap()],
        );
        if let Some(gid) = group {
            config = config.with_relay_group(gid);
        }
        let mut server = Server::bind(config).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "relay_child", "--ignored", "--nocapture"])
            .args(["--test-threads", "1"])
            .env("KARYOS_RELAY_CHILD_SOCKET", server.path())
            .uid(uid)
            .gid(gid)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Its output (a whole view) can fill a pipe: read it meanwhile.
        let mut stdout = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut out = String::new();
            let _ = stdout.read_to_string(&mut out).unwrap();
            out
        });
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                panic!("relay stuck: {group:?} {uid}");
            }
            let _ = server.poll(&mut agent).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        let out = reader.join().unwrap();
        if served {
            assert!(out.contains(r#"ANSWER {"version":1,"drivers""#), "{out}");
        } else {
            assert!(
                out.contains("ERR PermissionDenied"),
                "{group:?} {uid}: {out}"
            );
        }
    }
}

/// The relay of the test above, run as another uid; does nothing when run
/// on its own.
#[test]
#[ignore = "run by a_relay_under_its_own_uid_reaches_the_socket_through_its_group"]
fn relay_child() {
    let Ok(path) = std::env::var("KARYOS_RELAY_CHILD_SOCKET") else {
        return;
    };
    match UnixStream::connect(path) {
        Ok(mut stream) => {
            stream
                .write_all(b"KARYOS-AGENT 1 relay svc.ops view\n")
                .unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).unwrap();
            let _ = write!(std::io::stdout(), "ANSWER {answer}");
        }
        Err(error) => {
            let _ = write!(std::io::stdout(), "ERR {:?}", error.kind());
        }
    }
}

/// karyos#868: `limits` answers the attached driver's configured trace
/// point bounds, which it publishes as gauges, not the driver's defaults.
#[test]
fn limits_report_the_drivers_configured_trace_bounds() {
    let _serial = serial();
    let config = DriverConfig {
        max_trace_points_per_client: 3,
        max_trace_point_registrations_per_client: 40,
        ..DriverConfig::default()
    };
    let (_driver, mut agent, dir) = attached_with("trace-bounds", config);
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let (answer, served) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 limits\n");
    assert_eq!(served, vec![Served::Limits]);
    assert!(
        answer.contains(r#""trace.points_per_client":{"value":3,"negotiable":false}"#),
        "{answer}"
    );
    assert!(
        answer
            .contains(r#""trace.point_registrations_per_client":{"value":40,"negotiable":false}"#),
        "{answer}"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#738 review: a submit's token may be `-` (a retry needs none):
/// the request reaches the agent, and a fresh id without a token is
/// `token unknown`, not `bad arguments`; a malformed token still is.
#[test]
fn a_submit_without_a_token_reaches_the_agent() {
    let _serial = serial();
    let (_driver, mut agent, dir) = attached("tokenless");
    let mut server = Server::bind(ApiConfig::new(
        dir.join("api"),
        vec![(own(), Role::Operator)],
    ))
    .unwrap();
    let driver = dir.join("driver");
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 submit 5 - guard-close {} 1\n",
            driver.display()
        ),
    );
    assert_eq!(served, [Served::Refused]);
    assert_eq!(answer, "{\"error\":\"token unknown\"}\n");
    let (answer, _) = ask(
        &mut server,
        &mut agent,
        &format!(
            "KARYOS-AGENT 1 submit 5 nothex guard-close {} 1\n",
            driver.display()
        ),
    );
    assert_eq!(
        answer,
        "{\"error\":\"bad arguments\",\"request\":\"submit\"}\n"
    );
}

/// Relay id 0 is the local socket's: a library configuration that names it
/// is refused at bind, as the CLI refuses it, so a relayed request is never
/// served the local answer (karyos#726).
#[test]
fn a_relay_id_of_zero_is_refused_at_bind() {
    let _serial = serial();
    let dir = dir("zero-relay");
    std::fs::create_dir_all(&dir).unwrap();
    let api = dir.join("api");
    let zero = ApiConfig::new(api.clone(), vec![(own(), Role::Viewer)])
        .with_relays(vec![(own(), 0)], Vec::new());
    assert!(matches!(Server::bind(zero), Err(ServeError::ZeroRelay)));
    assert!(!api.exists(), "nothing is created");
    let one =
        ApiConfig::new(api, vec![(own(), Role::Viewer)]).with_relays(vec![(own(), 1)], Vec::new());
    Server::bind(one).unwrap();
}

/// A product Cluster whose gateway reports `view` (karyos#703).
#[derive(Debug)]
struct Viewed {
    view: Option<karyos_agent::cluster_view::ClusterView>,
}

impl karyos_agent::cluster_admin::ClusterGateway for Viewed {
    fn commands(&self) -> Vec<karyos_agent::cluster_admin::AdminCommand> {
        Vec::new()
    }

    fn submit(
        &mut self,
        _: &karyos_agent::cluster_admin::Submission<'_>,
    ) -> karyos_agent::cluster_admin::ClusterReply {
        karyos_agent::cluster_admin::ClusterReply::NoAnswer
    }

    fn view(&mut self) -> Option<karyos_agent::cluster_view::ClusterView> {
        self.view.clone()
    }
}

/// karyos#703: `cluster-view` over the socket, for a viewer: the view the
/// last refresh read, with its lag alert; an unknown Cluster, a gateway
/// that reports no view and a bad name are refused, typed; the capability
/// is served once a Cluster is attached; the `view` answer is unchanged.
#[test]
fn a_viewer_reads_a_clusters_replication_view() {
    use karyos_agent::cluster_view::{ClusterRole, ClusterView, MemberView};

    let _serial = serial();
    let dir = dir("cluster-view");
    std::fs::create_dir_all(&dir).unwrap();
    let mut agent = Agent::new(
        AgentConfig::new(Vec::new()).with_alerts(
            karyos_agent::alerts::AlertRules::default()
                .with_cluster_lag_entries(10)
                .with_lag_refreshes(1),
        ),
    );
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let view_before = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    let (answer, _) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 capabilities\n");
    assert!(
        answer
            .contains(r#"{"name":"cluster-view","state":"unavailable","reason":"not_configured"}"#),
        "{answer}"
    );
    let view = ClusterView::new(
        (1, ClusterRole::Leader, 3, Some(1)),
        (40, 39),
        vec![
            MemberView::new(1, true, Some(40)),
            MemberView::new(2, true, Some(40)),
            MemberView::new(3, true, Some(12)),
        ],
    );
    agent
        .attach_cluster("sequencer", Box::new(Viewed { view }))
        .unwrap();
    agent
        .attach_cluster("silent", Box::new(Viewed { view: None }))
        .unwrap();
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 cluster-view sequencer\n",
    );
    assert_eq!(served, [Served::Refused]);
    assert_eq!(answer, "{\"error\":\"view unavailable\"}\n", "not read yet");
    agent.refresh();
    let (answer, served) = ask(
        &mut server,
        &mut agent,
        "KARYOS-AGENT 1 cluster-view sequencer\n",
    );
    assert_eq!(served, [Served::ClusterView]);
    assert!(
        answer.starts_with(r#"{"cluster":"sequencer","read_ns":"#),
        "{answer}"
    );
    assert!(
        answer.contains(concat!(
            r#","node":1,"role":"leader","term":3,"leader":1,"commit":40,"applied":39,"#,
            r#""members":[{"id":1,"voter":true,"matched":40,"lag":0},"#,
            r#"{"id":2,"voter":true,"matched":40,"lag":0},"#,
            r#"{"id":3,"voter":true,"matched":12,"lag":28}],"#,
            r#""alerts":[{"kind":"cluster_lag","stream":0,"lane":0,"participant":3,"value":28,"since":"#
        )),
        "{answer}"
    );
    for (request, error) in [
        ("cluster-view silent", "{\"error\":\"view unavailable\"}\n"),
        ("cluster-view other", "{\"error\":\"unknown cluster\"}\n"),
        (
            "cluster-view",
            "{\"error\":\"bad arguments\",\"request\":\"cluster-view\"}\n",
        ),
        (
            "cluster-view a b",
            "{\"error\":\"bad arguments\",\"request\":\"cluster-view\"}\n",
        ),
    ] {
        let (answer, served) = ask(
            &mut server,
            &mut agent,
            &format!("KARYOS-AGENT 1 {request}\n"),
        );
        assert_eq!(served, [Served::Refused], "{request}");
        assert_eq!(answer, error, "{request}");
    }
    let (answer, _) = ask(&mut server, &mut agent, "KARYOS-AGENT 1 capabilities\n");
    assert!(
        answer.contains(r#"{"name":"cluster-view","state":"served","reason":null}"#),
        "{answer}"
    );
    let view_after = ask(&mut server, &mut agent, "KARYOS-AGENT 1 view\n");
    assert_eq!(
        view_before.0.split("\"agent\"").next(),
        view_after.0.split("\"agent\"").next(),
        "the view's drivers and journal are unchanged by an attached Cluster"
    );
}

/// A Cluster whose product reports a state, and no replication view.
#[derive(Debug)]
struct Stated {
    state: Option<karyos_agent::cluster_state::ClusterState>,
}

impl karyos_agent::cluster_admin::ClusterGateway for Stated {
    fn commands(&self) -> Vec<karyos_agent::cluster_admin::AdminCommand> {
        Vec::new()
    }

    fn submit(
        &mut self,
        _: &karyos_agent::cluster_admin::Submission<'_>,
    ) -> karyos_agent::cluster_admin::ClusterReply {
        karyos_agent::cluster_admin::ClusterReply::NoAnswer
    }

    fn state(&mut self) -> Option<karyos_agent::cluster_state::ClusterState> {
        self.state.clone()
    }
}

/// karyos#1767: `cluster-state` over the socket, for a viewer: a recovery
/// point the standby does not know is `null`, two members differ before the
/// activation index, indices are whole; a Cluster without a state, an unknown
/// one and bad arguments are refused, typed; `cluster-view` is unchanged.
#[test]
fn a_viewer_reads_a_clusters_state() {
    use karyos_agent::cluster_state::{
        ClusterState, MemberVersions, PendingActivation, StandbyState, Version, VersionState,
    };
    use karyos_agent::report::Report;

    let _serial = serial();
    let dir = dir("cluster-state");
    std::fs::create_dir_all(&dir).unwrap();
    let mut agent = Agent::new(AgentConfig::new(Vec::new()));
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let mut state = ClusterState::new(1, Some(u64::MAX - 1));
    state.standby = Report::Reported(StandbyState::new(None, None));
    state.versions = Report::Reported(
        VersionState::new(
            Some(PendingActivation {
                version: Version {
                    service: 2,
                    schema: 1,
                },
                index: u64::MAX,
            }),
            vec![
                MemberVersions::new(1, None, Some(2)),
                MemberVersions::new(2, None, Some(1)),
            ],
        )
        .unwrap(),
    );
    agent
        .attach_cluster("sequencer", Box::new(Stated { state: Some(state) }))
        .unwrap();
    agent
        .attach_cluster("silent", Box::new(Stated { state: None }))
        .unwrap();
    let mut asked = |agent: &mut Agent, request: &str| {
        ask(&mut server, agent, &format!("KARYOS-AGENT 1 {request}\n"))
    };
    let (answer, served) = asked(&mut agent, "cluster-state sequencer");
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer, "{\"error\":\"state unavailable\"}\n",
        "not read yet"
    );
    agent.refresh();
    let (answer, served) = asked(&mut agent, "cluster-state sequencer");
    assert_eq!(served, [Served::ClusterState]);
    assert!(
        answer.ends_with(concat!(
            r#","node":1,"applied":18446744073709551614,"#,
            r#""snapshot":{"state":"unavailable","reason":"not_reported"},"#,
            r#""standby":{"state":"reported","verified":null,"recovery_point":null},"#,
            r#""versions":{"state":"reported","pending":{"service":2,"schema":1,"index":18446744073709551615},"#,
            r#""members":[{"id":1,"active":null,"supported":2},{"id":2,"active":null,"supported":1}]},"#,
            r#""upgrade":{"state":"unavailable","reason":"not_reported"}}"#,
            "\n"
        )),
        "{answer}"
    );
    for (request, error) in [
        ("cluster-state silent", r#"{"error":"state unavailable"}"#),
        ("cluster-state other", r#"{"error":"unknown cluster"}"#),
        (
            "cluster-state",
            r#"{"error":"bad arguments","request":"cluster-state"}"#,
        ),
        // It reports a state and no view: each request says its own.
        ("cluster-view sequencer", r#"{"error":"view unavailable"}"#),
    ] {
        let (answer, served) = asked(&mut agent, request);
        assert_eq!(served, [Served::Refused], "{request}");
        assert_eq!(answer, format!("{error}\n"), "{request}");
    }
    let (answer, _) = asked(&mut agent, "capabilities");
    assert!(
        answer.contains(r#"{"name":"cluster-state","state":"served","reason":null}"#),
        "{answer}"
    );
}

/// An Archive beside the agent, in the states given, one per refresh.
#[derive(Debug)]
struct Archived(Vec<Option<karyos_agent::archive_state::ArchiveState>>);

impl karyos_agent::archive_state::ArchiveGateway for Archived {
    fn state(&mut self) -> Option<karyos_agent::archive_state::ArchiveState> {
        self.0.pop().flatten()
    }
}

/// karyos#1768: `archive-state` over the socket, for a viewer: the state the
/// last refresh read from an attached Archive, and none once its gateway
/// reports none; a driver without an Archive, an unknown one and bad
/// arguments are refused, typed.
#[test]
fn a_viewer_reads_an_archives_state() {
    use karyos_agent::archive_state::{
        ArchiveState, AttachArchiveError, RecordingReplication, SealState,
    };
    use karyos_agent::report::{Report, Rows};

    let _serial = serial();
    let dir = dir("archive-state");
    std::fs::create_dir_all(&dir).unwrap();
    // Two drivers that do not run: an Archive's state needs no attach.
    let (with, without) = (dir.join("with"), dir.join("without"));
    let mut agent = Agent::new(
        AgentConfig::new(vec![with.clone(), without.clone()])
            .with_attach_timeout(Duration::from_millis(1)),
    );
    let mut server =
        Server::bind(ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])).unwrap();
    let mut asked = |agent: &mut Agent, request: &str| {
        ask(&mut server, agent, &format!("KARYOS-AGENT 1 {request}\n"))
    };
    let mut replica = RecordingReplication::new(4, None);
    replica.verified = Some(false);
    replica.lag_bytes = Some(u64::MAX);
    let mut seals = SealState::default();
    seals.anchor_beyond_policy = Some(true);
    let mut state = ArchiveState::new();
    state.replication = Report::Reported(Rows::new(vec![replica]));
    state.seals = Report::Reported(seals);
    assert_eq!(
        agent.attach_archive(&dir, Box::new(Archived(Vec::new()))),
        Err(AttachArchiveError::UnknownDriver)
    );
    agent
        .attach_archive(&with, Box::new(Archived(vec![None, Some(state)])))
        .unwrap();
    assert_eq!(
        agent.attach_archive(&with, Box::new(Archived(Vec::new()))),
        Err(AttachArchiveError::Duplicate)
    );
    let request = format!("archive-state {}", with.display());
    let (answer, served) = asked(&mut agent, &request);
    assert_eq!(served, [Served::Refused]);
    assert_eq!(
        answer, "{\"error\":\"state unavailable\"}\n",
        "not read yet"
    );
    agent.refresh();
    let (answer, served) = asked(&mut agent, &request);
    assert_eq!(served, [Served::ArchiveState]);
    for part in [
        r#""source":"gateway","last_error":null,"recordings":{"state":"unavailable","reason":"not_reported"}"#,
        r#"{"recording_id":4,"replica":null,"state":null,"verified":false,"sealed_end":null,"verified_end":null,"lag_bytes":18446744073709551615}"#,
        r#""last_anchor_ns":null,"anchor_interval_ns":null,"anchor_beyond_policy":true"#,
    ] {
        assert!(answer.contains(part), "{part} in {answer}");
    }
    let (capabilities, _) = asked(&mut agent, "capabilities");
    assert!(
        capabilities.contains(r#"{"name":"archive-state","state":"served","reason":null}"#),
        "{capabilities}"
    );
    agent.refresh();
    for (request, error) in [
        (request, r#"{"error":"state unavailable"}"#),
        (
            format!("archive-state {}", without.display()),
            r#"{"error":"no archive"}"#,
        ),
        (
            "archive-state /nowhere".to_owned(),
            r#"{"error":"unknown driver"}"#,
        ),
        (
            "archive-state".to_owned(),
            r#"{"error":"bad arguments","request":"archive-state"}"#,
        ),
    ] {
        let (answer, served) = asked(&mut agent, &request);
        assert_eq!(served, [Served::Refused], "{request}");
        assert_eq!(answer, format!("{error}\n"), "{request}");
    }
}
