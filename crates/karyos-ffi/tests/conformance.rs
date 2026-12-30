// SPDX-License-Identifier: Apache-2.0

//! The reference runner of the language-neutral conformance suite in
//! `conformance/` (formats 1 and 2, `conformance/FORMAT.md`; SPEC.md
//! §10.2, §13; ADR-0073). It runs every ABI-layer scenario through the
//! exported symbols, as a binding's runner does through its own API, runs
//! every semantic scenario through its own adapter over those symbols
//! (`support::semantic`), and checks the coverage map. Miri skips it: it
//! reads the suite's files, which Miri's isolation forbids, and its calls
//! go through `support::abi`, which `tests/abi.rs` runs under Miri.

// Test helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// Against a released package (`--cfg karyos_package`,
// scripts/conformance-package.sh) the symbols come from its libkaryos,
// not from this crate.
#[cfg(not(karyos_package))]
use karyos_ffi as _;

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
    #[cfg(not(karyos_package))]
    pub mod cluster_facade;
    pub mod handler;
    pub mod semantic;
    pub mod semantic_harness;
    pub mod semantic_target;
    mod semantic_target_controls;
    pub mod sha256;
    #[cfg(not(karyos_package))]
    pub mod subscription_facade;
}

use support::{abi, handler, semantic, sha256};

/// Builds `bin` of `karyos-tools` with `features` in the test's own
/// profile, into a target directory of its own beside the test's
/// (`conformance-<bin>`), and returns the binary's path. Each binary has its
/// own directory, so a build with other features never rebuilds what
/// another one left there; and every such build of this process, and of
/// any other test process on the same target directory, runs alone, under
/// a process-wide mutex and an exclusive lock on `conformance.lock`
/// (karyos#1067: parallel nested builds into one directory removed each
/// other's files). Cargo makes a fresh binary a no-op.
#[cfg(target_os = "linux")]
fn build_tool(bin: &str, features: &[&str]) -> PathBuf {
    static BUILDS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let exe = std::env::current_exe().unwrap();
    let profile = exe.parent().unwrap().parent().unwrap().to_path_buf();
    let base = profile.parent().unwrap();
    let target = base.join(format!("conformance-{bin}"));
    // Cargo names the dev profile's directory `debug`.
    let name = match profile.file_name().and_then(|name| name.to_str()) {
        Some("debug") | None => "dev",
        Some(name) => name,
    };
    let _process = BUILDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(base.join("conformance.lock"))
        .unwrap();
    lock.lock().unwrap();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut command = std::process::Command::new(cargo);
    command.args([
        "build",
        "--locked",
        "-p",
        "karyos-tools",
        "--bin",
        bin,
        "--profile",
        name,
    ]);
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    let status = spawn_child(command.env("CARGO_TARGET_DIR", &target))
        .and_then(|mut c| c.wait())
        .unwrap();
    // Copied while the lock is held: another test process on the same
    // target directory, of this checkout or another, may rebuild the
    // shared binary once the lock is released, and this process keeps
    // running the binary it built.
    let private = status.success().then(|| {
        let built = target.join(profile.file_name().unwrap()).join(bin);
        let private = private_tool_dir().join(bin);
        std::fs::create_dir_all(private_tool_dir()).unwrap();
        // Hold SPAWN_LOCK so no concurrent spawn inherits the source or
        // destination file descriptor opened by the copy (karyos#1595).
        let _guard = SPAWN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::fs::copy(&built, &private).unwrap();
        private
    });
    lock.unlock().unwrap();
    private.unwrap_or_else(|| panic!("{bin} did not build"))
}

/// This process's copies of the binaries [`build_tool`] built.
#[cfg(target_os = "linux")]
fn private_tool_dir() -> PathBuf {
    std::env::temp_dir().join(format!("karyos-conformance-tools-{}", std::process::id()))
}

/// karyos#1067 (#1242 review): `build_tool` returns this process's own
/// executable copy, outside the shared target directory, so a later build
/// there by another test process never changes what this one runs.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore = "runs cargo, which Miri's isolation forbids")]
fn a_built_tool_is_run_from_a_private_copy() {
    use std::os::unix::fs::PermissionsExt;
    let path = build_tool("karyos-admission-stub", &["test-hooks"]);
    assert_eq!(path, private_tool_dir().join("karyos-admission-stub"));
    let exe = std::env::current_exe().unwrap();
    let base = exe.parent().unwrap().parent().unwrap().parent().unwrap();
    assert!(
        !path.starts_with(base),
        "{} is in the target directory",
        path.display()
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_ne!(mode & 0o111, 0, "the copy is not executable");
}

/// The format versions this runner reads.
const FORMATS: [&str; 2] = ["1", "2"];

/// The lowest ABI version this suite needs (FORMAT.md, Versions): 0.1.3,
/// whose readiness calls it uses (karyos#794), after 0.1.2's roles calls
/// (karyos#637).
const MINIMUM_ABI: [u32; 3] = [0, 1, 3];

/// The features that need a later ABI than the suite's (FORMAT.md,
/// Versions): a runner offers one only on a library at its floor or
/// later, and declares it absent otherwise, so the rest of the suite still
/// runs. `embedded-network` needs 0.1.4's `karyos_driver_options.network`
/// (karyos#735), `every-lane` 0.1.10's `karyos_subscription_options.lanes`
/// (karyos#1433), `poll-report` 0.1.10's `karyos_subscription_poll_with`
/// (karyos#1455), and `stream-cap` 0.1.5's `max_stream_bytes` (karyos#818).
const FEATURE_ABI: [(&str, [u32; 3]); 4] = [
    ("embedded-network", [0, 1, 4]),
    ("every-lane", [0, 1, 10]),
    ("poll-report", [0, 1, 10]),
    ("stream-cap", [0, 1, 5]),
];

/// Whether a library of ABI `library` has what `feature` needs: its
/// floor in [`FEATURE_ABI`], or the suite's.
fn feature_runs_on(feature: &str, library: [u32; 3]) -> bool {
    FEATURE_ABI
        .iter()
        .find(|(name, _)| *name == feature)
        .is_none_or(|(_, floor)| library >= *floor)
}

/// Whether a library of ABI `library` can run this suite (FORMAT.md,
/// Versions): before 1.0 exactly the suite's 0.y, at least its 0.y.z;
/// from 1.0 the same major and at least its minor and patch.
fn suite_runs_on(library: [u32; 3]) -> bool {
    let [major, minor, _] = MINIMUM_ABI;
    let same = if major == 0 {
        library[..2] == [major, minor]
    } else {
        library[0] == major
    };
    same && library >= MINIMUM_ABI
}

/// Serialises port-pick and `Command::spawn` (karyos#1595): a child
/// process holds a copy of every socket open at the time of `fork` until
/// its `exec`.  Holding this lock inside each port-pick and each spawn
/// prevents a spawn from inheriting an open socket from a concurrent
/// port-pick, and prevents a port-pick from seeing a socket that is about
/// to close because a concurrent spawn just finished its exec.
static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A loopback UDP port no socket holds now, picked below every ephemeral
/// range (Linux 32768 to 60999, macOS 49152 to 65535), so no bind to port
/// 0 can take it before the driver binds it (karyos#520).  A process starts
/// at its own offset and walks the range, skipping ports it cannot bind.
/// Holds [`SPAWN_LOCK`] during the bind check so no concurrent spawn can
/// inherit the briefly-open socket (karyos#1595).
fn test_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    const FIRST: u32 = 20_000;
    const COUNT: u32 = 12_000;
    let start = std::process::id().wrapping_mul(2_654_435_761) % COUNT;
    loop {
        let taken = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert!(taken < COUNT, "no free test port left in the range");
        let port = u16::try_from(FIRST + (start + taken) % COUNT).unwrap();
        let _guard = SPAWN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

/// Spawns `cmd` while holding [`SPAWN_LOCK`] so no concurrent port-pick
/// can open a socket that the new child would inherit (karyos#1595).
/// Waits for the child after releasing the lock.
#[cfg(target_os = "linux")]
fn spawn_child(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    let _guard = SPAWN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cmd.spawn()
}

/// The binding SPECs' delivery steps a format 2 `since` names, in order
/// (FORMAT.md, Format 2).
const STEPS: [&str; 6] = ["B0", "B1", "B2", "B3", "B4", "B5"];

/// The features a format 2 scenario may need (FORMAT.md, Features).
const FEATURES: [&str; 18] = [
    "archive-replay",
    "claim-retry",
    "cluster",
    "cluster-poll-handler",
    "concurrent-publication",
    "conflation",
    "embedded-driver",
    "embedded-network",
    "every-lane",
    "fault-hook",
    "guarded-publication",
    "image-wait",
    "incompatible-driver",
    "poll-handler",
    "poll-report",
    "remote-driver",
    "stream-cap",
    "tai-clock",
];

/// The results of a poll's report (FORMAT.md, Ops,
/// `subscription.poll_report`; karyos#1455), which the poll that closes a
/// reader by its rejoin policy carries beside its status (Outcomes).
const REPORT: [&str; 8] = [
    "kind",
    "lane",
    "session_id",
    "image_id",
    "from",
    "to",
    "resume",
    "detail",
];

/// The bounds of a scenario file (FORMAT.md, Bounds).
const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 4096;
const MAX_TOKENS: usize = 64;
const MAX_STEPS: usize = 1024;
const MAX_VARIABLES: usize = 256;
const MAX_SCENARIOS: usize = 4096;

/// The argument names that take an object of the semantic layer.
const OBJECTS: [&str; 8] = [
    "archive",
    "cluster",
    "driver",
    "client",
    "publication",
    "subscription",
    "conflated",
    "claim",
];

/// An op of the semantic layer: its required and optional arguments, the
/// results its `ok` may name, and the features a scenario needs for it
/// (FORMAT.md, Ops).
struct Op {
    name: &'static str,
    required: &'static [&'static str],
    optional: &'static [&'static str],
    results: &'static [&'static str],
    features: &'static [&'static str],
}

const fn op(
    name: &'static str,
    required: &'static [&'static str],
    optional: &'static [&'static str],
    results: &'static [&'static str],
    features: &'static [&'static str],
) -> Op {
    Op {
        name,
        required,
        optional,
        results,
        features,
    }
}

const EMBEDDED: &[&str] = &["embedded-driver"];
const CLUSTER: &[&str] = &["cluster"];
const CLUSTER_SEND: &[&str] = &["to", "epoch", "sequence", "attempt", "lowest_unanswered"];
/// The names `cluster.replied` takes as `reply`, in the order of the
/// `KARYOS_CLUSTER_REPLY_*` codes, which start at 1 (FORMAT.md, Cluster
/// client).
const CLUSTER_REPLIES: [&str; 11] = [
    "applied",
    "retained",
    "duplicate",
    "reply_too_large",
    "session_expired",
    "window_full",
    "payload_mismatch",
    "out_of_order",
    "redirect",
    "redirect_no_leader",
    "unknown",
];
const STREAM: &[&str] = &[
    "allow_unconnected",
    "publication_mode",
    "publishers",
    "spare_slots",
    "term_length",
    "conflation_keys",
    "conflation_value_capacity",
    "conflation_journal_capacity",
];
const MESSAGE: &[&str] = &["lane", "payload", "length"];
const ACCEPTED: &[&str] = &["lane", "position"];

const OPS: &[Op] = &[
    op(
        "library.version",
        &[],
        &[],
        &["major", "minor", "patch"],
        &[],
    ),
    op("clock.now", &["domain"], &[], &["now"], &[]),
    op("driver.create", &[], &[], &["driver"], EMBEDDED),
    // An embedded driver with its network on (karyos#735).
    op(
        "driver.create_networked",
        &[],
        &[],
        &["driver"],
        &["embedded-driver", "embedded-network"],
    ),
    // An embedded driver with a stream cap (karyos#818; ABI 0.1.5).
    op(
        "driver.create_capped",
        &["max_stream_bytes"],
        &[],
        &["driver"],
        &["embedded-driver", "stream-cap"],
    ),
    op(
        "driver.add_stream",
        &["driver", "stream_id"],
        STREAM,
        &[],
        EMBEDDED,
    ),
    op(
        "driver.start",
        &["driver"],
        &["idle_strategy", "idle_sleep_ns"],
        &[],
        EMBEDDED,
    ),
    op("driver.do_work", &["driver"], &[], &["work"], EMBEDDED),
    op(
        "driver.subscribe_conflated",
        &["driver", "stream_id"],
        &[],
        &["conflated"],
        &["embedded-driver", "conflation"],
    ),
    // The test kit's fault hook: the driver's next duty cycle panics
    // (FORMAT.md, Fault hook).
    op(
        "driver.fault_panic",
        &["driver"],
        &[],
        &[],
        &["embedded-driver", "fault-hook"],
    ),
    op("driver.close", &["driver"], &[], &[], EMBEDDED),
    // A provided driver's client, or one connected to `dir`'s admission
    // socket (FORMAT.md, Incompatible driver).
    op("client.connect", &[], &["driver", "dir"], &["client"], &[]),
    op("client.poll", &["client"], &[], &["served"], &[]),
    op("client.close", &["client"], &[], &[], &[]),
    op(
        "publication.add",
        &["client", "stream_id"],
        &["uri"],
        &["publication"],
        &[],
    ),
    op(
        "publication.add_concurrent",
        &["client", "stream_id"],
        &["uri"],
        &["publication"],
        &["concurrent-publication"],
    ),
    op(
        "publication.offer",
        &["publication"],
        &["lane", "payload", "length", "reserved_value"],
        ACCEPTED,
        &[],
    ),
    // A timed lane's offer at `tx_time`, or `delay_ns` after the runner's
    // monotonic clock reading (FORMAT.md, Ops).
    op(
        "publication.offer_at",
        &["publication"],
        &["lane", "payload", "length", "tx_time", "delay_ns"],
        &["lane", "position", "tx_time"],
        &[],
    ),
    op(
        "publication.publish_claimed",
        &["publication"],
        MESSAGE,
        ACCEPTED,
        &[],
    ),
    op(
        "publication.claim",
        &["publication", "length"],
        &["lane"],
        &["claim"],
        &["claim-retry"],
    ),
    op("claim.commit", &["claim"], &[], ACCEPTED, &["claim-retry"]),
    op("claim.abort", &["claim"], &[], &[], &["claim-retry"]),
    op(
        "publication.poll_outcomes",
        &["publication"],
        &["lane", "limit", "until"],
        // The last record's kind and start (karyos#1429).
        &["delivered", "last_kind", "last_start"],
        &["guarded-publication"],
    ),
    op("publication.close", &["publication"], &[], &[], &[]),
    op(
        "subscription.add",
        &["client", "stream_id"],
        &["uri", "role", "rejoin"],
        &["subscription"],
        &[],
    ),
    // A subscription of every lane of each image (karyos#1433; ABI
    // 0.1.10).
    op(
        "subscription.add_every_lane",
        &["client", "stream_id"],
        &["uri", "role", "rejoin"],
        &["subscription"],
        &["every-lane"],
    ),
    op(
        "subscription.poll",
        &["subscription"],
        &["limit", "until", "not_before"],
        // The last message's lane and length (karyos#1429).
        &["delivered", "last", "last_lane", "last_length"],
        &[],
    ),
    // One poll with the handler named (karyos#1475).
    op(
        "subscription.poll_handler",
        &["subscription", "handler"],
        &["limit", "fail_at"],
        &["delivered", "messages", "reentered", "failed", "thread"],
        &["poll-handler"],
    ),
    // One poll that takes its report, and the offers that lap a reader
    // (karyos#1455; ABI 0.1.10).
    op(
        "subscription.poll_report",
        &["subscription"],
        &["limit"],
        &[
            "delivered",
            "last",
            "last_lane",
            "last_length",
            "last_session",
            "kind",
            "lane",
            "session_id",
            "image_id",
            "from",
            "to",
            "resume",
            "detail",
        ],
        &["poll-report"],
    ),
    op(
        "publication.offer_repeated",
        &["publication", "count"],
        &["lane", "payload", "length"],
        &["first", "position"],
        &["poll-report"],
    ),
    op("subscription.close", &["subscription"], &[], &[], &[]),
    // A network subscription's wait for its images (karyos#830).
    op(
        "subscription.await_image",
        &["subscription"],
        &["count"],
        &[],
        &["image-wait"],
    ),
    op(
        "conflated.add",
        &["client", "stream_id"],
        &["uri"],
        &["conflated"],
        &["conflation"],
    ),
    op(
        "conflated.poll",
        &["conflated"],
        &["key_budget", "until"],
        &["delivered"],
        &["conflation"],
    ),
    op("conflated.close", &["conflated"], &[], &[], &["conflation"]),
    op(
        "archive.connect",
        &["client"],
        &[],
        &["archive"],
        &["archive-replay"],
    ),
    op(
        "archive.replay",
        &["archive", "recording", "target_stream_id"],
        &["position", "length", "rate", "scale_ppm"],
        &["replay", "session"],
        &["archive-replay"],
    ),
    op(
        "archive.stop_replay",
        &["archive", "replay"],
        &[],
        &[],
        &["archive-replay"],
    ),
    op("archive.close", &["archive"], &[], &[], &["archive-replay"]),
    op(
        "replay.subscribe",
        &["client", "stream_id", "session"],
        &[],
        &["subscription"],
        &["archive-replay"],
    ),
    op(
        "subscription.poll_to_end",
        &["subscription"],
        &["limit"],
        &["delivered", "last"],
        &[],
    ),
    op(
        "subscription.end",
        &["subscription"],
        &[],
        &["reason", "position", "seal_code"],
        &[],
    ),
    // The Cluster client, transport neutral: a scenario feeds it what a
    // cluster would answer (karyos#1475; FORMAT.md, Cluster client).
    op(
        "cluster.open",
        &[],
        &["client_id", "leader", "primary", "standby"],
        &["cluster"],
        CLUSTER,
    ),
    op(
        "cluster.registered",
        &["cluster", "epoch"],
        &[
            "sessions",
            "window",
            "response_bytes",
            "ttl_ns",
            "identity",
            "generation",
        ],
        &[],
        CLUSTER,
    ),
    op("cluster.submit", &["cluster"], &[], CLUSTER_SEND, CLUSTER),
    op(
        "cluster.retry",
        &["cluster", "sequence"],
        &[],
        CLUSTER_SEND,
        CLUSTER,
    ),
    op(
        "cluster.replied",
        &["cluster", "epoch", "sequence", "attempt", "reply"],
        &["value", "identity", "generation"],
        &[],
        CLUSTER,
    ),
    op(
        "cluster.leader_changed",
        &["cluster"],
        &["leader", "identity", "generation"],
        &[],
        CLUSTER,
    ),
    op(
        "cluster.timed_out",
        &["cluster", "epoch", "sequence", "attempt"],
        &[],
        &[],
        CLUSTER,
    ),
    op(
        "cluster.poll",
        &["cluster"],
        &["limit"],
        &[
            "delivered",
            "kinds",
            "statuses",
            "sequence",
            "value",
            "generation",
            "to",
            "attempt",
            "reply",
            "identity",
        ],
        CLUSTER,
    ),
    op(
        "cluster.poll_handler",
        &["cluster", "handler"],
        &["limit", "fail_at"],
        &[
            "delivered",
            "kinds",
            "statuses",
            "sequence",
            "value",
            "generation",
            "to",
            "attempt",
            "reply",
            "identity",
            "reentered",
            "failed",
            "thread",
        ],
        &["cluster", "cluster-poll-handler"],
    ),
    op(
        "cluster.generation",
        &["cluster"],
        &[],
        &["generation"],
        CLUSTER,
    ),
    op("cluster.close", &["cluster"], &[], &[], CLUSTER),
];

/// The ops whose refusal carries the Archive's response code, `code`
/// (FORMAT.md, Outcomes).
const ARCHIVE_REFUSALS: [&str; 2] = ["archive.replay", "archive.stop_replay"];

/// A value of a scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// Within 64-bit signed range in format 1; from -2^63 to 2^64 - 1 in
    /// format 2.
    Integer(i128),
    Text(String),
    Null,
    Variable(String),
    /// An object of the semantic layer, as the adapter numbers it.
    Object(usize),
}

/// What an `expect` checks of a result: equality, or (format 2) a lower
/// bound, `name>=value`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expected {
    Equal(Value),
    AtLeast(Value),
}

/// The layer of a format 2 scenario's steps (FORMAT.md, Layers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    Abi,
    Semantic,
}

/// A `call` or an `op`, and its `expect`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    line: usize,
    layer: Layer,
    function: String,
    arguments: BTreeMap<String, Value>,
    /// The ABI layer's `KARYOS_*` name, if any; the semantic layer's `ok`
    /// or status name.
    status: Option<String>,
    results: BTreeMap<String, Expected>,
    /// The step is a `released` scenario's: its options are initialised
    /// at its sizes (FORMAT.md, Released headers).
    released: bool,
}

/// A parsed scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scenario {
    file: PathBuf,
    format: u8,
    id: String,
    abi: (u32, u32),
    covers: String,
    /// The step index (in [`STEPS`]) from which it is required; format 2.
    since: Option<usize>,
    features: BTreeSet<String>,
    /// The released header whose sizes the scenario's sized structs
    /// carry (`released`; format 2, FORMAT.md, Released headers).
    released: Option<String>,
    steps: Vec<Step>,
}

/// What a call returned: its status, if it returns one, and its results.
#[derive(Debug, Default)]
struct Returned {
    status: Option<i32>,
    results: BTreeMap<String, Value>,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// The `KARYOS_OK` and `KARYOS_E_*` codes of the header.
fn statuses() -> BTreeMap<String, i32> {
    let header = std::fs::read_to_string(root().join("include/karyos.h")).unwrap();
    header
        .lines()
        .filter_map(|line| line.trim().strip_prefix("#define "))
        .filter_map(|define| {
            let mut parts = define.split_whitespace();
            let name = parts.next()?;
            let value = parts.next()?;
            (name == "KARYOS_OK" || name.starts_with("KARYOS_E_"))
                .then(|| (name.to_owned(), value.parse().unwrap()))
        })
        .collect()
}

/// The tokens of a line: bare words and quoted strings, the comment cut.
fn try_tokens(line: &str, at: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == '#' {
            break;
        }
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut token = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            if !quoted && (c.is_whitespace() || c == '#') {
                break;
            }
            chars.next();
            match c {
                '"' => {
                    quoted = !quoted;
                    token.push('"');
                }
                '\\' if quoted => match chars.next() {
                    Some(escaped @ ('"' | '\\')) => {
                        token.push('\\');
                        token.push(escaped);
                    }
                    other => {
                        return Err(format!("{at}: escape \\{other:?} is not one of \\\" \\\\"));
                    }
                },
                other => token.push(other),
            }
        }
        if quoted {
            return Err(format!("{at}: unterminated string"));
        }
        tokens.push(token);
    }
    Ok(tokens)
}

/// The tokens of a line: bare words and quoted strings, the comment cut.
fn tokens(line: &str, at: &str) -> Vec<String> {
    try_tokens(line, at).unwrap_or_else(|error| panic!("{error}"))
}

/// A value of a scenario of `format`.
fn try_value(token: &str, format: u8, at: &str) -> Result<Value, String> {
    if token == "null" {
        Ok(Value::Null)
    } else if let Some(name) = token.strip_prefix('$') {
        if name.is_empty() {
            return Err(format!("{at}: empty variable name"));
        }
        Ok(Value::Variable(name.to_owned()))
    } else if let Some(text) = token.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        Ok(Value::Text(
            text.replace("\\\"", "\"").replace("\\\\", "\\"),
        ))
    } else {
        let integer: i128 = token
            .parse()
            .map_err(|_| format!("{at}: `{token}` is no value"))?;
        let highest = if format == 1 {
            i128::from(i64::MAX)
        } else {
            i128::from(u64::MAX)
        };
        if integer < i128::from(i64::MIN) || integer > highest {
            return Err(format!(
                "{at}: `{token}` is out of range for format {format}"
            ));
        }
        Ok(Value::Integer(integer))
    }
}

/// A value of a scenario of `format`.
fn value(token: &str, format: u8, at: &str) -> Value {
    try_value(token, format, at).unwrap_or_else(|error| panic!("{error}"))
}

fn try_pairs(tokens: &[String], format: u8, at: &str) -> Result<BTreeMap<String, Value>, String> {
    let mut pairs = BTreeMap::new();
    for token in tokens {
        let (name, raw) = token
            .split_once('=')
            .ok_or_else(|| format!("{at}: `{token}` is not name=value"))?;
        let previous = pairs.insert(name.to_owned(), try_value(raw, format, at)?);
        if previous.is_some() {
            return Err(format!("{at}: `{name}` given twice"));
        }
    }
    Ok(pairs)
}

/// An `expect`'s results: `name=value`, and in format 2 `name>=value`.
fn try_expected(
    tokens: &[String],
    format: u8,
    at: &str,
) -> Result<BTreeMap<String, Expected>, String> {
    let mut results = BTreeMap::new();
    for (name, value) in try_pairs(tokens, format, at)? {
        let (name, expected) = match name.strip_suffix('>') {
            Some(name) => {
                if format != 2 {
                    return Err(format!("{at}: `>=` is format 2"));
                }
                (name.to_owned(), Expected::AtLeast(value))
            }
            None => (name, Expected::Equal(value)),
        };
        if results.insert(name.clone(), expected).is_some() {
            return Err(format!("{at}: `{name}` given twice"));
        }
    }
    Ok(results)
}

/// Checks a header line: given once, before the first call.
fn try_header<T>(slot: &Option<T>, started: bool, keyword: &str, at: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{at}: `{keyword}` given twice"));
    }
    if started {
        return Err(format!("{at}: `{keyword}` after a call"));
    }
    Ok(())
}

/// Checks an `op` step against [`OPS`] and the scenario's features: its
/// name, its arguments, its object arguments as variables, and its
/// expectation (FORMAT.md, Ops, Outcomes).
fn try_check_op(
    step: &Step,
    features: &BTreeSet<String>,
    names: &BTreeSet<String>,
    at: &str,
) -> Result<(), String> {
    let op = OPS
        .iter()
        .find(|op| op.name == step.function)
        .ok_or_else(|| format!("{at}: unknown op `{}`", step.function))?;
    for feature in op.features {
        if !features.contains(*feature) {
            return Err(format!("{at}: `{}` needs `feature {feature}`", op.name));
        }
    }
    for (name, argument) in &step.arguments {
        if !op.required.contains(&name.as_str()) && !op.optional.contains(&name.as_str()) {
            return Err(format!("{at}: `{}` takes no argument `{name}`", op.name));
        }
        if OBJECTS.contains(&name.as_str()) && !matches!(argument, Value::Variable(_)) {
            return Err(format!("{at}: `{name}` is an object, passed as a variable"));
        }
    }
    for name in op.required {
        if !step.arguments.contains_key(*name) {
            return Err(format!("{at}: `{}` needs `{name}`", op.name));
        }
    }
    // The text arguments with a fixed set of values, and the TAI domain's
    // feature (FORMAT.md, Ops).
    for (name, allowed) in [
        ("domain", &["monotonic", "tai"][..]),
        ("rate", &["full", "as_recorded", "scaled"][..]),
        (
            "idle_strategy",
            &["busy_spin", "yield", "sleep", "yield_then_sleep"][..],
        ),
        ("reply", &CLUSTER_REPLIES[..]),
        ("handler", &handler::ACTIONS[..]),
    ] {
        if let Some(value) = step.arguments.get(name)
            && !matches!(value, Value::Text(text) if allowed.contains(&text.as_str()))
        {
            return Err(format!(
                "{at}: `{name}` is one of {allowed:?}, not {value:?}"
            ));
        }
    }
    // The item a handler fails on (FORMAT.md, Poll handlers).
    if let Some(at_item) = step.arguments.get("fail_at") {
        if step.arguments.get("handler") != Some(&Value::Text("fail".to_owned())) {
            return Err(format!("{at}: `fail_at` needs `handler=\"fail\"`"));
        }
        if !matches!(at_item, Value::Integer(1..=0xffff_ffff)) {
            return Err(format!(
                "{at}: `fail_at` counts items from 1, not {at_item:?}"
            ));
        }
    }
    if step.arguments.get("domain") == Some(&Value::Text("tai".to_owned()))
        && !features.contains("tai-clock")
    {
        return Err(format!("{at}: `domain=\"tai\"` needs `feature tai-clock`"));
    }
    match step.status.as_deref() {
        Some("ok") => {
            for name in step.results.keys() {
                if !op.results.contains(&name.as_str()) {
                    return Err(format!("{at}: `{}` has no result `{name}`", op.name));
                }
            }
        }
        Some(status) => {
            if !names.contains(status) {
                return Err(format!("{at}: `{status}` is no status of the header"));
            }
            // The semantic layer answers a stale handle `closed`: a binding
            // never produces `invalid_handle` (FORMAT.md, Close).
            if status == "invalid_handle" {
                return Err(format!("{at}: `invalid_handle` is no op outcome"));
            }
            // Only an Archive's refusal carries a result, its code, a
            // stream's refusal its detail (karyos#818), and the poll that
            // closes a reader by its rejoin policy its report
            // (karyos#1455).
            let report = status == "closed_by_overrun"
                && op.name == "subscription.poll_report"
                && step
                    .results
                    .keys()
                    .all(|name| REPORT.contains(&name.as_str()));
            let code_only = status == "refused"
                && ARCHIVE_REFUSALS.contains(&op.name)
                && step.results.keys().all(|name| name == "code");
            let detail = op.name == "driver.add_stream"
                && step
                    .results
                    .keys()
                    .all(|name| name == "code" || name == "value");
            if !(step.results.is_empty() || code_only || detail || report) {
                return Err(format!("{at}: a status expects no results"));
            }
        }
        None => return Err(format!("{at}: an op's expect is `ok` or `status=<name>`")),
    }
    Ok(())
}

fn parse(file: &Path) -> Scenario {
    let text = std::fs::read_to_string(file).unwrap();
    parse_text(&text, file, &statuses())
}

fn parse_text(text: &str, file: &Path, statuses: &BTreeMap<String, i32>) -> Scenario {
    try_parse_text(text, file, statuses, read_released_manifest)
        .unwrap_or_else(|error| panic!("{error}"))
}

/// Shared fallible scenario parser used by both [`parse_text`] (panicking
/// wrapper for the ABI reference runner) and `support::semantic_harness`
/// (returning structured `Err` without crashing on malformed scenarios).
fn try_parse_text<F>(
    text: &str,
    file: &Path,
    statuses: &BTreeMap<String, i32>,
    mut load_released_manifest: F,
) -> Result<Scenario, String>
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let name = file.display().to_string();
    if text.len() > MAX_FILE_BYTES {
        return Err(format!("{name}: over {MAX_FILE_BYTES} bytes"));
    }
    // The semantic layer's status names: the header's `KARYOS_E_*`, in
    // lower case without the prefix.
    let names: BTreeSet<String> = statuses
        .keys()
        .filter_map(|status| Some(status.strip_prefix("KARYOS_E_")?.to_ascii_lowercase()))
        .collect();
    let mut format: Option<u8> = None;
    let (mut id, mut abi, mut covers) = (None, None, None);
    let mut since: Option<usize> = None;
    let mut released: Option<String> = None;
    let mut features = BTreeSet::new();
    let mut steps: Vec<Step> = Vec::new();
    let mut open: Option<(usize, Layer, String, BTreeMap<String, Value>)> = None;
    for (index, line) in text.lines().enumerate() {
        let at = format!("{name}:{}", index + 1);
        if line.len() > MAX_LINE_BYTES {
            return Err(format!("{at}: over {MAX_LINE_BYTES} bytes"));
        }
        let tokens = try_tokens(line, &at)?;
        if tokens.len() > MAX_TOKENS {
            return Err(format!("{at}: over {MAX_TOKENS} tokens"));
        }
        let Some((keyword, rest)) = tokens.split_first() else {
            continue;
        };
        if format.is_none() && keyword != "format" {
            return Err(format!("{at}: the first line must be `format`"));
        }
        let single = || -> Result<String, String> {
            if rest.len() != 1 {
                return Err(format!("{at}: `{keyword}` takes one token"));
            }
            Ok(rest[0].clone())
        };
        let started = !steps.is_empty() || open.is_some();
        let version = format.unwrap_or(1);
        match keyword.as_str() {
            "format" => {
                try_header(&format, started, keyword, &at)?;
                let given = single()?;
                if !FORMATS.contains(&given.as_str()) {
                    return Err(format!("{at}: unknown format {given}"));
                }
                format = Some(
                    given
                        .parse()
                        .map_err(|_| format!("{at}: invalid format {given}"))?,
                );
            }
            "id" => {
                try_header(&id, started, keyword, &at)?;
                id = Some(single()?);
            }
            "abi" => {
                try_header(&abi, started, keyword, &at)?;
                let version = single()?;
                let (major, minor) = version
                    .split_once('.')
                    .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)))
                    .ok_or_else(|| format!("{at}: `{version}` is not MAJOR.MINOR"))?;
                abi = Some((major, minor));
            }
            "covers" => {
                try_header(&covers, started, keyword, &at)?;
                let Value::Text(row) = try_value(&single()?, version, &at)? else {
                    return Err(format!("{at}: `covers` takes a quoted string"));
                };
                covers = Some(row);
            }
            "since" => {
                if version != 2 {
                    return Err(format!("{at}: `since` is format 2"));
                }
                try_header(&since, started, keyword, &at)?;
                let step = single()?;
                let pos = STEPS
                    .iter()
                    .position(|known| *known == step)
                    .ok_or_else(|| format!("{at}: unknown step `{step}`"))?;
                since = Some(pos);
            }
            "released" => {
                if version != 2 {
                    return Err(format!("{at}: `released` is format 2"));
                }
                try_header(&released, started, keyword, &at)?;
                released = Some(single()?);
            }
            "feature" => {
                if version != 2 {
                    return Err(format!("{at}: `feature` is format 2"));
                }
                if started {
                    return Err(format!("{at}: `feature` after a step"));
                }
                let feature = single()?;
                if !FEATURES.contains(&feature.as_str()) {
                    return Err(format!("{at}: unknown feature `{feature}`"));
                }
                if !features.insert(feature.clone()) {
                    return Err(format!("{at}: `feature {feature}` given twice"));
                }
            }
            "call" | "op" => {
                if open.is_some() {
                    return Err(format!("{at}: a step before the last one's expect"));
                }
                let layer = if keyword == "op" {
                    if version != 2 {
                        return Err(format!("{at}: `op` is format 2"));
                    }
                    Layer::Semantic
                } else {
                    Layer::Abi
                };
                if let Some(first) = steps.first()
                    && first.layer != layer
                {
                    return Err(format!("{at}: `call` and `op` in one scenario"));
                }
                if steps.len() >= MAX_STEPS {
                    return Err(format!("{at}: over {MAX_STEPS} steps"));
                }
                let (function, arguments) = rest
                    .split_first()
                    .ok_or_else(|| format!("{at}: `{keyword}` needs a name"))?;
                open = Some((
                    index + 1,
                    layer,
                    function.clone(),
                    try_pairs(arguments, version, &at)?,
                ));
            }
            "expect" => {
                let (line, layer, function, arguments) = open
                    .take()
                    .ok_or_else(|| format!("{at}: `expect` without a step"))?;
                let (status, results) = match (layer, rest.split_first()) {
                    (Layer::Abi, Some((first, results))) if first.starts_with("KARYOS_") => {
                        (Some(first.clone()), results)
                    }
                    (Layer::Abi, _) => (None, rest),
                    (Layer::Semantic, Some((first, results))) if first == "ok" => {
                        (Some("ok".to_owned()), results)
                    }
                    (Layer::Semantic, Some((first, results))) => {
                        let status = first
                            .strip_prefix("status=")
                            .ok_or_else(|| format!("{at}: `ok` or `status=<name>` first"))?;
                        (Some(status.to_owned()), results)
                    }
                    (Layer::Semantic, None) => {
                        return Err(format!("{at}: `ok` or `status=<name>` first"));
                    }
                };
                let step = Step {
                    line,
                    layer,
                    function,
                    arguments,
                    status,
                    results: try_expected(results, version, &at)?,
                    released: false,
                };
                if layer == Layer::Semantic {
                    try_check_op(&step, &features, &names, &at)?;
                }
                steps.push(step);
            }
            other => return Err(format!("{at}: unknown keyword `{other}`")),
        }
    }
    if open.is_some() {
        return Err(format!("{name}: the last step has no expect"));
    }
    if steps.is_empty() {
        return Err(format!("{name}: no step"));
    }
    let format = format.ok_or_else(|| format!("{name}: no format"))?;
    if format == 2 && since.is_none() {
        return Err(format!("{name}: format 2 needs `since`"));
    }
    let abi = abi.ok_or_else(|| format!("{name}: no abi"))?;
    if let Some(release) = &released {
        try_check_released(release, abi, &steps, &name, &mut load_released_manifest)?;
        for step in &mut steps {
            step.released = true;
        }
    }
    let variables: BTreeSet<&str> = steps
        .iter()
        .flat_map(|step| {
            let results = step.results.values().map(|expected| match expected {
                Expected::Equal(value) | Expected::AtLeast(value) => value,
            });
            step.arguments.values().chain(results)
        })
        .filter_map(|value| match value {
            Value::Variable(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    if variables.len() > MAX_VARIABLES {
        return Err(format!("{name}: over {MAX_VARIABLES} variables"));
    }
    Ok(Scenario {
        file: file.to_path_buf(),
        format,
        id: id.ok_or_else(|| format!("{name}: no id"))?,
        abi,
        covers: covers.ok_or_else(|| format!("{name}: no covers"))?,
        since,
        features,
        released,
        steps,
    })
}

/// The calls a `released` scenario may make (FORMAT.md, Released
/// headers), each with the sized structs it passes, by the argument that
/// sets their size: every struct these calls pass is sized by a scenario
/// argument, or they pass none. A call that passes a struct at the
/// runner's own size (`karyos_client_add_subscription_as`, the outcome,
/// message, recording and Cluster calls) is left out, so a `released`
/// scenario that makes it fails rather than skipping the check.
const RELEASED_CALLS: &[(&str, &[(&str, &str)])] = &[
    ("karyos_abi_version", &[]),
    ("karyos_status_message", &[]),
    ("karyos_driver_start", &[]),
    ("karyos_driver_startup_complete", &[]),
    ("karyos_driver_stop", &[]),
    ("karyos_driver_connect", &[]),
    ("karyos_driver_do_work", &[]),
    ("karyos_driver_close", &[]),
    ("karyos_driver_subscribe_conflated", &[]),
    ("karyos_conflated_close", &[]),
    ("karyos_client_add_conflated_subscription", &[]),
    ("karyos_client_poll", &[]),
    ("karyos_client_close", &[]),
    ("karyos_clock_now", &[]),
    ("karyos_publication_claim", &[]),
    ("karyos_claim_abort", &[]),
    ("karyos_publication_network_admission", &[]),
    ("karyos_publication_close", &[]),
    ("karyos_subscription_close", &[]),
    ("karyos_archive_close", &[]),
    ("karyos_driver_create", &[("size", "karyos_driver_options")]),
    ("karyos_driver_readiness", &[("size", "karyos_readiness")]),
    (
        "karyos_driver_add_stream",
        &[("size", "karyos_stream_options")],
    ),
    (
        "karyos_client_connect",
        &[("size", "karyos_client_options")],
    ),
    (
        "karyos_client_add_publication",
        &[("detail_size", "karyos_detail")],
    ),
    (
        "karyos_client_add_concurrent_publication",
        &[("detail_size", "karyos_detail")],
    ),
    (
        "karyos_publication_offer",
        &[("accepted_size", "karyos_accepted")],
    ),
    (
        "karyos_publication_offer_at",
        &[("accepted_size", "karyos_accepted")],
    ),
    (
        "karyos_publication_offer_with",
        &[
            ("size", "karyos_offer_options"),
            ("accepted_size", "karyos_accepted"),
        ],
    ),
    (
        "karyos_claim_commit",
        &[("accepted_size", "karyos_accepted")],
    ),
    (
        "karyos_client_add_subscription_with",
        &[("size", "karyos_subscription_options")],
    ),
    (
        "karyos_archive_connect",
        &[("size", "karyos_archive_options")],
    ),
];

/// The struct sizes of an ABI manifest (`scripts/abi-manifest.sh`).
fn try_manifest_sizes(text: &str, at: &str) -> Result<BTreeMap<String, u32>, String> {
    let mut sizes = BTreeMap::new();
    for line in text.lines() {
        let Some(line) = line.strip_prefix("struct ") else {
            continue;
        };
        let mut tokens = line.split_whitespace();
        let name = tokens
            .next()
            .ok_or_else(|| format!("{at}: a struct without a name"))?;
        let size = tokens
            .find_map(|token| token.strip_prefix("size="))
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| format!("{at}: struct `{name}` without a size"))?;
        sizes.insert(name.to_owned(), size);
    }
    Ok(sizes)
}

/// The struct sizes of an ABI manifest (`scripts/abi-manifest.sh`).
fn manifest_sizes(text: &str, at: &str) -> BTreeMap<String, u32> {
    try_manifest_sizes(text, at).unwrap_or_else(|error| panic!("{error}"))
}

fn read_released_manifest(version: &str, at: &str) -> Result<String, String> {
    let path = root().join("abi/released").join(format!("{version}.txt"));
    std::fs::read_to_string(&path)
        .map_err(|error| format!("{at}: no released manifest {}: {error}", path.display()))
}

/// The struct sizes of the released header `version`, from its manifest
/// `../abi/released/<version>.txt` (FORMAT.md, Released headers).
fn released_sizes(version: &str, at: &str) -> BTreeMap<String, u32> {
    let text = read_released_manifest(version, at).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        text.lines().next(),
        Some(format!("abi_version={version}").as_str()),
        "{at}: released manifest is not the manifest of {version}",
    );
    manifest_sizes(&text, at)
}

/// Checks a `released` scenario: its version is `MAJOR.MINOR.PATCH` of
/// its `abi`, it calls the C ABI only, and every sized struct it passes
/// names its size, equal to that struct's size in the released header.
fn try_check_released<F>(
    release: &str,
    abi: (u32, u32),
    steps: &[Step],
    name: &str,
    load_manifest: &mut F,
) -> Result<(), String>
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let parts: Vec<u32> = release
        .split('.')
        .map(|part| {
            part.parse()
                .map_err(|_| format!("{name}: `released {release}` is not MAJOR.MINOR.PATCH"))
        })
        .collect::<Result<_, _>>()?;
    if parts.len() != 3 || (parts[0], parts[1]) != abi {
        return Err(format!(
            "{name}: `released {release}` is not a MAJOR.MINOR.PATCH of abi {}.{}",
            abi.0, abi.1
        ));
    }
    let manifest_text = load_manifest(release, name)?;
    if manifest_text.lines().next() != Some(format!("abi_version={release}").as_str()) {
        return Err(format!(
            "{name}: released manifest is not the manifest of {release}"
        ));
    }
    let sizes = try_manifest_sizes(&manifest_text, name)?;
    for step in steps {
        let at = format!("{name}:{}", step.line);
        if step.layer != Layer::Abi {
            return Err(format!("{at}: a `released` scenario has `call` steps only"));
        }
        let sized = RELEASED_CALLS
            .iter()
            .find(|(function, _)| *function == step.function)
            .map(|(_, sized)| *sized)
            .ok_or_else(|| {
                format!(
                    "{at}: `{}` passes a struct the scenario cannot size, or is unknown; a `released` scenario cannot call it",
                    step.function
                )
            })?;
        for (argument, c_struct) in sized {
            let released_size = sizes.get(*c_struct).ok_or_else(|| {
                format!("{at}: `{c_struct}` is not in the released header {release}")
            })?;
            match step.arguments.get(*argument) {
                Some(Value::Integer(given)) if *given == i128::from(*released_size) => {}
                Some(Value::Integer(given)) => {
                    return Err(format!(
                        "{at}: `{argument}={given}` differs from {c_struct}'s size {released_size} in the released header {release}"
                    ));
                }
                _ => {
                    return Err(format!(
                        "{at}: a `released` scenario names `{argument}`, {c_struct}'s size in the released header {release}"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The pointer arguments a scenario passes as `null`.
fn nulls(step: &Step, names: &[&str], at: &str) -> Vec<bool> {
    for (name, argument) in &step.arguments {
        assert!(
            names.contains(&name.as_str()),
            "{at}: unknown argument `{name}`"
        );
        assert_eq!(*argument, Value::Null, "{at}: `{name}` takes only null");
    }
    names
        .iter()
        .map(|name| step.arguments.contains_key(*name))
        .collect()
}

/// The handle argument `name`, the step's only one.
fn handle_argument(step: &Step, name: &str, at: &str) -> u64 {
    let value = integer_argument(step, name, at);
    u64::try_from(value).unwrap_or_else(|_| panic!("{at}: `{name}` is not a uint64_t"))
}

/// What a function that writes one handle returned.
fn with_handle(status: i32, name: &str, handle: u64) -> Returned {
    Returned {
        status: Some(status),
        results: BTreeMap::from([(name.to_owned(), Value::Integer(i128::from(handle)))]),
    }
}

/// What a function that writes one count returned.
fn with_count(status: i32, name: &str, count: u32) -> Returned {
    Returned {
        status: Some(status),
        results: BTreeMap::from([(name.to_owned(), Value::Integer(i128::from(count)))]),
    }
}

fn integer_argument(step: &Step, name: &str, at: &str) -> i128 {
    assert_eq!(step.arguments.len(), 1, "{at}: one argument, `{name}`");
    match step.arguments.get(name) {
        Some(Value::Integer(value)) => *value,
        other => panic!("{at}: `{name}` must be an integer, got {other:?}"),
    }
}

/// A step's arguments, checked against the names a function takes.
struct Arguments<'a> {
    step: &'a Step,
    at: &'a str,
}

impl<'a> Arguments<'a> {
    /// The arguments of `step`, every one of them among `names`.
    fn new(step: &'a Step, names: &[&str], at: &'a str) -> Self {
        for name in step.arguments.keys() {
            assert!(
                names.contains(&name.as_str()),
                "{at}: unknown argument `{name}`"
            );
        }
        Self { step, at }
    }

    fn integer(&self, name: &str) -> Option<i128> {
        match self.step.arguments.get(name) {
            None => None,
            Some(Value::Integer(value)) => Some(*value),
            Some(other) => panic!("{}: `{name}` must be an integer, got {other:?}", self.at),
        }
    }

    /// An integer argument that fits `T`, or `default`.
    fn narrow<T: TryFrom<i128>>(&self, name: &str, default: T) -> T {
        self.integer(name).map_or(default, |value| {
            T::try_from(value)
                .unwrap_or_else(|_| panic!("{}: `{name}` does not fit its C type", self.at))
        })
    }

    /// A required handle argument.
    fn handle(&self, name: &str) -> u64 {
        let value = self
            .integer(name)
            .unwrap_or_else(|| panic!("{}: `{name}` is required", self.at));
        u64::try_from(value).unwrap_or_else(|_| panic!("{}: `{name}` is not a uint64_t", self.at))
    }

    fn text(&self, name: &str) -> Option<String> {
        match self.step.arguments.get(name) {
            None => None,
            Some(Value::Text(text)) => Some(text.clone()),
            Some(other) => panic!("{}: `{name}` must be a string, got {other:?}", self.at),
        }
    }

    /// The message an offer passes: `payload`'s bytes, or `length` zero
    /// bytes; one of them is required.
    fn message(&self) -> Vec<u8> {
        match (self.text("payload"), self.integer("length")) {
            (Some(payload), None) => payload.into_bytes(),
            (None, Some(_)) => vec![0; self.narrow::<usize>("length", 0)],
            _ => panic!("{}: `payload` or `length`, one of them", self.at),
        }
    }
}

/// A roles list argument (karyos#637): a string of comma-separated
/// entries, each `id` (`per` 1) or `id:tag` (`per` 2), or `null`; absent
/// is empty. `count`, when given, is the count passed instead of the
/// entries' (a null list with a count, or a count past the words).
fn roles_list(
    arguments: &Arguments<'_>,
    name: &str,
    count: &str,
    at: &str,
    per: usize,
) -> abi::RolesList {
    let words = match arguments.step.arguments.get(name) {
        None => Some(Vec::new()),
        Some(Value::Null) => None,
        Some(Value::Text(text)) => Some(
            text.split(',')
                .filter(|entry| !entry.is_empty())
                .flat_map(|entry| entry.split(':'))
                .map(|word| {
                    word.parse::<u64>()
                        .unwrap_or_else(|_| panic!("{at}: `{name}` holds `{word}`"))
                })
                .collect(),
        ),
        Some(other) => panic!("{at}: `{name}` must be a string or null, got {other:?}"),
    };
    let entries = words.as_ref().map_or(0, |words| words.len() / per);
    abi::RolesList {
        count: arguments.narrow(count, entries),
        words,
    }
}

/// The size a sized struct argument names, or `T`'s.
/// The size a call initialises its options struct at: for a `released`
/// scenario, the struct's size in the released header, as that header's
/// client initialises it (FORMAT.md, Released headers); otherwise this
/// header's.
fn init_size<T>(step: &Step, size: u32) -> usize {
    let own = size_of::<T>();
    if step.released {
        own.min(usize::try_from(size).unwrap())
    } else {
        own
    }
}

fn size_argument<T>(arguments: &Arguments<'_>, name: &str) -> u32 {
    let own = u32::try_from(size_of::<T>()).unwrap();
    arguments.narrow(name, own)
}

/// What a call that writes a `karyos_accepted` returned: its status, the
/// lane and position when they were written, and whether the struct's tail
/// past this header's size is intact.
fn with_accepted(status: i32, accepted: &abi::SizedStruct<abi::Accepted>) -> Returned {
    let mut results = BTreeMap::from([("tail".to_owned(), tail(accepted.tail_intact()))]);
    if let Some((lane, position)) = abi::accepted_fields(accepted) {
        results.insert("lane".to_owned(), Value::Integer(i128::from(lane)));
        results.insert("position".to_owned(), Value::Integer(i128::from(position)));
    }
    Returned {
        status: Some(status),
        results,
    }
}

/// A sized struct's tail as a result.
fn tail(intact: bool) -> Value {
    Value::Text(if intact { "intact" } else { "changed" }.to_owned())
}

/// Calls the step's function through the C ABI.
fn call(step: &Step, at: &str) -> Returned {
    match step.function.as_str() {
        "karyos_abi_version" => {
            let null = nulls(step, &["major", "minor", "patch"], at);
            let (status, values) = abi::abi_version_with([null[0], null[1], null[2]]);
            let results = ["major", "minor", "patch"]
                .into_iter()
                .zip(values)
                .filter_map(|(name, value)| {
                    Some((name.to_owned(), Value::Integer(i128::from(value?))))
                })
                .collect();
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_status_message" => {
            let status = i32::try_from(integer_argument(step, "status", at))
                .unwrap_or_else(|_| panic!("{at}: `status` is not an int32_t"));
            Returned {
                status: None,
                results: BTreeMap::from([(
                    "text".to_owned(),
                    Value::Text(abi::status_message(status)),
                )]),
            }
        }
        "karyos_driver_create" => {
            let arguments = Arguments::new(step, &["size", "reserved"], at);
            let size = size_argument::<abi::DriverOptions>(&arguments, "size");
            let (status, mut options) =
                abi::driver_options_init(init_size::<abi::DriverOptions>(step, size));
            assert_eq!(status, 0, "{at}: karyos_driver_options_init");
            options.reserved = arguments.narrow("reserved", options.reserved);
            let (status, driver) = abi::driver_create_sized(&options, size);
            with_handle(status, "driver", driver)
        }
        "karyos_driver_start" => {
            let arguments = Arguments::new(step, &["driver", "idle_strategy", "idle_sleep_ns"], at);
            Returned {
                status: Some(abi::driver_start(
                    arguments.handle("driver"),
                    arguments.narrow("idle_strategy", 3),
                    arguments.narrow("idle_sleep_ns", 0),
                )),
                results: BTreeMap::new(),
            }
        }
        "karyos_driver_startup_complete" => {
            let (status, complete) =
                abi::driver_startup_complete(handle_argument(step, "driver", at));
            with_count(status, "complete", complete)
        }
        "karyos_driver_readiness" => {
            let arguments = Arguments::new(step, &["driver", "size"], at);
            let size = size_argument::<abi::Readiness>(&arguments, "size");
            let (status, out) = abi::driver_readiness_sized(arguments.handle("driver"), size);
            let mut results = BTreeMap::from([("tail".to_owned(), tail(out.tail_intact()))]);
            if let Some((state, reason, reserved)) = abi::readiness_fields(&out) {
                results.insert("state".to_owned(), Value::Integer(i128::from(state)));
                results.insert("reason".to_owned(), Value::Integer(i128::from(reason)));
                results.insert("reserved".to_owned(), Value::Integer(i128::from(reserved)));
            }
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_driver_stop" => Returned {
            status: Some(abi::driver_stop(handle_argument(step, "driver", at))),
            results: BTreeMap::new(),
        },
        "karyos_driver_add_stream" => {
            let arguments = Arguments::new(
                step,
                &[
                    "driver",
                    "stream_id",
                    "allow_unconnected",
                    "schedule_capacity",
                    "conflation_keys",
                    "conflation_value_capacity",
                    "conflation_journal_capacity",
                    "publication_mode",
                    "publishers",
                    "size",
                ],
                at,
            );
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let size = size_argument::<abi::StreamOptions>(&arguments, "size");
            let (status, mut options) =
                abi::stream_options_init(stream_id, init_size::<abi::StreamOptions>(step, size));
            assert_eq!(status, 0, "{at}: karyos_stream_options_init");
            options.allow_unconnected =
                arguments.narrow("allow_unconnected", options.allow_unconnected);
            options.schedule_capacity =
                arguments.narrow("schedule_capacity", options.schedule_capacity);
            options.conflation_keys = arguments.narrow("conflation_keys", options.conflation_keys);
            options.conflation_value_capacity = arguments.narrow(
                "conflation_value_capacity",
                options.conflation_value_capacity,
            );
            options.conflation_journal_capacity = arguments.narrow(
                "conflation_journal_capacity",
                options.conflation_journal_capacity,
            );
            options.publication_mode =
                arguments.narrow("publication_mode", options.publication_mode);
            options.publishers = arguments.narrow("publishers", options.publishers);
            Returned {
                status: Some(abi::driver_add_stream_sized(
                    arguments.handle("driver"),
                    &options,
                    size,
                )),
                results: BTreeMap::new(),
            }
        }
        "karyos_client_connect" => {
            let arguments = Arguments::new(step, &["size"], at);
            let size = arguments
                .integer("size")
                .map(|_| size_argument::<abi::ClientOptions>(&arguments, "size"))
                .unwrap_or_else(|| panic!("{at}: `size` is required"));
            Returned {
                status: Some(abi::client_connect_sized_init(
                    size,
                    init_size::<abi::ClientOptions>(step, size),
                )),
                results: BTreeMap::new(),
            }
        }
        "karyos_client_add_publication" | "karyos_client_add_concurrent_publication" => {
            let arguments =
                Arguments::new(step, &["client", "stream_id", "uri", "detail_size"], at);
            let uri = std::ffi::CString::new(
                arguments
                    .text("uri")
                    .unwrap_or_else(|| "karyos:ipc".to_owned()),
            )
            .unwrap_or_else(|_| panic!("{at}: `uri` holds a NUL"));
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let (status, publication, detail) = abi::client_add_publication_of(
                arguments.handle("client"),
                &uri,
                stream_id,
                size_argument::<abi::Detail>(&arguments, "detail_size"),
                step.function == "karyos_client_add_concurrent_publication",
            );
            let mut results =
                BTreeMap::from([("detail_tail".to_owned(), tail(detail.tail_intact()))]);
            if status == 0 {
                results.insert(
                    "publication".to_owned(),
                    Value::Integer(i128::from(publication)),
                );
            }
            let written = abi::detail_fields(&detail);
            results.insert(
                "detail_written".to_owned(),
                Value::Integer(i128::from(written.is_some())),
            );
            if let Some((code, value)) = written {
                results.insert("code".to_owned(), Value::Integer(i128::from(code)));
                results.insert("value".to_owned(), Value::Integer(i128::from(value)));
            }
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_publication_offer" => {
            let arguments = Arguments::new(
                step,
                &["publication", "lane", "payload", "length", "accepted_size"],
                at,
            );
            let (status, accepted) = abi::publication_offer_on(
                arguments.handle("publication"),
                arguments.narrow("lane", 0),
                &arguments.message(),
                size_argument::<abi::Accepted>(&arguments, "accepted_size"),
            );
            with_accepted(status, &accepted)
        }
        "karyos_publication_offer_with" => {
            let arguments = Arguments::new(
                step,
                &[
                    "publication",
                    "lane",
                    "payload",
                    "length",
                    "size",
                    "reserved",
                    "reserved_value",
                    "accepted_size",
                ],
                at,
            );
            let size = size_argument::<abi::OfferOptions>(&arguments, "size");
            let (status, mut options) =
                abi::offer_options_init(init_size::<abi::OfferOptions>(step, size));
            assert_eq!(status, 0, "{at}: karyos_offer_options_init");
            options.reserved = arguments.narrow("reserved", options.reserved);
            options.reserved_value = arguments.narrow("reserved_value", options.reserved_value);
            let (status, accepted) = abi::publication_offer_with(
                arguments.handle("publication"),
                arguments.narrow("lane", 0),
                &arguments.message(),
                &options,
                size,
                size_argument::<abi::Accepted>(&arguments, "accepted_size"),
            );
            with_accepted(status, &accepted)
        }
        "karyos_publication_offer_at" => {
            let arguments = Arguments::new(
                step,
                &[
                    "publication",
                    "lane",
                    "payload",
                    "length",
                    "tx_time",
                    "accepted_size",
                ],
                at,
            );
            let tx_time = arguments
                .integer("tx_time")
                .map(|value| {
                    u64::try_from(value)
                        .unwrap_or_else(|_| panic!("{at}: `tx_time` is not a uint64_t"))
                })
                .unwrap_or_else(|| panic!("{at}: `tx_time` is required"));
            let (status, accepted) = abi::publication_offer_at(
                arguments.handle("publication"),
                arguments.narrow("lane", 0),
                &arguments.message(),
                tx_time,
                size_argument::<abi::Accepted>(&arguments, "accepted_size"),
            );
            with_accepted(status, &accepted)
        }
        "karyos_clock_now" => {
            let arguments = Arguments::new(step, &["domain"], at);
            let domain = arguments
                .integer("domain")
                .map(|_| arguments.narrow("domain", 0))
                .unwrap_or_else(|| panic!("{at}: `domain` is required"));
            let (status, now) = abi::clock_now(domain);
            let results = now
                .map(|now| BTreeMap::from([("now".to_owned(), Value::Integer(i128::from(now)))]))
                .unwrap_or_default();
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_publication_claim" => {
            let arguments = Arguments::new(step, &["publication", "lane", "length"], at);
            let length = arguments
                .integer("length")
                .map(|_| arguments.narrow("length", 0))
                .unwrap_or_else(|| panic!("{at}: `length` is required"));
            let (status, claim) = abi::publication_claim(
                arguments.handle("publication"),
                arguments.narrow("lane", 0),
                length,
            );
            if status == 0 {
                with_handle(status, "claim", claim)
            } else {
                Returned {
                    status: Some(status),
                    results: BTreeMap::new(),
                }
            }
        }
        "karyos_claim_commit" => {
            let arguments = Arguments::new(step, &["claim", "accepted_size"], at);
            let (status, accepted) = abi::claim_commit(
                arguments.handle("claim"),
                size_argument::<abi::Accepted>(&arguments, "accepted_size"),
            );
            with_accepted(status, &accepted)
        }
        "karyos_claim_abort" => Returned {
            status: Some(abi::claim_abort(handle_argument(step, "claim", at))),
            results: BTreeMap::new(),
        },
        "karyos_client_add_publication_with_roles" => {
            let arguments = Arguments::new(
                step,
                &[
                    "client",
                    "stream_id",
                    "uri",
                    "strategy",
                    "tagged_group",
                    "required",
                    "required_count",
                    "required_fill",
                    "tags",
                    "tag_count",
                    "detail_size",
                ],
                at,
            );
            let uri = std::ffi::CString::new(
                arguments
                    .text("uri")
                    .unwrap_or_else(|| "karyos:udp?group=239.255.0.21:40001|fc=min".to_owned()),
            )
            .unwrap_or_else(|_| panic!("{at}: `uri` holds a NUL"));
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let required = roles_list(&arguments, "required", "required_count", at, 1);
            let required = match arguments.integer("required_fill") {
                Some(_) => {
                    let fill: u64 = arguments.narrow("required_fill", 0);
                    abi::RolesList {
                        words: Some((1..=fill).collect()),
                        count: usize::try_from(fill).unwrap(),
                    }
                }
                None => required,
            };
            let tags = roles_list(&arguments, "tags", "tag_count", at, 2);
            let (status, publication, detail) = abi::client_add_publication_with_roles(
                arguments.handle("client"),
                &uri,
                stream_id,
                arguments.narrow("strategy", 0),
                arguments.narrow("tagged_group", 0),
                &required,
                &tags,
                size_argument::<abi::Detail>(&arguments, "detail_size"),
            );
            let mut results = BTreeMap::new();
            if status == 0 {
                results.insert(
                    "publication".to_owned(),
                    Value::Integer(i128::from(publication)),
                );
            }
            if let Some((code, value)) = abi::detail_fields(&detail) {
                results.insert("code".to_owned(), Value::Integer(i128::from(code)));
                results.insert("value".to_owned(), Value::Integer(i128::from(value)));
            }
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_client_add_subscription_as" => {
            let arguments = Arguments::new(
                step,
                &[
                    "client",
                    "stream_id",
                    "uri",
                    "receiver_id",
                    "group_tag",
                    "rejoin",
                    "archive",
                ],
                at,
            );
            let uri = std::ffi::CString::new(
                arguments
                    .text("uri")
                    .unwrap_or_else(|| "karyos:udp?group=239.255.0.21:40001".to_owned()),
            )
            .unwrap_or_else(|_| panic!("{at}: `uri` holds a NUL"));
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let (status, mut options) = abi::subscription_options();
            assert_eq!(status, 0, "{at}: karyos_subscription_options_init");
            options.rejoin = arguments.narrow("rejoin", options.rejoin);
            options.archive = arguments
                .integer("archive")
                .map_or(options.archive, |_| arguments.handle("archive"));
            let (status, subscription) = abi::client_add_subscription_as(
                arguments.handle("client"),
                &uri,
                stream_id,
                &options,
                size_argument::<abi::SubscriptionOptions>(&arguments, "size"),
                (
                    arguments.narrow("receiver_id", 77),
                    arguments.narrow("group_tag", 0),
                ),
            );
            let mut results = BTreeMap::new();
            if status == 0 {
                results.insert(
                    "subscription".to_owned(),
                    Value::Integer(i128::from(subscription)),
                );
            }
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_client_add_subscription_with" => {
            let arguments = Arguments::new(
                step,
                &[
                    "client",
                    "stream_id",
                    "uri",
                    "size",
                    "role",
                    "rejoin",
                    "reserved",
                    "archive",
                    "archive_client_id",
                    "replay_stream_id",
                    "secondary",
                    "lanes",
                    "reserved1",
                ],
                at,
            );
            let uri = std::ffi::CString::new(
                arguments
                    .text("uri")
                    .unwrap_or_else(|| "karyos:ipc".to_owned()),
            )
            .unwrap_or_else(|_| panic!("{at}: `uri` holds a NUL"));
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let size = size_argument::<abi::SubscriptionOptions>(&arguments, "size");
            let (status, mut options) =
                abi::subscription_options_init(init_size::<abi::SubscriptionOptions>(step, size));
            assert_eq!(status, 0, "{at}: karyos_subscription_options_init");
            options.role = arguments.narrow("role", options.role);
            options.rejoin = arguments.narrow("rejoin", options.rejoin);
            options.reserved = arguments.narrow("reserved", options.reserved);
            options.archive = arguments
                .integer("archive")
                .map_or(options.archive, |_| arguments.handle("archive"));
            options.archive_client_id =
                arguments.narrow("archive_client_id", options.archive_client_id);
            options.replay_stream_id =
                arguments.narrow("replay_stream_id", options.replay_stream_id);
            options.secondary = arguments.narrow("secondary", options.secondary);
            options.lanes = arguments.narrow("lanes", options.lanes);
            options.reserved1 = arguments.narrow("reserved1", options.reserved1);
            let (status, subscription) = abi::client_add_subscription_with(
                arguments.handle("client"),
                &uri,
                stream_id,
                &options,
                size,
            );
            if status == 0 {
                with_handle(status, "subscription", subscription)
            } else {
                Returned {
                    status: Some(status),
                    results: BTreeMap::new(),
                }
            }
        }
        "karyos_subscription_close" => Returned {
            status: Some(abi::subscription_close(handle_argument(
                step,
                "subscription",
                at,
            ))),
            results: BTreeMap::new(),
        },
        "karyos_publication_network_admission" => {
            let arguments = Arguments::new(step, &["publication", "admission"], at);
            let null = match step.arguments.get("admission") {
                None => false,
                Some(Value::Null) => true,
                Some(other) => panic!("{at}: `admission` takes only null, got {other:?}"),
            };
            let (status, admission) =
                abi::publication_network_admission(arguments.handle("publication"), null);
            let mut results = BTreeMap::new();
            if admission != u32::MAX {
                results.insert(
                    "admission".to_owned(),
                    Value::Integer(i128::from(admission)),
                );
            }
            Returned {
                status: Some(status),
                results,
            }
        }
        "karyos_publication_close" => Returned {
            status: Some(abi::publication_close(handle_argument(
                step,
                "publication",
                at,
            ))),
            results: BTreeMap::new(),
        },
        "karyos_driver_connect" => {
            let (status, client) = abi::driver_connect(handle_argument(step, "driver", at));
            with_handle(status, "client", client)
        }
        "karyos_driver_do_work" => {
            let (status, work) = abi::driver_do_work(handle_argument(step, "driver", at));
            with_count(status, "work", work)
        }
        "karyos_driver_subscribe_conflated" => {
            let arguments = Arguments::new(step, &["driver", "stream_id"], at);
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let (status, conflated) =
                abi::driver_subscribe_conflated(arguments.handle("driver"), stream_id);
            if status == 0 {
                with_handle(status, "conflated", conflated)
            } else {
                Returned {
                    status: Some(status),
                    results: BTreeMap::new(),
                }
            }
        }
        "karyos_conflated_poll" => {
            let arguments = Arguments::new(step, &["conflated", "key_budget"], at);
            let (status, delivered, counted) = abi::conflated_poll(
                arguments.handle("conflated"),
                arguments.narrow("key_budget", 1),
            );
            assert_eq!(delivered, counted, "{at}: the count is the handler's calls");
            with_count(status, "delivered", delivered)
        }
        "karyos_client_add_conflated_subscription" => {
            let arguments = Arguments::new(step, &["client", "stream_id", "uri"], at);
            let uri = std::ffi::CString::new(
                arguments
                    .text("uri")
                    .unwrap_or_else(|| "karyos:ipc".to_owned()),
            )
            .unwrap_or_else(|_| panic!("{at}: `uri` holds a NUL"));
            let stream_id = arguments
                .integer("stream_id")
                .map(|_| arguments.narrow("stream_id", 0))
                .unwrap_or_else(|| panic!("{at}: `stream_id` is required"));
            let (status, conflated) =
                abi::client_add_conflated_subscription(arguments.handle("client"), &uri, stream_id);
            if status == 0 {
                with_handle(status, "conflated", conflated)
            } else {
                Returned {
                    status: Some(status),
                    results: BTreeMap::new(),
                }
            }
        }
        "karyos_conflated_close" => Returned {
            status: Some(abi::conflated_close(handle_argument(step, "conflated", at))),
            results: BTreeMap::new(),
        },
        "karyos_archive_connect" => {
            let arguments = Arguments::new(
                step,
                &[
                    "client",
                    "requests",
                    "responses",
                    "client_id",
                    "reserved",
                    "deadline_ns",
                    "size",
                ],
                at,
            );
            let options = abi::ArchiveOptions {
                size: size_argument::<abi::ArchiveOptions>(&arguments, "size"),
                reserved: arguments.narrow("reserved", 0),
                requests: arguments.narrow("requests", 0),
                responses: arguments.narrow("responses", 0),
                client_id: arguments.narrow("client_id", 1),
                deadline_ns: arguments.narrow("deadline_ns", 0),
            };
            let (status, archive) = abi::archive_connect(arguments.handle("client"), &options);
            if status == 0 {
                with_handle(status, "archive", archive)
            } else {
                Returned {
                    status: Some(status),
                    results: BTreeMap::new(),
                }
            }
        }
        "karyos_archive_list" => {
            let arguments = Arguments::new(step, &["archive", "after_id", "limit"], at);
            let (status, delivered, counted) = abi::archive_list(
                arguments.handle("archive"),
                arguments.narrow("after_id", 0),
                arguments.narrow("limit", 1),
            );
            assert_eq!(delivered, counted, "{at}: the count is the handler's calls");
            with_count(status, "delivered", delivered)
        }
        "karyos_archive_close" => Returned {
            status: Some(abi::archive_close(handle_argument(step, "archive", at))),
            results: BTreeMap::new(),
        },
        "karyos_subscription_poll" => {
            let arguments = Arguments::new(step, &["subscription", "limit", "handler"], at);
            let on_message = match arguments.text("handler").as_deref() {
                None | Some("keep") => abi::OnMessage::Keep,
                Some("reenter") => abi::OnMessage::Reenter,
                Some(other) => panic!("{at}: `handler` is \"keep\" or \"reenter\", not {other:?}"),
            };
            let (status, delivered, messages, reentered) = abi::subscription_poll(
                arguments.handle("subscription"),
                arguments.narrow("limit", 1),
                on_message,
            );
            assert_eq!(
                usize::try_from(delivered).unwrap(),
                messages.len(),
                "{at}: the count is the handler's calls"
            );
            let mut returned = with_count(status, "delivered", delivered);
            if let Some(last) = messages.last() {
                let text = String::from_utf8(last.clone())
                    .unwrap_or_else(|_| panic!("{at}: a message that is not UTF-8"));
                returned
                    .results
                    .insert("last".to_owned(), Value::Text(text));
            }
            if let Some(code) = reentered {
                let name = statuses()
                    .into_iter()
                    .find_map(|(name, value)| (value == code).then_some(name))
                    .unwrap_or_else(|| panic!("{at}: status {code} is not in the header"));
                returned
                    .results
                    .insert("reentered".to_owned(), Value::Text(name));
            }
            returned
        }
        "karyos_publication_poll_outcomes" => {
            let arguments = Arguments::new(step, &["publication", "lane", "limit"], at);
            let (status, delivered, records) = abi::publication_poll_outcomes(
                arguments.handle("publication"),
                arguments.narrow("lane", 0),
                arguments.narrow("limit", 1),
            );
            assert_eq!(
                usize::try_from(delivered).unwrap(),
                records.len(),
                "{at}: the count is the handler's calls"
            );
            with_count(status, "delivered", delivered)
        }
        "karyos_driver_close" => Returned {
            status: Some(abi::driver_close(handle_argument(step, "driver", at))),
            results: BTreeMap::new(),
        },
        "karyos_client_poll" => {
            let (status, served) = abi::client_poll(handle_argument(step, "client", at));
            with_count(status, "served", served)
        }
        "karyos_client_close" => Returned {
            status: Some(abi::client_close(handle_argument(step, "client", at))),
            results: BTreeMap::new(),
        },
        name if name.starts_with("karyos_cluster_client_") => cluster_call(step, at),
        other => panic!("{at}: this runner does not know `{other}`"),
    }
}

/// A 32-byte cluster identity of one repeated byte, the scenario's value.
fn identity(arguments: &Arguments<'_>, name: &str, default: u8) -> [u8; 32] {
    [arguments.narrow(name, default); 32]
}

/// The stamp of a scenario's `identity` (default 17) and `generation`
/// (default 1).
fn stamp_argument(arguments: &Arguments<'_>) -> abi::ClusterStamp {
    abi::ClusterStamp {
        size: u32::try_from(size_of::<abi::ClusterStamp>()).unwrap(),
        reserved: 0,
        generation: arguments.narrow("generation", 1),
        cluster: identity(arguments, "identity", 17),
    }
}

/// The name of a `KARYOS_CLUSTER_EVENT_*` kind, in lower case, as a
/// scenario checks it.
fn cluster_event_name(kind: u32) -> &'static str {
    match kind {
        1 => "completed",
        2 => "resend",
        3 => "unknown",
        4 => "expired",
        5 => "stale_generation",
        6 => "foreign_cluster",
        7 => "busy",
        8 => "out_of_order",
        9 => "no_leader",
        10 => "generation_changed",
        11 => "leader_changed",
        other => panic!("event kind {other} is not in the header"),
    }
}

/// What a submit or a retry returned: its status, the send's fields when
/// written, the detail's when written, and whether the send's tail is
/// intact.
fn with_cluster_send(sent: &abi::ClusterSent) -> Returned {
    let (status, send, detail) = sent;
    let mut results = BTreeMap::from([("tail".to_owned(), tail(send.tail_intact()))]);
    if let Some((attempt, to, epoch, sequence, lowest)) = abi::cluster_send_fields(send) {
        for (name, value) in [
            ("attempt", u64::from(attempt)),
            ("to", to),
            ("epoch", epoch),
            ("sequence", sequence),
            ("lowest_unanswered", lowest),
        ] {
            results.insert(name.to_owned(), Value::Integer(i128::from(value)));
        }
    }
    if let Some((code, value)) = abi::detail_fields(detail) {
        results.insert("code".to_owned(), Value::Integer(i128::from(code)));
        results.insert("value".to_owned(), Value::Integer(i128::from(value)));
    }
    Returned {
        status: Some(*status),
        results,
    }
}

/// Calls one of the Cluster client's functions (feature `cluster`,
/// karyos#698; FORMAT.md, Calls).
fn cluster_call(step: &Step, at: &str) -> Returned {
    let status_only = |status: i32| Returned {
        status: Some(status),
        results: BTreeMap::new(),
    };
    match step.function.as_str() {
        "karyos_cluster_client_open" => {
            let arguments = Arguments::new(
                step,
                &[
                    "client_id",
                    "leader",
                    "primary",
                    "standby",
                    "size",
                    "reserved",
                ],
                at,
            );
            let mut options = abi::cluster_client_options();
            options.client_id = arguments.narrow("client_id", 9);
            if let Some(leader) = arguments.integer("leader") {
                options.has_leader = 1;
                options.leader = u64::try_from(leader).unwrap();
            }
            options.primary = identity(&arguments, "primary", 17);
            if arguments.integer("standby").is_some() {
                options.has_standby = 1;
                options.standby = identity(&arguments, "standby", 0);
            }
            options.reserved = arguments.narrow("reserved", 0);
            let size = size_argument::<abi::ClusterClientOptions>(&arguments, "size");
            let (status, cluster) = abi::cluster_client_open_sized(&options, size);
            if status == 0 {
                with_handle(status, "cluster", cluster)
            } else {
                status_only(status)
            }
        }
        "karyos_cluster_client_close" => status_only(abi::cluster_client_close(handle_argument(
            step, "cluster", at,
        ))),
        "karyos_cluster_client_registered" => {
            let arguments = Arguments::new(
                step,
                &[
                    "cluster",
                    "epoch",
                    "sessions",
                    "window",
                    "response_bytes",
                    "ttl_ns",
                    "size",
                    "identity",
                    "generation",
                ],
                at,
            );
            let bounds = abi::ClusterBounds {
                size: 0,
                sessions: arguments.narrow("sessions", 4),
                window: arguments.narrow("window", 4),
                response_bytes: arguments.narrow("response_bytes", 64),
                ttl_ns: arguments.narrow("ttl_ns", 1_000_000),
            };
            let size = size_argument::<abi::ClusterBounds>(&arguments, "size");
            status_only(abi::cluster_client_registered_sized(
                arguments.handle("cluster"),
                arguments.narrow("epoch", 1),
                &bounds,
                size,
                &stamp_argument(&arguments),
            ))
        }
        "karyos_cluster_client_submit" => {
            let arguments = Arguments::new(step, &["cluster", "size"], at);
            let size = size_argument::<abi::ClusterSend>(&arguments, "size");
            with_cluster_send(&abi::cluster_client_submit_sized(
                arguments.handle("cluster"),
                size,
            ))
        }
        "karyos_cluster_client_retry" => {
            let arguments = Arguments::new(step, &["cluster", "sequence"], at);
            with_cluster_send(&abi::cluster_client_retry(
                arguments.handle("cluster"),
                arguments.narrow("sequence", 0),
            ))
        }
        "karyos_cluster_client_replied" => {
            let arguments = Arguments::new(
                step,
                &[
                    "cluster",
                    "epoch",
                    "sequence",
                    "attempt",
                    "identity",
                    "generation",
                    "reply",
                    "value",
                ],
                at,
            );
            let key = (
                arguments.narrow("epoch", 1),
                arguments.narrow("sequence", 0),
                arguments.narrow("attempt", 0),
            );
            status_only(abi::cluster_client_replied(
                arguments.handle("cluster"),
                key,
                &stamp_argument(&arguments),
                arguments.narrow("reply", 0),
                arguments.narrow("value", 0),
            ))
        }
        "karyos_cluster_client_leader_changed" => {
            let arguments =
                Arguments::new(step, &["cluster", "leader", "identity", "generation"], at);
            let leader = arguments
                .integer("leader")
                .map(|leader| u64::try_from(leader).unwrap());
            status_only(abi::cluster_client_leader_changed(
                arguments.handle("cluster"),
                leader,
                &stamp_argument(&arguments),
            ))
        }
        "karyos_cluster_client_timed_out" => {
            let arguments = Arguments::new(step, &["cluster", "epoch", "sequence", "attempt"], at);
            let key = (
                arguments.narrow("epoch", 1),
                arguments.narrow("sequence", 0),
                arguments.narrow("attempt", 0),
            );
            status_only(abi::cluster_client_timed_out(
                arguments.handle("cluster"),
                key,
            ))
        }
        "karyos_cluster_client_poll" => {
            let arguments = Arguments::new(step, &["cluster", "limit", "handler"], at);
            let on = match arguments.text("handler").as_deref() {
                None | Some("keep") => abi::OnClusterEvent::Keep,
                Some("reenter") => abi::OnClusterEvent::Reenter,
                Some(other) => panic!("{at}: `handler` is \"keep\" or \"reenter\", not {other:?}"),
            };
            let (status, delivered, events, reentered) = abi::cluster_client_poll(
                arguments.handle("cluster"),
                arguments.narrow("limit", 16),
                on,
            );
            assert_eq!(
                usize::try_from(delivered).unwrap(),
                events.len(),
                "{at}: the count is the handler's calls"
            );
            let names = statuses();
            let status_name = |code: i32| {
                names
                    .iter()
                    .find_map(|(name, value)| (*value == code).then(|| name.clone()))
                    .unwrap_or_else(|| panic!("{at}: status {code} is not in the header"))
            };
            let mut returned = with_count(status, "delivered", delivered);
            let kinds: Vec<&str> = events
                .iter()
                .map(|event| cluster_event_name(event.kind))
                .collect();
            let statuses: Vec<String> = events
                .iter()
                .map(|event| status_name(event.status))
                .collect();
            returned
                .results
                .insert("kinds".to_owned(), Value::Text(kinds.join(",")));
            returned
                .results
                .insert("statuses".to_owned(), Value::Text(statuses.join(",")));
            if let Some(last) = events.last() {
                for (name, value) in [
                    ("sequence", last.sequence),
                    ("value", last.value),
                    ("generation", last.generation),
                    ("to", last.to),
                    ("attempt", u64::from(last.attempt)),
                    ("reply", u64::from(last.reply)),
                    ("identity", u64::from(last.cluster[0])),
                ] {
                    returned
                        .results
                        .insert(name.to_owned(), Value::Integer(i128::from(value)));
                }
            }
            if let Some(code) = reentered {
                returned
                    .results
                    .insert("reentered".to_owned(), Value::Text(status_name(code)));
            }
            returned
        }
        "karyos_cluster_client_generation" => {
            let (status, generation) =
                abi::cluster_client_generation(handle_argument(step, "cluster", at));
            let mut returned = status_only(status);
            if status == 0 {
                returned.results.insert(
                    "generation".to_owned(),
                    Value::Integer(i128::from(generation)),
                );
            }
            returned
        }
        other => panic!("{at}: this runner does not know `{other}`"),
    }
}

/// Whether a scenario for ABI `wanted` runs against a library of ABI
/// `library` (FORMAT.md, Versions): the same major, and then for 1.0 and
/// later a minor not newer than the library's, before 1.0 the same minor
/// (a `0.y` minor may break).
fn runs(wanted: (u32, u32), library: (u32, u32)) -> bool {
    match (wanted, library) {
        ((0, minor), (0, library_minor)) => minor == library_minor,
        ((major, minor), (library_major, library_minor)) => {
            major == library_major && minor <= library_minor
        }
    }
}

/// What a runner targets: the step of its binding's SPEC and the features
/// it offers (FORMAT.md, Reporting).
struct Runner {
    step: usize,
    offered: BTreeSet<&'static str>,
    absent: BTreeSet<&'static str>,
    /// What it provides for `archive-replay`, when it offers it.
    archive: Option<archive_host::Provided>,
    /// What it provides for `incompatible-driver`, when it offers it.
    incompatible: Option<incompatible_host::Provided>,
}

impl Runner {
    /// A runner at `step` that declares each feature of [`FEATURES`]
    /// either offered or absent: a feature in neither list, or in both,
    /// is a failure (ADR-0073: the coverage map tells applicable, missing
    /// and unsupported features apart).
    fn new(step: usize, offered: &[&'static str], absent: &[&'static str]) -> Self {
        let offered: BTreeSet<&'static str> = offered.iter().copied().collect();
        let absent: BTreeSet<&'static str> = absent.iter().copied().collect();
        assert!(
            offered.is_disjoint(&absent),
            "a feature both offered and absent"
        );
        let declared: BTreeSet<&str> = offered.union(&absent).copied().collect();
        assert_eq!(
            declared,
            BTreeSet::from(FEATURES),
            "every feature is declared offered or absent"
        );
        Self {
            step,
            offered,
            absent,
            archive: None,
            incompatible: None,
        }
    }

    /// The reference runner: every step, and every feature but a TAI clock
    /// where the library has none (Linux only).
    fn reference() -> Self {
        let mut absent = vec!["archive-replay", "incompatible-driver", "remote-driver"];
        if !cfg!(target_os = "linux") {
            absent.push("tai-clock");
        }
        // The fault hook is in the library only with the feature
        // `test-hooks`, and never in a package (FORMAT.md, Fault hook).
        if !cfg!(all(feature = "test-hooks", not(karyos_package))) {
            absent.push("fault-hook");
        }
        let offered: Vec<&'static str> = FEATURES
            .into_iter()
            .filter(|feature| !absent.contains(feature))
            .collect();
        Self::new(STEPS.len() - 1, &offered, &absent)
    }

    /// The reference runner with what `archive-replay` needs, on Linux,
    /// where it provisions karyosd (FORMAT.md, Archive replays); as
    /// [`Runner::reference`] elsewhere.
    fn reference_with_archive() -> Self {
        let mut runner = Self::reference();
        // The stubs first: building one may take long, and the karyosd
        // client must not wait unserved meanwhile (karyos#820).
        if let Some(provided) = incompatible_host::provide() {
            runner.absent.remove("incompatible-driver");
            runner.offered.insert("incompatible-driver");
            runner.incompatible = Some(provided);
        }
        if let Some(provided) = archive_host::provide() {
            // The same karyosd serves both (FORMAT.md, Remote driver).
            for feature in ["archive-replay", "remote-driver"] {
                runner.absent.remove(feature);
                runner.offered.insert(feature);
            }
            runner.archive = Some(provided);
        }
        runner
    }

    /// Serves the karyosd client it provides, so that its heartbeat
    /// advances between the scenarios that use it (FORMAT.md, Remote
    /// driver; karyos#820): a client's heartbeat advances only when it is
    /// polled, and karyosd releases a client silent for its liveness
    /// timeout.
    fn serve_provided(&self) {
        if let Some(provided) = &self.archive {
            let _ = abi::client_poll(provided.client);
        }
    }

    /// The line a run prints after its pinning line (FORMAT.md,
    /// Reporting): its step and its declared features.
    fn declaration(&self) -> String {
        let list = |features: &BTreeSet<&str>| {
            if features.is_empty() {
                "none".to_owned()
            } else {
                features.iter().copied().collect::<Vec<_>>().join(" ")
            }
        };
        format!(
            "step {} offers {} absent {}",
            STEPS[self.step],
            list(&self.offered),
            list(&self.absent)
        )
    }
}

/// A scenario's outcome when it did not fail (a failure panics, naming the
/// file and line of the step).
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Passed,
    /// Its ABI version does not run against the library's.
    Skipped,
    /// It needs a feature the runner does not offer.
    Unsupported(String),
    /// Its `since` step is after the runner's.
    Later,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passed => f.write_str("passed"),
            Self::Skipped => f.write_str("skipped"),
            Self::Unsupported(feature) => write!(f, "unsupported {feature}"),
            Self::Later => f.write_str("later"),
        }
    }
}

/// Acquires the process-wide scenario execution guard shared by both the ABI
/// reference runner (`run`) and the semantic harness adapter
/// (`execute_via_reference_adapter`), so concurrent test threads never exceed
/// `KARYOS_MAX_DRIVERS` (karyos#1429). While waiting, invokes `on_wait` every
/// 20 ms so a runner holding a provided karyosd client keeps serving its
/// heartbeat (karyos#820, karyos#1433).
pub(crate) fn acquire_scenario_execution_guard<F: FnMut()>(
    mut on_wait: F,
) -> std::sync::MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    loop {
        match ONE_AT_A_TIME.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                on_wait();
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
}

/// Provisions the local scenario variables shared by the ABI reference runner
/// (`run`) and the semantic harness adapter (`execute_via_reference_adapter`):
/// the provided driver (for semantic scenarios without `embedded-driver`) and
/// the loopback network URIs (`network_uri` and `network_lanes_uri`, for
/// `embedded-network`). Must be called while the caller holds the shared
/// scenario execution guard; never acquires the guard itself.
pub(crate) fn provision_local_semantic_variables(
    scenario: &Scenario,
    semantic: bool,
    adapter: &mut semantic::Adapter,
    variables: &mut BTreeMap<String, Value>,
) {
    if semantic && !scenario.features.contains("embedded-driver") {
        variables.insert("driver".to_owned(), adapter.provided_driver());
    }
    if scenario.features.contains("embedded-network") {
        // A free loopback port for the scenario's own network channel.
        let port = test_port();
        variables.insert(
            "network_uri".to_owned(),
            Value::Text(format!("karyos:udp?endpoint=127.0.0.1:{port}")),
        );
        // The same endpoint, with four lanes where a network stream's
        // default is one (karyos#1429).
        variables.insert(
            "network_lanes_uri".to_owned(),
            Value::Text(format!("karyos:udp?endpoint=127.0.0.1:{port}|lanes=4")),
        );
    }
}

/// Substitutes bound variables in `step.arguments`.
pub(crate) fn bind_step_arguments(
    step: &Step,
    variables: &BTreeMap<String, Value>,
    at: &str,
) -> Step {
    let mut bound = step.clone();
    for argument in bound.arguments.values_mut() {
        if let Value::Variable(variable) = argument {
            *argument = variables
                .get(variable.as_str())
                .unwrap_or_else(|| panic!("{at}: `${variable}` is unbound"))
                .clone();
        }
    }
    bound
}

/// Executes a semantic-layer `op` step through `adapter` and checks its status
/// against `step.status`, returning the step's output map.
pub(crate) fn run_semantic_op_step(
    adapter: &mut semantic::Adapter,
    step: &Step,
    bound: &Step,
    at: &str,
) -> BTreeMap<String, Value> {
    check_answer(adapter.op(&step.function, &bound.arguments, at), step, at)
}

/// Checks an op's answer against `step.status`, returning its results.
pub(crate) fn check_answer(
    answer: semantic::Answer,
    step: &Step,
    at: &str,
) -> BTreeMap<String, Value> {
    match answer {
        semantic::Answer::Ok(results) => {
            assert_eq!(
                step.status.as_deref(),
                Some("ok"),
                "{at}: `ok`, expected {:?}",
                step.status
            );
            results
        }
        semantic::Answer::Status(got) => {
            assert_eq!(
                step.status.as_deref(),
                Some(got.as_str()),
                "{at}: status={got}"
            );
            BTreeMap::new()
        }
        semantic::Answer::StatusWith(got, results) => {
            assert_eq!(
                step.status.as_deref(),
                Some(got.as_str()),
                "{at}: status={got} {results:?}"
            );
            results
        }
    }
}

/// Checks `step.results` against `results` and binds any new variables.
pub(crate) fn check_step_results(
    step: &Step,
    results: &BTreeMap<String, Value>,
    variables: &mut BTreeMap<String, Value>,
    at: &str,
) {
    for (result, expected) in &step.results {
        let got = results
            .get(result)
            .unwrap_or_else(|| panic!("{at}: `{result}` was not written"));
        let (Expected::Equal(value) | Expected::AtLeast(value)) = expected;
        let wanted = match value {
            Value::Variable(variable) => match variables.get(variable) {
                Some(bound) => bound.clone(),
                None => {
                    assert!(
                        matches!(expected, Expected::Equal(_)),
                        "{at}: `{result}>=` takes a bound variable"
                    );
                    variables.insert(variable.clone(), got.clone());
                    continue;
                }
            },
            literal => literal.clone(),
        };
        match expected {
            Expected::Equal(_) => assert_eq!(*got, wanted, "{at}: `{result}`"),
            Expected::AtLeast(_) => match (got, &wanted) {
                (Value::Integer(got), Value::Integer(floor)) => {
                    assert!(got >= floor, "{at}: `{result}` {got} below {floor}");
                }
                other => panic!("{at}: `{result}>=` compares integers, got {other:?}"),
            },
        }
    }
}

fn run(
    scenario: &Scenario,
    statuses: &BTreeMap<String, i32>,
    library: (u32, u32),
    runner: &Runner,
) -> Outcome {
    let name = scenario.file.display();
    if !runs(scenario.abi, library) {
        return Outcome::Skipped;
    }
    if scenario.since.is_some_and(|since| since > runner.step) {
        return Outcome::Later;
    }
    if let Some(missing) = scenario
        .features
        .iter()
        .find(|feature| !runner.offered.contains(feature.as_str()))
    {
        // Only a feature the runner declared absent is unsupported.
        assert!(
            runner.absent.contains(missing.as_str()),
            "{name}: `{missing}` is neither offered nor declared absent"
        );
        return Outcome::Unsupported(missing.clone());
    }
    // One scenario at a time in this process (FORMAT.md, The provided
    // driver): the driver table holds `KARYOS_MAX_DRIVERS`, eight, a
    // scenario holds up to two at once, and the tests that run scenarios
    // run in parallel (karyos#1429). The guard is dropped after the
    // adapter, whose drop closes what the scenario opened, passed or
    // panicked, and a panic (a negative control's) leaves it usable.
    //
    // The wait for it serves the runner's karyosd client (karyos#820):
    // another test's scenario may hold the guard as long as a deadline of
    // the suite, as a negative control that waits for a message which
    // never comes does (karyos#1433), and a client left unserved that
    // long is released by karyosd.
    let _one_at_a_time = acquire_scenario_execution_guard(|| runner.serve_provided());
    let mut adapter = semantic::Adapter::new(statuses);
    let mut variables: BTreeMap<String, Value> = BTreeMap::new();
    let semantic = scenario
        .steps
        .first()
        .is_some_and(|step| step.layer == Layer::Semantic);
    provision_local_semantic_variables(scenario, semantic, &mut adapter, &mut variables);
    if scenario.features.contains("remote-driver") {
        let provided = runner
            .archive
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: remote-driver offered with nothing provided"));
        variables.insert(
            "remote_client".to_owned(),
            adapter.provided_client(provided.client),
        );
        variables.insert(
            "loopback_uri".to_owned(),
            Value::Text(provided.loopback_uri.clone()),
        );
    }
    if scenario.features.contains("incompatible-driver") {
        let provided = runner
            .incompatible
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: incompatible-driver offered with nothing provided"));
        variables.insert(
            "refusing_dir".to_owned(),
            Value::Text(provided.refusing.clone()),
        );
        variables.insert(
            "other_version_dir".to_owned(),
            Value::Text(provided.other_version.clone()),
        );
    }
    if scenario.features.contains("archive-replay") {
        let provided = runner
            .archive
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: archive-replay offered with nothing provided"));
        variables.insert(
            "archive_client".to_owned(),
            adapter.provided_client(provided.client),
        );
        variables.insert(
            "recording".to_owned(),
            Value::Integer(i128::from(provided.recording)),
        );
        variables.insert(
            "recording_end".to_owned(),
            Value::Integer(i128::from(provided.end)),
        );
    }
    for step in &scenario.steps {
        let at = format!("{name}:{}", step.line);
        let bound = bind_step_arguments(step, &variables, &at);
        let results = match step.layer {
            Layer::Abi => check_status(step, call(&bound, &at), statuses, &at),
            Layer::Semantic => run_semantic_op_step(&mut adapter, step, &bound, &at),
        };
        check_step_results(step, &results, &mut variables, &at);
    }
    adapter.close_all();
    Outcome::Passed
}

/// Checks an ABI-layer call's status against its `expect`; its results.
fn check_status(
    step: &Step,
    returned: Returned,
    statuses: &BTreeMap<String, i32>,
    at: &str,
) -> BTreeMap<String, Value> {
    match (&step.status, returned.status) {
        (Some(expected), Some(got)) => {
            let code = *statuses
                .get(expected)
                .unwrap_or_else(|| panic!("{at}: the header has no `{expected}`"));
            assert_eq!(
                got, code,
                "{at}: status {got}, expected {expected} ({code})"
            );
        }
        (None, None) => {}
        (Some(_), None) => panic!("{at}: `{}` returns no status", step.function),
        (None, Some(got)) => panic!("{at}: the status ({got}) is not checked"),
    }
    returned.results
}

/// The suite's files, by their path under `conformance/`, sorted: the
/// format, the index and the scenarios (FORMAT.md, Pinning).
fn suite_files() -> Vec<(String, PathBuf)> {
    let base = root().join("conformance");
    let mut files = vec![
        ("FORMAT.md".to_owned(), base.join("FORMAT.md")),
        ("index.txt".to_owned(), base.join("index.txt")),
    ];
    for entry in std::fs::read_dir(base.join("scenarios")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        files.push((format!("scenarios/{name}"), path));
    }
    files.sort();
    files
}

/// The suite's identity: SHA-256 over each file in path order, as its
/// path, a NUL, its length as 8 bytes big-endian and its bytes.
fn suite_identity(files: &[(String, Vec<u8>)]) -> String {
    let mut hash = sha256::Sha256::new();
    for (path, bytes) in files {
        hash.update(path.as_bytes());
        hash.update(&[0]);
        hash.update(&u64::try_from(bytes.len()).unwrap().to_be_bytes());
        hash.update(bytes);
    }
    hash.hex()
}

/// The line a run starts with (FORMAT.md, Pinning).
fn pinning(library: [u32; 3]) -> String {
    let files: Vec<(String, Vec<u8>)> = suite_files()
        .into_iter()
        .map(|(path, file)| (path, std::fs::read(file).unwrap()))
        .collect();
    let header = std::fs::read(root().join("include/karyos.h")).unwrap();
    format!(
        "suite {} header {} core {}.{}.{} karyos-ffi {}",
        suite_identity(&files),
        sha256::hex(&header),
        library[0],
        library[1],
        library[2],
        env!("CARGO_PKG_VERSION"),
    )
}

fn scenarios() -> Vec<Scenario> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(root().join("conformance/scenarios"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        files.len() <= MAX_SCENARIOS,
        "over {MAX_SCENARIOS} scenarios"
    );
    files.sort();
    for file in &files {
        assert_eq!(
            file.extension().and_then(|e| e.to_str()),
            Some("kcs"),
            "{}: scenarios end in .kcs",
            file.display()
        );
    }
    files.iter().map(|file| parse(file)).collect()
}

/// The coverage map: each row's scenario ids, or `None` while pending or
/// outside a portable runner's reach.
type Index = BTreeMap<String, Option<Vec<String>>>;

/// Whether `covered`, the text after a row's `:`, is a `pending` row that
/// names the issue that closes it, `pending issue <N> <reason>` (FORMAT.md,
/// Index). The issue is quantstratum/karyos's; `#` would start a comment.
fn pending_names_an_issue(covered: &str) -> bool {
    let mut words = covered.split_whitespace();
    words.next() == Some("pending")
        && words.next() == Some("issue")
        && words
            .next()
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        && words.next().is_some()
}

/// Parses `index.txt` (FORMAT.md, Index).
fn parse_index(text: &str) -> Result<Index, String> {
    let mut rows = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        let at = number + 1;
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let (row, covered) = line
            .split_once(':')
            .ok_or_else(|| format!("index.txt:{at}: no `:`"))?;
        let (row, covered) = (row.trim(), covered.trim());
        if row.is_empty() {
            return Err(format!("index.txt:{at}: empty row name"));
        }
        let first = covered.split_whitespace().next();
        let ids = match first {
            Some("pending") if pending_names_an_issue(covered) => None,
            Some("pending") => {
                return Err(format!(
                    "index.txt:{at}: `pending` names no issue (`pending issue <N> <reason>`)"
                ));
            }
            // Covered by a test a portable runner cannot be: the reason
            // and the test follow.
            Some("outside") if covered.split_whitespace().nth(1).is_some() => None,
            Some("outside") => return Err(format!("index.txt:{at}: `outside` with no reason")),
            Some(_) => Some(covered.split_whitespace().map(str::to_owned).collect()),
            None => return Err(format!("index.txt:{at}: no ids and not pending")),
        };
        if rows.insert(row.to_owned(), ids).is_some() {
            return Err(format!("index.txt:{at}: row `{row}` repeated"));
        }
    }
    Ok(rows)
}

/// The two-way check of the index against the scenarios' `(id, covers)`
/// (FORMAT.md, Index): ids are unique; every id a row lists exists and
/// covers exactly that row; every scenario is listed by its row.
fn check_index(scenarios: &[(String, String)], index: &Index) -> Result<(), String> {
    let mut covers = BTreeMap::new();
    for (id, row) in scenarios {
        if covers.insert(id.as_str(), row.as_str()).is_some() {
            return Err(format!("id {id} repeated"));
        }
    }
    for (row, covered) in index {
        for id in covered.iter().flatten() {
            match covers.get(id.as_str()) {
                None => return Err(format!("row `{row}` lists unknown scenario {id}")),
                Some(own) if own != row => {
                    return Err(format!("row `{row}` lists {id}, which covers `{own}`"));
                }
                Some(_) => {}
            }
        }
    }
    for (id, row) in scenarios {
        let listed = index
            .get(row)
            .ok_or_else(|| format!("{id} covers `{row}`, which index.txt has no row for"))?;
        if !listed.iter().flatten().any(|listed| listed == id) {
            return Err(format!("{id} covers `{row}`, whose row does not list it"));
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
#[allow(
    clippy::print_stdout,
    reason = "the run's report: its pinning line and each outcome (FORMAT.md, Reporting)"
)]
fn every_scenario_passes_at_the_library_abi_version() {
    let statuses = statuses();
    let (status, [major, minor, patch]) = abi::abi_version_with([false; 3]);
    assert_eq!(status, statuses["KARYOS_OK"]);
    let (major, minor, patch) = (major.unwrap(), minor.unwrap(), patch.unwrap());
    assert!(
        suite_runs_on([major, minor, patch]),
        "ABI {major}.{minor}.{patch} is outside this suite's (FORMAT.md, Versions)"
    );
    // The run's identities come first (FORMAT.md, Pinning).
    println!("{}", pinning([major, minor, patch]));
    let runner = Runner::reference_with_archive();
    for feature in &runner.offered {
        assert!(
            feature_runs_on(feature, [major, minor, patch]),
            "`{feature}` is offered below its ABI floor (FORMAT.md, Versions)"
        );
    }
    println!("{}", runner.declaration());
    let scenarios = scenarios();
    assert!(!scenarios.is_empty());
    for scenario in &scenarios {
        runner.serve_provided();
        let outcome = run(scenario, &statuses, (major, minor), &runner);
        println!("{} {outcome}", scenario.id);
        // Every scenario targets this library's ABI and a step the
        // reference runner covers, so none may be skipped here; only a TAI
        // clock may be missing, off Linux.
        match outcome {
            Outcome::Passed => {}
            // Off Linux, the TAI clock and the Archive replays are absent.
            Outcome::Unsupported(feature)
                if [
                    "tai-clock",
                    "archive-replay",
                    "incompatible-driver",
                    "remote-driver",
                ]
                .contains(&feature.as_str())
                    && !cfg!(target_os = "linux") => {}
            // The fault hook only with the feature `test-hooks`.
            Outcome::Unsupported(feature)
                if feature == "fault-hook" && runner.absent.contains("fault-hook") => {}
            other => panic!("{}: {other}", scenario.id),
        }
    }
}

/// The Cluster scenarios are behind their own feature (karyos#698): a
/// runner whose binding has no Cluster client declares `cluster` absent,
/// every scenario that needs it is reported `unsupported cluster`, and no
/// other scenario calls a Cluster function, so the rest of the suite runs
/// and passes as it does without them.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_suite_passes_where_the_cluster_feature_is_absent() {
    let statuses = statuses();
    let (_, [major, minor, _]) = abi::abi_version_with([false; 3]);
    let library = (major.unwrap(), minor.unwrap());
    let mut runner = Runner::reference();
    runner.offered.remove("cluster");
    runner.absent.insert("cluster");
    let mut clustered = 0;
    for scenario in scenarios() {
        let calls_cluster = scenario.steps.iter().any(|step| {
            step.function.starts_with("karyos_cluster_") || step.function.starts_with("cluster.")
        });
        if scenario.features.contains("cluster") {
            clustered += 1;
            assert_eq!(
                run(&scenario, &statuses, library, &runner),
                Outcome::Unsupported("cluster".to_owned()),
                "{}",
                scenario.id
            );
        } else {
            assert!(
                !calls_cluster,
                "{}: calls the Cluster client without `feature cluster`",
                scenario.id
            );
        }
    }
    // Eleven `call` scenarios, their eight counterparts and the three of
    // the event handler.
    assert_eq!(clustered, 22, "the Cluster scenarios");
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_index_maps_every_scenario_and_every_id_exists() {
    let scenarios: Vec<(String, String)> = scenarios()
        .into_iter()
        .map(|scenario| (scenario.id, scenario.covers))
        .collect();
    let text = std::fs::read_to_string(root().join("conformance/index.txt")).unwrap();
    let index = parse_index(&text).unwrap();
    check_index(&scenarios, &index).unwrap();
}

/// The negative controls of the B2 scenarios (karyos#1429): each passes as
/// written, and fails once the behaviour it checks is broken, which each
/// control does by rewriting the scenario so that it meets a driver, a
/// stream or a binding without that behaviour. The remote ones run on a
/// karyosd of their own, whose streams no other scenario has added; off
/// Linux they are unsupported, as in the suite.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn each_b2_scenario_fails_when_its_behaviour_is_broken() {
    let statuses = statuses();
    let (status, [major, minor, _]) = abi::abi_version_with([false; 3]);
    assert_eq!(status, statuses["KARYOS_OK"]);
    let library = (major.unwrap(), minor.unwrap());
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_mut, reason = "the karyosd is provisioned on Linux only")
    )]
    let mut runner = Runner::reference();
    #[cfg(target_os = "linux")]
    {
        runner.archive = archive_host::provide_with("broken", None);
        for feature in ["archive-replay", "remote-driver"] {
            runner.absent.remove(feature);
            runner.offered.insert(feature);
        }
    }
    let remote = runner.archive.is_some();
    // Each scenario, whether it needs the remote driver, and the rewrites
    // that break what it checks: (the behaviour broken, `from`, `to`),
    // every `from` occurring in the scenario and becoming `to`.
    type Breaks = &'static [(&'static str, &'static str, &'static str)];
    let controls: [(&str, bool, Breaks); 8] = [
        (
            "op-network-channel.kcs",
            false,
            &[
                (
                    "a driver without its network",
                    "op driver.create_networked",
                    "op driver.create",
                ),
                (
                    "the two messages delivered in the other order",
                    "payload=\"first\"\nexpect ok lane=0 position=$first\nop publication.offer publication=$publication payload=\"second\"",
                    "payload=\"second\"\nexpect ok lane=0 position=$first\nop publication.offer publication=$publication payload=\"first\"",
                ),
            ],
        ),
        (
            "op-network-lanes.kcs",
            false,
            &[
                (
                    "an offer on another lane than it names",
                    "lane=2 payload=\"two\"",
                    "lane=1 payload=\"two\"",
                ),
                (
                    "a fragmented message cut to its first fragment",
                    "lane=0 length=4000",
                    "lane=0 length=1000",
                ),
                (
                    "a lane's order reversed",
                    "payload=\"zero first\"\nexpect ok lane=0 position=$start\nop publication.offer publication=$publication lane=0 payload=\"zero second\"",
                    "payload=\"zero second\"\nexpect ok lane=0 position=$start\nop publication.offer publication=$publication lane=0 payload=\"zero first\"",
                ),
            ],
        ),
        (
            "op-network-guarded.kcs",
            true,
            &[(
                "a guard without a rate limit",
                "stream_id=27",
                "stream_id=23",
            )],
        ),
        (
            "op-network-scheduled.kcs",
            true,
            &[(
                "a network stream that is not timed",
                "stream_id=28",
                "stream_id=26",
            )],
        ),
        // karyos#1455: what a poll reports besides its messages, of a
        // reader the provided driver's publication lapped.
        (
            "op-poll-report-resumed.kcs",
            false,
            &[
                (
                    "a reader that was not lapped",
                    "count=270 length=1000\nexpect ok first=$after position=$newest",
                    "count=3 length=1000\nexpect ok first=$after position=$newest",
                ),
                (
                    "a rejoin told as a close",
                    "detail=\"resumed\"",
                    "detail=\"closed\"",
                ),
                (
                    "a report of another lane",
                    "lane=0 image_id=0",
                    "lane=1 image_id=0",
                ),
                (
                    "a report of another session than its messages'",
                    "session_id=$session",
                    "session_id=0",
                ),
                (
                    "a lost range that starts past its first message",
                    "from=$lost",
                    "from=$newest",
                ),
                ("an empty range", "to>=$after", "to=$lost"),
                (
                    "a range that ends at the start of a message the stream no longer holds",
                    "from=$lost to>=$after",
                    "from=$lost to=$early",
                ),
                (
                    "a range that ends with that message",
                    "from=$lost to>=$after",
                    "from=$lost to=$after",
                ),
                (
                    "a resume below the last message lost",
                    "resume>=$newest",
                    "resume=$newest",
                ),
                (
                    "a report kept for a later call",
                    "expect ok delivered=0 kind=\"none\"",
                    "expect ok delivered=0 kind=\"overrun\"",
                ),
            ],
        ),
        (
            "op-poll-report-closed.kcs",
            false,
            &[
                (
                    "a reader that rejoins at the head",
                    "role=1 rejoin=1",
                    "role=1 rejoin=0",
                ),
                (
                    "a reader that was not lapped",
                    "count=270 length=1000",
                    "count=3 length=1000",
                ),
                (
                    "a lost range that starts past its first message",
                    "from=$lost to>=$after",
                    "from=$after to>=$after",
                ),
                (
                    "a report of another session than its messages'",
                    "session_id=$session",
                    "session_id=0",
                ),
                ("an empty range", "to>=$after", "to=$lost"),
                (
                    "a range that ends with the thirtieth message",
                    "to>=$after",
                    "to=$after",
                ),
                (
                    "a close told as a rejoin",
                    "detail=\"closed\"",
                    "detail=\"resumed\"",
                ),
                (
                    "a close reported twice",
                    "expect status=closed_by_overrun kind=\"none\"",
                    "expect status=closed_by_overrun kind=\"overrun\"",
                ),
            ],
        ),
        // karyos#1433: delivery on lanes 1 to 3 of a karyos:ipc stream of
        // the runner's karyosd, to a subscription of every lane. Its last
        // break waits the whole deadline of `until` too, but the client
        // that waits is the karyosd client, which each poll serves.
        (
            "op-remote-lanes-every.kcs",
            true,
            &[
                (
                    "a message read on another lane than it was offered on",
                    "last=\"two first\" last_lane=2",
                    "last=\"two first\" last_lane=1",
                ),
                (
                    "a lane's order reversed",
                    "payload=\"two second\"\nexpect ok lane=2\nop publication.offer publication=$publication lane=2 payload=\"two third\"",
                    "payload=\"two third\"\nexpect ok lane=2\nop publication.offer publication=$publication lane=2 payload=\"two second\"",
                ),
                (
                    "a fragmented message cut to its first fragment",
                    "lane=3 length=4000",
                    "lane=3 length=1000",
                ),
                (
                    "a subscription of lane 0 alone",
                    "op subscription.add_every_lane",
                    "op subscription.add",
                ),
            ],
        ),
        // karyos#1433: delivery on lanes 1 to 3, to a subscription of
        // every lane. Last of the controls, and its first break last of
        // its own: a subscription of lane 0 alone waits the whole deadline
        // of `until` for a message of lane 1, and through that wait
        // nothing serves the runner's karyosd client, which the scenarios
        // above need.
        (
            "op-network-lanes-every.kcs",
            false,
            &[
                (
                    "a message read on another lane than it was offered on",
                    "last=\"two first\" last_lane=2",
                    "last=\"two first\" last_lane=1",
                ),
                (
                    "a lane's order reversed",
                    "payload=\"two second\"\nexpect ok lane=2\nop publication.offer publication=$publication lane=2 payload=\"two third\"",
                    "payload=\"two third\"\nexpect ok lane=2\nop publication.offer publication=$publication lane=2 payload=\"two second\"",
                ),
                (
                    "a fragmented message cut to its first fragment",
                    "lane=3 length=4000",
                    "lane=3 length=1000",
                ),
                (
                    "a subscription of lane 0 alone",
                    "op subscription.add_every_lane",
                    "op subscription.add",
                ),
            ],
        ),
    ];
    for (file, needs_remote, breaks) in controls {
        let path = root().join("conformance/scenarios").join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        let outcome = |text: &str| {
            let scenario = parse_text(text, &path, &statuses);
            runner.serve_provided();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(&scenario, &statuses, library, &runner)
            }))
        };
        if needs_remote && !remote {
            assert_eq!(
                outcome(&text).unwrap(),
                Outcome::Unsupported("remote-driver".to_owned()),
                "{file}"
            );
            continue;
        }
        assert_eq!(outcome(&text).unwrap(), Outcome::Passed, "{file}");
        for (behaviour, from, to) in breaks {
            assert!(text.contains(from), "{file}: no `{from}`");
            let broken = text.replace(from, to);
            assert!(outcome(&broken).is_err(), "{file} passed with {behaviour}");
        }
    }
}

#[test]
fn the_index_check_refuses_a_map_that_lies() {
    let scenarios = [
        ("a".to_owned(), "row a".to_owned()),
        ("b".to_owned(), "row b".to_owned()),
    ];
    let check = |text: &str| parse_index(text).and_then(|index| check_index(&scenarios, &index));
    assert_eq!(
        check("row a: a\nrow b: b\nrow c: pending issue 700 the first released header\n"),
        Ok(())
    );
    assert_eq!(
        check("row a: a\nrow b: b\nrow c: outside no portable runner; src/x.rs a_test\n"),
        Ok(())
    );
    for lie in [
        // A row listing a scenario that covers another row (the probe of
        // the #469 review).
        "row a: a\nrow b: b\nrow c: a\n",
        "row a: a b\nrow b: b\n",
        // A scenario its row does not list, or with no row at all.
        "row a: a\nrow b: pending issue 700 the first released header\n",
        "row a: a\nrow b: outside no portable runner\n",
        "row a: a\n",
        // An unknown id, a repeated row, a row with nothing after `:`,
        // `pending` with no batch, a line without `:`; `pending` without
        // an issue, or with an issue and no reason, or a `#` reference,
        // which the comment cuts; `outside` with no reason.
        "row a: a z\nrow b: b\n",
        "row a: a\nrow a: a\nrow b: b\n",
        "row a: a\nrow b: b\nrow c:\n",
        "row a: a\nrow b: b\nrow c: pending\n",
        "row a: a\nrow b: b\nrow c\n",
        "row a: a\nrow b: b\nrow c: pending F4\n",
        "row a: a\nrow b: b\nrow c: pending issue 700\n",
        "row a: a\nrow b: b\nrow c: pending issue 7x0 the header\n",
        "row a: a\nrow b: b\nrow c: pending quantstratum/karyos#700 the header\n",
        "row a: a\nrow b: b\nrow c: outside\n",
    ] {
        assert!(check(lie).is_err(), "accepted:\n{lie}");
    }
    let repeated = [
        ("a".to_owned(), "row a".to_owned()),
        ("a".to_owned(), "row a".to_owned()),
    ];
    let index = parse_index("row a: a\n").unwrap();
    assert!(check_index(&repeated, &index).is_err());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_parser_refuses_what_the_format_does_not_allow() {
    let at = "test";
    assert_eq!(
        tokens(r#"expect text="a \"b\" # c" # comment"#, at),
        ["expect", r#"text="a \"b\" # c""#]
    );
    assert_eq!(
        value(r#""a \"b\" \\""#, 1, at),
        Value::Text(r#"a "b" \"#.to_owned())
    );
    assert_eq!(value("-1", 1, at), Value::Integer(-1));
    assert_eq!(value("$x", 1, at), Value::Variable("x".to_owned()));
    assert_eq!(value("null", 1, at), Value::Null);
    // Tabs separate tokens like spaces.
    assert_eq!(tokens("call\tf  x=1\t", at), ["call", "f", "x=1"]);
    let statuses = statuses();
    let file = Path::new("test.kcs");
    let parse = |text: &str| parse_text(text, file, &statuses);
    // Blank and comment lines may come before `format`.
    assert_eq!(
        parse("\n  # a comment\n\nformat 1\nid a\nabi 0.1\ncovers \"r\"\ncall f\nexpect\n").id,
        "a"
    );
    for broken in [
        "id x\nformat 1\n",
        "format 3\n",
        "format 1\nid a\nabi 0.1\ncovers \"r\"\ncall f\ncall g\n",
        "format 1\nid a\nabi 0.1\ncovers \"r\"\nexpect KARYOS_OK\n",
        "format 1\nid a\nabi 0.1\ncovers \"r\"\ncall f\n",
        "format 1\nid a\nabi zero\ncovers \"r\"\ncall f\nexpect\n",
        "format 1\nid a\nabi 0.1\ncovers \"r\"\ncall f x=1 x=2\nexpect\n",
        "format 1\nid a\nabi 0.1\ncovers \"r\"\nbogus\n",
    ] {
        let parsed = std::panic::catch_unwind(|| parse(broken));
        assert!(parsed.is_err(), "accepted:\n{broken}");
    }
    // A poll's handler is one of three, named, and needs its feature.
    let handled = |features: &str, step: &str| {
        format!("format 2\nid a\nabi 0.1\ncovers \"r\"\nsince B1\n{features}op {step}\nexpect ok\n")
    };
    for (features, op) in [
        (
            "feature poll-handler\n",
            "subscription.poll_handler subscription=$s",
        ),
        (
            "feature cluster\nfeature cluster-poll-handler\n",
            "cluster.poll_handler cluster=$c",
        ),
    ] {
        for handler in handler::ACTIONS {
            parse(&handled(features, &format!("{op} handler=\"{handler}\"")));
        }
        parse(&handled(
            features,
            &format!("{op} handler=\"fail\" fail_at=2"),
        ));
        let last = features.trim_end().lines().last().unwrap();
        let without = features.replace(&format!("{last}\n"), "");
        for broken in [
            handled(features, op),
            handled(features, &format!("{op} handler=\"panic\"")),
            handled(features, &format!("{op} handler=1")),
            handled(features, &format!("{op} handler=\"keep\" fail_at=2")),
            handled(features, &format!("{op} handler=\"fail\" fail_at=0")),
            handled(features, &format!("{op} handler=\"fail\" fail_at=\"b\"")),
            handled(&without, &format!("{op} handler=\"keep\"")),
        ] {
            let parsed = std::panic::catch_unwind(|| parse(&broken));
            assert!(parsed.is_err(), "accepted:\n{broken}");
        }
    }
}

/// A `released` scenario (FORMAT.md, Released headers) is checked against
/// its header's struct manifest: a size that differs from it, a sized
/// struct left at the runner's size, a struct or a manifest the release
/// lacks, a call that passes a struct the scenario cannot size, and a
/// version of another `abi` all fail it. The table of calls names only
/// functions the runner calls and structs the header declares.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_released_scenario_is_checked_against_its_struct_manifest() {
    let current = std::fs::read_to_string(root().join("abi/manifest.txt")).unwrap();
    let declared = manifest_sizes(&current, "abi/manifest.txt");
    // Each call is one the runner makes: its name also opens a match arm.
    let source = std::fs::read_to_string(root().join("tests/conformance.rs")).unwrap();
    for (function, _) in RELEASED_CALLS {
        assert!(
            [" =>", " |"]
                .iter()
                .any(|after| source.contains(&format!("\n        \"{function}\"{after}")))
                || source.contains(&format!("| \"{function}\" =>")),
            "{function}: not a call of the runner"
        );
    }
    for (function, sized) in RELEASED_CALLS {
        for (_, c_struct) in *sized {
            assert!(
                declared.contains_key(*c_struct),
                "{function}: no struct `{c_struct}`"
            );
        }
    }
    let released = released_sizes("0.1.7", "test");
    assert_eq!(released.get("karyos_driver_options"), Some(&80));
    let statuses = statuses();
    let file = Path::new("test.kcs");
    let parse = |text: &str| parse_text(text, file, &statuses);
    let scenario = |released: &str, step: &str| {
        format!(
            "format 2\nid a\nabi 0.1\nsince B0\nreleased {released}\ncovers \"r\"\n{step}\nexpect KARYOS_OK\n"
        )
    };
    let accepted = parse(&scenario("0.1.7", "call karyos_driver_create size=80"));
    assert_eq!(accepted.released.as_deref(), Some("0.1.7"));
    // Its options are initialised at the released size, not this header's.
    let step = &accepted.steps[0];
    assert!(step.released);
    assert_eq!(init_size::<abi::DriverOptions>(step, 56), 56);
    let current = parse(
        "format 2\nid a\nabi 0.1\nsince B0\ncovers \"r\"\ncall karyos_driver_create size=56\nexpect KARYOS_OK\n",
    );
    assert!(!current.steps[0].released);
    assert_eq!(
        init_size::<abi::DriverOptions>(&current.steps[0], 56),
        size_of::<abi::DriverOptions>()
    );
    // A function without a sized struct needs no size.
    parse(&scenario("0.1.7", "call karyos_abi_version"));
    for broken in [
        // The size differs from the manifest's.
        scenario("0.1.7", "call karyos_driver_create size=88"),
        scenario(
            "0.1.7",
            "call karyos_publication_offer_with publication=1 payload=\"x\" size=16 accepted_size=24",
        ),
        // A sized struct left at the runner's header's size.
        scenario("0.1.7", "call karyos_driver_create"),
        // A call that passes a struct at the runner's own size.
        scenario("0.1.7", "call karyos_client_add_subscription_as client=1 stream_id=7"),
        scenario("0.1.7", "call karyos_cluster_client_retry cluster=1"),
        scenario("0.1.7", "call karyos_subscription_poll subscription=1"),
        // A struct the released header does not declare.
        scenario("0.1.7", "call karyos_cluster_client_open size=96"),
        scenario("0.1.7", "call karyos_unknown"),
        // No such release, or one of another abi.
        scenario("0.1.6", "call karyos_driver_create size=80"),
        scenario("0.2.0", "call karyos_driver_create size=80"),
        scenario("0.1", "call karyos_driver_create size=80"),
        // The semantic layer has no sized structs to check.
        "format 2\nid a\nabi 0.1\nsince B0\nreleased 0.1.7\ncovers \"r\"\nop library.version\nexpect ok\n".to_owned(),
        // Format 1 has no `released`.
        "format 1\nid a\nabi 0.1\nreleased 0.1.7\ncovers \"r\"\ncall karyos_driver_create size=80\nexpect KARYOS_OK\n".to_owned(),
    ] {
        let parsed = std::panic::catch_unwind(|| parse(&broken));
        assert!(parsed.is_err(), "accepted:\n{broken}");
    }
}

/// Format 2 (FORMAT.md): full 64-bit values, `since` and `feature`, one
/// layer per scenario, the op table and its outcomes, and the bounds.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn format_2_is_parsed_strictly_and_within_its_bounds() {
    let at = "test";
    // Format 1 is signed only; format 2 carries every u64 and i64.
    assert_eq!(
        value("18446744073709551615", 2, at),
        Value::Integer(i128::from(u64::MAX))
    );
    assert_eq!(
        value("-9223372036854775808", 2, at),
        Value::Integer(i128::from(i64::MIN))
    );
    for (token, format) in [
        ("9223372036854775808", 1),
        ("18446744073709551616", 2),
        ("-9223372036854775809", 2),
    ] {
        assert!(
            std::panic::catch_unwind(|| value(token, format, at)).is_err(),
            "accepted {token} in format {format}"
        );
    }
    let statuses = statuses();
    let file = Path::new("test.kcs");
    let parse = |text: &str| parse_text(text, file, &statuses);
    let head = "format 2\nid a\nabi 0.1\ncovers \"r\"\nsince B1\n";
    let ok = parse(&format!(
        "{head}feature embedded-driver\nop driver.create\nexpect ok driver=$d\n\
         op clock.now domain=\"monotonic\"\nexpect ok now=$n\n\
         op clock.now domain=\"monotonic\"\nexpect ok now>=$n\n\
         op driver.close driver=$d\nexpect status=busy\n"
    ));
    assert_eq!((ok.format, ok.since), (2, Some(1)));
    // An Archive's refusal may check its code.
    let refused = parse(&format!(
        "{head}feature archive-replay\nop archive.stop_replay archive=$a replay=1\n\
         expect status=refused code=3\n"
    ));
    assert_eq!(
        refused.steps[0].results["code"],
        Expected::Equal(Value::Integer(3))
    );
    assert_eq!(
        ok.steps[2].results["now"],
        Expected::AtLeast(Value::Variable("n".to_owned()))
    );
    // The ABI layer of format 2: a handle past the signed range.
    let abi = parse(&format!(
        "{head}call karyos_publication_close publication=18446744073709551615\n\
         expect KARYOS_E_INVALID_HANDLE\n"
    ));
    assert_eq!(abi.steps[0].layer, Layer::Abi);
    let many_steps = format!(
        "{head}{}",
        "op library.version\nexpect ok\n".repeat(MAX_STEPS + 1)
    );
    let long_line = format!(
        "{head}# {}\nop library.version\nexpect ok\n",
        "x".repeat(MAX_LINE_BYTES)
    );
    let many_tokens = format!(
        "{head}op library.version {}\nexpect ok\n",
        "a=1 ".repeat(MAX_TOKENS)
    );
    let big_file = format!(
        "{head}op library.version\nexpect ok\n{}",
        "#\n".repeat(MAX_FILE_BYTES)
    );
    let many_variables: String = (0..=MAX_VARIABLES)
        .map(|n| format!("op clock.now domain=\"monotonic\"\nexpect ok now=$v{n}\n"))
        .collect();
    for (broken, why) in [
        // `since` is required in format 2 and not allowed in format 1.
        (
            "format 2\nid a\nabi 0.1\ncovers \"r\"\nop library.version\nexpect ok\n".to_owned(),
            "needs `since`",
        ),
        (
            "format 1\nid a\nabi 0.1\ncovers \"r\"\nsince B1\ncall f\nexpect\n".to_owned(),
            "`since` is format 2",
        ),
        // An unknown step, feature, op, argument, result or status.
        (
            "format 2\nid a\nabi 0.1\ncovers \"r\"\nsince B0b\nop library.version\nexpect ok\n"
                .to_owned(),
            "unknown step",
        ),
        (
            format!("{head}feature wings\nop library.version\nexpect ok\n"),
            "unknown feature",
        ),
        (format!("{head}op library.fly\nexpect ok\n"), "unknown op"),
        (
            format!("{head}op library.version speed=1\nexpect ok\n"),
            "takes no argument",
        ),
        (
            format!("{head}op library.version\nexpect ok build=1\n"),
            "has no result",
        ),
        (
            format!("{head}op library.version\nexpect status=on_fire\n"),
            "no status of the header",
        ),
        // `invalid_handle` is no op outcome; a status takes no results;
        // an op expects `ok` or `status=`.
        (
            format!("{head}op library.version\nexpect status=invalid_handle\n"),
            "is no op outcome",
        ),
        (
            format!("{head}op library.version\nexpect status=closed major=0\n"),
            "expects no results",
        ),
        (
            format!("{head}op library.version\nexpect KARYOS_OK\n"),
            "`ok` or `status=<name>`",
        ),
        // An op without the feature it needs, an object passed as a
        // literal, a required argument left out.
        (
            format!("{head}op driver.create\nexpect ok\n"),
            "needs `feature embedded-driver`",
        ),
        (
            format!("{head}op clock.now domain=\"tai\"\nexpect ok\n"),
            "needs `feature tai-clock`",
        ),
        (
            format!("{head}op clock.now domain=\"wall\"\nexpect ok\n"),
            "`domain` is one of",
        ),
        // Only an Archive's refusal carries a result, and only `code`.
        (
            format!(
                "{head}feature archive-replay\nop archive.close archive=$a\nexpect status=refused code=2\n"
            ),
            "expects no results",
        ),
        (
            format!(
                "{head}feature archive-replay\nop archive.stop_replay archive=$a replay=1\n\
                 expect status=refused reason=2\n"
            ),
            "expects no results",
        ),
        (
            format!(
                "{head}feature archive-replay\nop archive.replay archive=$a recording=1 \
                 target_stream_id=1 rate=\"fast\"\nexpect ok\n"
            ),
            "`rate` is one of",
        ),
        (
            format!("{head}op archive.close archive=$a\nexpect ok\n"),
            "needs `feature archive-replay`",
        ),
        (
            format!(
                "{head}feature embedded-driver\nop driver.create\nexpect ok driver=$d\n\
                 op driver.start driver=$d idle_strategy=\"nap\"\nexpect ok\n"
            ),
            "`idle_strategy` is one of",
        ),
        (
            format!("{head}op client.poll client=1\nexpect ok\n"),
            "passed as a variable",
        ),
        (
            format!("{head}feature claim-retry\nop publication.claim publication=$p\nexpect ok\n"),
            "needs `length`",
        ),
        // `call` and `op` in one scenario; `op` and `>=` in format 1; a
        // feature after a step.
        (
            format!(
                "{head}op library.version\nexpect ok\ncall karyos_abi_version\nexpect KARYOS_OK\n"
            ),
            "`call` and `op` in one scenario",
        ),
        (
            "format 1\nid a\nabi 0.1\ncovers \"r\"\nop library.version\nexpect ok\n".to_owned(),
            "`op` is format 2",
        ),
        (
            "format 1\nid a\nabi 0.1\ncovers \"r\"\ncall f\nexpect x>=1\n".to_owned(),
            "`>=` is format 2",
        ),
        (
            format!("{head}op library.version\nexpect ok\nfeature conflation\n"),
            "`feature` after a step",
        ),
        // The bounds.
        (many_steps, "steps"),
        (long_line, "bytes"),
        (many_tokens, "tokens"),
        (big_file, "bytes"),
        (format!("{head}{many_variables}"), "variables"),
    ] {
        let parsed = std::panic::catch_unwind(|| parse(&broken));
        let message = parsed.err().map(|panic| match panic.downcast::<String>() {
            Ok(message) => *message,
            Err(panic) => panic
                .downcast::<&str>()
                .map(|m| (*m).to_owned())
                .unwrap_or_default(),
        });
        assert!(
            message
                .as_deref()
                .is_some_and(|message| message.contains(why)),
            "{why}: got {message:?} for\n{}",
            &broken[..broken.len().min(300)]
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_scenario_is_skipped_unsupported_or_later_but_never_passed_by_default() {
    let statuses = statuses();
    let step = Step {
        line: 1,
        layer: Layer::Abi,
        function: "karyos_abi_version".to_owned(),
        arguments: BTreeMap::new(),
        status: Some("KARYOS_OK".to_owned()),
        results: BTreeMap::new(),
        released: false,
    };
    let scenario = |abi, since, feature: Option<&str>| Scenario {
        file: PathBuf::from("test.kcs"),
        format: 2,
        id: "test".to_owned(),
        abi,
        covers: "abi version".to_owned(),
        since,
        features: feature.into_iter().map(str::to_owned).collect(),
        released: None,
        steps: vec![step.clone()],
    };
    let reference = Runner::reference();
    let run =
        |scenario: &Scenario, library, runner: &Runner| run(scenario, &statuses, library, runner);
    assert_eq!(
        run(&scenario((0, 1), None, None), (0, 1), &reference),
        Outcome::Passed
    );
    // Before 1.0 a minor may break: only the same `0.y` runs.
    assert_eq!(
        run(&scenario((0, 1), None, None), (0, 2), &reference),
        Outcome::Skipped
    );
    assert_eq!(
        run(&scenario((0, 2), None, None), (0, 1), &reference),
        Outcome::Skipped
    );
    assert_eq!(
        run(&scenario((1, 0), None, None), (0, 1), &reference),
        Outcome::Skipped
    );
    // From 1.0 minors add: an older one runs, a newer one does not.
    assert!(runs((1, 2), (1, 3)));
    assert!(runs((1, 3), (1, 3)));
    assert!(!runs((1, 4), (1, 3)));
    assert!(!runs((2, 0), (1, 3)));
    // The suite as a whole needs 0.1.3 or a later 0.1.z; the embedded
    // network alone needs 0.1.4 (karyos#735), so a 0.1.3 binding declares
    // it absent and runs the rest.
    assert!(!suite_runs_on([0, 1, 0]));
    assert!(!suite_runs_on([0, 1, 2]));
    assert!(suite_runs_on([0, 1, 3]));
    assert!(suite_runs_on([0, 1, 4]));
    assert!(!feature_runs_on("embedded-network", [0, 1, 3]));
    assert!(feature_runs_on("embedded-network", [0, 1, 4]));
    assert!(!feature_runs_on("stream-cap", [0, 1, 4]));
    assert!(feature_runs_on("stream-cap", [0, 1, 5]));
    assert!(!feature_runs_on("every-lane", [0, 1, 9]));
    assert!(feature_runs_on("every-lane", [0, 1, 10]));
    assert!(!feature_runs_on("poll-report", [0, 1, 9]));
    assert!(feature_runs_on("poll-report", [0, 1, 10]));
    assert!(feature_runs_on("conflation", [0, 1, 3]));
    assert!(suite_runs_on([0, 1, 7]));
    assert!(!suite_runs_on([0, 2, 0]));
    assert!(!suite_runs_on([0, 0, 9]));
    assert!(!suite_runs_on([1, 1, 0]));
    // A binding at step B1 that offers only an embedded driver.
    let b1 = Runner::new(
        1,
        &["embedded-driver"],
        &[
            "archive-replay",
            "claim-retry",
            "cluster",
            "cluster-poll-handler",
            "concurrent-publication",
            "conflation",
            "embedded-network",
            "every-lane",
            "fault-hook",
            "guarded-publication",
            "image-wait",
            "incompatible-driver",
            "poll-handler",
            "poll-report",
            "remote-driver",
            "stream-cap",
            "tai-clock",
        ],
    );
    assert_eq!(
        b1.declaration(),
        "step B1 offers embedded-driver absent archive-replay claim-retry cluster cluster-poll-handler \
         concurrent-publication conflation embedded-network every-lane fault-hook guarded-publication image-wait incompatible-driver \
         poll-handler poll-report remote-driver stream-cap tai-clock"
    );
    assert_eq!(
        run(&scenario((0, 1), Some(3), None), (0, 1), &b1),
        Outcome::Later
    );
    assert_eq!(
        run(&scenario((0, 1), Some(1), Some("claim-retry")), (0, 1), &b1),
        Outcome::Unsupported("claim-retry".to_owned())
    );
    assert_eq!(
        run(&scenario((0, 1), Some(1), None), (0, 1), &b1),
        Outcome::Passed
    );
    // A feature neither offered nor declared absent, or both, is refused.
    let undeclared = std::panic::catch_unwind(|| Runner::new(1, &["embedded-driver"], &[]));
    assert!(undeclared.is_err());
    let both = std::panic::catch_unwind(|| Runner::new(1, &FEATURES, &["tai-clock"]));
    assert!(both.is_err());
    // A runner whose lists were edited past `new` cannot pass an
    // undeclared feature off as unsupported.
    let mut edited = Runner::reference();
    edited.offered.remove("claim-retry");
    let run_edited = std::panic::catch_unwind(|| {
        run(
            &scenario((0, 1), Some(1), Some("claim-retry")),
            (0, 1),
            &edited,
        )
    });
    assert!(run_edited.is_err());
}

/// The identities a run pins (FORMAT.md, Pinning): SHA-256 matches its
/// FIPS 180-4 vectors, and the suite's framing tells a path from content.
#[test]
fn the_pinned_identities_are_sha_256_over_a_framed_suite() {
    assert_eq!(
        sha256::hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256::hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256::hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // The multi-block vector, natively: it holds no unsafe, and a million
    // interpreted bytes would take Miri most of an hour.
    if !cfg!(miri) {
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256::hex(&million),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
    let suite = |files: &[(&str, &str)]| {
        let files: Vec<(String, Vec<u8>)> = files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
            .collect();
        suite_identity(&files)
    };
    assert_ne!(suite(&[("a", "bc")]), suite(&[("ab", "c")]));
    assert_ne!(suite(&[("a", "b"), ("c", "")]), suite(&[("a", "b\0c")]));
}

/// The sized struct checks see what they claim to (FORMAT.md, Sized
/// structs): an output left alone reports nothing written and its tail
/// intact; a field written is reported, and a byte written past the
/// header's size changes the tail.
#[test]
fn the_sized_struct_checks_see_writes() {
    let mut accepted = abi::accepted(40);
    assert_eq!(abi::accepted_fields(&accepted), None);
    assert!(accepted.tail_intact());
    // The lane and the position, as a library writes them.
    for offset in 4..16 {
        accepted.poke(offset, 0);
    }
    assert_eq!(abi::accepted_fields(&accepted), Some((0, 0)));
    assert!(accepted.tail_intact());
    // One byte past the 0.1.0 struct.
    accepted.poke(size_of::<abi::Accepted>(), 0);
    assert!(!accepted.tail_intact());
}

/// How long a provisioning step waits for the process it started
/// (karyos#1351). It is not an expected duration: each such wait ends on a
/// condition the runner observes, and at once when the process has exited
/// ([`await_step`]), so the bound only ends a run whose process is alive
/// and stuck. karyosd makes its Archive's files durable before it serves
/// its first client, so its start lasts as long as the host's disk takes to
/// sync them: 0.05 s on an idle host, 5 to 11 s beside a disk stress on the
/// same host, and once, as a release gate beside other containers, more
/// than the 20 s this bound used to be.
#[cfg(target_os = "linux")]
const PROVISIONING_BOUND: std::time::Duration = std::time::Duration::from_secs(120);

/// Why a provisioning wait ended without its step ([`await_step`]).
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum GaveUp {
    /// The process exited: the step can no longer happen.
    Exited {
        /// Its exit status.
        status: std::process::ExitStatus,
        /// What the step last saw.
        last: String,
    },
    /// The process is still running and the bound passed.
    Stuck {
        /// What the step last saw.
        last: String,
    },
}

/// Waits for `step` to answer `Ok`, asking every `pause`: the value and
/// how long it took. A step answers `Err` with what it saw instead. The
/// wait ends early when `exited` gives the process's exit status, and after
/// `bound` while the process still runs; the step is asked once more
/// before either, so a process that made it possible and then exited, or
/// did so as the bound passed, is not given up on.
#[cfg(target_os = "linux")]
fn await_step<T>(
    bound: std::time::Duration,
    pause: std::time::Duration,
    mut exited: impl FnMut() -> Option<std::process::ExitStatus>,
    mut step: impl FnMut() -> Result<T, String>,
) -> Result<(T, std::time::Duration), GaveUp> {
    let start = std::time::Instant::now();
    loop {
        // Read before the step, so the step below runs after them.
        let status = exited();
        let late = start.elapsed() > bound;
        let last = match step() {
            Ok(value) => return Ok((value, start.elapsed())),
            Err(last) => last,
        };
        if let Some(status) = status {
            return Err(GaveUp::Exited { status, last });
        }
        if late {
            return Err(GaveUp::Stuck { last });
        }
        std::thread::sleep(pause);
    }
}

/// karyos#1351: a provisioning wait ends with its step's value as soon as
/// the step answers, at once when the process has exited, and at the bound
/// when the process still runs; each ending says what the step last saw.
#[cfg(target_os = "linux")]
#[test]
fn a_provisioning_wait_ends_on_its_step_an_exit_or_the_bound() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::time::{Duration, Instant};
    let pause = Duration::from_millis(1);
    let hour = Duration::from_secs(3600);
    // The step answers on its third call: its value, well within the bound.
    let mut calls = 0;
    let (value, took) = await_step(
        hour,
        pause,
        || None,
        || {
            calls += 1;
            if calls == 3 {
                Ok(calls)
            } else {
                Err(format!("call {calls}"))
            }
        },
    )
    .unwrap();
    assert_eq!(value, 3);
    assert!(took < hour);
    // The process exited: given up on at once, never at the bound, with
    // the status and what the step last saw.
    let start = Instant::now();
    let status = ExitStatus::from_raw(2 << 8);
    let gave_up = await_step(
        hour,
        pause,
        || Some(status),
        || Err::<(), _>("no socket".to_owned()),
    );
    assert_eq!(
        gave_up,
        Err(GaveUp::Exited {
            status,
            last: "no socket".to_owned()
        })
    );
    assert!(start.elapsed() < hour);
    // It exited after it made the step possible: the step still counts.
    assert_eq!(
        await_step(hour, pause, || Some(status), || Ok::<_, String>(7)).map(|(value, _)| value),
        Ok(7)
    );
    // The process runs and the step never answers: given up on once the
    // bound passed, not before.
    let bound = Duration::from_millis(50);
    let start = Instant::now();
    let gave_up = await_step(
        bound,
        pause,
        || None,
        || Err::<(), _>("not logged".to_owned()),
    );
    assert_eq!(
        gave_up,
        Err(GaveUp::Stuck {
            last: "not logged".to_owned()
        })
    );
    assert!(start.elapsed() > bound);
}

/// What a runner offering `incompatible-driver` provides (FORMAT.md,
/// Incompatible driver): two `karyos-admission-stub`s, one refusing every
/// client's version and one admitting it at `VERSION + 1`, and their
/// admission directories. Linux only, as the admission socket is.
mod incompatible_host {
    /// The two directories; dropping it stops both stubs.
    pub(crate) struct Provided {
        pub(crate) refusing: String,
        pub(crate) other_version: String,
        #[cfg(target_os = "linux")]
        _stubs: [linux::Stub; 2],
    }

    /// The provisioning, or `None` where `incompatible-driver` is absent.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn provide() -> Option<Provided> {
        None
    }

    /// The provisioning; a stub that does not start fails the run.
    #[cfg(target_os = "linux")]
    pub(crate) fn provide() -> Option<Provided> {
        let root = std::env::temp_dir().join(format!(
            "karyos-conformance-incompatible-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        // Each stub creates its own private directory inside.
        std::fs::create_dir_all(&root).unwrap();
        let refusing = linux::Stub::start(&root, "refuse");
        let other_version = linux::Stub::start(&root, "version");
        Some(Provided {
            refusing: refusing.dir(),
            other_version: other_version.dir(),
            _stubs: [refusing, other_version],
        })
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use std::io::ErrorKind;
        use std::path::{Path, PathBuf};
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;

        use karyos_sys::error::SysError;

        use super::super::{GaveUp, PROVISIONING_BOUND, await_step};

        /// A running stub: killed and waited for when dropped.
        pub(crate) struct Stub {
            child: Child,
            dir: PathBuf,
        }

        /// The stub binary: `KARYOS_ADMISSION_STUB`, else built (or brought
        /// up to date) with cargo in the test's own profile, with the
        /// `test-hooks` feature it needs, once per test process.
        fn binary() -> PathBuf {
            if let Ok(path) = std::env::var("KARYOS_ADMISSION_STUB") {
                return PathBuf::from(path);
            }
            // Built every run, once per process: a binary left by an earlier
            // build is stale (a stub of an older protocol VERSION admits at
            // this one; karyos#1063).
            static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
            BUILT
                .get_or_init(|| super::super::build_tool("karyos-admission-stub", &["test-hooks"]))
                .clone()
        }

        /// Whether `error` says that nobody listens yet: the socket is
        /// absent, or bound and not listening (karyos#1719).
        fn not_listening_yet(error: &SysError) -> bool {
            let SysError::Os { errno, .. } = error else {
                return false;
            };
            matches!(
                std::io::Error::from_raw_os_error(*errno).kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
        }

        impl Stub {
            pub(crate) fn start(root: &Path, mode: &str) -> Self {
                let dir = root.join(mode);
                let mut child = super::super::spawn_child(
                    Command::new(binary())
                        .arg("--dir")
                        .arg(&dir)
                        .args(["--mode", mode])
                        .stdout(Stdio::null())
                        .stderr(Stdio::inherit()),
                )
                .unwrap();
                // Listening once its socket accepts a connection: the file
                // is there from the bind, before the listen (karyos#1719).
                // An absent socket and a refusal say "not yet"; any other
                // error ends the wait. The connection is closed at once:
                // the stub serves any number of them. A stub that exited
                // never listens (karyos#1351). Its output is the test's own
                // standard error.
                let listening = await_step(
                    PROVISIONING_BOUND,
                    Duration::from_millis(10),
                    || child.try_wait().ok().flatten(),
                    || match karyos_sys::ipc::connect(&dir, Duration::from_secs(1)) {
                        Ok(_) => Ok(Ok(())),
                        Err(error) if not_listening_yet(&error) => Err(error.to_string()),
                        Err(error) => Ok(Err(error)),
                    },
                );
                match listening {
                    Ok((Ok(()), _)) => Self { child, dir },
                    Ok((Err(error), _)) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("karyos-admission-stub --mode {mode}: its admission socket: {error}")
                    }
                    Err(GaveUp::Exited { status, last }) => panic!(
                        "karyos-admission-stub --mode {mode} exited ({status}) without listening: {last}"
                    ),
                    Err(GaveUp::Stuck { last }) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!(
                            "karyos-admission-stub --mode {mode} was running but did not listen within {PROVISIONING_BOUND:?}: {last}"
                        )
                    }
                }
            }

            pub(crate) fn dir(&self) -> String {
                self.dir.to_str().unwrap().to_owned()
            }
        }

        impl Drop for Stub {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
}

/// What a runner offering `archive-replay` provides (FORMAT.md, Archive
/// replays): karyosd with an Archive, a client of it, and a recording of
/// "r0" to "r9" on stream 20. Linux only: the client attaches to karyosd
/// in another process, which only Linux's remote client does.
mod archive_host {
    /// The provided client, the recording and its end; dropping it closes
    /// the client and stops karyosd.
    pub(crate) struct Provided {
        pub(crate) client: u64,
        pub(crate) recording: u64,
        pub(crate) end: u64,
        /// A free loopback endpoint for a network subscription and the
        /// publication that sends to it (FORMAT.md, Remote driver).
        pub(crate) loopback_uri: String,
        #[cfg(target_os = "linux")]
        _karyosd: linux::Karyosd,
    }

    #[cfg(target_os = "linux")]
    impl Drop for Provided {
        fn drop(&mut self) {
            let _ = super::abi::client_close(self.client);
        }
    }

    /// The provisioning, or `None` where `archive-replay` is absent.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn provide() -> Option<Provided> {
        None
    }

    /// The provisioning (FORMAT.md, Archive replays); a step that fails
    /// fails the run, with karyosd's output.
    #[cfg(target_os = "linux")]
    pub(crate) fn provide() -> Option<Provided> {
        provide_with("archive", None)
    }

    /// As [`provide`], under `name`, with karyosd's client liveness
    /// timeout set to `liveness` when given.
    #[cfg(target_os = "linux")]
    pub(crate) fn provide_with(name: &str, liveness: Option<&str>) -> Option<Provided> {
        let karyosd = linux::Karyosd::start_with(name, liveness);
        let (client, recording, end) = karyosd.seed();
        let port = super::test_port();
        Some(Provided {
            client,
            recording,
            end,
            loopback_uri: format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            _karyosd: karyosd,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) mod linux {
        use std::ffi::CString;
        use std::path::PathBuf;
        use std::process::{Child, Command, ExitStatus, Stdio};
        use std::sync::{Mutex, PoisonError};
        use std::time::{Duration, Instant};

        use super::super::{GaveUp, PROVISIONING_BOUND, abi, await_step};

        /// The recorded stream and the Archive's control streams
        /// (FORMAT.md, Archive replays). The replay target's stream, 1041,
        /// is not configured: each replay opens its own target there.
        const RECORDED: i32 = 20;
        /// The remote driver's conflated stream (FORMAT.md, Remote driver).
        const CONFLATED: i32 = 22;
        /// The remote driver's guarded stream.
        const GUARDED: i32 = 23;
        /// The remote driver's plain stream, neither conflated nor guarded.
        pub(crate) const PLAIN: i32 = 24;
        /// The remote driver's timed network stream (`--timed-network`).
        const TIMED: i32 = 25;
        /// The remote driver's plain stream of the timed scenario.
        pub(crate) const UNTIMED: i32 = 26;
        /// The remote driver's rate-limited guarded stream (karyos#1429).
        const RATE_LIMITED: i32 = 27;
        /// The remote driver's timed network stream of the B2 scheduled
        /// scenario (karyos#1429): a stream's publication is added once
        /// per suite run, and TIMED's is publication.timed.offer's.
        const SCHEDULED: i32 = 28;
        /// The remote driver's stream of four lanes (karyos#1433), which
        /// `op.remote.lanes.every` reads with a subscription of every
        /// lane.
        const LANED: i32 = 29;
        const REQUESTS: i32 = 1030;
        const RESPONSES: i32 = 1031;
        /// What karyosd logs, at its default level, once it has started
        /// (`Daemon::log_started` of `karyos-tools`): its streams, their
        /// guards and its Archive exist, and it serves clients from then
        /// on.
        const STARTED: &str = "karyosd started";

        /// A karyosd of the runner's: stopped with SIGTERM, a bounded
        /// wait, then SIGKILL, when dropped.
        pub(crate) struct Karyosd {
            child: Mutex<Child>,
            root: PathBuf,
            log: PathBuf,
            /// When it was spawned.
            spawned: Instant,
            /// The provisioning steps done, with how long each waited.
            steps: Mutex<Vec<(String, Duration)>>,
        }

        /// The karyosd binary: `KARYOS_KARYOSD`, else built with cargo
        /// (FORMAT.md's fallback) in the test's own profile, once per
        /// process, by [`build_tool`](super::super::build_tool), which
        /// returns this process's private copy of it.
        fn binary() -> PathBuf {
            if let Ok(path) = std::env::var("KARYOS_KARYOSD") {
                return PathBuf::from(path);
            }
            // Built every run, once per process, as the admission stub.
            static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
            BUILT
                .get_or_init(|| super::super::build_tool("karyosd", &[]))
                .clone()
        }

        impl Karyosd {
            /// A karyosd under `name` in the temporary directory, whose
            /// clients time out after `liveness` of silence when given,
            /// else after karyosd's default.
            pub(crate) fn start_with(name: &str, liveness: Option<&str>) -> Self {
                Self::start_with_arguments(name, liveness, &[])
            }

            /// As [`Karyosd::start_with`], with `more` arguments after
            /// the runner's own.
            pub(crate) fn start_with_arguments(
                name: &str,
                liveness: Option<&str>,
                more: &[&str],
            ) -> Self {
                let root = std::env::temp_dir()
                    .join(format!("karyos-conformance-{name}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&root);
                let (dir, archive) = (root.join("driver"), root.join("archive"));
                std::fs::create_dir_all(&archive).unwrap();
                std::fs::create_dir_all(&dir).unwrap();
                // A private directory, as karyosd's admission requires.
                std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                    .unwrap();
                let log = root.join("karyosd.log");
                let out = std::fs::File::create(&log).unwrap();
                let mut cmd = Command::new(binary());
                cmd.arg("--dir")
                    .arg(&dir)
                    .args(
                        liveness
                            .map(|timeout| vec!["--client-liveness-timeout", timeout])
                            .unwrap_or_default(),
                    )
                    .args(["--stream", &format!("{RECORDED}:1")])
                    // The remote driver's streams (FORMAT.md, Remote driver):
                    // a conflated one and a guarded one.
                    .args(["--stream", &format!("{CONFLATED}:1")])
                    .args(["--conflation", &format!("{CONFLATED}:1:4:64:4k")])
                    .args(["--stream", &format!("{GUARDED}:1:allow-unconnected")])
                    .args(["--guard", &format!("orders:{GUARDED}:1:4")])
                    .args(["--stream", &format!("{PLAIN}:1:allow-unconnected")])
                    // A guarded stream whose publications a burst of two
                    // messages at one a second limits.
                    .args(["--stream", &format!("{RATE_LIMITED}:1:allow-unconnected")])
                    .args(["--guard", &format!("limits:{RATE_LIMITED}:1:4:1:2")])
                    // The timed lane's (FORMAT.md, Remote driver): timed
                    // network publications on TIMED and SCHEDULED, a plain
                    // stream beside.
                    .args(["--network", "on"])
                    .args(["--timed-network", &format!("{TIMED}:4")])
                    .args(["--timed-network", &format!("{SCHEDULED}:4")])
                    .args(["--stream", &format!("{UNTIMED}:1:allow-unconnected")])
                    // A stream of four lanes (FORMAT.md, Remote driver).
                    .args(["--stream", &format!("{LANED}:1:allow-unconnected:lanes=4")])
                    .arg("--archive")
                    .arg(&archive)
                    .args(["--archive-control", &format!("{REQUESTS},{RESPONSES}")])
                    .args(["--archive-anchor-interval", "3600s"])
                    .args(["--record", &format!("{RECORDED}:1")])
                    // A start past karyosd's startup deadline, 30 s by
                    // default, exits (karyos#1355); a shared host's disk
                    // has taken more than 20 s (karyos#1351). The
                    // deadline is this runner's own bound on the start.
                    .args(["--startup-timeout", "120s"])
                    .args(more)
                    .stdout(Stdio::from(out.try_clone().unwrap()))
                    .stderr(Stdio::from(out));
                let child = super::super::spawn_child(&mut cmd).unwrap();
                Self {
                    child: Mutex::new(child),
                    root,
                    log,
                    spawned: Instant::now(),
                    steps: Mutex::new(Vec::new()),
                }
            }

            /// karyosd's output so far.
            fn output(&self) -> String {
                std::fs::read_to_string(&self.log).unwrap_or_default()
            }

            /// karyosd's exit status, once it has exited.
            fn exited(&self) -> Option<ExitStatus> {
                self.child
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .try_wait()
                    .ok()
                    .flatten()
            }

            /// The steps done so far: those that waited a millisecond or
            /// more with how long, and how many waited less.
            fn steps(&self) -> String {
                let steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
                let (slow, fast): (Vec<_>, Vec<_>) = steps
                    .iter()
                    .partition(|(_, waited)| *waited >= Duration::from_millis(1));
                let mut listed: Vec<String> = slow
                    .iter()
                    .map(|(what, waited)| format!("{what} {waited:.1?}"))
                    .collect();
                if !fast.is_empty() {
                    listed.push(format!("{} under 1 ms", fast.len()));
                }
                if listed.is_empty() {
                    "none".to_owned()
                } else {
                    listed.join(", ")
                }
            }

            /// Fails the run with `what`, what the runner sees of karyosd
            /// now (karyos#1351) and karyosd's output.
            fn fail(&self, what: &str) -> ! {
                let process = match self.exited() {
                    Some(status) => format!("exited ({status})"),
                    None => "running".to_owned(),
                };
                let socket = self.root.join("driver").join(karyos_sys::ipc::SOCKET_NAME);
                let socket = if socket.exists() { "present" } else { "absent" };
                let output = self.output();
                let started = if output.contains(STARTED) {
                    "logged"
                } else {
                    "not logged"
                };
                panic!(
                    "archive-replay provisioning: {what}\n\
                     observed {:.1?} after karyosd's spawn: karyosd {process}; its admission \
                     socket {socket}; its \"{STARTED}\" line {started}; steps done: {}\n\
                     karyosd's output ({} bytes):\n{output}",
                    self.spawned.elapsed(),
                    self.steps(),
                    output.len(),
                );
            }

            /// Prints how long each step of the provisioning waited: in a
            /// test's captured output, shown when the test fails, it says
            /// how slow its karyosd was (karyos#1351).
            #[allow(
                clippy::print_stderr,
                reason = "a test's diagnostic output, as ADR-0007 allows in tests"
            )]
            fn report(&self) {
                eprintln!("archive-replay provisioning: {}", self.steps());
            }

            /// Records that the step `what` is done and how long it took.
            fn done(&self, what: &str, took: Duration) {
                self.steps
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((what.to_owned(), took));
            }

            /// Waits for `step` of the provisioning, named `what`, as
            /// [`await_step`] does, and records how long it waited. A
            /// karyosd that exited, or that still runs after
            /// [`PROVISIONING_BOUND`], fails the run with what `step` last
            /// saw.
            fn wait_for<T>(
                &self,
                what: &str,
                pause: Duration,
                step: impl FnMut() -> Result<T, String>,
            ) -> T {
                match await_step(PROVISIONING_BOUND, pause, || self.exited(), step) {
                    Ok((value, waited)) => {
                        self.done(what, waited);
                        value
                    }
                    Err(GaveUp::Exited { status, last }) => self.fail(&format!(
                        "karyosd exited ({status}) while the runner waited for {what}; last seen: {last}"
                    )),
                    Err(GaveUp::Stuck { last }) => self.fail(&format!(
                        "no {what} within {PROVISIONING_BOUND:?}, with karyosd still running; last seen: {last}"
                    )),
                }
            }

            /// Connects the client and records "r0" to "r9" on the
            /// recorded stream: the client, the recording's id and its
            /// end.
            pub(crate) fn seed(&self) -> (u64, u64, u64) {
                // karyosd serves its admission socket from the moment it
                // binds it, also while its Archive starts (karyos#1356),
                // and the Archive makes its files durable before the
                // start is complete: on a busy disk that takes many
                // seconds (karyos#1351). A connect made meanwhile is held
                // and answered once karyosd has started, or answers
                // `timeout` after its own 5 s if the start takes longer.
                // So the runner waits for karyosd's own word that it
                // started, and connects then.
                self.wait_for("start of karyosd", Duration::from_millis(10), || {
                    if self.output().contains(STARTED) {
                        Ok(())
                    } else {
                        Err(format!("no \"{STARTED}\" line in its output"))
                    }
                });
                let dir = CString::new(self.root.join("driver").to_str().unwrap()).unwrap();
                let client = self.wait_for("client of karyosd", Duration::from_millis(20), || {
                    match abi::client_connect(&dir) {
                        (0, client, _) => Ok(client),
                        (status, ..) => Err(format!("karyos_client_connect answered {status}")),
                    }
                });
                let (status, publication, _) =
                    abi::client_add_publication(client, c"karyos:ipc", RECORDED, 24);
                if status != 0 {
                    self.fail(&format!("no publication on stream {RECORDED} ({status})"));
                }
                let options = abi::ArchiveOptions {
                    size: u32::try_from(size_of::<abi::ArchiveOptions>()).unwrap(),
                    reserved: 0,
                    requests: REQUESTS,
                    responses: RESPONSES,
                    client_id: 1,
                    deadline_ns: 10_000_000_000,
                };
                let connecting = Instant::now();
                let (status, archive) = abi::archive_connect(client, &options);
                if status != 0 {
                    self.fail(&format!("no Archive connection ({status})"));
                }
                self.done("Archive connection", connecting.elapsed());
                // The recording once it is past `last`, the start of the
                // last message offered, which, one frame, is then recorded
                // whole: its id and position.
                let recorded_past = |last: u64| {
                    let what = format!("recording past {last}");
                    self.wait_for(&what, Duration::from_millis(10), || {
                        let (status, recordings) = abi::archive_recordings(archive, 0, 16);
                        match recordings.first() {
                            Some(&(id, position)) if status == 0 && position > last => {
                                Ok((id, position))
                            }
                            _ => Err(format!(
                                "karyos_archive_list answered {status} with {recordings:?}"
                            )),
                        }
                    })
                };
                let mut last = 0;
                for index in 0..10u8 {
                    // The second half only once the first is recorded, and
                    // 50 ms later. A recorder duty stamps one record time on
                    // everything it copies and ends at an empty source, so
                    // the first half's stamps are then taken, and the second
                    // half's are at least 50 ms later: a replay at a
                    // millionth of the recorded pace holds it
                    // (op.replay.stopped).
                    if index == 5 {
                        let _ = recorded_past(last);
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    let message = format!("r{index}");
                    let what = format!("offer of {message}");
                    last = self.wait_for(&what, Duration::from_millis(1), || {
                        let (status, accepted) =
                            abi::publication_offer_on(publication, 0, message.as_bytes(), 16);
                        if status == 0 {
                            return Ok(abi::accepted_fields(&accepted).unwrap().1);
                        }
                        let _ = abi::client_poll(client);
                        Err(format!("karyos_publication_offer answered {status}"))
                    });
                }
                let _ = abi::publication_close(publication);
                let (recording, end) = recorded_past(last);
                let _ = abi::archive_close(archive);
                self.report();
                (client, recording, end)
            }
        }

        impl Drop for Karyosd {
            fn drop(&mut self) {
                let child = self.child.get_mut().unwrap_or_else(PoisonError::into_inner);
                // A karyosd that already exited was waited for: its pid
                // is no longer its own, and is not signalled.
                if matches!(child.try_wait(), Ok(Some(_))) {
                    let _ = std::fs::remove_dir_all(&self.root);
                    return;
                }
                let pid = child.id().to_string();
                let _ = super::super::spawn_child(Command::new("kill").args(["-TERM", &pid]))
                    .and_then(|mut c| c.wait());
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(10) {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        let _ = std::fs::remove_dir_all(&self.root);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
    }
}

/// karyos#1351: a karyosd that exits fails the provisioning at once, not
/// at the bound, and the failure names the step the runner waited for and
/// what it saw: the exit status, that karyosd never logged its start, and
/// karyosd's output, here its one line about the argument it refused.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore = "starts karyosd, which Miri's isolation forbids")]
fn a_karyosd_that_exits_fails_the_provisioning_at_once_with_what_was_seen() {
    let karyosd =
        archive_host::linux::Karyosd::start_with_arguments("exits", None, &["--no-such-option"]);
    let start = std::time::Instant::now();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| karyosd.seed()))
        .expect_err("a karyosd that refused its arguments was seeded");
    assert!(
        start.elapsed() < PROVISIONING_BOUND,
        "{:?}",
        start.elapsed()
    );
    let message = failure.downcast_ref::<String>().unwrap();
    for part in [
        "karyosd exited (exit status: 2) while the runner waited for start of karyosd",
        "last seen: no \"karyosd started\" line in its output",
        "karyosd exited (exit status: 2); its admission socket absent",
        "its \"karyosd started\" line not logged; steps done: none",
        "karyosd: ",
        "--no-such-option",
    ] {
        assert!(message.contains(part), "no {part:?} in:\n{message}");
    }
}

/// karyos#820: a karyosd client's heartbeat advances only when it is
/// polled, and karyosd releases a client silent for its liveness timeout.
/// The runner serves its client before every scenario
/// (`Runner::serve_provided`), so scenarios that do not use it, as long as
/// twice the timeout in all, leave it usable; left unserved as long, it is
/// released and its next call answers `closed`, as `op.remote.conflated`
/// did after a slow provisioning. Without `serve_provided` the first half
/// fails. A 2 s timeout keeps the test short.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_runner_keeps_its_karyosd_client_served_between_scenarios() {
    use std::time::{Duration, Instant};
    let closed = statuses()["KARYOS_E_CLOSED"];
    let mut runner = Runner::reference();
    runner.archive = archive_host::provide_with("liveness", Some("2s"));
    let client = runner.archive.as_ref().unwrap().client;
    let gap = Duration::from_secs(4);
    let start = Instant::now();
    while start.elapsed() < gap {
        runner.serve_provided();
        // A scenario that does not use the client.
        std::thread::sleep(Duration::from_millis(500));
    }
    let (status, publication, _) =
        abi::client_add_publication(client, c"karyos:ipc", archive_host::linux::PLAIN, 24);
    assert_eq!(
        status, 0,
        "served between scenarios for {gap:?}, yet released"
    );
    let _ = abi::publication_close(publication);
    std::thread::sleep(gap);
    let (status, _, _) =
        abi::client_add_publication(client, c"karyos:ipc", archive_host::linux::UNTIMED, 24);
    assert_eq!(status, closed, "unserved for {gap:?}, yet kept");
}

/// karyos#830 (the #854 review, P2): `subscription.await_image`'s
/// precedence for each pair of conditions holding in the same round, as
/// FORMAT.md writes it: a failing image change call, `count` reached, a
/// failing lost call, changes lost, the deadline passed. The lost call is
/// made only when `count` is not reached.
#[test]
fn await_image_answers_in_formats_order() {
    use semantic::{Round, await_image_round};

    const FAIL: i32 = -7;
    const LOST_FAIL: i32 = -9;
    let never = || -> (i32, u64) { panic!("the lost call is made only below count") };
    // A failing change call wins over everything.
    assert_eq!(
        await_image_round(Err(FAIL), true, never, true),
        Round::Status(FAIL)
    );
    assert_eq!(
        await_image_round(Err(FAIL), false, never, true),
        Round::Status(FAIL)
    );
    // `count` reached wins over a lost count, a failing lost call and the
    // deadline: the lost call is not made.
    assert_eq!(await_image_round(Ok(()), true, never, true), Round::Ok);
    // Below count: a failing lost call, then changes lost, then the
    // deadline.
    assert_eq!(
        await_image_round(Ok(()), false, || (LOST_FAIL, 3), true),
        Round::Status(LOST_FAIL)
    );
    assert_eq!(
        await_image_round(Ok(()), false, || (0, 1), true),
        Round::EventsLost
    );
    assert_eq!(
        await_image_round(Ok(()), false, || (0, 0), true),
        Round::Timeout
    );
    assert_eq!(
        await_image_round(Ok(()), false, || (0, 0), false),
        Round::Wait
    );
}

/// karyos#830: `subscription.await_image` answers the status of a failing
/// `karyos_subscription_next_image_change`, as FORMAT.md says, and does not
/// panic. The subscription's handle is closed behind the adapter, so the
/// call answers `closed` (`KARYOS_E_CLOSED`), pinned.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn await_image_answers_a_failing_image_change_status() {
    let statuses = statuses();
    let mut adapter = semantic::Adapter::new(&statuses);
    let driver = adapter.provided_driver();
    let ok = |answer: semantic::Answer, name: &str| match answer {
        semantic::Answer::Ok(results) => results[name].clone(),
        other => panic!("{name}: {other:?}"),
    };
    let client = ok(
        adapter.op(
            "client.connect",
            &BTreeMap::from([("driver".to_owned(), driver)]),
            "test",
        ),
        "client",
    );
    let subscription = ok(
        adapter.op(
            "subscription.add",
            &BTreeMap::from([
                ("client".to_owned(), client),
                ("stream_id".to_owned(), Value::Integer(2)),
            ]),
            "test",
        ),
        "subscription",
    );
    let handle = adapter.handle_of(&subscription).unwrap();
    assert_eq!(abi::subscription_close(handle), 0);
    let answer = adapter.op(
        "subscription.await_image",
        &BTreeMap::from([("subscription".to_owned(), subscription)]),
        "test",
    );
    assert!(
        matches!(&answer, semantic::Answer::Status(status) if status == "closed"),
        "{answer:?}"
    );
    adapter.close_all();
}

/// karyos#1551: an offer that meets the limit the embedded driver's last
/// cycle left waits for the next cycle, as FORMAT.md says. It is the order
/// that failed `op.poll.report.resumed` on a slow host: the last cycle runs
/// 31 messages before the end of `publication.offer_repeated`, those 31 take
/// all but 32 bytes of the half term it admits, and the next offer, of 64,
/// comes before another cycle. The only reader is optional, so nothing else
/// holds the publisher back. The driver's thread is stopped once the
/// objects exist: from there the test runs its cycles.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn an_offer_waits_for_the_embedded_drivers_next_cycle() {
    fn op(
        adapter: &mut semantic::Adapter,
        name: &str,
        arguments: &[(&str, &Value)],
    ) -> BTreeMap<String, Value> {
        let arguments = arguments
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).clone()))
            .collect();
        match adapter.op(name, &arguments, "test") {
            semantic::Answer::Ok(results) => results,
            other => panic!("{name}: {other:?}"),
        }
    }
    let statuses = statuses();
    let _one_at_a_time = acquire_scenario_execution_guard(|| {});
    let mut adapter = semantic::Adapter::new(&statuses);
    let adapter = &mut adapter;
    let (stream, optional, length) = (Value::Integer(13), Value::Integer(1), Value::Integer(1000));
    let after = Value::Text("after".to_owned());

    let driver = &adapter.provided_driver();
    let client = &op(adapter, "client.connect", &[("driver", driver)])["client"];
    let read = [
        ("client", client),
        ("stream_id", &stream),
        ("role", &optional),
    ];
    op(adapter, "subscription.add", &read);
    let written = [("client", client), ("stream_id", &stream)];
    let publication = &op(adapter, "publication.add", &written)["publication"];

    let handle = adapter.handle_of(driver).unwrap();
    assert_eq!(abi::driver_stop(handle), 0);
    let cycle = move || assert_eq!(abi::driver_do_work(handle).0, 0);
    let first = Value::Text("first".to_owned());
    let offered = [("publication", publication), ("payload", &first)];
    op(adapter, "publication.offer", &offered);
    // 300 messages of 1000 bytes, the last 31 with no cycle between them.
    let one = Value::Integer(1);
    let single = [
        ("publication", publication),
        ("count", &one),
        ("length", &length),
    ];
    for _ in 0..269 {
        op(adapter, "publication.offer_repeated", &single);
        // One cycle moves the limit, the others clean and prepare terms.
        (0..8).for_each(|_| cycle());
    }
    let rest = Value::Integer(31);
    let last = [
        ("publication", publication),
        ("count", &rest),
        ("length", &length),
    ];
    op(adapter, "publication.offer_repeated", &last);

    let accepted_size = u32::try_from(size_of::<abi::Accepted>()).unwrap();
    let raw = adapter.handle_of(publication).unwrap();
    let (status, _) = abi::publication_offer_on(raw, 0, b"after", accepted_size);
    assert_eq!(status, statuses["KARYOS_E_BACK_PRESSURED"]);
    // The next cycle comes only once the offer below is waiting for it.
    let late = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        cycle();
    });
    let offered = [("publication", publication), ("payload", &after)];
    op(adapter, "publication.offer", &offered);
    late.join().unwrap();
    adapter.close_all();
}

/// Stage 1 local candidate tests for the reference semantic selection and
/// accountancy harness (core #1475). These tests exercise the real 92-case
/// suite, named local fixtures only, and never alter the ABI reference
/// runner above.
mod semantic_selection_harness_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    use super::support::semantic_harness::{
        Disposition, IndexRowPartition, IneligibleReason, IneligibleRowDetail, LedgerEntry,
        RequiredManifest, SemanticOutcome, SemanticRunnerConfig, SemanticTarget, SuiteSource,
        ValidatedSuite, classify_semantic_scenario, derive_index_row_partition,
        derive_layer_from_steps, execute_via_reference_adapter, live_binary_target,
        run_semantic_harness, run_semantic_harness_with_synthetic_target, validate_suite,
        verify_manifest,
    };
    use super::{
        Expected, FEATURES, Layer, MINIMUM_ABI, Outcome, Runner, STEPS, Scenario, Step, Value, abi,
        acquire_scenario_execution_guard, parse_text, pinning, root, run, scenarios, statuses,
        suite_files, suite_identity,
    };

    /// Exact list of all 46 ABI-layer (`call`) scenario ids in the 92-case
    /// suite (33 format 1 calls + 13 format 2 calls). Explicit fixture data:
    /// never derived permissively from a run's passing set.
    const EXPECTED_ABI_EXCLUDED_IDS: [&str; 46] = [
        "abi.manifest.older.minor",
        "abi.version",
        "abi.version.null",
        "archive.typed.statuses",
        "claim.double.commit",
        "claim.outstanding",
        "claim.use.after.close",
        "cluster.delayed.no.leader",
        "cluster.delayed.redirects",
        "cluster.delayed.standby",
        "cluster.double.close",
        "cluster.leader.generation",
        "cluster.poll.bounded",
        "cluster.poll.reentrant",
        "cluster.retry.outcomes",
        "cluster.typed.statuses",
        "cluster.unknown.not.resubmitted",
        "conflated.client.view",
        "conflated.typed.statuses",
        "driver.readiness.invoker",
        "driver.readiness.threaded",
        "handle.double.close",
        "handle.use.after.close",
        "handle.wrong.kind",
        "offer.options.typed.statuses",
        "outcomes.typed.statuses",
        "publication.admission.typed.statuses",
        "publication.concurrent",
        "publication.roles.typed.statuses",
        "publication.typed.statuses",
        "publication.use.after.close",
        "status.text",
        "stream.schedule.refused",
        "struct.reserved.driver.options",
        "struct.size.client.options",
        "struct.size.cluster",
        "struct.size.detail",
        "struct.size.driver.options",
        "struct.size.offer.options",
        "struct.size.readiness",
        "struct.size.stream.options",
        "struct.size.subscription.options",
        "subscription.as.typed.statuses",
        "subscription.options.typed.statuses",
        "subscription.poll.bounded",
        "subscription.poll.reentrant",
    ];

    /// The target [`live_binary_target`] reports: only its ABI version is read
    /// from the linked library.
    fn live_semantic_target() -> SemanticTarget {
        live_binary_target().unwrap()
    }

    fn load_real_suite() -> (SuiteSource, ValidatedSuite) {
        let source = SuiteSource::load_from_crate_root(&root()).unwrap();
        let validated = validate_suite(&source).unwrap();
        (source, validated)
    }

    /// Replaces the first occurrence of `from` with `to` in a file inside
    /// `source` and re-validates from source so `suite_identity` is fresh.
    fn mutate_and_validate_file(
        base: &SuiteSource,
        rel_path: &str,
        from: &str,
        to: &str,
    ) -> (SuiteSource, ValidatedSuite) {
        let mut mutated = base.clone();
        let original = String::from_utf8(
            mutated
                .files
                .iter()
                .find(|(p, _)| p == rel_path)
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        assert!(
            original.contains(from),
            "{rel_path} did not contain `{from}`"
        );
        let updated = original.replacen(from, to, 1);
        mutated
            .replace_file(rel_path, updated.into_bytes())
            .unwrap();
        let validated = validate_suite(&mutated).unwrap();
        (mutated, validated)
    }

    /// Explicit exhaustive, disjoint partition of all 25 `index.txt` rows for
    /// the minimal B1 semantic fixture (all 18 optional features declared
    /// absent):
    /// - 4 applicable rows (all mixed with ABI calls, each with >= 1 passing op)
    /// - 1 outside row
    /// - no pending row
    /// - 3 ABI-only rows
    /// - 17 ineligible semantic rows (4 mixed with ABI calls + 13 semantic-only)
    fn b1_minimal_row_partition() -> IndexRowPartition {
        let detail = |mixed_with_abi: bool, reasons: &[IneligibleReason]| IneligibleRowDetail {
            mixed_with_abi,
            reasons: reasons.iter().cloned().collect(),
        };
        IndexRowPartition {
            applicable_rows: vec![
                "abi version".to_owned(),
                "double close".to_owned(),
                "staged claims".to_owned(),
                "use after close".to_owned(),
            ],
            outside_rows: vec!["kept fragment pointer never refers to a shared mapping".to_owned()],
            pending_rows: Vec::new(),
            abi_only_rows: vec![
                "driver readiness".to_owned(),
                "older minor ABI client against a newer library".to_owned(),
                "struct sizes of another minor version".to_owned(),
            ],
            ineligible_semantic_rows: vec![
                (
                    "archive replays".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "bounded poll stops on callback failure".to_owned(),
                    detail(
                        true,
                        &[
                            IneligibleReason::Later,
                            IneligibleReason::Unsupported("poll-handler".to_owned()),
                        ],
                    ),
                ),
                (
                    "clocks".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "cluster client".to_owned(),
                    detail(true, &[IneligibleReason::Later]),
                ),
                (
                    "embedded network".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "guarded publications".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "lanes".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "network channels".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "older protocol version refused at admission".to_owned(),
                    detail(
                        false,
                        &[IneligibleReason::Unsupported(
                            "incompatible-driver".to_owned(),
                        )],
                    ),
                ),
                (
                    "panic poisons the handle and does not unwind".to_owned(),
                    detail(
                        false,
                        &[IneligibleReason::Unsupported("embedded-driver".to_owned())],
                    ),
                ),
                (
                    "poll handler on the calling thread".to_owned(),
                    detail(
                        false,
                        &[
                            IneligibleReason::Later,
                            IneligibleReason::Unsupported("poll-handler".to_owned()),
                        ],
                    ),
                ),
                (
                    "poll report".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "reentrant poll".to_owned(),
                    detail(
                        true,
                        &[
                            IneligibleReason::Later,
                            IneligibleReason::Unsupported("poll-handler".to_owned()),
                        ],
                    ),
                ),
                (
                    "remote driver".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "scheduled publications".to_owned(),
                    detail(false, &[IneligibleReason::Later]),
                ),
                (
                    "stream cap".to_owned(),
                    detail(
                        false,
                        &[IneligibleReason::Unsupported("embedded-driver".to_owned())],
                    ),
                ),
                (
                    "typed status codes".to_owned(),
                    detail(
                        true,
                        &[
                            IneligibleReason::Later,
                            IneligibleReason::Unsupported("concurrent-publication".to_owned()),
                            IneligibleReason::Unsupported("guarded-publication".to_owned()),
                        ],
                    ),
                ),
            ],
        }
    }

    /// Explicit named fixture manifest for a minimal B1 semantic run (all 18
    /// optional features declared absent): 5 public-op scenarios pass, 12 B1
    /// feature-gated scenarios are `unsupported`, 29 B2 to B4 scenarios are
    /// `later` (46 semantic total), and all 46 ABI-layer calls are excluded in
    /// the separate ledger (92 scenarios total; 25 index rows partitioned).
    fn b1_minimal_fixture_manifest(
        suite: &ValidatedSuite,
        target: &SemanticTarget,
    ) -> RequiredManifest {
        let required_semantic_outcomes = BTreeMap::from([
            // The 5 B1 public-operation semantic scenarios with no optional features.
            ("op.library.version".to_owned(), SemanticOutcome::Passed),
            ("op.claim.published".to_owned(), SemanticOutcome::Passed),
            ("op.double.close".to_owned(), SemanticOutcome::Passed),
            ("op.parent.close".to_owned(), SemanticOutcome::Passed),
            ("op.use.after.close".to_owned(), SemanticOutcome::Passed),
            // The 12 B1 semantic scenarios requiring an absent feature (first feature in sorted order).
            (
                "op.claim.parent.close".to_owned(),
                SemanticOutcome::Unsupported("claim-retry".to_owned()),
            ),
            (
                "op.claim.retry".to_owned(),
                SemanticOutcome::Unsupported("claim-retry".to_owned()),
            ),
            (
                "op.conflated".to_owned(),
                SemanticOutcome::Unsupported("conflation".to_owned()),
            ),
            (
                "op.connect.other.version".to_owned(),
                SemanticOutcome::Unsupported("incompatible-driver".to_owned()),
            ),
            (
                "op.connect.refused".to_owned(),
                SemanticOutcome::Unsupported("incompatible-driver".to_owned()),
            ),
            (
                "op.outcomes".to_owned(),
                SemanticOutcome::Unsupported("guarded-publication".to_owned()),
            ),
            (
                "op.panic.poisons".to_owned(),
                SemanticOutcome::Unsupported("embedded-driver".to_owned()),
            ),
            (
                "op.publication.concurrent".to_owned(),
                SemanticOutcome::Unsupported("concurrent-publication".to_owned()),
            ),
            (
                "op.stream.cap".to_owned(),
                SemanticOutcome::Unsupported("embedded-driver".to_owned()),
            ),
            (
                "op.subscription.handler.failure".to_owned(),
                SemanticOutcome::Unsupported("poll-handler".to_owned()),
            ),
            (
                "op.subscription.handler.reentrant".to_owned(),
                SemanticOutcome::Unsupported("poll-handler".to_owned()),
            ),
            (
                "op.subscription.handler.thread".to_owned(),
                SemanticOutcome::Unsupported("poll-handler".to_owned()),
            ),
            // The 29 B2 to B4 semantic scenarios reported `later` at B1.
            (
                "op.cluster.delayed.no.leader".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.delayed.redirects".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.delayed.standby".to_owned(),
                SemanticOutcome::Later,
            ),
            ("op.cluster.double.close".to_owned(), SemanticOutcome::Later),
            (
                "op.cluster.handler.failure".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.handler.reentrant".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.handler.thread".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.leader.generation".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.retry.outcomes".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.typed.statuses".to_owned(),
                SemanticOutcome::Later,
            ),
            (
                "op.cluster.unknown.not.resubmitted".to_owned(),
                SemanticOutcome::Later,
            ),
            ("op.clock.monotonic".to_owned(), SemanticOutcome::Later),
            ("op.clock.tai".to_owned(), SemanticOutcome::Later),
            ("op.embedded.network".to_owned(), SemanticOutcome::Later),
            ("op.network.channel".to_owned(), SemanticOutcome::Later),
            ("op.network.guarded".to_owned(), SemanticOutcome::Later),
            ("op.network.lanes".to_owned(), SemanticOutcome::Later),
            ("op.network.lanes.every".to_owned(), SemanticOutcome::Later),
            ("op.network.scheduled".to_owned(), SemanticOutcome::Later),
            ("op.poll.report.closed".to_owned(), SemanticOutcome::Later),
            ("op.poll.report.resumed".to_owned(), SemanticOutcome::Later),
            ("op.remote.conflated".to_owned(), SemanticOutcome::Later),
            ("op.remote.lanes.every".to_owned(), SemanticOutcome::Later),
            ("op.remote.outcomes".to_owned(), SemanticOutcome::Later),
            ("op.replay.complete".to_owned(), SemanticOutcome::Later),
            ("op.replay.refused".to_owned(), SemanticOutcome::Later),
            ("op.replay.stopped".to_owned(), SemanticOutcome::Later),
            ("op.replay.u64".to_owned(), SemanticOutcome::Later),
            ("publication.timed.offer".to_owned(), SemanticOutcome::Later),
        ]);
        assert_eq!(required_semantic_outcomes.len(), 46);
        let row_partition = b1_minimal_row_partition();
        assert_eq!(
            row_partition.applicable_rows.len()
                + row_partition.outside_rows.len()
                + row_partition.pending_rows.len()
                + row_partition.abi_only_rows.len()
                + row_partition.ineligible_semantic_rows.len(),
            25
        );
        RequiredManifest {
            fixture_name: "local-fixture-b1-minimal-semantic".to_owned(),
            suite_identity: suite.suite_identity().to_owned(),
            header_sha256: suite.header_sha256().to_owned(),
            target: target.clone(),
            platform: std::env::consts::OS.to_owned(),
            step: "B1".to_owned(),
            approved_absent_features: FEATURES.iter().map(|f| (*f).to_owned()).collect(),
            expected_total_scenarios: 92,
            expected_abi_excluded_ids: EXPECTED_ABI_EXCLUDED_IDS
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
            required_semantic_outcomes,
            row_partition,
            allow_b0_empty_applicable_rows: false,
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs the semantic adapter, which Miri forbids"
    )]
    fn the_semantic_harness_validates_the_92_case_suite_and_runs_the_minimal_b1_subset() {
        let (source, suite) = load_real_suite();
        assert_eq!(suite.scenarios().len(), 92);
        assert_eq!(suite.index_rows().len(), 25);

        // Check exact hash equality against existing pinning helpers.
        let disk_files: Vec<(String, Vec<u8>)> = suite_files()
            .into_iter()
            .map(|(path, file)| (path, std::fs::read(file).unwrap()))
            .collect();
        let expected_suite_hash = suite_identity(&disk_files);
        let expected_header_hash =
            super::sha256::hex(&std::fs::read(root().join("include/karyos.h")).unwrap());
        assert_eq!(suite.suite_identity(), expected_suite_hash);
        assert_eq!(suite.header_sha256(), expected_header_hash);
        assert_eq!(
            suite.header_sha256(),
            super::sha256::hex(source.header_text.as_bytes())
        );

        // Layer is derived strictly from parsed steps, never from filename or id.
        let mut format1_abi = 0usize;
        let mut format2_abi = 0usize;
        let mut format2_semantic = 0usize;
        for entry in suite.scenarios() {
            assert_eq!(derive_layer_from_steps(entry.scenario()), Ok(entry.layer()));
            match (entry.scenario().format, entry.layer()) {
                (1, Layer::Abi) => format1_abi += 1,
                (2, Layer::Abi) => format2_abi += 1,
                (2, Layer::Semantic) => format2_semantic += 1,
                other => panic!("unexpected (format, layer): {other:?}"),
            }
        }
        assert_eq!(format1_abi, 33);
        assert_eq!(format2_abi, 13);
        assert_eq!(format2_semantic, 46);

        // `publication.timed.offer` has no `op.` prefix yet is Semantic by parsed steps.
        let timed = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "publication.timed.offer")
            .unwrap();
        assert_eq!(timed.layer(), Layer::Semantic);
        assert_eq!(timed.index_rows(), &["typed status codes".to_owned()]);

        let target = live_semantic_target();
        let config =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();

        let report =
            run_semantic_harness(&suite, &config, &target, execute_via_reference_adapter).unwrap();

        assert_eq!(
            report.pinning_line,
            format!(
                "suite {} core {} protocol {}",
                suite.suite_identity(),
                target.core_release,
                target.protocol_version
            )
        );
        assert_eq!(report.header_sha256, expected_header_hash);
        assert!(
            report
                .declaration_line
                .starts_with("step B1 offers none absent ")
        );

        // Exactly the 5 eligible B1 semantic scenarios executed; zero ABI calls executed.
        let expected_executed: BTreeSet<String> = [
            "op.library.version",
            "op.claim.published",
            "op.double.close",
            "op.parent.close",
            "op.use.after.close",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(report.executed_ids, expected_executed);
        assert_eq!(report.semantic_report.len(), 46);
        assert_eq!(report.ledger.total_suite_scenarios, 92);
        assert_eq!(report.ledger.abi_excluded_count(), 46);
        assert_eq!(report.ledger.semantic_count(), 46);

        // No ABI call appears in the semantic report, and every ABI call is
        // ExcludedAbiLayer in the separate ledger.
        for abi_id in EXPECTED_ABI_EXCLUDED_IDS {
            assert!(!report.semantic_report.contains_key(abi_id));
            assert!(!report.executed_ids.contains(abi_id));
            let entry = &report.ledger.entries[abi_id];
            assert_eq!(entry.layer, Layer::Abi);
            assert_eq!(entry.disposition, Disposition::ExcludedAbiLayer);
            assert!(!entry.index_rows.is_empty());
        }

        let manifest = b1_minimal_fixture_manifest(&suite, &target);
        verify_manifest(&report, &manifest, &suite).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn the_semantic_harness_preserves_the_b0_exception_for_library_version() {
        let (source, suite) = load_real_suite();
        let target = live_semantic_target();
        let config =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B0", &[], &FEATURES)
                .unwrap();

        let report = run_semantic_harness(&suite, &config, &target, |entry, _, _| {
            panic!(
                "no semantic scenario should execute at B0, got `{}`",
                entry.scenario().id
            )
        })
        .unwrap();

        assert!(report.executed_ids.is_empty());
        assert_eq!(
            report.semantic_report.get("op.library.version"),
            Some(&SemanticOutcome::Later)
        );
        assert_eq!(report.ledger.abi_excluded_count(), 46);
        assert_eq!(report.ledger.semantic_count(), 46);
        assert!(
            report
                .semantic_report
                .values()
                .all(|outcome| *outcome == SemanticOutcome::Later)
        );

        let mut b0_manifest = b0_fixture_manifest(&suite, &target);

        // Without the explicit B0 exception flag, empty applicable scope fails.
        b0_manifest.allow_b0_empty_applicable_rows = false;
        let err = verify_manifest(&report, &b0_manifest, &suite).unwrap_err();
        assert!(err.contains("empty applicable scope"), "{err}");

        // With the explicit B0 exception flag, B0 verifies cleanly.
        b0_manifest.allow_b0_empty_applicable_rows = true;
        verify_manifest(&report, &b0_manifest, &suite).unwrap();

        // A non-B0 manifest setting allow_b0_empty_applicable_rows is rejected.
        let b1_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        let b1_report =
            run_semantic_harness(&suite, &b1_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let mut bad_b1 = b1_minimal_fixture_manifest(&suite, &target);
        bad_b1.allow_b0_empty_applicable_rows = true;
        let err = verify_manifest(&b1_report, &bad_b1, &suite).unwrap_err();
        assert!(
            err.contains("allow_b0_empty_applicable_rows is permitted only at step B0"),
            "{err}"
        );

        // If `op.library.version` at B0 were classified Skipped instead of Later
        // (re-validated from mutated SuiteSource with fresh identity), B0
        // enforcement rejects it.
        let (_, skipped_ver_suite) = mutate_and_validate_file(
            &source,
            "scenarios/op-library-version.kcs",
            "abi 0.1",
            "abi 0.2",
        );
        assert_ne!(skipped_ver_suite.suite_identity(), suite.suite_identity());
        let skipped_ver_report =
            run_semantic_harness(&skipped_ver_suite, &config, &target, |_, _, _| {
                SemanticOutcome::Passed
            })
            .unwrap();
        let mut skipped_ver_manifest = b0_manifest.clone();
        skipped_ver_manifest.suite_identity = skipped_ver_suite.suite_identity().to_owned();
        apply_manifest_deltas(
            &mut skipped_ver_manifest,
            &[("op.library.version", SemanticOutcome::Skipped)],
            &[],
            &[("abi version", true, &[IneligibleReason::Skipped])],
        );
        let err = verify_manifest(
            &skipped_ver_report,
            &skipped_ver_manifest,
            &skipped_ver_suite,
        )
        .unwrap_err();
        assert!(
            err.contains("op.library.version") && err.contains("later"),
            "{err}"
        );

        // If a hypothetical B0 suite has a required semantic op (since B0,
        // re-validated from SuiteSource), zero executed ops is refused even
        // with allow_b0_empty_applicable_rows.
        let (_, req_b0_suite) = mutate_and_validate_file(
            &source,
            "scenarios/op-double-close.kcs",
            "since B1",
            "since B0",
        );
        assert_ne!(req_b0_suite.suite_identity(), suite.suite_identity());
        let mut req_b0_report = report.clone();
        req_b0_report.suite_identity = req_b0_suite.suite_identity().to_owned();
        req_b0_report.pinning_line = target.pinning_line(req_b0_suite.suite_identity());
        let mut req_b0_manifest = b0_manifest.clone();
        req_b0_manifest.suite_identity = req_b0_suite.suite_identity().to_owned();
        let err = verify_manifest(&req_b0_report, &req_b0_manifest, &req_b0_suite).unwrap_err();
        assert!(err.contains("applicable semantic scenario"), "{err}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs the semantic adapter, which Miri forbids"
    )]
    fn a_b4_semantic_run_requires_cluster_feature_and_cluster_client_semantics() {
        let (real_source, real_suite) = load_real_suite();
        let (source, suite) = without_cluster_client_ops(&real_source);
        let target = live_semantic_target();

        // Failure A (independent): `cluster` feature IS offered, but this
        // suite, without the counterparts, has only ABI-layer calls and zero
        // passing semantic-layer scenarios for `cluster client`, and a narrow
        // fixture omits the row.
        let absent_non_cluster: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|f| *f != "cluster")
            .collect();
        let b4_with_cluster_cfg = SemanticRunnerConfig::new(
            target.clone(),
            std::env::consts::OS,
            "B4",
            &["cluster"],
            &absent_non_cluster,
        )
        .unwrap();
        let b4_with_cluster_report = run_semantic_harness(
            &suite,
            &b4_with_cluster_cfg,
            &target,
            execute_via_reference_adapter,
        )
        .unwrap();

        // The 11 ABI-layer cluster scenarios are calls, so none entered semantic execution or appeared in semantic_report.
        for cluster_id in EXPECTED_ABI_EXCLUDED_IDS
            .iter()
            .filter(|id| id.starts_with("cluster.") || **id == "struct.size.cluster")
        {
            assert!(!b4_with_cluster_report.executed_ids.contains(*cluster_id));
            assert!(
                !b4_with_cluster_report
                    .semantic_report
                    .contains_key(*cluster_id)
            );
            assert_eq!(
                b4_with_cluster_report.ledger.entries[*cluster_id].disposition,
                Disposition::ExcludedAbiLayer
            );
        }

        // Narrow B4 fixture whose partition matches the real suite (so
        // `cluster client` sits in `abi_only_rows`, omitted from `applicable_rows`).
        let mut narrow_b4_missing_ops = b4_fixture_manifest(&suite, &target);
        narrow_b4_missing_ops.fixture_name =
            "local-fixture-b4-narrow-missing-cluster-ops".to_owned();
        drop_cluster_client_ops(&mut narrow_b4_missing_ops);
        offer_cluster(&mut narrow_b4_missing_ops);
        let err =
            verify_manifest(&b4_with_cluster_report, &narrow_b4_missing_ops, &suite).unwrap_err();
        assert!(
            err.contains("cluster client") && err.contains("no passing semantic-layer scenario"),
            "narrow B4 fixture with cluster feature offered but no cluster client ops must fail: {err}"
        );

        // Failure B (independent): a mutated SuiteSource adds a passing
        // semantic-layer `op` covering `cluster client` without requiring
        // `feature cluster`, while a narrow B4 fixture declares `cluster`
        // absent. Passing `cluster client` semantics exist, so the ONLY failure
        // is that B4 requires the `cluster` feature to be offered.
        let mut synthetic_cluster_source = source.clone();
        synthetic_cluster_source.files.push((
            "scenarios/op-cluster-smoke.kcs".to_owned(),
            b"format 2\nid op.cluster.smoke\nabi 0.1\ncovers \"cluster client\"\nsince B4\nop library.version\nexpect ok major=0 minor=1\n".to_vec(),
        ));
        let (_, synthetic_suite) = mutate_and_validate_file(
            &synthetic_cluster_source,
            "index.txt",
            "cluster client:",
            "cluster client: op.cluster.smoke",
        );

        let b4_without_cluster_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B4", &[], &FEATURES)
                .unwrap();
        let b4_without_cluster_report = run_semantic_harness(
            &synthetic_suite,
            &b4_without_cluster_cfg,
            &target,
            execute_via_reference_adapter,
        )
        .unwrap();
        assert_eq!(
            b4_without_cluster_report
                .semantic_report
                .get("op.cluster.smoke"),
            Some(&SemanticOutcome::Passed)
        );
        let mut narrow_b4_missing_feature = b4_fixture_manifest(&synthetic_suite, &target);
        narrow_b4_missing_feature.fixture_name =
            "local-fixture-b4-narrow-missing-cluster-feature".to_owned();
        drop_cluster_client_ops(&mut narrow_b4_missing_feature);
        add_cluster_smoke(&mut narrow_b4_missing_feature);
        let err = verify_manifest(
            &b4_without_cluster_report,
            &narrow_b4_missing_feature,
            &synthetic_suite,
        )
        .unwrap_err();
        assert!(
            err.contains("step B4 requires the `cluster` feature"),
            "narrow B4 fixture with cluster feature absent must fail even with passing cluster client ops: {err}"
        );

        // Positive control: over the real suite, with the `cluster` feature
        // offered, the six counterparts of the row pass and B4 verifies.
        let b4_both_report = run_semantic_harness(
            &real_suite,
            &b4_with_cluster_cfg,
            &target,
            execute_via_reference_adapter,
        )
        .unwrap();
        for id in CLUSTER_CLIENT_OPS {
            assert!(b4_both_report.executed_ids.contains(id), "{id}");
        }
        let mut b4_both_manifest = b4_fixture_manifest(&real_suite, &target);
        b4_both_manifest.fixture_name = "local-fixture-b4-complete".to_owned();
        offer_cluster(&mut b4_both_manifest);
        verify_manifest(&b4_both_report, &b4_both_manifest, &real_suite).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn strict_index_mapping_and_ledger_row_tampering_are_enforced() {
        let (source, suite) = load_real_suite();
        let target = live_semantic_target();
        let config =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();

        // Strict existing index mapping: listing one scenario id under two
        // rows in `index.txt` is rejected by `validate_suite` (via `check_index`).
        let mut multi_row_source = source.clone();
        let index_text = String::from_utf8(
            multi_row_source
                .files
                .iter()
                .find(|(p, _)| p == "index.txt")
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        let bad_index = index_text.replacen(
            "typed status codes:",
            "typed status codes: op.library.version",
            1,
        );
        multi_row_source
            .replace_file("index.txt", bad_index.into_bytes())
            .unwrap();
        let err = validate_suite(&multi_row_source).unwrap_err();
        assert!(
            err.contains("typed status codes") && err.contains("op.library.version"),
            "strict index mapping must reject a scenario listed under a second row: {err}"
        );

        let report =
            run_semantic_harness(&suite, &config, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let manifest = b1_minimal_fixture_manifest(&suite, &target);

        // Inventing an extra index row on a report ledger entry fails against
        // the opaque validated suite.
        let mut invented = report.clone();
        invented
            .ledger
            .entries
            .get_mut("op.library.version")
            .unwrap()
            .index_rows
            .push("clocks".to_owned());
        let err = verify_manifest(&invented, &manifest, &suite).unwrap_err();
        assert!(err.contains("ledger index_rows mismatch"), "{err}");

        // Dropping an index row from a report ledger entry fails.
        let mut dropped = report.clone();
        dropped
            .ledger
            .entries
            .get_mut("op.library.version")
            .unwrap()
            .index_rows
            .clear();
        let err = verify_manifest(&dropped, &manifest, &suite).unwrap_err();
        assert!(err.contains("has no index row"), "{err}");

        // Swapping index rows between two scenarios fails.
        let mut swapped = report.clone();
        swapped
            .ledger
            .entries
            .get_mut("op.library.version")
            .unwrap()
            .index_rows = vec!["staged claims".to_owned()];
        swapped
            .ledger
            .entries
            .get_mut("op.claim.published")
            .unwrap()
            .index_rows = vec!["abi version".to_owned()];
        let err = verify_manifest(&swapped, &manifest, &suite).unwrap_err();
        assert!(err.contains("ledger index_rows mismatch"), "{err}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs scenarios, which Miri forbids"
    )]
    fn the_abi_reference_runner_behavior_is_unchanged_by_the_semantic_harness() {
        let (_source, suite) = load_real_suite();
        let statuses = statuses();
        let (status, [major, minor, patch]) = abi::abi_version_with([false; 3]);
        assert_eq!(status, statuses["KARYOS_OK"]);
        let (major, minor, patch) = (major.unwrap(), minor.unwrap(), patch.unwrap());

        // Pinning format and exact hashes of the ABI runner stay unchanged.
        let pin = pinning([major, minor, patch]);
        assert_eq!(
            pin,
            format!(
                "suite {} header {} core {major}.{minor}.{patch} karyos-ffi {}",
                suite.suite_identity(),
                suite.header_sha256(),
                env!("CARGO_PKG_VERSION"),
            )
        );

        let all = scenarios();
        assert_eq!(all.len(), 92);

        // ABI runner still runs format 1 calls, format 2 released calls,
        // format 2 cluster calls, and format 2 ops, and at step B0 it runs
        // `op.library.version` as Passed (not Later, which is semantic-only).
        let reference = Runner::reference();
        let b0 = Runner::new(0, &[], &FEATURES);
        for id in [
            "abi.version",
            "abi.manifest.older.minor",
            "cluster.typed.statuses",
            "op.library.version",
        ] {
            let scenario = all.iter().find(|s| s.id == id).unwrap();
            assert_eq!(
                run(scenario, &statuses, (major, minor), &reference),
                Outcome::Passed,
                "ABI reference runner must still pass {id}"
            );
        }
        let lib_ver = all.iter().find(|s| s.id == "op.library.version").unwrap();
        assert_eq!(
            run(lib_ver, &statuses, (major, minor), &b0),
            Outcome::Passed,
            "ABI runner keeps op.library.version at B0"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns threads and reads suite files, which Miri forbids"
    )]
    fn shared_execution_guard_serializes_runners_and_preserves_wait_heartbeats() {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();
        let lib_ver = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap()
            .clone();
        let statuses_map = suite.statuses().clone();

        // Hold the shared guard in this thread while another thread calls
        // `execute_via_reference_adapter` and a third thread waits via
        // `acquire_scenario_execution_guard` with a heartbeat counter.
        let started = Arc::new(Barrier::new(2));
        let wait_ticks = Arc::new(AtomicUsize::new(0));
        let exec_finished = Arc::new(AtomicUsize::new(0));

        let guard = acquire_scenario_execution_guard(|| {});

        let started_exec = Arc::clone(&started);
        let exec_finished_thread = Arc::clone(&exec_finished);
        let exec_handle = std::thread::spawn(move || {
            started_exec.wait();
            let outcome = execute_via_reference_adapter(&lib_ver, &statuses_map, &target);
            exec_finished_thread.store(1, Ordering::SeqCst);
            outcome
        });

        let wait_ticks_thread = Arc::clone(&wait_ticks);
        let waiter_handle = std::thread::spawn(move || {
            let _waiter_guard = acquire_scenario_execution_guard(|| {
                wait_ticks_thread.fetch_add(1, Ordering::SeqCst);
            });
        });

        started.wait();
        // Give an unserialized adapter time to finish, then wait for the waiter's
        // first heartbeat: a loaded host may start its thread late.
        std::thread::sleep(std::time::Duration::from_millis(75));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while wait_ticks.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            exec_finished.load(Ordering::SeqCst),
            0,
            "execute_via_reference_adapter must wait on the shared execution guard"
        );
        assert!(
            wait_ticks.load(Ordering::SeqCst) >= 1,
            "waiting on the shared guard must invoke the provided-driver heartbeat callback"
        );

        drop(guard);

        assert_eq!(exec_handle.join().unwrap(), SemanticOutcome::Passed);
        waiter_handle.join().unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn the_shared_parser_answers_literal_scenarios_and_diagnostics() {
        let path = std::path::Path::new("scenarios/abi-version.kcs");
        let statuses = statuses();
        let integer = |value| Value::Integer(value);
        let text = |value: &str| Value::Text(value.to_owned());
        let variable = |name: &str| Value::Variable(name.to_owned());

        // Every header of format 2 but `released`, and every kind of value.
        let parsed = parse_text(
            "# a comment\nformat 2\nid a.b\nabi 0.1\ncovers \"row # 1\"\nsince B4\nfeature cluster\n\ncall f x=-1 y=null z=\"q \\\" #\" # trailing\nexpect KARYOS_OK h=$h\ncall g h=$h u=18446744073709551615\nexpect n>=2 t=\"\"\n",
            path,
            &statuses,
        );
        let step = |line, function: &str, status: Option<&str>| Step {
            line,
            layer: Layer::Abi,
            function: function.to_owned(),
            arguments: BTreeMap::new(),
            status: status.map(str::to_owned),
            results: BTreeMap::new(),
            released: false,
        };
        assert_eq!(
            parsed,
            Scenario {
                file: path.to_path_buf(),
                format: 2,
                id: "a.b".to_owned(),
                abi: (0, 1),
                covers: "row # 1".to_owned(),
                since: Some(4),
                features: BTreeSet::from(["cluster".to_owned()]),
                released: None,
                steps: vec![
                    Step {
                        arguments: BTreeMap::from([
                            ("x".to_owned(), integer(-1)),
                            ("y".to_owned(), Value::Null),
                            ("z".to_owned(), text("q \" #")),
                        ]),
                        results: BTreeMap::from([
                            ("h".to_owned(), Expected::Equal(variable("h")),)
                        ]),
                        ..step(9, "f", Some("KARYOS_OK"))
                    },
                    Step {
                        arguments: BTreeMap::from([
                            ("h".to_owned(), variable("h")),
                            ("u".to_owned(), integer(18_446_744_073_709_551_615)),
                        ]),
                        results: BTreeMap::from([
                            ("n".to_owned(), Expected::AtLeast(integer(2))),
                            ("t".to_owned(), Expected::Equal(text(""))),
                        ]),
                        ..step(11, "g", None)
                    },
                ],
            }
        );

        // A malformed scenario: `validate_suite` returns the literal
        // diagnostic, and `parse_text` panics with it.
        let (source, _) = load_real_suite();
        let malformed_cases = [
            (
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\nsince B0\ncall karyos_abi_version\nexpect KARYOS_OK\n",
                "scenarios/abi-version.kcs:5: `since` is format 2",
            ),
            (
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_abi_version x=999999999999999999999999\nexpect KARYOS_OK\n",
                "scenarios/abi-version.kcs:5: `999999999999999999999999` is out of range for format 1",
            ),
            (
                "scenarios/op-library-version.kcs",
                "format 2\nid op.library.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nop library.version\nexpect ok major=0 minor=1\ncall karyos_abi_version\nexpect KARYOS_OK\n",
                "scenarios/op-library-version.kcs:8: `call` and `op` in one scenario",
            ),
        ];
        for (rel_path, bad_text, expected) in malformed_cases {
            let mut mutated = source.clone();
            mutated
                .replace_file(rel_path, bad_text.as_bytes().to_vec())
                .unwrap();
            assert_eq!(validate_suite(&mutated).unwrap_err(), expected);
            let panicked = std::panic::catch_unwind(|| {
                parse_text(bad_text, std::path::Path::new(rel_path), &statuses)
            })
            .unwrap_err();
            assert_eq!(
                panicked.downcast_ref::<String>().map(String::as_str),
                Some(expected)
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn static_validation_rejects_malformed_excluded_calls_and_invalid_suite_paths() {
        let (base_source, _) = load_real_suite();

        // Unknown C ABI function inside an excluded format 1 call scenario.
        let mut unknown_fn = base_source.clone();
        unknown_fn
            .replace_file(
                "scenarios/abi-version.kcs",
                b"format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_no_such_fn\nexpect KARYOS_OK\n".to_vec(),
            )
            .unwrap();
        let err = validate_suite(&unknown_fn).unwrap_err();
        assert!(err.contains("unknown C ABI function"), "{err}");

        // Unknown argument on an excluded call.
        let mut unknown_arg = base_source.clone();
        unknown_arg
            .replace_file(
                "scenarios/abi-version.kcs",
                b"format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_abi_version bogus=1\nexpect KARYOS_OK\n".to_vec(),
            )
            .unwrap();
        let err = validate_suite(&unknown_arg).unwrap_err();
        assert!(err.contains("takes no argument `bogus`"), "{err}");

        // Missing required argument on an excluded call.
        let mut missing_arg = base_source.clone();
        missing_arg
            .replace_file(
                "scenarios/abi-version.kcs",
                b"format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_driver_close\nexpect KARYOS_OK\n".to_vec(),
            )
            .unwrap();
        let err = validate_suite(&missing_arg).unwrap_err();
        assert!(err.contains("requires argument `driver`"), "{err}");

        // Unknown header status on an excluded call.
        let mut bad_status = base_source.clone();
        bad_status
            .replace_file(
                "scenarios/abi-version.kcs",
                b"format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_abi_version\nexpect KARYOS_E_NO_SUCH\n".to_vec(),
            )
            .unwrap();
        let err = validate_suite(&bad_status).unwrap_err();
        assert!(err.contains("not defined in karyos.h"), "{err}");

        // Unbound variable on an excluded call.
        let mut unbound_var = base_source.clone();
        unbound_var
            .replace_file(
                "scenarios/abi-version.kcs",
                b"format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_driver_close driver=$never_bound\nexpect KARYOS_OK\n".to_vec(),
            )
            .unwrap();
        let err = validate_suite(&unbound_var).unwrap_err();
        assert!(err.contains("unbound variable `$never_bound`"), "{err}");

        // Broken `released` struct size on an excluded format 2 released call.
        let mut bad_released = base_source.clone();
        let released_orig = String::from_utf8(
            base_source
                .files
                .iter()
                .find(|(p, _)| p == "scenarios/abi-manifest-older-minor.kcs")
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        let broken_released = released_orig.replacen("size=", "size=99999 #", 1);
        bad_released
            .replace_file(
                "scenarios/abi-manifest-older-minor.kcs",
                broken_released.into_bytes(),
            )
            .unwrap();
        let err = validate_suite(&bad_released).unwrap_err();
        assert!(err.contains("differs from"), "{err}");

        // Non-.kcs file in scenarios/ is rejected before filtering.
        let mut stray_file = base_source.clone();
        stray_file
            .files
            .push(("scenarios/notes.txt".to_owned(), b"stray".to_vec()));
        let err = validate_suite(&stray_file).unwrap_err();
        assert!(err.contains("must end in .kcs"), "{err}");

        // Dotfile `.kcs` with empty stem under scenarios/ is rejected.
        let mut empty_stem = base_source.clone();
        empty_stem
            .files
            .push(("scenarios/.kcs".to_owned(), b"stray".to_vec()));
        let err = validate_suite(&empty_stem).unwrap_err();
        assert!(err.contains("must end in .kcs"), "{err}");

        // Unsupported top-level files are rejected before filtering.
        for bad_top in ["README.md", "extra/foo.kcs", "../FORMAT.md", "/FORMAT.md"] {
            let mut extra_top = base_source.clone();
            extra_top
                .files
                .push((bad_top.to_owned(), b"stray".to_vec()));
            let err = validate_suite(&extra_top).unwrap_err();
            assert!(
                err.contains("unsupported top-level suite file"),
                "{bad_top}: {err}"
            );
        }

        // Nested and traversal paths under scenarios/ are rejected before filtering.
        let abi_bytes = base_source
            .files
            .iter()
            .find(|(p, _)| p == "scenarios/abi-version.kcs")
            .unwrap()
            .1
            .clone();
        for bad_scenario_path in [
            "scenarios/nested/abi-version.kcs",
            "scenarios/../abi-version.kcs",
            "scenarios/./abi-version.kcs",
            "scenarios/nested\\abi-version.kcs",
            "scenarios/..",
        ] {
            let mut bad_source = base_source.clone();
            bad_source.remove_file("scenarios/abi-version.kcs").unwrap();
            bad_source
                .files
                .push((bad_scenario_path.to_owned(), abi_bytes.clone()));
            let err = validate_suite(&bad_source).unwrap_err();
            assert!(
                err.contains("nested or traversal scenario path"),
                "{bad_scenario_path}: {err}"
            );
        }

        // Removed scenario causes two-way index mismatch before filtering.
        let mut missing_case = base_source;
        missing_case
            .remove_file("scenarios/abi-version.kcs")
            .unwrap();
        let err = validate_suite(&missing_case).unwrap_err();
        assert!(err.contains("unknown scenario abi.version"), "{err}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn negative_controls_for_manifest_target_features_step_partition_and_fake_call_outcomes() {
        let (source, suite) = load_real_suite();
        let target = live_semantic_target();
        let config =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        let report =
            run_semantic_harness(&suite, &config, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let base_manifest = b1_minimal_fixture_manifest(&suite, &target);
        verify_manifest(&report, &base_manifest, &suite).unwrap();

        // 1. Identity, header, pinning, and declaration drift.
        let mut wrong_suite = base_manifest.clone();
        wrong_suite.suite_identity = "0".repeat(64);
        assert!(
            verify_manifest(&report, &wrong_suite, &suite)
                .unwrap_err()
                .contains("suite identity mismatch")
        );

        let mut drifted_report = report.clone();
        drifted_report.suite_identity = "0".repeat(64);
        assert!(
            verify_manifest(&drifted_report, &wrong_suite, &suite)
                .unwrap_err()
                .contains("suite identity drift against validated suite")
        );

        let mut wrong_header = base_manifest.clone();
        wrong_header.header_sha256 = "f".repeat(64);
        assert!(
            verify_manifest(&report, &wrong_header, &suite)
                .unwrap_err()
                .contains("header sha256 mismatch")
        );

        let mut drifted_header_report = report.clone();
        drifted_header_report.header_sha256 = "f".repeat(64);
        assert!(
            verify_manifest(&drifted_header_report, &wrong_header, &suite)
                .unwrap_err()
                .contains("header sha256 drift against validated suite")
        );

        let mut bad_pin = report.clone();
        bad_pin.pinning_line = "suite bogus core 0.0.0 protocol 99".to_owned();
        assert!(
            verify_manifest(&bad_pin, &base_manifest, &suite)
                .unwrap_err()
                .contains("pinning line drift")
        );

        let mut bad_decl = report.clone();
        bad_decl.declaration_line = "step B9 offers none absent none".to_owned();
        assert!(
            verify_manifest(&bad_decl, &base_manifest, &suite)
                .unwrap_err()
                .contains("declaration line drift")
        );

        // 2. Case sets, counts, target, platform, fixture name, and live target.
        let mut missing_abi = base_manifest.clone();
        missing_abi.expected_abi_excluded_ids.remove("abi.version");
        assert!(
            verify_manifest(&report, &missing_abi, &suite)
                .unwrap_err()
                .contains("ABI-excluded case set mismatch")
        );

        let mut wrong_total = base_manifest.clone();
        wrong_total.expected_total_scenarios = 77;
        assert!(
            verify_manifest(&report, &wrong_total, &suite)
                .unwrap_err()
                .contains("suite count mismatch")
        );

        let mut wrong_step = base_manifest.clone();
        wrong_step.step = "B2".to_owned();
        assert!(
            verify_manifest(&report, &wrong_step, &suite)
                .unwrap_err()
                .contains("step mismatch")
        );

        let mut wrong_target = base_manifest.clone();
        wrong_target.target.protocol_version += 1;
        assert!(
            verify_manifest(&report, &wrong_target, &suite)
                .unwrap_err()
                .contains("target mismatch")
        );

        let mut wrong_platform = base_manifest.clone();
        wrong_platform.platform = "plan9".to_owned();
        assert!(
            verify_manifest(&report, &wrong_platform, &suite)
                .unwrap_err()
                .contains("platform mismatch")
        );

        let mut unnamed = base_manifest.clone();
        unnamed.fixture_name.clear();
        assert!(
            verify_manifest(&report, &unnamed, &suite)
                .unwrap_err()
                .contains("fixture name")
        );

        let mut mismatched_live = target.clone();
        mismatched_live.core_release = "0.0.0-mismatch".to_owned();
        assert!(
            run_semantic_harness(&suite, &config, &mismatched_live, |_, _, _| {
                SemanticOutcome::Passed
            })
            .unwrap_err()
            .contains("semantic target mismatch")
        );

        // 3. Out-of-range step handled without panicking across every API.
        assert!(SemanticRunnerConfig::new(target.clone(), "linux", "B9", &[], &FEATURES).is_err());
        let mut oob_config = config.clone();
        oob_config.step = STEPS.len();
        assert!(oob_config.step_name().unwrap_err().contains("out of range"));
        assert!(
            oob_config
                .declaration_line()
                .unwrap_err()
                .contains("out of range")
        );
        let op_entry = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap();
        assert!(
            classify_semantic_scenario(op_entry.scenario(), op_entry.layer(), &oob_config)
                .unwrap_err()
                .contains("out of range")
        );
        assert!(
            derive_index_row_partition(&suite, &oob_config)
                .unwrap_err()
                .contains("out of range")
        );
        let oob_run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_semantic_harness(&suite, &oob_config, &target, |_, _, _| {
                SemanticOutcome::Passed
            })
        }));
        assert!(
            matches!(oob_run, Ok(Err(ref msg)) if msg.contains("out of range")),
            "out-of-range step must return Err without panicking, got {oob_run:?}"
        );

        // 4. Feature drift, unknown approved absence, and ABI floor.
        let mut illegal_absent = base_manifest.clone();
        illegal_absent
            .approved_absent_features
            .remove("embedded-driver");
        let err = verify_manifest(&report, &illegal_absent, &suite).unwrap_err();
        assert!(err.contains("feature drift") && err.contains("embedded-driver"));

        let mut unknown_approved = base_manifest.clone();
        unknown_approved
            .approved_absent_features
            .insert("made-up-feature".to_owned());
        assert!(
            verify_manifest(&report, &unknown_approved, &suite)
                .unwrap_err()
                .contains("unknown absent feature")
        );

        let mut old_target = target.clone();
        old_target.declared_abi = [0, 1, 9];
        let rest: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|f| *f != "poll-report")
            .collect();
        assert!(
            SemanticRunnerConfig::new(old_target, "linux", "B2", &["poll-report"], &rest)
                .unwrap_err()
                .contains("below its ABI floor")
        );

        // 5. Semantic case sets, executed_ids mismatches, ineligible passes,
        // and skipped applicable cases.
        let mut extra_outcome = base_manifest.clone();
        extra_outcome
            .required_semantic_outcomes
            .insert("op.ghost".to_owned(), SemanticOutcome::Passed);
        assert!(
            verify_manifest(&report, &extra_outcome, &suite)
                .unwrap_err()
                .contains("semantic case set mismatch")
        );

        let mut missing_outcome = base_manifest.clone();
        missing_outcome
            .required_semantic_outcomes
            .remove("op.double.close");
        assert!(
            verify_manifest(&report, &missing_outcome, &suite)
                .unwrap_err()
                .contains("semantic case set mismatch")
        );

        // Unexecuted pass, bogus executed id, later id, unsupported id.
        let mut unexecuted_pass = report.clone();
        unexecuted_pass.executed_ids.remove("op.library.version");
        assert!(
            verify_manifest(&unexecuted_pass, &base_manifest, &suite)
                .unwrap_err()
                .contains("executed_ids mismatch")
        );

        for extra_exec_id in ["op.bogus", "op.clock.monotonic", "op.claim.retry"] {
            let mut extra_exec = report.clone();
            extra_exec.executed_ids.insert(extra_exec_id.to_owned());
            assert!(
                verify_manifest(&extra_exec, &base_manifest, &suite)
                    .unwrap_err()
                    .contains("executed_ids mismatch"),
                "{extra_exec_id}"
            );
        }

        // Skipped scenario (re-validated from SuiteSource) injected into executed_ids.
        let (_, skipped_suite) = mutate_and_validate_file(
            &source,
            "scenarios/op-clock-monotonic.kcs",
            "abi 0.1",
            "abi 0.2",
        );
        let mut skipped_report =
            run_semantic_harness(&skipped_suite, &config, &target, |_, _, _| {
                SemanticOutcome::Passed
            })
            .unwrap();
        let mut skipped_manifest = b1_minimal_fixture_manifest(&skipped_suite, &target);
        apply_manifest_deltas(
            &mut skipped_manifest,
            &[("op.clock.monotonic", SemanticOutcome::Skipped)],
            &[],
            &[(
                "clocks",
                false,
                &[IneligibleReason::Skipped, IneligibleReason::Later],
            )],
        );
        verify_manifest(&skipped_report, &skipped_manifest, &skipped_suite).unwrap();
        skipped_report
            .executed_ids
            .insert("op.clock.monotonic".to_owned());
        assert!(
            verify_manifest(&skipped_report, &skipped_manifest, &skipped_suite)
                .unwrap_err()
                .contains("executed_ids mismatch")
        );

        // Ineligible required pass (B2 scenario marked Passed at B1 in both report and manifest).
        let mut ineligible_report = report.clone();
        ineligible_report
            .semantic_report
            .insert("op.clock.monotonic".to_owned(), SemanticOutcome::Passed);
        ineligible_report
            .ledger
            .entries
            .get_mut("op.clock.monotonic")
            .unwrap()
            .disposition = Disposition::Semantic(SemanticOutcome::Passed);
        ineligible_report
            .executed_ids
            .insert("op.clock.monotonic".to_owned());
        let mut ineligible_manifest = base_manifest.clone();
        ineligible_manifest
            .required_semantic_outcomes
            .insert("op.clock.monotonic".to_owned(), SemanticOutcome::Passed);
        assert!(
            verify_manifest(&ineligible_report, &ineligible_manifest, &suite)
                .unwrap_err()
                .contains("ineligible semantic scenario")
        );

        // Skipped result for an applicable case.
        let mut skipped_applicable_report = report.clone();
        skipped_applicable_report
            .semantic_report
            .insert("op.double.close".to_owned(), SemanticOutcome::Skipped);
        skipped_applicable_report
            .ledger
            .entries
            .get_mut("op.double.close")
            .unwrap()
            .disposition = Disposition::Semantic(SemanticOutcome::Skipped);
        skipped_applicable_report
            .executed_ids
            .remove("op.double.close");
        let mut skipped_applicable_manifest = base_manifest.clone();
        skipped_applicable_manifest
            .required_semantic_outcomes
            .insert("op.double.close".to_owned(), SemanticOutcome::Skipped);
        skipped_applicable_manifest
            .row_partition
            .applicable_rows
            .retain(|r| r != "double close");
        assert!(
            verify_manifest(
                &skipped_applicable_report,
                &skipped_applicable_manifest,
                &suite
            )
            .unwrap_err()
            .contains("applicable semantic scenario")
        );

        // 6. Exhaustive disjoint index row partition controls:
        // 6a. Empty applicable scope.
        let mut empty_scope = base_manifest.clone();
        empty_scope.row_partition.applicable_rows.clear();
        assert!(
            verify_manifest(&report, &empty_scope, &suite)
                .unwrap_err()
                .contains("empty applicable scope")
        );

        // 6b. Silently omitting `staged claims` from applicable_rows (both
        // omitted completely AND moved to ineligible_semantic_rows).
        let mut omitted_staged = base_manifest.clone();
        omitted_staged
            .row_partition
            .applicable_rows
            .retain(|r| r != "staged claims");
        assert!(
            verify_manifest(&report, &omitted_staged, &suite)
                .unwrap_err()
                .contains("omitted index rows")
        );

        let mut moved_staged = omitted_staged.clone();
        moved_staged.row_partition.ineligible_semantic_rows.push((
            "staged claims".to_owned(),
            IneligibleRowDetail {
                mixed_with_abi: true,
                reasons: BTreeSet::from([IneligibleReason::Unsupported("claim-retry".to_owned())]),
            },
        ));
        assert!(
            verify_manifest(&report, &moved_staged, &suite)
                .unwrap_err()
                .contains("applicable rows mismatch")
        );

        // 6c. Duplicate row in a bucket.
        let mut dup_row = base_manifest.clone();
        dup_row
            .row_partition
            .applicable_rows
            .push("staged claims".to_owned());
        assert!(
            verify_manifest(&report, &dup_row, &suite)
                .unwrap_err()
                .contains("duplicate index row `staged claims`")
        );

        // 6d. Overlapping row across two buckets.
        let mut overlap_row = base_manifest.clone();
        overlap_row
            .row_partition
            .abi_only_rows
            .push("abi version".to_owned());
        assert!(
            verify_manifest(&report, &overlap_row, &suite)
                .unwrap_err()
                .contains("overlapping index row `abi version`")
        );

        // 6e. Unknown row not in index.txt.
        let mut unknown_row = base_manifest.clone();
        unknown_row
            .row_partition
            .applicable_rows
            .push("nonexistent contract row".to_owned());
        assert!(
            verify_manifest(&report, &unknown_row, &suite)
                .unwrap_err()
                .contains("unknown index row `nonexistent contract row`")
        );

        // 6f. Misclassifying `outside` row as `pending` fails against real data.
        let mut outside_as_pending = base_manifest.clone();
        let outside = outside_as_pending.row_partition.outside_rows.pop().unwrap();
        outside_as_pending.row_partition.pending_rows.push(outside);
        assert!(
            verify_manifest(&report, &outside_as_pending, &suite)
                .unwrap_err()
                .contains("outside_rows mismatch")
        );

        // 6g. A real `pending` row (from mutated SuiteSource) must be in `pending_rows`,
        // not `outside_rows` or `abi_only_rows`.
        let (_, pending_suite) = mutate_and_validate_file(
            &source,
            "index.txt",
            "poll report: op.poll.report.resumed op.poll.report.closed",
            "poll report: op.poll.report.resumed op.poll.report.closed\nfuture row: pending issue 1475 awaiting scenario",
        );
        let pending_report = run_semantic_harness(&pending_suite, &config, &target, |_, _, _| {
            SemanticOutcome::Passed
        })
        .unwrap();
        let mut pending_manifest = b1_minimal_fixture_manifest(&pending_suite, &target);
        pending_manifest
            .row_partition
            .pending_rows
            .push("future row".to_owned());
        verify_manifest(&pending_report, &pending_manifest, &pending_suite).unwrap();

        let mut pending_as_outside = pending_manifest.clone();
        let pending = pending_as_outside.row_partition.pending_rows.pop().unwrap();
        pending_as_outside.row_partition.outside_rows.push(pending);
        assert!(
            verify_manifest(&pending_report, &pending_as_outside, &pending_suite)
                .unwrap_err()
                .contains("outside_rows mismatch")
        );

        // 6h. Mixed row `typed status codes` cannot be placed in `abi_only_rows`,
        // cannot be claimed as `applicable_rows` (ABI calls never count as
        // semantic), cannot have `mixed_with_abi: false`, and cannot carry
        // fabricated or empty `reasons`.
        let mut mixed_as_abi_only = base_manifest.clone();
        mixed_as_abi_only
            .row_partition
            .ineligible_semantic_rows
            .retain(|(r, _)| r != "typed status codes");
        mixed_as_abi_only
            .row_partition
            .abi_only_rows
            .push("typed status codes".to_owned());
        assert!(
            verify_manifest(&report, &mixed_as_abi_only, &suite)
                .unwrap_err()
                .contains("abi_only_rows mismatch")
        );

        let mut abi_counted_as_semantic = base_manifest.clone();
        abi_counted_as_semantic
            .row_partition
            .ineligible_semantic_rows
            .retain(|(r, _)| r != "typed status codes");
        abi_counted_as_semantic
            .row_partition
            .applicable_rows
            .push("typed status codes".to_owned());
        assert!(
            verify_manifest(&report, &abi_counted_as_semantic, &suite)
                .unwrap_err()
                .contains("applicable rows mismatch")
        );

        let mut wrong_mixed_flag = base_manifest.clone();
        wrong_mixed_flag
            .row_partition
            .ineligible_semantic_rows
            .iter_mut()
            .find(|(r, _)| r == "typed status codes")
            .unwrap()
            .1
            .mixed_with_abi = false;
        assert!(
            verify_manifest(&report, &wrong_mixed_flag, &suite)
                .unwrap_err()
                .contains("ineligible_semantic_rows mismatch")
        );

        let mut wrong_reasons = base_manifest.clone();
        wrong_reasons
            .row_partition
            .ineligible_semantic_rows
            .iter_mut()
            .find(|(r, _)| r == "typed status codes")
            .unwrap()
            .1
            .reasons = BTreeSet::from([IneligibleReason::Later]);
        assert!(
            verify_manifest(&report, &wrong_reasons, &suite)
                .unwrap_err()
                .contains("ineligible_semantic_rows mismatch")
        );

        let mut empty_reasons = base_manifest.clone();
        empty_reasons
            .row_partition
            .ineligible_semantic_rows
            .iter_mut()
            .find(|(r, _)| r == "clocks")
            .unwrap()
            .1
            .reasons
            .clear();
        assert!(
            verify_manifest(&report, &empty_reasons, &suite)
                .unwrap_err()
                .contains("must carry at least one reason")
        );

        // 7. Fake pass / fake skip on an ABI-layer call, flipped ledger layer,
        // and execution / classification boundaries refusing ABI-layer calls.
        for fake in [SemanticOutcome::Passed, SemanticOutcome::Skipped] {
            let mut tampered = report.clone();
            tampered.ledger.entries.insert(
                "abi.version".to_owned(),
                LedgerEntry {
                    id: "abi.version".to_owned(),
                    format: 1,
                    layer: Layer::Abi,
                    index_rows: vec!["abi version".to_owned()],
                    disposition: Disposition::Semantic(fake),
                },
            );
            assert!(
                tampered
                    .ledger
                    .audit()
                    .unwrap_err()
                    .contains("illegal semantic disposition")
            );
            assert!(
                verify_manifest(&tampered, &base_manifest, &suite)
                    .unwrap_err()
                    .contains("illegal semantic disposition")
            );
        }

        let mut flipped_layer = report.clone();
        flipped_layer.ledger.entries.insert(
            "abi.version".to_owned(),
            LedgerEntry {
                id: "abi.version".to_owned(),
                format: 1,
                layer: Layer::Semantic,
                index_rows: vec!["abi version".to_owned()],
                disposition: Disposition::Semantic(SemanticOutcome::Passed),
            },
        );
        assert!(
            verify_manifest(&flipped_layer, &base_manifest, &suite)
                .unwrap_err()
                .contains("ledger layer mismatch")
        );

        let abi_entry = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "abi.version")
            .unwrap();
        assert!(
            classify_semantic_scenario(abi_entry.scenario(), abi_entry.layer(), &config).is_err()
        );
        let exec_res = execute_via_reference_adapter(abi_entry, suite.statuses(), &target);
        assert!(
            matches!(&exec_res, SemanticOutcome::Failed(msg) if msg.contains("refused ABI-layer")),
            "{exec_res:?}"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs the semantic adapter, which Miri forbids"
    )]
    fn reference_adapter_pins_live_target_to_binary_and_checks_library_version_patch() {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();

        // The target's protocol version is the one karyos.h defines, not a
        // hardcoded placeholder. No call reads it from the linked library.
        let header = std::fs::read_to_string(root().join("include/karyos.h")).unwrap();
        let header_protocol: u32 = header
            .lines()
            .find_map(|line| {
                let mut parts = line.trim().strip_prefix("#define ")?.split_whitespace();
                (parts.next()? == "KARYOS_PROTOCOL_VERSION").then(|| parts.next()?.parse().ok())?
            })
            .unwrap();
        assert_eq!(target.protocol_version, header_protocol);

        let lib_ver = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap();
        let double_close = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.double.close")
            .unwrap();

        // Positive control: actual binary target passes both ops.
        assert_eq!(
            execute_via_reference_adapter(lib_ver, suite.statuses(), &target),
            SemanticOutcome::Passed
        );

        // Another patch on declared_abi[2] must fail on `op.library.version`
        // AND on non-version ops. At patch 0 there is only a higher one.
        let patch = target.declared_abi[2];
        for forged in [patch.checked_sub(1), patch.checked_add(1)]
            .into_iter()
            .flatten()
        {
            let mut forged_patch = target.clone();
            forged_patch.declared_abi[2] = forged;
            for entry in [lib_ver, double_close] {
                assert!(
                    matches!(
                        execute_via_reference_adapter(entry, suite.statuses(), &forged_patch),
                        SemanticOutcome::Failed(_)
                    ),
                    "reference adapter must reject declared_abi patch {forged} on `{}`",
                    entry.scenario().id
                );
            }
        }

        // Forged core_release or protocol_version (a configurable lie) must fail.
        let mut forged_release = target.clone();
        forged_release.core_release = "9.9.9-forged".to_owned();
        assert!(
            matches!(
                execute_via_reference_adapter(lib_ver, suite.statuses(), &forged_release),
                SemanticOutcome::Failed(_)
            ),
            "reference adapter must reject forged core_release"
        );
        assert!(
            matches!(
                execute_via_reference_adapter(double_close, suite.statuses(), &forged_release),
                SemanticOutcome::Failed(_)
            ),
            "reference adapter must reject forged core_release on non-version op"
        );

        let mut forged_protocol = target.clone();
        forged_protocol.protocol_version += 1;
        assert!(
            matches!(
                execute_via_reference_adapter(lib_ver, suite.statuses(), &forged_protocol),
                SemanticOutcome::Failed(_)
            ),
            "reference adapter must reject forged protocol_version"
        );

        // Broader compatibility rules remain unchanged: the suite's minimum ABI
        // is still accepted by SemanticRunnerConfig when higher-floor features
        // are absent, and scenario classification still compares major/minor only.
        let mut minimum = target.clone();
        minimum.declared_abi = MINIMUM_ABI;
        let compat_cfg =
            SemanticRunnerConfig::new(minimum, std::env::consts::OS, "B1", &[], &FEATURES).unwrap();
        assert_eq!(
            classify_semantic_scenario(lib_ver.scenario(), lib_ver.layer(), &compat_cfg),
            Ok(None)
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn malformed_core_release_and_zero_protocol_are_rejected_at_config_run_and_verify_including_b0()
    {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();

        let malformed_targets: Vec<(&str, SemanticTarget)> = vec![
            (
                "empty core_release",
                SemanticTarget {
                    core_release: String::new(),
                    ..target.clone()
                },
            ),
            (
                "spaces-only core_release",
                SemanticTarget {
                    core_release: "   ".to_owned(),
                    ..target.clone()
                },
            ),
            (
                "tab/newline core_release",
                SemanticTarget {
                    core_release: "\t\n".to_owned(),
                    ..target.clone()
                },
            ),
            (
                "leading whitespace core_release",
                SemanticTarget {
                    core_release: " 0.1.0".to_owned(),
                    ..target.clone()
                },
            ),
            (
                "trailing whitespace core_release",
                SemanticTarget {
                    core_release: "0.1.0 ".to_owned(),
                    ..target.clone()
                },
            ),
            (
                "embedded whitespace core_release",
                SemanticTarget {
                    core_release: "0.1.0 extra".to_owned(),
                    ..target.clone()
                },
            ),
            (
                "zero protocol_version",
                SemanticTarget {
                    protocol_version: 0,
                    ..target.clone()
                },
            ),
        ];

        let b1_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        let b1_report =
            run_semantic_harness(&suite, &b1_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let b1_manifest = b1_minimal_fixture_manifest(&suite, &target);

        let b0_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B0", &[], &FEATURES)
                .unwrap();
        let b0_report =
            run_semantic_harness(&suite, &b0_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let b0_manifest = b0_fixture_manifest(&suite, &target);
        verify_manifest(&b0_report, &b0_manifest, &suite).unwrap();

        for (label, bad_target) in malformed_targets {
            for step in ["B0", "B1"] {
                let err = SemanticRunnerConfig::new(
                    bad_target.clone(),
                    std::env::consts::OS,
                    step,
                    &[],
                    &FEATURES,
                )
                .unwrap_err();
                assert!(
                    err.contains("core_release") || err.contains("protocol_version"),
                    "{label} at {step} config: {err}"
                );
            }

            // Direct mutation of config/live_target must fail at run_semantic_harness
            // for both B0 and B1.
            for (step, base_cfg) in [("B0", &b0_cfg), ("B1", &b1_cfg)] {
                let mut bad_cfg = base_cfg.clone();
                bad_cfg.target = bad_target.clone();
                let err = run_semantic_harness(&suite, &bad_cfg, &bad_target, |_, _, _| {
                    SemanticOutcome::Passed
                })
                .unwrap_err();
                assert!(
                    err.contains("core_release") || err.contains("protocol_version"),
                    "{label} at {step} run: {err}"
                );
            }

            // Identically malformed report + manifest target must fail at
            // verify_manifest for both B0 and B1.
            for (step, base_report, base_manifest) in [
                ("B0", &b0_report, &b0_manifest),
                ("B1", &b1_report, &b1_manifest),
            ] {
                let mut bad_report = base_report.clone();
                bad_report.target = bad_target.clone();
                bad_report.pinning_line = bad_target.pinning_line(suite.suite_identity());
                let mut bad_manifest = base_manifest.clone();
                bad_manifest.target = bad_target.clone();
                let err = verify_manifest(&bad_report, &bad_manifest, &suite).unwrap_err();
                assert!(
                    err.contains("core_release") || err.contains("protocol_version"),
                    "{label} at {step} verify: {err}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn static_validation_rejects_duplicate_scenario_ids_within_a_single_index_row() {
        let (source, _) = load_real_suite();
        let index_text = String::from_utf8(
            source
                .files
                .iter()
                .find(|(p, _)| p == "index.txt")
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();

        for (duplicated_id, replacement) in [
            (
                "abi.version",
                "abi version: abi.version abi.version op.library.version",
            ),
            (
                "op.library.version",
                "abi version: abi.version op.library.version op.library.version",
            ),
        ] {
            let mut mutated = source.clone();
            let updated = index_text.replacen(
                "abi version: abi.version op.library.version",
                replacement,
                1,
            );
            assert_ne!(updated, index_text);
            mutated
                .replace_file("index.txt", updated.into_bytes())
                .unwrap();
            let err = validate_suite(&mutated).unwrap_err();
            assert!(
                err.contains("duplicate scenario id")
                    && err.contains("abi version")
                    && err.contains(duplicated_id),
                "expected duplicate scenario id error for `{duplicated_id}`, got: {err}"
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn run_semantic_harness_rejects_post_construction_config_mutations_before_callback() {
        let (_, suite) = load_real_suite();
        let target = live_semantic_target();
        let base_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();

        // Confirm the valid baseline actually invokes the callback so the
        // zero-callback assertions below are non-vacuous.
        let mut baseline_callbacks = 0usize;
        let baseline_report = run_semantic_harness(&suite, &base_cfg, &target, |_, _, _| {
            baseline_callbacks += 1;
            SemanticOutcome::Passed
        })
        .unwrap();
        assert!(baseline_callbacks > 0);
        assert_eq!(baseline_callbacks, baseline_report.executed_ids.len());

        let mut missing_feature = base_cfg.clone();
        assert!(missing_feature.absent.remove("cluster"));

        let mut overlapping_feature = base_cfg.clone();
        overlapping_feature.offered.insert("cluster".to_owned());

        let mut unknown_offered = base_cfg.clone();
        unknown_offered.offered.insert("unknown-feature".to_owned());

        let mut unknown_absent = base_cfg.clone();
        unknown_absent.absent.insert("unknown-feature".to_owned());

        let mut below_suite_abi = base_cfg.clone();
        below_suite_abi.target.declared_abi = [0, 1, 2];

        let mut wrong_minor_abi = base_cfg.clone();
        wrong_minor_abi.target.declared_abi = [0, 2, 0];

        let rest_without_poll_report: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|f| *f != "poll-report")
            .collect();
        let abi_10_target = SemanticTarget {
            declared_abi: [0, 1, 10],
            ..target.clone()
        };
        let mut lowered_abi_for_offered = SemanticRunnerConfig::new(
            abi_10_target,
            std::env::consts::OS,
            "B1",
            &["poll-report"],
            &rest_without_poll_report,
        )
        .unwrap();
        lowered_abi_for_offered.target.declared_abi = [0, 1, 9];

        let abi_9_target = SemanticTarget {
            declared_abi: [0, 1, 9],
            ..target.clone()
        };
        let mut offered_above_abi_floor =
            SemanticRunnerConfig::new(abi_9_target, std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        assert!(offered_above_abi_floor.absent.remove("poll-report"));
        offered_above_abi_floor
            .offered
            .insert("poll-report".to_owned());

        let mut oob_step = base_cfg.clone();
        oob_step.step = STEPS.len();

        let mut empty_release = base_cfg.clone();
        empty_release.target.core_release.clear();

        let mut zero_protocol = base_cfg.clone();
        zero_protocol.target.protocol_version = 0;

        let op_entry = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap();

        let invalid_cases = [
            (
                "missing feature from partition",
                missing_feature,
                "neither offered nor absent",
            ),
            (
                "overlapping offered and absent feature",
                overlapping_feature,
                "both offered and absent",
            ),
            (
                "unknown offered feature",
                unknown_offered,
                "unknown offered feature",
            ),
            (
                "unknown absent feature",
                unknown_absent,
                "unknown absent feature",
            ),
            (
                "declared ABI below suite minimum",
                below_suite_abi,
                "outside suite range",
            ),
            (
                "declared ABI wrong 0.y minor",
                wrong_minor_abi,
                "outside suite range",
            ),
            (
                "declared ABI mutated below offered feature floor",
                lowered_abi_for_offered,
                "below its ABI floor",
            ),
            (
                "offered feature mutated above declared ABI floor",
                offered_above_abi_floor,
                "below its ABI floor",
            ),
            ("out-of-range step", oob_step, "out of range"),
            ("empty target core_release", empty_release, "core_release"),
            (
                "zero target protocol_version",
                zero_protocol,
                "protocol_version",
            ),
        ];

        for (label, mutated_cfg, expected_err) in invalid_cases {
            let mut callback_count = 0usize;
            let err = run_semantic_harness(&suite, &mutated_cfg, &mutated_cfg.target, |_, _, _| {
                callback_count += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(
                callback_count, 0,
                "{label}: callback must not run for invalid mutated config"
            );
            assert!(
                err.contains(expected_err),
                "{label}: expected error containing `{expected_err}`, got: {err}"
            );

            let classify_err =
                classify_semantic_scenario(op_entry.scenario(), op_entry.layer(), &mutated_cfg)
                    .unwrap_err();
            assert!(
                classify_err.contains(expected_err),
                "{label}: classify_semantic_scenario expected `{expected_err}`, got: {classify_err}"
            );

            let partition_err = derive_index_row_partition(&suite, &mutated_cfg).unwrap_err();
            assert!(
                partition_err.contains(expected_err),
                "{label}: derive_index_row_partition expected `{expected_err}`, got: {partition_err}"
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn run_semantic_harness_rejects_nonmatching_live_target_before_execution_including_b0_and_empty_eligible_set()
     {
        let (source, suite) = load_real_suite();
        let actual = live_semantic_target();

        let forged_targets = [
            (
                "forged core_release",
                SemanticTarget {
                    core_release: "9.9.9-forged".to_owned(),
                    ..actual.clone()
                },
            ),
            (
                "forged protocol_version",
                SemanticTarget {
                    protocol_version: actual.protocol_version + 1,
                    ..actual.clone()
                },
            ),
            (
                "forged declared_abi patch",
                SemanticTarget {
                    declared_abi: [
                        actual.declared_abi[0],
                        actual.declared_abi[1],
                        actual.declared_abi[2] + 1,
                    ],
                    ..actual.clone()
                },
            ),
        ];

        // Build a valid suite where every B1 non-feature-gated op requires ABI 0.2
        // so that at B1 with all features absent, the eligible execution set is empty.
        let mut empty_eligible_source = source.clone();
        for rel_path in [
            "scenarios/op-library-version.kcs",
            "scenarios/op-claim-published.kcs",
            "scenarios/op-double-close.kcs",
            "scenarios/op-parent-close.kcs",
            "scenarios/op-use-after-close.kcs",
        ] {
            let (updated, _) =
                mutate_and_validate_file(&empty_eligible_source, rel_path, "abi 0.1", "abi 0.2");
            empty_eligible_source = updated;
        }
        let empty_eligible_suite = validate_suite(&empty_eligible_source).unwrap();

        for (label, forged) in forged_targets {
            assert_ne!(
                forged, actual,
                "{label}: forged target must differ from live binary"
            );

            // 1. B0 profile (0 eligible ops, 0 callbacks): must reject nonmatching
            // pin even when config.target == supplied live_target.
            let b0_cfg = SemanticRunnerConfig::new(
                forged.clone(),
                std::env::consts::OS,
                "B0",
                &[],
                &FEATURES,
            )
            .unwrap();
            let mut b0_callbacks = 0usize;
            let err = run_semantic_harness(&suite, &b0_cfg, &forged, |_, _, _| {
                b0_callbacks += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(b0_callbacks, 0, "{label} B0: callback must not run");
            assert!(
                err.contains("does not match linked binary"),
                "{label} B0: expected linked binary mismatch, got: {err}"
            );

            // 2. Non-B0 empty eligible set (0 callbacks): must reject before execution.
            let b1_cfg = SemanticRunnerConfig::new(
                forged.clone(),
                std::env::consts::OS,
                "B1",
                &[],
                &FEATURES,
            )
            .unwrap();
            let mut empty_callbacks = 0usize;
            let err = run_semantic_harness(&empty_eligible_suite, &b1_cfg, &forged, |_, _, _| {
                empty_callbacks += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(
                empty_callbacks, 0,
                "{label} empty eligible: callback must not run"
            );
            assert!(
                err.contains("does not match linked binary"),
                "{label} empty eligible: expected linked binary mismatch, got: {err}"
            );

            // 3. Real B1 suite with eligible ops: must reject BEFORE any callback runs.
            let mut b1_callbacks = 0usize;
            let err = run_semantic_harness(&suite, &b1_cfg, &forged, |_, _, _| {
                b1_callbacks += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(
                b1_callbacks, 0,
                "{label} B1: callback must not run for nonmatching live binary target"
            );
            assert!(
                err.contains("does not match linked binary"),
                "{label} B1: expected linked binary mismatch, got: {err}"
            );
        }

        // Explicitly separate fixture-only synthetic pinning remains available
        // for synthetic compatibility tests (e.g. another patch ABI), while
        // still refusing mismatched config vs synthetic target and never letting
        // `execute_via_reference_adapter` pass a synthetic target.
        let synthetic_other_abi = SemanticTarget {
            declared_abi: [
                actual.declared_abi[0],
                actual.declared_abi[1],
                actual.declared_abi[2] + 1,
            ],
            ..actual.clone()
        };
        let synthetic_cfg = SemanticRunnerConfig::new(
            synthetic_other_abi.clone(),
            std::env::consts::OS,
            "B1",
            &[],
            &FEATURES,
        )
        .unwrap();
        let synthetic_report = run_semantic_harness_with_synthetic_target(
            &suite,
            &synthetic_cfg,
            &synthetic_other_abi,
            |_, _, _| SemanticOutcome::Passed,
        )
        .unwrap();
        assert_eq!(synthetic_report.target, synthetic_other_abi);
        assert_eq!(synthetic_report.executed_ids.len(), 5);
        assert!(
            run_semantic_harness_with_synthetic_target(
                &suite,
                &synthetic_cfg,
                &actual,
                |_, _, _| SemanticOutcome::Passed,
            )
            .unwrap_err()
            .contains("semantic target mismatch")
        );
        let adapter_report = run_semantic_harness_with_synthetic_target(
            &suite,
            &synthetic_cfg,
            &synthetic_other_abi,
            execute_via_reference_adapter,
        )
        .unwrap();
        assert!(
            adapter_report
                .semantic_report
                .get("op.library.version")
                .is_some_and(|outcome| matches!(outcome, SemanticOutcome::Failed(_))),
            "reference adapter must still reject a synthetic target"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn static_validation_rejects_unknown_abi_expect_keys_and_invalid_call_argument_rules() {
        let (base_source, _) = load_real_suite();

        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "unknown expect key on abi.version",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_abi_version\nexpect KARYOS_OK major=0 minor=1 bogus_result=1\n",
                "has no result `bogus_result`",
            ),
            (
                "expect key on status-only call karyos_client_connect",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_client_connect size=0\nexpect KARYOS_E_INVALID_ARGUMENT bogus=1\n",
                "has no result `bogus`",
            ),
            (
                "unknown expect key on cluster call",
                "scenarios/cluster-double-close.kcs",
                "format 2\nid cluster.double.close\nabi 0.1\ncovers \"cluster client\"\nsince B4\nfeature cluster\ncall karyos_cluster_client_open\nexpect KARYOS_OK cluster=$c extra_key=1\n",
                "has no result `extra_key`",
            ),
            (
                "non-null value for null-only arg on karyos_abi_version",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_abi_version major=1\nexpect KARYOS_E_INVALID_ARGUMENT\n",
                "takes only null",
            ),
            (
                "non-null value for null-only arg on karyos_publication_network_admission",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_publication_network_admission publication=1 admission=1\nexpect KARYOS_E_INVALID_ARGUMENT\n",
                "takes only null",
            ),
            (
                "karyos_publication_offer missing both payload and length",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_publication_offer publication=1\nexpect KARYOS_E_INVALID_HANDLE\n",
                "`payload` or `length`",
            ),
            (
                "karyos_publication_offer with both payload and length",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_publication_offer publication=1 payload=\"hi\" length=2\nexpect KARYOS_E_INVALID_HANDLE\n",
                "`payload` or `length`",
            ),
            (
                "karyos_publication_offer_with missing both payload and length",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_publication_offer_with publication=1\nexpect KARYOS_E_INVALID_HANDLE\n",
                "`payload` or `length`",
            ),
            (
                "karyos_publication_offer_at with both payload and length",
                "scenarios/abi-version.kcs",
                "format 1\nid abi.version\nabi 0.1\ncovers \"abi version\"\ncall karyos_publication_offer_at publication=1 tx_time=1 payload=\"hi\" length=2\nexpect KARYOS_E_INVALID_HANDLE\n",
                "`payload` or `length`",
            ),
            (
                "unknown expect key on semantic op",
                "scenarios/op-library-version.kcs",
                "format 2\nid op.library.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nop library.version\nexpect ok major=0 bogus_result=1\n",
                "has no result `bogus_result`",
            ),
            (
                "disallowed result key on semantic op status outcome",
                "scenarios/op-library-version.kcs",
                "format 2\nid op.library.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nop library.version\nexpect status=closed bogus=1\n",
                "expects no results",
            ),
            (
                "semantic publication.offer missing both payload and length",
                "scenarios/op-library-version.kcs",
                "format 2\nid op.library.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nop client.connect driver=$driver\nexpect ok client=$c\nop publication.add client=$c stream_id=1\nexpect ok publication=$p\nop publication.offer publication=$p\nexpect ok\n",
                "`payload` or `length`",
            ),
            (
                "semantic publication.offer with both payload and length",
                "scenarios/op-library-version.kcs",
                "format 2\nid op.library.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nop client.connect driver=$driver\nexpect ok client=$c\nop publication.add client=$c stream_id=1\nexpect ok publication=$p\nop publication.offer publication=$p payload=\"hi\" length=2\nexpect ok\n",
                "`payload` or `length`",
            ),
        ];

        for (label, rel_path, content, expected_err) in cases {
            let mut mutated = base_source.clone();
            mutated
                .replace_file(rel_path, content.as_bytes().to_vec())
                .unwrap();
            let err = validate_suite(&mutated).unwrap_err();
            assert!(
                err.contains(expected_err),
                "{label}: expected error containing `{expected_err}`, got: {err}"
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn static_validation_checks_the_type_and_width_of_excluded_call_arguments() {
        let (source, _) = load_real_suite();
        let validate = |call: &str| {
            let expect = if call.starts_with("karyos_status_message") {
                "expect"
            } else {
                "expect KARYOS_OK"
            };
            let text = format!(
                "format 2\nid abi.version\nabi 0.1\ncovers \"abi version\"\nsince B0\nfeature cluster\ncall {call}\n{expect}\n"
            );
            let mut mutated = source.clone();
            mutated
                .replace_file("scenarios/abi-version.kcs", text.into_bytes())
                .unwrap();
            validate_suite(&mutated).map(|_| ())
        };

        // The bounds of each type, a null list and an empty one are accepted.
        for call in [
            "karyos_driver_close driver=18446744073709551615",
            "karyos_status_message status=-2147483648",
            "karyos_publication_offer publication=1 lane=4294967295 length=0",
            r#"karyos_publication_offer_with publication=1 payload="" reserved_value=-9223372036854775808"#,
            r#"karyos_client_add_publication_with_roles client=1 stream_id=1 required=null tags="""#,
            r#"karyos_client_add_publication_with_roles client=1 stream_id=1 required="77,78" tags="88:9,88:8""#,
            "karyos_cluster_client_open primary=255",
        ] {
            assert_eq!(validate(call), Ok(()), "{call}");
        }

        // Every control is tried before any fails the test.
        let missed: Vec<_> = [
            (r#"karyos_driver_close driver="x""#, "`driver` must be an integer"),
            ("karyos_driver_close driver=null", "`driver` must be an integer"),
            ("karyos_driver_close driver=-1", "`driver` does not fit its C type"),
            ("karyos_status_message status=2147483648", "`status` does not fit its C type"),
            ("karyos_publication_offer publication=1 lane=4294967296 length=0", "`lane` does not fit its C type"),
            ("karyos_publication_offer publication=1 length=-1", "`length` does not fit its C type"),
            ("karyos_publication_offer publication=1 payload=1", "`payload` must be a string"),
            ("karyos_publication_offer_with publication=1 length=0 reserved_value=9223372036854775808", "`reserved_value` does not fit its C type"),
            ("karyos_publication_claim publication=1 length=4294967296", "`length` does not fit its C type"),
            ("karyos_client_add_publication client=1 stream_id=1 uri=null", "`uri` must be a string"),
            ("karyos_client_add_publication_with_roles client=1 stream_id=1 required=77", "`required` must be a string or null"),
            (r#"karyos_client_add_publication_with_roles client=1 stream_id=1 required="7,x""#, "`required` holds `x`"),
            (r#"karyos_client_add_publication_with_roles client=1 stream_id=1 tags="88""#, "`tags` holds `88`"),
            ("karyos_cluster_client_open primary=256", "`primary` does not fit its C type"),
        ]
        .into_iter()
        .filter_map(|(call, expected)| match validate(call) {
            Err(error) if error.contains(expected) => None,
            other => Some((call, other)),
        })
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn config_declaration_line_rejects_post_construction_feature_mutations() {
        let target = live_semantic_target();
        let base_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        assert!(base_cfg.declaration_line().is_ok());

        let mut unknown_offered = base_cfg.clone();
        unknown_offered.offered.insert("unknown-feature".to_owned());

        let mut unknown_absent = base_cfg.clone();
        unknown_absent.absent.insert("unknown-feature".to_owned());

        let mut overlapping = base_cfg.clone();
        overlapping.offered.insert("cluster".to_owned());

        let mut missing_coverage = base_cfg.clone();
        assert!(missing_coverage.absent.remove("cluster"));

        let rest_without_poll_report: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|f| *f != "poll-report")
            .collect();
        let mut floor_violation = SemanticRunnerConfig::new(
            SemanticTarget {
                declared_abi: [0, 1, 10],
                ..target
            },
            std::env::consts::OS,
            "B1",
            &["poll-report"],
            &rest_without_poll_report,
        )
        .unwrap();
        floor_violation.target.declared_abi = [0, 1, 9];

        for (label, mutated_cfg, expected_err) in [
            (
                "unknown offered",
                unknown_offered,
                "unknown offered feature",
            ),
            ("unknown absent", unknown_absent, "unknown absent feature"),
            ("overlapping", overlapping, "both offered and absent"),
            (
                "missing coverage",
                missing_coverage,
                "neither offered nor absent",
            ),
            (
                "ABI floor violation",
                floor_violation,
                "below its ABI floor",
            ),
        ] {
            let err = mutated_cfg.declaration_line().unwrap_err();
            assert!(
                err.contains(expected_err),
                "{label}: declaration_line expected `{expected_err}`, got: {err}"
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn invalid_platform_is_rejected_at_config_run_and_manifest_verification_including_after_mutation()
     {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();

        // Positive controls: well-formed platform tokens remain accepted.
        for valid_platform in ["linux", "macos", "linux-aarch64"] {
            assert!(
                SemanticRunnerConfig::new(target.clone(), valid_platform, "B1", &[], &FEATURES)
                    .is_ok(),
                "valid platform `{valid_platform}` must be accepted"
            );
        }

        let b1_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        let b1_report =
            run_semantic_harness(&suite, &b1_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let b1_manifest = b1_minimal_fixture_manifest(&suite, &target);

        let b0_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B0", &[], &FEATURES)
                .unwrap();
        let b0_report =
            run_semantic_harness(&suite, &b0_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let b0_manifest = b0_fixture_manifest(&suite, &target);

        let op_entry = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap();

        let bad_platforms = [
            ("empty", ""),
            ("spaces-only", "   "),
            ("tab-only", "\t"),
            ("control-chars-only", "\x00\x01\x1b"),
            ("del-only", "\x7f"),
            ("lf line break", "linux\nmacos"),
            ("cr line break", "linux\rmacos"),
            ("crlf line break", "linux\r\nmacos"),
            ("unicode line separator", "linux\u{2028}macos"),
            ("leading whitespace", " linux"),
            ("trailing whitespace", "linux "),
            ("embedded whitespace", "linux macos"),
        ];

        for (label, bad_platform) in bad_platforms {
            // 1. Construction via SemanticRunnerConfig::new.
            let err = SemanticRunnerConfig::new(target.clone(), bad_platform, "B1", &[], &FEATURES)
                .unwrap_err();
            assert!(
                err.contains("platform"),
                "{label} new: expected platform error, got: {err}"
            );

            // 2. Post-construction mutation on config -> run_semantic_harness,
            // declaration_line, classify_semantic_scenario, derive_index_row_partition.
            let mut mutated_cfg = b1_cfg.clone();
            mutated_cfg.platform = bad_platform.to_owned();
            let mut callbacks = 0usize;
            let err = run_semantic_harness(&suite, &mutated_cfg, &target, |_, _, _| {
                callbacks += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(callbacks, 0, "{label} run: callback must not execute");
            assert!(
                err.contains("platform"),
                "{label} run: expected platform error, got: {err}"
            );
            assert!(
                mutated_cfg
                    .declaration_line()
                    .unwrap_err()
                    .contains("platform"),
                "{label} declaration_line: expected platform error"
            );
            assert!(
                classify_semantic_scenario(op_entry.scenario(), op_entry.layer(), &mutated_cfg)
                    .unwrap_err()
                    .contains("platform"),
                "{label} classify: expected platform error"
            );
            assert!(
                derive_index_row_partition(&suite, &mutated_cfg)
                    .unwrap_err()
                    .contains("platform"),
                "{label} partition: expected platform error"
            );

            // 3. Matching mutation on both report and manifest -> verify_manifest
            // for both B1 and B0.
            for (step, base_report, base_manifest) in [
                ("B1", &b1_report, &b1_manifest),
                ("B0", &b0_report, &b0_manifest),
            ] {
                let mut bad_report = base_report.clone();
                bad_report.platform = bad_platform.to_owned();
                let mut bad_manifest = base_manifest.clone();
                bad_manifest.platform = bad_platform.to_owned();
                let err = verify_manifest(&bad_report, &bad_manifest, &suite).unwrap_err();
                assert!(
                    err.contains("platform"),
                    "{label} verify {step}: expected platform error, got: {err}"
                );
            }
        }
    }

    /// Applies literal outcome and row-partition deltas onto a base manifest,
    /// asserting that every replaced scenario id and index row existed in the
    /// base fixture.
    fn apply_manifest_deltas(
        manifest: &mut RequiredManifest,
        outcome_updates: &[(&str, SemanticOutcome)],
        promoted_rows: &[&str],
        ineligible_updates: &[(&str, bool, &[IneligibleReason])],
    ) {
        for (id, outcome) in outcome_updates {
            let prev = manifest
                .required_semantic_outcomes
                .insert((*id).to_owned(), outcome.clone());
            assert!(
                prev.is_some(),
                "delta referenced unknown semantic scenario `{id}`"
            );
        }

        for row in promoted_rows {
            let pos = manifest
                .row_partition
                .ineligible_semantic_rows
                .iter()
                .position(|(name, _)| name == row)
                .unwrap_or_else(|| panic!("promoted row `{row}` not found in ineligible rows"));
            manifest.row_partition.ineligible_semantic_rows.remove(pos);
            manifest
                .row_partition
                .applicable_rows
                .push((*row).to_owned());
        }
        manifest.row_partition.applicable_rows.sort();

        for (row, mixed_with_abi, reasons) in ineligible_updates {
            let entry = manifest
                .row_partition
                .ineligible_semantic_rows
                .iter_mut()
                .find(|(name, _)| name == row)
                .unwrap_or_else(|| panic!("ineligible row `{row}` not found"));
            entry.1 = IneligibleRowDetail {
                mixed_with_abi: *mixed_with_abi,
                reasons: reasons.iter().cloned().collect(),
            };
        }
        manifest
            .row_partition
            .ineligible_semantic_rows
            .sort_by(|(a, _), (b, _)| a.cmp(b));
    }

    /// The B0 fixture manifest: every semantic scenario is `later`. A literal,
    /// never derived from the run report or the partition selector.
    fn b0_fixture_manifest(suite: &ValidatedSuite, target: &SemanticTarget) -> RequiredManifest {
        let mut manifest = b1_minimal_fixture_manifest(suite, target);
        manifest.fixture_name = "local-fixture-b0-semantic-exception".to_owned();
        manifest.step = "B0".to_owned();
        for outcome in manifest.required_semantic_outcomes.values_mut() {
            *outcome = SemanticOutcome::Later;
        }
        manifest.row_partition.applicable_rows.clear();
        manifest.row_partition.ineligible_semantic_rows = [
            ("abi version", true),
            ("archive replays", false),
            ("bounded poll stops on callback failure", true),
            ("clocks", false),
            ("cluster client", true),
            ("double close", true),
            ("embedded network", false),
            ("guarded publications", false),
            ("lanes", false),
            ("network channels", false),
            ("older protocol version refused at admission", false),
            ("panic poisons the handle and does not unwind", false),
            ("poll handler on the calling thread", false),
            ("poll report", false),
            ("reentrant poll", true),
            ("remote driver", false),
            ("scheduled publications", false),
            ("staged claims", true),
            ("stream cap", false),
            ("typed status codes", true),
            ("use after close", true),
        ]
        .into_iter()
        .map(|(row, mixed_with_abi)| {
            let reasons = BTreeSet::from([IneligibleReason::Later]);
            let detail = IneligibleRowDetail {
                mixed_with_abi,
                reasons,
            };
            (row.to_owned(), detail)
        })
        .collect();
        manifest.allow_b0_empty_applicable_rows = true;
        manifest
    }

    /// The B4 fixture manifest with all 18 features absent: the B1 literals
    /// plus literal deltas, never derived from the run report or the partition
    /// selector.
    fn b4_fixture_manifest(suite: &ValidatedSuite, target: &SemanticTarget) -> RequiredManifest {
        let mut manifest = b1_minimal_fixture_manifest(suite, target);
        manifest.step = "B4".to_owned();
        let unsupported = |feature: &str| SemanticOutcome::Unsupported(feature.to_owned());
        let lacks = |feature: &str| IneligibleReason::Unsupported(feature.to_owned());
        apply_manifest_deltas(
            &mut manifest,
            &[
                ("op.clock.monotonic", SemanticOutcome::Passed),
                ("op.clock.tai", unsupported("tai-clock")),
                ("op.embedded.network", unsupported("embedded-driver")),
                ("op.network.channel", unsupported("embedded-driver")),
                ("op.network.guarded", unsupported("guarded-publication")),
                ("op.network.lanes", unsupported("embedded-driver")),
                ("op.network.lanes.every", unsupported("embedded-driver")),
                ("op.network.scheduled", unsupported("image-wait")),
                ("op.poll.report.closed", unsupported("poll-report")),
                ("op.poll.report.resumed", unsupported("poll-report")),
                ("op.remote.conflated", unsupported("conflation")),
                ("op.remote.lanes.every", unsupported("every-lane")),
                ("op.remote.outcomes", unsupported("guarded-publication")),
                ("op.replay.complete", unsupported("archive-replay")),
                ("op.replay.refused", unsupported("archive-replay")),
                ("op.replay.stopped", unsupported("archive-replay")),
                ("op.replay.u64", unsupported("archive-replay")),
                ("publication.timed.offer", unsupported("image-wait")),
                ("op.cluster.delayed.no.leader", unsupported("cluster")),
                ("op.cluster.delayed.redirects", unsupported("cluster")),
                ("op.cluster.delayed.standby", unsupported("cluster")),
                ("op.cluster.double.close", unsupported("cluster")),
                ("op.cluster.handler.failure", unsupported("cluster")),
                ("op.cluster.handler.reentrant", unsupported("cluster")),
                ("op.cluster.handler.thread", unsupported("cluster")),
                ("op.cluster.leader.generation", unsupported("cluster")),
                ("op.cluster.retry.outcomes", unsupported("cluster")),
                ("op.cluster.typed.statuses", unsupported("cluster")),
                ("op.cluster.unknown.not.resubmitted", unsupported("cluster")),
            ],
            &["clocks"],
            &[
                ("archive replays", false, &[lacks("archive-replay")]),
                (
                    "bounded poll stops on callback failure",
                    true,
                    &[lacks("cluster"), lacks("poll-handler")],
                ),
                ("cluster client", true, &[lacks("cluster")]),
                ("embedded network", false, &[lacks("embedded-driver")]),
                (
                    "guarded publications",
                    false,
                    &[lacks("guarded-publication")],
                ),
                (
                    "lanes",
                    false,
                    &[lacks("embedded-driver"), lacks("every-lane")],
                ),
                ("network channels", false, &[lacks("embedded-driver")]),
                (
                    "poll handler on the calling thread",
                    false,
                    &[lacks("cluster"), lacks("poll-handler")],
                ),
                ("poll report", false, &[lacks("poll-report")]),
                (
                    "reentrant poll",
                    true,
                    &[lacks("cluster"), lacks("poll-handler")],
                ),
                (
                    "remote driver",
                    false,
                    &[lacks("conflation"), lacks("guarded-publication")],
                ),
                ("scheduled publications", false, &[lacks("image-wait")]),
                (
                    "typed status codes",
                    true,
                    &[
                        lacks("cluster"),
                        lacks("concurrent-publication"),
                        lacks("guarded-publication"),
                        lacks("image-wait"),
                    ],
                ),
            ],
        );
        manifest
    }

    /// The scenarios of the `cluster client` row's semantic layer.
    const CLUSTER_CLIENT_OPS: [&str; 6] = [
        "op.cluster.retry.outcomes",
        "op.cluster.unknown.not.resubmitted",
        "op.cluster.leader.generation",
        "op.cluster.delayed.redirects",
        "op.cluster.delayed.standby",
        "op.cluster.delayed.no.leader",
    ];

    /// The suite without them, as it was before karyos#1475:
    /// the `cluster client` row holds calls only.
    fn without_cluster_client_ops(source: &SuiteSource) -> (SuiteSource, ValidatedSuite) {
        let mut stripped = source.clone();
        let listed: String = CLUSTER_CLIENT_OPS
            .iter()
            .map(|id| format!(" {id}"))
            .collect();
        for id in CLUSTER_CLIENT_OPS {
            stripped
                .remove_file(&format!("scenarios/{}.kcs", id.replace('.', "-")))
                .unwrap();
        }
        mutate_and_validate_file(&stripped, "index.txt", &listed, "")
    }

    /// Takes the same scenarios out of a B4 manifest: their row is ABI-only.
    fn drop_cluster_client_ops(manifest: &mut RequiredManifest) {
        for id in CLUSTER_CLIENT_OPS {
            manifest.required_semantic_outcomes.remove(id).unwrap();
        }
        manifest.expected_total_scenarios -= CLUSTER_CLIENT_OPS.len();
        let partition = &mut manifest.row_partition;
        partition
            .ineligible_semantic_rows
            .retain(|(row, _)| row != "cluster client");
        partition.abi_only_rows.push("cluster client".to_owned());
        partition.abi_only_rows.sort();
    }

    /// Offers `cluster` alone in a B4 manifest: its scenarios pass, but for
    /// those of the event handler, and the rows they are under apply.
    fn offer_cluster(manifest: &mut RequiredManifest) {
        assert!(manifest.approved_absent_features.remove("cluster"));
        let lacks_handler = || "cluster-poll-handler".to_owned();
        for (id, outcome) in &mut manifest.required_semantic_outcomes {
            if id.starts_with("op.cluster.handler.") {
                *outcome = SemanticOutcome::Unsupported(lacks_handler());
            } else if id.starts_with("op.cluster.") {
                *outcome = SemanticOutcome::Passed;
            }
        }
        let partition = &mut manifest.row_partition;
        for (row, detail) in &mut partition.ineligible_semantic_rows {
            if [
                "bounded poll stops on callback failure",
                "poll handler on the calling thread",
                "reentrant poll",
            ]
            .contains(&row.as_str())
            {
                let cluster = IneligibleReason::Unsupported("cluster".to_owned());
                assert!(detail.reasons.remove(&cluster), "{row}");
                detail
                    .reasons
                    .insert(IneligibleReason::Unsupported(lacks_handler()));
            }
        }
        for row in ["cluster client", "typed status codes"] {
            let before = partition.ineligible_semantic_rows.len();
            partition
                .ineligible_semantic_rows
                .retain(|(name, _)| name != row);
            if partition.ineligible_semantic_rows.len() < before {
                partition.applicable_rows.push(row.to_owned());
            }
        }
        partition.applicable_rows.sort();
    }

    /// Adds the synthetic `op.cluster.smoke` scenario, which passes, to a B4
    /// manifest: its row turns from ABI-only to applicable.
    fn add_cluster_smoke(manifest: &mut RequiredManifest) {
        manifest.expected_total_scenarios += 1;
        manifest
            .required_semantic_outcomes
            .insert("op.cluster.smoke".to_owned(), SemanticOutcome::Passed);
        let partition = &mut manifest.row_partition;
        partition
            .abi_only_rows
            .retain(|row| row != "cluster client");
        partition.applicable_rows.push("cluster client".to_owned());
    }

    /// Independently frozen B2 fixture manifest for the local embedded-network
    /// profile (offers `embedded-driver`, `embedded-network`, `every-lane`,
    /// `image-wait`; the remaining 14 features declared absent). Derived from
    /// the B1 baseline plus literal deltas from the 92 scenarios and FORMAT.md,
    /// never from the run report or production partition selector.
    fn b2_embedded_network_fixture_manifest(
        suite: &ValidatedSuite,
        target: &SemanticTarget,
    ) -> RequiredManifest {
        let mut manifest = b1_minimal_fixture_manifest(suite, target);
        manifest.fixture_name = "local-fixture-b2-embedded-network".to_owned();
        manifest.step = "B2".to_owned();
        for offered in [
            "embedded-driver",
            "embedded-network",
            "every-lane",
            "image-wait",
        ] {
            assert!(
                manifest.approved_absent_features.remove(offered),
                "expected `{offered}` in B1 absent set"
            );
        }
        assert_eq!(manifest.approved_absent_features.len(), 14);

        apply_manifest_deltas(
            &mut manifest,
            &[
                // Newly eligible at B2 with the four offered features.
                ("op.clock.monotonic", SemanticOutcome::Passed),
                ("op.network.channel", SemanticOutcome::Passed),
                ("op.network.lanes", SemanticOutcome::Passed),
                ("op.network.lanes.every", SemanticOutcome::Passed),
                // B2 scenarios blocked by an absent feature (sorted first).
                (
                    "op.clock.tai",
                    SemanticOutcome::Unsupported("tai-clock".to_owned()),
                ),
                (
                    "op.network.guarded",
                    SemanticOutcome::Unsupported("guarded-publication".to_owned()),
                ),
                (
                    "op.network.scheduled",
                    SemanticOutcome::Unsupported("remote-driver".to_owned()),
                ),
                (
                    "op.poll.report.closed",
                    SemanticOutcome::Unsupported("poll-report".to_owned()),
                ),
                (
                    "op.poll.report.resumed",
                    SemanticOutcome::Unsupported("poll-report".to_owned()),
                ),
                (
                    "op.remote.lanes.every",
                    SemanticOutcome::Unsupported("remote-driver".to_owned()),
                ),
                // B1 scenarios whose first missing feature advances once
                // `embedded-driver` is offered.
                (
                    "op.panic.poisons",
                    SemanticOutcome::Unsupported("fault-hook".to_owned()),
                ),
                (
                    "op.stream.cap",
                    SemanticOutcome::Unsupported("stream-cap".to_owned()),
                ),
            ],
            &["clocks", "lanes", "network channels"],
            &[
                (
                    "guarded publications",
                    false,
                    &[IneligibleReason::Unsupported(
                        "guarded-publication".to_owned(),
                    )],
                ),
                (
                    "panic poisons the handle and does not unwind",
                    false,
                    &[IneligibleReason::Unsupported("fault-hook".to_owned())],
                ),
                (
                    "poll report",
                    false,
                    &[IneligibleReason::Unsupported("poll-report".to_owned())],
                ),
                (
                    "scheduled publications",
                    false,
                    &[IneligibleReason::Unsupported("remote-driver".to_owned())],
                ),
                (
                    "stream cap",
                    false,
                    &[IneligibleReason::Unsupported("stream-cap".to_owned())],
                ),
            ],
        );

        assert_eq!(manifest.required_semantic_outcomes.len(), 46);
        assert_eq!(manifest.row_partition.applicable_rows.len(), 7);
        assert_eq!(manifest.row_partition.ineligible_semantic_rows.len(), 14);
        manifest
    }

    /// Independently frozen B3 fixture manifest for the local embedded-network
    /// profile. Derived from the frozen B2 fixture plus literal B3 deltas from
    /// the 92 scenarios and FORMAT.md, never from the run report or production
    /// partition selector.
    fn b3_embedded_network_fixture_manifest(
        suite: &ValidatedSuite,
        target: &SemanticTarget,
    ) -> RequiredManifest {
        let mut manifest = b2_embedded_network_fixture_manifest(suite, target);
        manifest.fixture_name = "local-fixture-b3-embedded-network".to_owned();
        manifest.step = "B3".to_owned();

        apply_manifest_deltas(
            &mut manifest,
            &[
                // Newly eligible at B3.
                ("op.embedded.network", SemanticOutcome::Passed),
                // B3 scenarios blocked by an absent feature (sorted first).
                (
                    "op.remote.conflated",
                    SemanticOutcome::Unsupported("conflation".to_owned()),
                ),
                (
                    "op.remote.outcomes",
                    SemanticOutcome::Unsupported("guarded-publication".to_owned()),
                ),
                (
                    "op.replay.complete",
                    SemanticOutcome::Unsupported("archive-replay".to_owned()),
                ),
                (
                    "op.replay.refused",
                    SemanticOutcome::Unsupported("archive-replay".to_owned()),
                ),
                (
                    "op.replay.stopped",
                    SemanticOutcome::Unsupported("archive-replay".to_owned()),
                ),
                (
                    "op.replay.u64",
                    SemanticOutcome::Unsupported("archive-replay".to_owned()),
                ),
                (
                    "publication.timed.offer",
                    SemanticOutcome::Unsupported("remote-driver".to_owned()),
                ),
            ],
            &["embedded network"],
            &[
                (
                    "archive replays",
                    false,
                    &[IneligibleReason::Unsupported("archive-replay".to_owned())],
                ),
                (
                    "remote driver",
                    false,
                    &[
                        IneligibleReason::Unsupported("conflation".to_owned()),
                        IneligibleReason::Unsupported("guarded-publication".to_owned()),
                    ],
                ),
                (
                    "typed status codes",
                    true,
                    &[
                        IneligibleReason::Later,
                        IneligibleReason::Unsupported("concurrent-publication".to_owned()),
                        IneligibleReason::Unsupported("guarded-publication".to_owned()),
                        IneligibleReason::Unsupported("remote-driver".to_owned()),
                    ],
                ),
            ],
        );

        assert_eq!(manifest.required_semantic_outcomes.len(), 46);
        assert_eq!(manifest.row_partition.applicable_rows.len(), 8);
        assert_eq!(manifest.row_partition.ineligible_semantic_rows.len(), 13);
        manifest
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs the semantic adapter, which Miri forbids"
    )]
    fn reference_adapter_provisions_embedded_network_uris_for_real_b2_and_b3_scenarios() {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();
        let offered = [
            "embedded-driver",
            "embedded-network",
            "every-lane",
            "image-wait",
        ];
        let absent: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|feature| !offered.contains(feature))
            .collect();

        let expected_b2_executed: BTreeSet<String> = [
            "op.library.version",
            "op.claim.published",
            "op.double.close",
            "op.parent.close",
            "op.use.after.close",
            "op.clock.monotonic",
            "op.network.channel",
            "op.network.lanes",
            "op.network.lanes.every",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let mut expected_b3_executed = expected_b2_executed.clone();
        expected_b3_executed.insert("op.embedded.network".to_owned());

        // B2: exercises op.network.channel ($network_uri), op.network.lanes
        // ($network_lanes_uri), and op.network.lanes.every ($network_lanes_uri),
        // while keeping op.embedded.network and the `embedded network` row
        // staged as `later`.
        let b2_cfg = SemanticRunnerConfig::new(
            target.clone(),
            std::env::consts::OS,
            "B2",
            &offered,
            &absent,
        )
        .unwrap();
        let b2_report =
            run_semantic_harness(&suite, &b2_cfg, &target, execute_via_reference_adapter).unwrap();
        assert_eq!(
            b2_report.executed_ids, expected_b2_executed,
            "B2 executed set must match the independently frozen 9-scenario set"
        );
        assert!(
            !b2_report
                .semantic_report
                .values()
                .any(|outcome| matches!(outcome, SemanticOutcome::Skipped)),
            "B2 report must contain no hidden skips"
        );
        for id in [
            "op.network.channel",
            "op.network.lanes",
            "op.network.lanes.every",
        ] {
            assert_eq!(
                b2_report.semantic_report.get(id),
                Some(&SemanticOutcome::Passed),
                "B2 network scenario `{id}` failed: {:?}",
                b2_report.semantic_report.get(id)
            );
        }
        assert_eq!(
            b2_report.semantic_report.get("op.embedded.network"),
            Some(&SemanticOutcome::Later),
            "op.embedded.network must remain `later` at B2"
        );
        let b2_manifest = b2_embedded_network_fixture_manifest(&suite, &target);
        assert!(
            b2_manifest
                .row_partition
                .applicable_rows
                .iter()
                .any(|row| row == "network channels")
                && b2_manifest
                    .row_partition
                    .applicable_rows
                    .iter()
                    .any(|row| row == "lanes")
                && !b2_manifest
                    .row_partition
                    .applicable_rows
                    .iter()
                    .any(|row| row == "embedded network"),
            "B2 must promote `network channels` and `lanes` while keeping `embedded network` ineligible"
        );
        assert!(
            b2_manifest
                .row_partition
                .ineligible_semantic_rows
                .iter()
                .any(|(row, detail)| {
                    row == "embedded network"
                        && !detail.mixed_with_abi
                        && detail.reasons == BTreeSet::from([IneligibleReason::Later])
                }),
            "B2 must record `embedded network` as ineligible with reason `later`"
        );
        verify_manifest(&b2_report, &b2_manifest, &suite).unwrap();

        // B3: keeps the B2 network scenarios passing and promotes
        // op.embedded.network ($network_uri) and the `embedded network` row.
        let b3_cfg = SemanticRunnerConfig::new(
            target.clone(),
            std::env::consts::OS,
            "B3",
            &offered,
            &absent,
        )
        .unwrap();
        let b3_report =
            run_semantic_harness(&suite, &b3_cfg, &target, execute_via_reference_adapter).unwrap();
        assert_eq!(
            b3_report.executed_ids, expected_b3_executed,
            "B3 executed set must match the independently frozen 10-scenario set"
        );
        assert!(
            !b3_report
                .semantic_report
                .values()
                .any(|outcome| matches!(outcome, SemanticOutcome::Skipped)),
            "B3 report must contain no hidden skips"
        );
        for id in [
            "op.network.channel",
            "op.network.lanes",
            "op.network.lanes.every",
            "op.embedded.network",
        ] {
            assert_eq!(
                b3_report.semantic_report.get(id),
                Some(&SemanticOutcome::Passed),
                "B3 network scenario `{id}` failed: {:?}",
                b3_report.semantic_report.get(id)
            );
        }
        let b3_manifest = b3_embedded_network_fixture_manifest(&suite, &target);
        assert!(
            b3_manifest
                .row_partition
                .applicable_rows
                .iter()
                .any(|row| row == "network channels")
                && b3_manifest
                    .row_partition
                    .applicable_rows
                    .iter()
                    .any(|row| row == "lanes")
                && b3_manifest
                    .row_partition
                    .applicable_rows
                    .iter()
                    .any(|row| row == "embedded network")
                && !b3_manifest
                    .row_partition
                    .ineligible_semantic_rows
                    .iter()
                    .any(|(row, _)| row == "embedded network"),
            "B3 must include `network channels`, `lanes`, and `embedded network` as applicable"
        );
        verify_manifest(&b3_report, &b3_manifest, &suite).unwrap();

        // Negative controls: stale omissions of newly applicable rows or newly
        // eligible scenarios must fail verification rather than silently pass.
        let mut stale_b2_row = b2_manifest.clone();
        stale_b2_row
            .row_partition
            .applicable_rows
            .retain(|row| row != "network channels");
        stale_b2_row.row_partition.ineligible_semantic_rows.push((
            "network channels".to_owned(),
            IneligibleRowDetail {
                mixed_with_abi: false,
                reasons: BTreeSet::from([IneligibleReason::Later]),
            },
        ));
        let err = verify_manifest(&b2_report, &stale_b2_row, &suite).unwrap_err();
        assert!(
            err.contains("applicable rows mismatch") && err.contains("network channels"),
            "stale B2 row omission must fail verification, got: {err}"
        );

        let mut stale_b2_scenario = b2_manifest.clone();
        stale_b2_scenario
            .required_semantic_outcomes
            .insert("op.network.lanes.every".to_owned(), SemanticOutcome::Later);
        let err = verify_manifest(&b2_report, &stale_b2_scenario, &suite).unwrap_err();
        assert!(
            err.contains("op.network.lanes.every"),
            "stale B2 scenario omission must fail verification, got: {err}"
        );

        let mut stale_b3_row = b3_manifest.clone();
        stale_b3_row
            .row_partition
            .applicable_rows
            .retain(|row| row != "embedded network");
        stale_b3_row.row_partition.ineligible_semantic_rows.push((
            "embedded network".to_owned(),
            IneligibleRowDetail {
                mixed_with_abi: false,
                reasons: BTreeSet::from([IneligibleReason::Later]),
            },
        ));
        let err = verify_manifest(&b3_report, &stale_b3_row, &suite).unwrap_err();
        assert!(
            err.contains("applicable rows mismatch") && err.contains("embedded network"),
            "stale B3 row omission must fail verification, got: {err}"
        );

        let mut stale_b3_scenario = b3_manifest.clone();
        stale_b3_scenario
            .required_semantic_outcomes
            .insert("op.embedded.network".to_owned(), SemanticOutcome::Later);
        let err = verify_manifest(&b3_report, &stale_b3_scenario, &suite).unwrap_err();
        assert!(
            err.contains("op.embedded.network"),
            "stale B3 scenario omission must fail verification, got: {err}"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files and runs the semantic adapter, which Miri forbids"
    )]
    fn reference_adapter_explicitly_fails_unprovisioned_external_host_features_without_panicking() {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();

        let cases: &[(&str, &str, &[&str], &[&str])] = &[
            (
                "incompatible-driver",
                "B1",
                &["incompatible-driver"],
                &["op.connect.refused", "op.connect.other.version"],
            ),
            (
                "remote-driver",
                "B2",
                &[
                    "remote-driver",
                    "guarded-publication",
                    "image-wait",
                    "every-lane",
                ],
                &[
                    "op.network.guarded",
                    "op.network.scheduled",
                    "op.remote.lanes.every",
                ],
            ),
            (
                "archive-replay",
                "B3",
                &["archive-replay"],
                &[
                    "op.replay.complete",
                    "op.replay.refused",
                    "op.replay.stopped",
                    "op.replay.u64",
                ],
            ),
        ];

        for (unprovisioned_feature, step, offered, expected_ids) in cases {
            let absent: Vec<&str> = FEATURES
                .iter()
                .copied()
                .filter(|feature| !offered.contains(feature))
                .collect();
            let cfg = SemanticRunnerConfig::new(
                target.clone(),
                std::env::consts::OS,
                step,
                offered,
                &absent,
            )
            .unwrap();
            let report =
                run_semantic_harness(&suite, &cfg, &target, execute_via_reference_adapter).unwrap();

            for id in *expected_ids {
                assert!(
                    report.executed_ids.contains(*id),
                    "eligible scenario `{id}` for `{unprovisioned_feature}` must enter execution"
                );
                let outcome = report.semantic_report.get(*id);
                match outcome {
                    Some(SemanticOutcome::Failed(msg)) => {
                        assert!(
                            msg.contains(unprovisioned_feature) && !msg.contains("is unbound"),
                            "scenario `{id}` must fail with an actionable diagnostic naming `{unprovisioned_feature}` rather than panicking on an unbound variable, got: {msg}"
                        );
                    }
                    other => {
                        panic!(
                            "scenario `{id}` for `{unprovisioned_feature}` must be SemanticOutcome::Failed, got: {other:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "reads the suite's files, which Miri's isolation forbids"
    )]
    fn core_release_with_control_characters_is_rejected_before_executor() {
        let (_source, suite) = load_real_suite();
        let target = live_semantic_target();
        let b1_cfg =
            SemanticRunnerConfig::new(target.clone(), std::env::consts::OS, "B1", &[], &FEATURES)
                .unwrap();
        let b1_report =
            run_semantic_harness(&suite, &b1_cfg, &target, |_, _, _| SemanticOutcome::Passed)
                .unwrap();
        let b1_manifest = b1_minimal_fixture_manifest(&suite, &target);
        let lib_ver = suite
            .scenarios()
            .iter()
            .find(|s| s.scenario().id == "op.library.version")
            .unwrap();

        let bad_releases = [
            ("embedded NUL", "0.1.0\0"),
            ("only NUL", "\0"),
            ("embedded ESC", "0.1.0\x1b[31m"),
            ("only ESC", "\x1b"),
            ("embedded BEL", "0.1.0\x07"),
            ("embedded DEL", "0.1.0\x7f"),
            ("embedded C1 control", "0.1.0\u{009b}"),
            ("embedded newline", "0.1.0\nnext"),
            ("embedded space", "0.1.0 extra"),
        ];

        for (label, bad_release) in bad_releases {
            let bad_target = SemanticTarget {
                core_release: bad_release.to_owned(),
                ..target.clone()
            };

            let err = SemanticRunnerConfig::new(
                bad_target.clone(),
                std::env::consts::OS,
                "B1",
                &[],
                &FEATURES,
            )
            .unwrap_err();
            assert!(
                err.contains("core_release"),
                "{label} config: expected core_release error, got: {err}"
            );

            let mut mutated_cfg = b1_cfg.clone();
            mutated_cfg.target = bad_target.clone();

            let mut live_callbacks = 0usize;
            let err = run_semantic_harness(&suite, &mutated_cfg, &bad_target, |_, _, _| {
                live_callbacks += 1;
                SemanticOutcome::Passed
            })
            .unwrap_err();
            assert_eq!(
                live_callbacks, 0,
                "{label} live harness: executor must not run for invalid core_release"
            );
            assert!(
                err.contains("core_release"),
                "{label} live harness: expected core_release error, got: {err}"
            );

            let mut synthetic_callbacks = 0usize;
            let err = run_semantic_harness_with_synthetic_target(
                &suite,
                &mutated_cfg,
                &bad_target,
                |_, _, _| {
                    synthetic_callbacks += 1;
                    SemanticOutcome::Passed
                },
            )
            .unwrap_err();
            assert_eq!(
                synthetic_callbacks, 0,
                "{label} synthetic harness: executor must not run for invalid core_release"
            );
            assert!(
                err.contains("core_release"),
                "{label} synthetic harness: expected core_release error, got: {err}"
            );

            let mut bad_report = b1_report.clone();
            bad_report.target = bad_target.clone();
            bad_report.pinning_line = bad_target.pinning_line(suite.suite_identity());
            let mut bad_manifest = b1_manifest.clone();
            bad_manifest.target = bad_target.clone();
            let err = verify_manifest(&bad_report, &bad_manifest, &suite).unwrap_err();
            assert!(
                err.contains("core_release"),
                "{label} verify_manifest: expected core_release error, got: {err}"
            );

            let outcome = execute_via_reference_adapter(lib_ver, suite.statuses(), &bad_target);
            assert!(
                matches!(&outcome, SemanticOutcome::Failed(msg) if msg.contains("core_release")),
                "{label} execute_via_reference_adapter: expected core_release failure, got: {outcome:?}"
            );
        }
    }
}
