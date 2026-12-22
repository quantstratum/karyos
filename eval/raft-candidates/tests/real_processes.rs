// SPDX-License-Identifier: Apache-2.0

//! #1472 harness-only real-process diagnostics over the frozen W1 and W2
//! workloads for every variant, using the historical C5 process-runner
//! method (plan issues 060 and 076, karyos#678 and karyos#690: each
//! adapter "runs unchanged under `karyos-sim` and in real processes";
//! quantstratum-docs: karyos/evaluations/c5-raft-comparison-v1.md,
//! Environments: "W1 and W2 functionally, and the allocation gate on real
//! processes"; C5 v2, "Processes", karyos#691). At the #1472 OpenRaft
//! 0.10.2 pin, all lines emitted here are harness-only diagnostics,
//! separate from the immutable historical C5 comparison and never scored
//! as C5 evidence.
//!
//! Each run takes one case of the harness's frozen W1
//! (`process::w1_cases()`, `W1::skeleton().cases()`) and starts its
//! servers, 3 or 5 `raft-eval-node` processes of one variant (`raft`:
//! `RaftRsBatch16`; `openraft`: `OpenRaftBatch16`; `custom`: the custom
//! core, `harness::custom::Custom`), the very types the simulator tests
//! drive, over C4's log on real files, and one `raft-eval-client` process
//! per client session, running the harness's `ClientNode` on the case's
//! script and retry delay. Every value of the run is the case's: its
//! servers, sessions, operations, payload, `retry_after`, `steps` (each
//! client's budget, in ticks of [`TICK_MS`]) and `quiet`. Once every
//! client has exited, the test stops the servers; each serves the case's
//! quiet period, then reports.
//!
//! **The checks are the simulator's.** The servers' and clients'
//! stamped observations and the clients' histories are merged in the
//! order of their stamps (`record::merge`) into the harness's `Recorder`;
//! the servers' last applied index, state digest and deduplicated count,
//! and the clients that did not finish, make the liveness and the states
//! as `workloads::run` takes them; `workloads::outcome` runs the
//! simulator's safety checks over them, the linearizability check of the
//! clients' history included; and `workloads::pass` judges the outcome
//! as it judges a simulated run: every check holds, every client
//! finishes, the servers that applied the most agree, and their state is
//! the one the linearized history builds.
//!
//! **The clock is the precondition.** The merge orders events of
//! different processes by their stamps, so every process reads the same
//! `CLOCK_MONOTONIC` of the same host (`record::CLOCK`, named in each run
//! record line as `clock`). `karyos_sys::host_clock` reads it on Linux
//! only; elsewhere each process has its own origin, so these runs are
//! compiled for Linux only.
//!
//! **The smoke runs, on every platform.** PR A's 3- and 5-process runs of
//! every variant stay, on macOS too (`*_processes_commit_and_apply_the_same_commands`):
//! the same runner on W1's case of 32 clients and 32-byte payloads, judged
//! per server only (every client finishes; every server ends up, at the
//! same last applied index with the same state digest), with no stamp
//! ordering across processes, and their diagnostic record lines.
//!
//! **Timing.** One core tick is [`TICK_MS`] (10 ms) of process time,
//! version 1's frozen tick: each adapter's heartbeat and election
//! timeouts, in ticks, are that many 10 ms on a process, and so are the
//! case's ticks.
//!
//! **Diagnostic record lines.** Each run writes one diagnostic line to
//! stdout, following the historical C5 v2 run-record field schema
//! (quantstratum-docs:
//! karyos/evaluations/c5-raft-comparison-v2-run-record.md): the
//! `#1472 harness-only processes` evidence label, the variant, the
//! processes, the commit, the tick, the encoding, the host, the warm-up,
//! the case, the clock, and the allocation probe's counts in total and
//! per stage, summed over the servers, with `entries` the most any server
//! committed past the warm-up while it led (each leader reports its own
//! highest commit index, so the maximum, as the simulator's probe takes
//! it across leaders, counts every entry once; Codex review of #1256).
//! At the #1472 OpenRaft 0.10.2 pin, these counts are harness-only
//! diagnostics, not immutable historical C5 comparison evidence and never
//! scored for C5. These are functional runs on one host (version 1,
//! Environments): five processes on it are not five failure domains, and
//! nothing here is a performance result.
//!
//! **Buffer recycling on this path** (historical C5 v2, "Buffer
//! recycling"), as reflected in the diagnostic lines:
//! - The runner reuses its receive buffer, its outbox and its `ReadyBuf`
//!   between loops. Each message's encoding, its datagrams (a 13-byte
//!   header and the body, cut into fragments of at most `MAX_DATAGRAM`)
//!   and the frees of both and of the message after the send are counted
//!   as the `encoding` stage, as is each decoding (a fragmented message's
//!   reassembly included); a decoded message is freed inside the core's
//!   `step`. The test service's application of each committed entry
//!   (`TestService::apply`, the harness's own) is counted as the `apply`
//!   stage: its register and deduplication table grow by each entry.
//! - `raft` (raft-rs 0.7.0): recycles nothing; raft-rs's messages and
//!   entries are owned `protobuf` values, and their encoding
//!   (`protobuf` 2.28.0) builds a new vector per message.
//! - `openraft` (0.10.2): recycles nothing; its encoding
//!   (`openraft_wire`) builds a new vector per message.
//! - `custom`: the adapter's own pool, one per thread, prefilled at
//!   initialisation, as in the simulator (`harness::custom`); its
//!   encoding (`custom_wire`) builds a new vector per message, and its
//!   decoding a new entry vector and payload per append.
//!
//! **What runs by default.** `cargo test --release` runs, for every
//! variant, W1's primary operating point (3 servers, 256-byte payloads,
//! 32 clients, at the batch limit of 16) and the same case on 5 servers.
//! The full W1 matrix, every case on 3 and 5 servers for every variant, is
//! `#[ignore]`d for its length:
//!
//! ```text
//! cd eval/raft-candidates
//! cargo test --release --locked --test real_processes -- --ignored --nocapture w1_full_matrix
//! ```

//!
//! **W2** (version 1, Environments: "W2 functionally"; C5 v2, "W2: an
//! in-flight byte case that reaches its bound"). Every case of the
//! manifest's frozen W2 (`W2::manifest().cases()`) and v2's byte case
//! (`karyos_raft_eval::v2::byte_case`), on its 3 servers, for every
//! variant (`process::w2_cases()`):
//! - each server's core takes the case's declared `limits` at its start
//!   (`ConsensusCore::recover_with`); a core that refuses them reports it,
//!   and the case is not demonstrated for it, as the simulator reports it;
//!   each server meters its log reads per duty (one loop of the server)
//!   with the harness's `ReadBudget`, as `ServerNode` does;
//! - the bursts are the clients' windows (`Case::window`): one process
//!   per client runs its window of sessions, each one request open;
//! - the paused follower is the case's own schedule, `Isolate` then
//!   `Heal` at its steps: each server drops every core datagram to and
//!   from the isolated server in that window of its own ticks, as the
//!   simulator cuts its links (the server keeps running, as it does in
//!   the simulator), and server 0 marks the heal (`Observation::Healed`);
//!   a process run refuses any other scheduled action;
//! - every run lasts its case's `steps`, whenever the clients finish, so
//!   the heal and the catch-up after it happen as in the simulator;
//! - the byte case's oracle reads the appends each server sent and the
//!   acknowledgements it stepped (`record::Item::Sent`, `Item::Acked`),
//!   from the messages themselves (`process::Wire::appended`,
//!   `acknowledged`), with `tests/w2_bytes.rs`'s own oracle
//!   (`tests/v2/oracle.rs`).
//!
//! By default `cargo test --release` runs W2's nominal case for every
//! variant; every W2 case is `#[ignore]`d for its length:
//!
//! ```text
//! cd eval/raft-candidates
//! cargo test --release --locked --test real_processes -- --ignored --nocapture w2_full
//! ```

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// One process-spawning test at a time in this test binary (as
/// karyos#1272): libtest runs tests in parallel, and a run's servers and
/// clients, up to 37 processes, each `fsync`ing its log, must not share
/// the host's disk with another run's, or every flush waits on all of
/// them. On Apple targets `StdDisk` syncs with `F_FULLFSYNC`, which
/// flushes the whole device's cache, so parallel runs there each took
/// about the node's deadline while one alone takes seconds (karyos#1272).
/// This is the one lock of every real-process run, on every platform: it
/// replaces #1272's `ONE_RUN_AT_A_TIME`. Poison-tolerant, as the
/// allocation tests' `SERIAL`: a failed run does not fail the next.
static SERIAL: Mutex<()> = Mutex::new(());

/// Takes [`SERIAL`] for the test's lifetime.
pub fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

use w1::*;

// What the host says of a run whose children outlived their deadline.
mod hung;

// The W2 byte case's oracle, shared with `tests/w2_bytes.rs`.
#[cfg(target_os = "linux")]
#[path = "v2/oracle.rs"]
mod oracle;

/// The runner of every multi-process run, compiled on every platform: the
/// smoke runs use it everywhere, the W1 and W2 runs, which order events
/// across processes by their stamps, on Linux only.
mod w1 {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    // What only the Linux runs use.
    #![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

    use std::io::Read as _;
    use std::net::{TcpListener, UdpSocket};
    use std::process::{Child, Command, Stdio};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use karyos_raft_eval::process::{
        Cause, Leg, Mark, PAUSE_FLOOR_MS, Pause, Peer, STOP, Sever, Stall, Stalls, Step, TICK_MS,
        WINDOW_TICKS, Window, cases, pauses_of, w1_cases,
    };
    use karyos_raft_eval::record::{self, Item};
    use karyos_sim::harness::core::Limit;
    use karyos_sim::harness::node::Observation;
    use karyos_sim::harness::probe::WARMUP;
    use karyos_sim::harness::workloads::{self, Case, Failed, Liveness, Outcome, RunError};
    use karyos_sim::net::NodeId;

    use super::json_escaped;

    pub use super::serial;

    /// Distinct free loopback addresses, one per server, each free for UDP
    /// (between servers) and TCP (from clients) on the same port: every
    /// socket stays bound until all are chosen, so the OS cannot hand out
    /// one port twice.
    fn free_addresses(nodes: usize) -> Vec<String> {
        let mut held = Vec::new();
        while held.len() < nodes {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(address) {
                held.push((udp, tcp, address.to_string()));
            }
        }
        held.into_iter().map(|(_, _, address)| address).collect()
    }

    /// Attempts at the run: a port can still be taken by another process
    /// between its release here and a child's bind; only that failure is
    /// retried, with fresh ports (karyos#956 review).
    const ATTEMPTS: usize = 3;

    /// How long the test waits past the clients' own budget, and for the
    /// servers' quiet period, before it calls the run hung.
    const SLACK: Duration = Duration::from_secs(60);

    /// The children and their log directory, cleaned up however the run
    /// ends: a panic (a timeout, a failed assertion) kills and reaps every
    /// child still running and removes the logs (karyos#956 review).
    struct Run {
        children: Vec<Child>,
        root: std::path::PathBuf,
    }

    impl Drop for Run {
        fn drop(&mut self) {
            for child in &mut self.children {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// A log directory of this run's own: created here, so it did not exist
    /// before and no other run or file is taken over by the guard's cleanup
    /// (karyos#956 review: a name built from the clock alone could collide).
    fn reserve_root(core: &str) -> std::path::PathBuf {
        let mut attempt = 0u64;
        loop {
            let root = std::env::temp_dir().join(format!(
                "karyos-raft-eval-{core}-{}-{attempt}",
                std::process::id()
            ));
            match std::fs::create_dir(&root) {
                Ok(()) => return root,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    attempt += 1;
                }
                Err(error) => panic!("{}: {error}", root.display()),
            }
        }
    }

    /// A child's output, read as it comes so that no pipe fills.
    struct Output {
        stdout: JoinHandle<String>,
        stderr: JoinHandle<String>,
    }

    fn drain(child: &mut Child) -> Output {
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        Output {
            stdout: std::thread::spawn(move || {
                let mut text = String::new();
                let _ = stdout.read_to_string(&mut text);
                text
            }),
            stderr: std::thread::spawn(move || {
                let mut text = String::new();
                let _ = stderr.read_to_string(&mut text);
                text
            }),
        }
    }

    /// One server's probe line: entries, allocations, frees, and the
    /// stages by name with their allocations and frees.
    #[derive(Debug, Default)]
    pub struct Probe {
        entries: u64,
        allocations: u64,
        frees: u64,
        stages: Vec<(String, u64, u64)>,
    }

    fn probe_of(line: &str) -> Probe {
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 6, "{line}");
        assert_eq!(fields[0], "probe", "{line}");
        assert_eq!(fields[1], WARMUP.to_string(), "the warm-up: {line}");
        let stages = fields[5]
            .split(',')
            .map(|stage| {
                let (name, counts) = stage.split_once('=').unwrap();
                let (allocations, frees) = counts.split_once(':').unwrap();
                (
                    name.to_owned(),
                    allocations.parse().unwrap(),
                    frees.parse().unwrap(),
                )
            })
            .collect();
        Probe {
            entries: fields[2].parse().unwrap(),
            allocations: fields[3].parse().unwrap(),
            frees: fields[4].parse().unwrap(),
            stages,
        }
    }

    /// A server's state line: its id, last applied index, digest,
    /// deduplicated count, and whether it led and was up.
    struct State {
        id: NodeId,
        applied: Option<u64>,
        digest: u64,
        deduplicated: u64,
        leads: bool,
        up: bool,
    }

    fn state_of(line: &str) -> State {
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 7, "{line}");
        assert_eq!(fields[0], "state", "{line}");
        State {
            id: fields[1].parse().unwrap(),
            applied: (fields[2] != "-").then(|| fields[2].parse().unwrap()),
            digest: fields[3].parse().unwrap(),
            deduplicated: fields[4].parse().unwrap(),
            leads: fields[5] == "1",
            up: fields[6] == "1",
        }
    }

    /// Evidence label for real-process lines at the #1472 OpenRaft 0.10.2
    /// pin: harness-only, never C5 evidence.
    pub(super) const HARNESS_EVIDENCE: &str = "#1472 harness-only processes";

    /// The variant, its revision and its encoding, using the historical
    /// run-record naming for diagnostic lines.
    pub(super) fn variant(core: &str) -> (&'static str, &'static str) {
        match core {
            "raft" => ("raft 0.7.0, baseline", "protobuf 2.28.0 (raft-proto)"),
            "openraft" => (
                "openraft 0.10.2, baseline",
                "openraft_wire (eval/raft-candidates)",
            ),
            "custom" => (
                "custom core (karyos_cluster::consensus)",
                "custom_wire (eval/raft-candidates)",
            ),
            _ => panic!("{core}"),
        }
    }

    /// The output of `program args`, trimmed; `unknown` when it cannot run.
    fn output_of(program: &str, args: &[&str]) -> String {
        Command::new(program)
            .args(args)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map_or_else(|| "unknown".to_owned(), |text| text.trim().to_owned())
    }

    /// Writes one `#1472` harness-only diagnostic line to stdout,
    /// following the historical C5 v2 run-record schema (not immutable
    /// historical C5 comparison evidence and never scored for C5). Probe
    /// counts are summed over the servers, and `entries` is the most any
    /// leader measured past the warm-up.
    ///
    /// The `commit` field comes only from `KARYOS_COMMIT` when set, or
    /// from `git rev-parse HEAD` otherwise (with `unknown` if git cannot
    /// run). It does not record working-tree dirtiness. A dirty tree
    /// therefore requires a separate diff digest and cannot be cited as
    /// exact commit evidence.
    fn record_line(core: &str, case: &Case, probes: &[Probe]) {
        use std::io::Write as _;
        let entries: u64 = probes.iter().map(|probe| probe.entries).max().unwrap_or(0);
        let allocations: u64 = probes.iter().map(|probe| probe.allocations).sum();
        let frees: u64 = probes.iter().map(|probe| probe.frees).sum();
        let stages: Vec<String> = probes[0]
            .stages
            .iter()
            .map(|(name, _, _)| {
                let (allocated, freed) = probes.iter().fold((0u64, 0u64), |(a, f), probe| {
                    let (_, more_a, more_f) = probe
                        .stages
                        .iter()
                        .find(|(other, _, _)| other == name)
                        .unwrap();
                    (a + more_a, f + more_f)
                });
                format!("\"{name}\":[{allocated},{freed}]")
            })
            .collect();
        let (variant, encoding) = variant(core);
        let commit = json_escaped(
            &std::env::var("KARYOS_COMMIT")
                .unwrap_or_else(|_| output_of("git", &["rev-parse", "HEAD"])),
        );
        let host = json_escaped(&output_of("uname", &["-n"]));
        let _ = writeln!(
            std::io::stdout(),
            "{{\"evidence\":\"{HARNESS_EVIDENCE}\",\"variant\":\"{variant}\",\
             \"processes\":{},\"commit\":\"{commit}\",\"tick_ms\":{TICK_MS},\
             \"encoding\":\"{encoding}\",\"host\":\"{host}\",\"warmup\":{WARMUP},\
             \"entries\":{entries},\"allocations\":{allocations},\"frees\":{frees},\
             \"stages\":{{{}}},\"case\":\"{}\",\"batch_entries\":16,\"clock\":\"{}\",\
             \"clock_source\":\"{}\"}}",
            case.servers,
            stages.join(","),
            json_escaped(&case.name),
            json_escaped(record::CLOCK),
            json_escaped(&clock_source()),
        );
    }

    /// The host's clock source, for each run's record line and diagnosis
    /// (karyos#1383): what the kernel reads its clocks from, which decides
    /// what a clock read costs, so a host's absolute times do not carry to
    /// a host on another source (a host on `hpet` reads its clock far more
    /// slowly than one on `tsc`, karyos#1374). Linux names it in sysfs;
    /// where the system names none, this says so.
    pub fn clock_source() -> String {
        std::fs::read_to_string("/sys/devices/system/clocksource/clocksource0/current_clocksource")
            .map_or_else(
                |_| format!("not named by {}", std::env::consts::OS),
                |source| source.trim().to_owned(),
            )
    }

    /// Runs W1 case `index` of variant `core` on processes and passes it
    /// through the simulator's pass conditions.
    pub fn w1_case_passes(core: &str, index: usize) {
        let case = w1_cases().into_iter().nth(index).unwrap();
        // A liveness failure on a host the run measured as stalled is run
        // again once ([`settled`], karyos#1383); the simulator's safety
        // checks fail the run whatever the host did ([`w1_judged`]).
        let ran = w1_settled(core, index, &case, false, [Faults::default(); 2])
            .unwrap_or_else(|unsettled| panic!("{}", unsettled.why))
            .ran;
        // A case with more entries than the warm-up measures past it.
        let operations = case.sessions().unwrap() * case.operations;
        if u64::try_from(operations).unwrap() > 2 * WARMUP {
            assert!(
                ran.probes.iter().any(|probe| probe.entries > 0),
                "the probe measured no entry: {:?}",
                ran.probes
            );
        }
    }

    /// A run of W1 case `index` (`case`) settled ([`settled`]): run
    /// `attempt` under `faults[attempt]` and judged by [`w1_judged`].
    ///
    /// # Errors
    ///
    /// [`Unsettled`]: the case failed.
    pub fn w1_settled(
        core: &str,
        index: usize,
        case: &Case,
        injected: bool,
        faults: [Faults; 2],
    ) -> Result<Settled, Unsettled> {
        let what = format!("{core} {}", case.name);
        settled(&what, injected, case.servers, |attempt| {
            let ran = run_case_with(core, index, case, &faults[attempt]);
            let judged = w1_judged(case, &ran);
            (ran, judged)
        })
    }

    /// Judges a W1 run by the simulator's pass conditions
    /// (`workloads::pass`; karyos#1383, PR #1394 review). Its liveness
    /// failure, a client unfinished where the case expects every one to
    /// finish (`Failed::Liveness`), is [`Judged::Waited`] once the smoke
    /// run's checks of what no host excuses hold ([`smoke_judged`]),
    /// since `pass` stops there and compares no state. Everything else
    /// `pass` fails, its safety checks first, is [`Judged::Failed`], and
    /// so is a stop the simulator lets pass (`Ok(Some(_))`, a case whose
    /// servers' flushes fail): a W1 case expects every client to finish,
    /// as it did before karyos#1383.
    pub fn w1_judged(case: &Case, ran: &Ran) -> Judged {
        let outcome = match &ran.outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                return Judged::Failed(format!("the harness could not judge the run: {error:?}"));
            }
        };
        let detail = || {
            format!(
                "{} observations, {} history events; waiting clients: {:?}",
                outcome.observations.len(),
                outcome.history.events().len(),
                ran.stuck
            )
        };
        match workloads::pass(case, outcome) {
            Ok(None) => Judged::Passed,
            Err(Failed::Liveness(gap)) => match smoke_judged(case, ran) {
                Judged::Failed(why) => Judged::Failed(why),
                Judged::Passed | Judged::Waited(_) => {
                    Judged::Waited(format!("{gap:?}, {} clients unfinished", ran.waiting))
                }
            },
            Ok(Some(gap)) => Judged::Failed(format!(
                "a W1 case expects every client to finish, and the simulator let {gap:?} pass: {}",
                detail()
            )),
            Err(failed) => Judged::Failed(format!("{failed:?}: {}", detail())),
        }
    }

    /// What a run of a case gave.
    pub struct Ran {
        /// The outcome, or why the harness could not judge it (a core
        /// that refused the case's limits: not demonstrated).
        pub outcome: Result<Outcome, RunError>,
        /// Every server's probe line.
        pub probes: Vec<Probe>,
        /// The custom core's pool line of every server, as printed
        /// (`pool <id> PoolStats { .. }`); empty for the other cores.
        pub pools: Vec<String>,
        /// The appends the servers sent and the acknowledgements they
        /// stepped, merged by stamp (W2's byte oracle).
        pub trace: Vec<Item>,
        /// The last lines of each client process with a session that did
        /// not finish.
        pub stuck: Vec<String>,
        /// Each server's id, last applied index, state digest and whether
        /// it was up, from its own state line: no stamp ordering.
        pub states: Vec<(NodeId, Option<u64>, u64, bool)>,
        /// Client sessions whose script did not complete.
        pub waiting: usize,
        /// Their ids, from each client process's `client <id> <done>` line.
        pub unfinished: Vec<NodeId>,
        /// What a stall leaves to diagnose it (karyos#1359): each
        /// server's leadership and commit timeline, its requests, traffic
        /// and pauses, and every record of each client process with a
        /// session that did not finish, in milliseconds from the run's
        /// first stamp. Built on every run, printed when a check fails, or
        /// for every run with `RAFT_EVAL_DIAGNOSE` set in the test's
        /// environment.
        pub diagnosis: String,
        /// What each process left besides its records, by process: the
        /// servers first.
        pub extras: Vec<Extra>,
    }

    /// What a process left to diagnose a run besides its records
    /// (karyos#1359): a server's marks, windows and peers, a client's
    /// trail.
    #[derive(Debug, Default, Clone)]
    pub struct Extra {
        pub marks: Vec<(u64, Mark)>,
        pub windows: Vec<Window>,
        pub peers: Vec<Peer>,
        pub trail: Vec<Leg>,
        /// A server's passes of [`PAUSE_FLOOR_MS`] or longer that it kept
        /// (karyos#1383).
        pub pauses: Vec<Pause>,
        /// How many it counted, from its `pauses` line.
        pub paused: Option<u64>,
        /// Lines that began as one of these and did not read back.
        pub malformed: usize,
    }

    impl Extra {
        /// Takes `line` when it is a diagnosis line, read or not: it never
        /// reaches the record decoder, and one that does not read back is
        /// counted, so it still leaves the diagnosis, saying so.
        pub fn take(&mut self, line: &str) -> bool {
            let read = match line.split(' ').next() {
                Some("mark") => Mark::parse(line).map(|mark| self.marks.push(mark)),
                Some("window") => Window::parse(line).map(|(_, window)| self.windows.push(window)),
                Some("peer") => Peer::parse(line).map(|(_, peer)| self.peers.push(peer)),
                Some("leg") => Leg::parse(line).map(|leg| self.trail.push(leg)),
                Some("pause") => Pause::parse(line).map(|(_, pause)| self.pauses.push(pause)),
                Some("pauses") => pauses_of(line).map(|(_, paused)| self.paused = Some(paused)),
                _ => return false,
            };
            if read.is_none() {
                self.malformed += 1;
            }
            true
        }
    }

    /// The longest time between an invocation and its return in one
    /// process's records, in nanoseconds of its own clock; an invocation
    /// that never returned waits until the process's last stamp.
    pub fn longest_wait(items: &[(u64, Item)]) -> u64 {
        let mut open = std::collections::BTreeMap::new();
        let mut longest = 0u64;
        for (stamp, item) in items {
            match item {
                Item::Invoke { client, .. } => {
                    let _ = open.insert(*client, *stamp);
                }
                Item::Return { client, .. } => {
                    if let Some(invoked) = open.remove(client) {
                        longest = longest.max(stamp.saturating_sub(invoked));
                    }
                }
                _ => {}
            }
        }
        let last = items.iter().map(|(stamp, _)| *stamp).max().unwrap_or(0);
        open.values().fold(longest, |longest, invoked| {
            longest.max(last.saturating_sub(*invoked))
        })
    }

    /// Runs case `index` of `cases()` for variant `core` on processes, one
    /// run at a time, and writes its diagnostic record line.
    pub fn run_case(core: &str, index: usize, case: &Case) -> Ran {
        run_case_with(core, index, case, &Faults::default())
    }

    /// The tests' faults of one run, each set in its servers' environment
    /// and nowhere else: none in a measured run.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Faults {
        /// `process::NodeConfig::hold` (karyos#1359): the first server to
        /// take a client's request stops, once, until another server leads
        /// a later term, and for this many ticks at most.
        pub hold: Option<u64>,
        /// `process::NodeConfig::stall` (karyos#1383): an emulated stall
        /// of the host.
        pub stall: Option<Stall>,
        /// `process::NodeConfig::sever` (karyos#1383): a cluster that
        /// cannot elect.
        pub sever: Option<Sever>,
    }

    /// [`run_case`] under `faults`.
    pub fn run_case_with(core: &str, index: usize, case: &Case, faults: &Faults) -> Ran {
        let _serial = serial();
        for attempt in 1..=ATTEMPTS {
            match run_once(core, index, case, faults) {
                Ok(ran) => {
                    // A faulted run emits no diagnostic record line.
                    if *faults == Faults::default() {
                        record_line(core, case, &ran.probes);
                    }
                    // A passing run's diagnosis too, when asked: how a
                    // loaded host is measured (karyos#1359).
                    if std::env::var_os("RAFT_EVAL_DIAGNOSE").is_some() {
                        use std::io::Write as _;
                        let _ = writeln!(
                            std::io::stdout(),
                            "diagnosis of {core} {}:\n{}",
                            case.name,
                            ran.diagnosis
                        );
                    }
                    return ran;
                }
                Err(stderr) if attempt < ATTEMPTS && stderr.contains("in use") => {}
                Err(stderr) => panic!("{core} {}: {stderr}", case.name),
            }
        }
        unreachable!("the last attempt returns or panics")
    }

    /// W2 case `index` of `w2_cases()` for `core` on processes: what
    /// `workloads::pass` says of it, the typed refusals it saw, and its
    /// trace; `Err` with the harness's reason when it is not demonstrated.
    pub fn w2_case(core: &str, index: usize) -> (Case, Result<W2Result, RunError>) {
        let offset = w1_cases().len();
        let case = cases().into_iter().nth(offset + index).unwrap();
        let ran = run_case(core, offset + index, &case);
        let result = ran.outcome.map(|outcome| {
            let refused = outcome
                .observations
                .iter()
                .filter_map(|observation| match observation {
                    Observation::Backpressure { limit, .. } => Some(*limit),
                    _ => None,
                })
                .collect();
            W2Result {
                safety: outcome.safety.is_ok(),
                pass: workloads::pass(&case, &outcome),
                refused,
                trace: ran.trace,
                stuck: ran.stuck,
            }
        });
        (case, result)
    }

    /// A W2 run's result.
    #[derive(Debug)]
    pub struct W2Result {
        pub safety: bool,
        pub pass: Result<Option<Liveness>, Failed>,
        pub refused: Vec<Limit>,
        pub trace: Vec<Item>,
        pub stuck: Vec<String>,
    }

    /// Every child's stderr, once each is killed and reaped: what a run
    /// that timed out says of itself (as karyos#1272).
    fn stderr_of(children: Vec<Child>, outputs: Vec<Output>) -> String {
        let mut said = Vec::new();
        for (mut child, output) in children.into_iter().zip(outputs) {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = output.stderr.join().unwrap_or_default();
            if !stderr.trim().is_empty() {
                said.push(stderr.trim().to_owned());
            }
        }
        said.join(" | ")
    }

    /// Waits for every child of `waited` until `deadline`: `None` once all
    /// exited, or else the pids of those still running
    /// ([`crate::hung::still_running`]), read from the same children it
    /// waited on.
    fn wait_or_late(waited: &mut [Child], deadline: Instant) -> Option<Vec<u32>> {
        (!wait_all(waited, deadline)).then(|| crate::hung::still_running(waited))
    }

    /// Waits for every child of `children`; `false` past `deadline`.
    fn wait_all(children: &mut [Child], deadline: Instant) -> bool {
        loop {
            if children
                .iter_mut()
                .all(|child| child.try_wait().unwrap().is_some())
            {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One run; `Err` with a failed child's stderr.
    fn run_once(core: &str, index: usize, case: &Case, faults: &Faults) -> Result<Ran, String> {
        let addresses = free_addresses(case.servers);
        let peers: Vec<String> = addresses
            .iter()
            .enumerate()
            .map(|(id, address)| format!("{id}={address}"))
            .collect();
        let root = reserve_root(core);
        let mut run = Run {
            children: Vec::new(),
            root: root.clone(),
        };
        // Each child joins the guard as it starts, so a later spawn failing
        // still stops the earlier ones.
        let mut outputs = Vec::new();
        let started = Instant::now();
        for id in 0..case.servers {
            let mut command = Command::new(env!("CARGO_BIN_EXE_raft-eval-node"));
            // The tests' faults are this run's to set, never the
            // environment's the test runs in: nothing a caller sets stalls
            // a server, and so nothing a caller sets makes a run
            // inconclusive (karyos#1383).
            for fault in ["RAFT_EVAL_HOLD", "RAFT_EVAL_STALL", "RAFT_EVAL_SEVER"] {
                command.env_remove(fault);
            }
            if let Some(ticks) = faults.hold {
                command.env("RAFT_EVAL_HOLD", ticks.to_string());
            }
            if let Some(stall) = faults.stall {
                command.env("RAFT_EVAL_STALL", stall.text());
            }
            if let Some(sever) = faults.sever {
                command.env("RAFT_EVAL_SEVER", sever.text());
            }
            let mut child = command
                .arg(core)
                .arg(id.to_string())
                .arg(root.join(format!("node-{id}")))
                .arg(index.to_string())
                .args(&peers)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            outputs.push(drain(&mut child));
            run.children.push(child);
        }
        // One process per client, running its window of sessions.
        for client in 0..case.clients {
            let mut child = Command::new(env!("CARGO_BIN_EXE_raft-eval-client"))
                .arg(index.to_string())
                .arg(client.to_string())
                .args(&peers)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            outputs.push(drain(&mut child));
            run.children.push(child);
        }
        let budget = Duration::from_millis(case.steps * TICK_MS) + SLACK;
        let late_clients = {
            let (_, clients) = run.children.split_at_mut(case.servers);
            wait_or_late(clients, Instant::now() + budget)
        };
        // A client outlives its own wall-clock bound only if the host does
        // not run it: what the host says of it is read before it is
        // killed (karyos#1383).
        if let Some(late) = late_clients {
            let mine: Vec<u32> = run.children.iter().map(Child::id).collect();
            let record = crate::hung::record(&mine, &late);
            panic!(
                "the clients did not finish: {}; {record}",
                stderr_of(std::mem::take(&mut run.children), outputs)
            );
        }
        // The run lasts its case's steps whatever the clients did, as the
        // simulator's does: a schedule's actions past the clients' end (a
        // heal, and the catch-up after it) still happen.
        let steps = Duration::from_millis(case.steps * TICK_MS);
        if let Some(left) = steps.checked_sub(started.elapsed()) {
            std::thread::sleep(left);
        }
        let stop = UdpSocket::bind("127.0.0.1:0").unwrap();
        for address in &addresses {
            stop.send_to(&[STOP], address).unwrap();
        }
        let late_servers = wait_or_late(
            &mut run.children[..case.servers],
            Instant::now() + Duration::from_millis(case.quiet * TICK_MS) + SLACK,
        );
        if let Some(late) = late_servers {
            let mine: Vec<u32> = run.children.iter().map(Child::id).collect();
            let record = crate::hung::record(&mine, &late);
            panic!(
                "the servers did not stop: {}; {record}",
                stderr_of(std::mem::take(&mut run.children), outputs)
            );
        }
        let mut failed = None;
        let mut texts = Vec::new();
        for (child, output) in std::mem::take(&mut run.children).into_iter().zip(outputs) {
            let mut child = child;
            let status = child.wait().unwrap();
            let stdout = output.stdout.join().unwrap();
            let stderr = output.stderr.join().unwrap();
            if !status.success() && failed.as_ref().is_none_or(String::is_empty) {
                failed = Some(stderr);
            }
            texts.push(stdout);
        }
        drop(run);
        if let Some(stderr) = failed {
            return Err(stderr);
        }
        let mut processes = Vec::new();
        let mut probes = Vec::new();
        let mut pools = Vec::new();
        let mut states = Vec::new();
        let mut waiting = 0usize;
        let mut unfinished: Vec<NodeId> = Vec::new();
        let mut stuck: Vec<String> = Vec::new();
        let mut stuck_processes: Vec<usize> = Vec::new();
        let mut traces = Vec::new();
        let mut stalls = Vec::new();
        let mut extras = Vec::new();
        for (process, text) in texts.iter().enumerate() {
            let mut items: Vec<(u64, Item)> = Vec::new();
            let mut extra = Extra::default();
            for line in text.lines() {
                if line.starts_with("probe ") {
                    probes.push(probe_of(line));
                } else if line.starts_with("pool ") {
                    pools.push(line.to_owned());
                } else if line.starts_with("state ") {
                    states.push(state_of(line));
                } else if let Some(stalled) = stalls_of(line) {
                    stalls.push((process, stalled));
                } else if extra.take(line) {
                    // A diagnosis line (karyos#1359): never a record.
                } else if let Some(client) = line.strip_prefix("client ") {
                    let (id, done) = client.split_once(' ').unwrap();
                    if done != "1" {
                        waiting += 1;
                        unfinished.push(id.parse().unwrap_or_else(|_| {
                            panic!("a client line with no session id: {line}")
                        }));
                        let lines: Vec<&str> = text.lines().collect();
                        let tail = lines.len().saturating_sub(6);
                        stuck.push(lines[tail..].join(" | "));
                        stuck_processes.push(process);
                    }
                } else {
                    let decoded = record::decode(line);
                    assert!(decoded.is_some(), "a line that is no record: {line}");
                    if let Some((stamp, item)) = decoded {
                        if matches!(item, Item::Sent { .. } | Item::Acked { .. }) {
                            traces.push((stamp, item));
                        } else {
                            items.push((stamp, item));
                        }
                    }
                }
            }
            extras.push(extra);
            processes.push(items);
        }
        assert_eq!(probes.len(), case.servers);
        assert_eq!(states.len(), case.servers);
        let diagnosis = format!(
            "clock source of the host: {}\n{}",
            clock_source(),
            diagnosis(
                case.servers,
                &processes,
                &texts,
                &stuck_processes,
                &stalls,
                &extras,
                // One CLOCK_MONOTONIC for every process on Linux only:
                // elsewhere each process stamps from its own origin.
                ONE_CLOCK,
            )
        );
        let recorded = record::merge(processes);
        // As `workloads::run` takes them: the servers that are up.
        let up: Vec<&State> = states.iter().filter(|state| state.up).collect();
        let liveness = if waiting == 0 {
            Ok(())
        } else if !up.iter().any(|state| state.leads) {
            Err(Liveness::NoLeader)
        } else {
            Err(Liveness::Stalled { waiting })
        };
        let deduplicated = up.iter().map(|state| state.deduplicated).sum();
        let up_states = up
            .iter()
            .map(|state| (state.id, state.applied, state.digest))
            .collect();
        let outcome = workloads::outcome(case, &recorded, liveness, up_states, deduplicated);
        // The stamp order of the trace, as the oracle reads it.
        traces.sort_by_key(|(stamp, _)| *stamp);
        let states = states
            .iter()
            .map(|state| (state.id, state.applied, state.digest, state.up))
            .collect();
        Ok(Ran {
            outcome,
            probes,
            pools,
            trace: traces.into_iter().map(|(_, item)| item).collect(),
            stuck,
            diagnosis,
            extras,
            states,
            waiting,
            unfinished,
        })
    }

    /// A node's `stalls` line, when `line` is one: `Some(None)` for a
    /// malformed one, so it still leaves the diagnosis, saying so, and never
    /// reaches the record decoder (PR #1311 review).
    pub(super) fn stalls_of(line: &str) -> Option<Option<Stalls>> {
        line.starts_with("stalls ")
            .then(|| Stalls::parse(line).map(|(_, stalled)| stalled))
    }

    /// [`Ran::diagnosis`]: first what the servers' marks and windows add
    /// up to (the requests taken, those a deposed leader refused, those
    /// never answered, the datagrams a socket refused); then for each server (the first
    /// `servers` processes), the terms it led and when, its commit moves,
    /// its first and last commit and the longest wait between two, its
    /// longest loop gap and disk sync, and from `extras` (karyos#1359) its
    /// requests and the leaderships that ended, its traffic with each
    /// other server and its windows; then each stuck client process's
    /// records, its last line included, and what it did on the wire;
    /// then, for each client process that finished after waiting [`SLOW`]
    /// or longer for one answer, that wait and what it did on the wire. A
    /// process with no entry in `extras` shows none of that. Times are
    /// milliseconds from the earliest stamp of the run when every process
    /// reads one clock (`shared`, Linux's `CLOCK_MONOTONIC`); otherwise
    /// each process stamps from its own origin, so its times are from its
    /// own first stamp and cannot be compared across processes, as the
    /// header says (Codex review of #1302).
    pub(super) fn diagnosis(
        servers: usize,
        processes: &[Vec<(u64, Item)>],
        texts: &[String],
        stuck: &[usize],
        stalls: &[(usize, Option<Stalls>)],
        extras: &[Extra],
        shared: bool,
    ) -> String {
        use std::fmt::Write as _;
        let first = |items: &[(u64, Item)]| items.iter().map(|(stamp, _)| *stamp).min();
        let run_origin = processes
            .iter()
            .filter_map(|items| first(items))
            .min()
            .unwrap_or(0);
        let origin_of = |process: usize| {
            if shared {
                run_origin
            } else {
                first(&processes[process]).unwrap_or(0)
            }
        };
        let mut out = String::from(if shared {
            "times in ms from the run's first stamp, one clock for every process\n"
        } else {
            "times in ms from each process's own first stamp: process-relative, not comparable across processes\n"
        });
        // What the servers' marks add up to (karyos#1359): a run whose
        // clients waited names here whether a deposed leader's requests,
        // or refused datagrams, are in it at all.
        if !extras.is_empty() {
            let servers = || extras.iter().take(servers);
            let marks = |wanted: fn(&Mark) -> bool| {
                servers()
                    .flat_map(|extra| &extra.marks)
                    .filter(|(_, mark)| wanted(mark))
                    .count()
            };
            let windows = |of: fn(&Window) -> u64| -> u64 {
                servers().flat_map(|extra| &extra.windows).map(of).sum()
            };
            let refused = windows(|window| window.failed);
            let largest = servers()
                .flat_map(|extra| &extra.peers)
                .map(|peer| peer.largest)
                .max()
                .unwrap_or(0);
            let malformed: usize = extras.iter().map(|extra| extra.malformed).sum();
            let _ = writeln!(
                out,
                "requests taken {}, refused by a server once it stopped leading {}, refused by a server a drive error stopped {}, accepted by a core and in no log entry {}, never answered {}, sent again by a client that had heard nothing {}; datagrams a socket refused {refused}, the largest sent {largest} bytes; diagnosis lines that did not read back {malformed}",
                windows(|window| window.taken),
                marks(|mark| matches!(mark, Mark::Orphaned { .. })),
                marks(|mark| matches!(mark, Mark::Stopped { .. })),
                lost_proposals(extras, servers().count()),
                marks(|mark| matches!(mark, Mark::Unanswered { .. })),
                silent_retries(extras),
            );
            // Which path turned each request away (karyos#1383).
            let by_cause: Vec<String> = Cause::ALL
                .iter()
                .map(|cause| {
                    let count: u64 = servers()
                        .flat_map(|extra| &extra.windows)
                        .map(|window| window.causes.of(*cause))
                        .sum();
                    format!("{} {count}", cause.name())
                })
                .collect();
            let _ = writeln!(
                out,
                "requests turned away {}: {}; leaderships begun {} and ended {}; adapter calls its work budget cut short {}",
                windows(|window| window.turned),
                by_cause.join(", "),
                windows(|window| window.began),
                windows(|window| window.ended),
                windows(|window| window.overruns),
            );
        }
        for (process, items) in processes.iter().enumerate().take(servers) {
            let origin = origin_of(process);
            let ms = |stamp: u64| stamp.saturating_sub(origin) as f64 / 1e6;
            let leading: Vec<String> = items
                .iter()
                .filter_map(|(stamp, item)| match item {
                    Item::Observation(Observation::Leading { term, .. }) => {
                        Some(format!("term {term} at {:.1}", ms(*stamp)))
                    }
                    _ => None,
                })
                .collect();
            let commits: Vec<(u64, u64, bool)> = items
                .iter()
                .filter_map(|(stamp, item)| match item {
                    Item::Observation(Observation::Commit { index, leader, .. }) => {
                        Some((*stamp, *index, *leader))
                    }
                    _ => None,
                })
                .collect();
            let gap = commits
                .windows(2)
                .map(|pair| (pair[1].0.saturating_sub(pair[0].0), pair[0].0, pair[0].1))
                .max();
            let _ = write!(
                out,
                "server process {process}: led [{}]; {} commit moves",
                leading.join(", "),
                commits.len()
            );
            if let (Some(first), Some(last)) = (commits.first(), commits.last()) {
                let _ = write!(
                    out,
                    ", first {} at {:.1}, last {} at {:.1} (leader {})",
                    first.1,
                    ms(first.0),
                    last.1,
                    ms(last.0),
                    last.2
                );
            }
            if let Some((wait, after, index)) = gap {
                let _ = write!(
                    out,
                    ", longest wait {:.1} after commit {index} at {:.1}",
                    wait as f64 / 1e6,
                    ms(after)
                );
            }
            // Where a stopped server's time went: its loop not running
            // (or one pass blocked), or one disk sync (karyos#1359).
            // Signed: the log's creation syncs before the first observation.
            let signed = |stamp: u64| (stamp as f64 - origin as f64) / 1e6;
            match stalls.iter().find(|(at, _)| *at == process) {
                Some((_, Some(stalled))) => {
                    let pause = |(nanos, stamp): (u64, u64)| {
                        if stamp == 0 {
                            "none".to_owned()
                        } else {
                            format!("{:.1} ending at {:.1}", nanos as f64 / 1e6, signed(stamp))
                        }
                    };
                    let _ = write!(
                        out,
                        "; longest loop gap {}, longest disk sync {}, disk syncs in that gap {:.1}",
                        pause(stalled.loop_gap),
                        pause(stalled.sync),
                        stalled.gap_syncs as f64 / 1e6
                    );
                }
                Some((_, None)) => out.push_str("; its stalls line is malformed"),
                None => out.push_str("; no stalls line"),
            }
            out.push('\n');
            if let Some(extra) = extras.get(process) {
                server_extra(&mut out, extra, &signed);
            }
        }
        for &process in stuck {
            let origin = origin_of(process);
            let ms = |stamp: u64| stamp.saturating_sub(origin) as f64 / 1e6;
            let _ = writeln!(out, "stuck client process {process}:");
            for (stamp, item) in &processes[process] {
                let _ = writeln!(out, "  {:.1} {item:?}", ms(*stamp));
            }
            if let Some(last) = texts[process].lines().last() {
                let _ = writeln!(out, "  last line: {last}");
            }
            if let Some(extra) = extras.get(process) {
                wire(&mut out, &extra.trail, &ms);
            }
        }
        // A client that finished, having waited long for one answer
        // (karyos#1359): what it did on the wire says whom it waited for.
        for (process, items) in processes.iter().enumerate().skip(servers) {
            let waited = longest_wait(items);
            if stuck.contains(&process) || waited < SLOW {
                continue;
            }
            let origin = origin_of(process);
            let ms = |stamp: u64| stamp.saturating_sub(origin) as f64 / 1e6;
            let _ = writeln!(
                out,
                "slow client process {process}: waited {:.1} for one answer",
                waited as f64 / 1e6
            );
            if let Some(extra) = extras.get(process) {
                wire(&mut out, &extra.trail, &ms);
            }
        }
        out
    }

    /// A wait for one answer, in nanoseconds, that puts a client that
    /// finished in the diagnosis: a second, several elections long.
    const SLOW: u64 = 1_000_000_000;

    /// The proposals a core accepted and left in no log entry
    /// ([`Mark::Lost`]), over the `servers` server processes (karyos#1359).
    pub fn lost_proposals(extras: &[Extra], servers: usize) -> usize {
        extras
            .iter()
            .take(servers)
            .flat_map(|extra| &extra.marks)
            .filter(|(_, mark)| matches!(mark, Mark::Lost { .. }))
            .count()
    }

    /// Judges a smoke run per server from its unfinished client sessions
    /// (`waiting`), each server's state line (`states`: id, last applied
    /// index, digest, up) and its lost proposals (`lost`,
    /// [`lost_proposals`]): every client finished, every server is up, all
    /// end at the same last applied index with the same state digest, and
    /// no core accepted a proposal that is in no log entry.
    ///
    ///
    /// Which failure it is decides what a stalled host may excuse
    /// (karyos#1383). Clients unfinished at the bound is the run's
    /// liveness check, [`Judged::Waited`]: on a host the run measured as
    /// stalled it is inconclusive and the run is made again ([`settled`]).
    /// Everything else is [`Judged::Failed`] whatever the host did, and is
    /// looked at first, so that no stall hides it: a server missing or
    /// down, a lost proposal, and two servers at the same applied index
    /// with different states.
    pub fn judged(
        servers: usize,
        waiting: usize,
        states: &[(NodeId, Option<u64>, u64, bool)],
        lost: usize,
    ) -> Judged {
        if states.len() != servers {
            return Judged::Failed(format!("{} of {servers} servers reported", states.len()));
        }
        if !states.iter().all(|state| state.3) {
            return Judged::Failed(format!("a server is down: {states:?}"));
        }
        if lost > 0 {
            return Judged::Failed(format!(
                "{lost} proposals the core accepted are in no log entry"
            ));
        }
        if diverged(states) {
            return Judged::Failed(format!(
                "servers at the same applied index disagree: {states:?}"
            ));
        }
        if waiting > 0 {
            return Judged::Waited(format!("{waiting} clients unfinished"));
        }
        if !states.iter().all(|state| state.1.is_some()) {
            return Judged::Failed(format!("a server applied nothing: {states:?}"));
        }
        let (_, applied, digest, _) = states[0];
        if states
            .iter()
            .any(|state| state.1 != applied || state.2 != digest)
        {
            return Judged::Failed(format!("the servers disagree: {states:?}"));
        }
        Judged::Passed
    }

    /// Whether two servers hold different states at the same last applied
    /// index: never a matter of how far a server got.
    fn diverged(states: &[(NodeId, Option<u64>, u64, bool)]) -> bool {
        states.iter().any(|one| {
            states
                .iter()
                .any(|other| one.1 == other.1 && one.2 != other.2)
        })
    }

    /// How a run was judged (karyos#1383).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Judged {
        /// Every check held.
        Passed,
        /// A liveness check failed and nothing else did: the run did not
        /// get somewhere in its bound (clients unfinished, the held server
        /// not deposed). The only failure a stalled host can make
        /// inconclusive.
        Waited(String),
        /// Any other check failed: safety, or what no host excuses.
        Failed(String),
    }

    /// A pass of a server's loop this long, the tests' hold left out, is a
    /// stall of the host as far as a run can measure one: the shortest
    /// election timeout of every core, 15 ticks
    /// (`raft_rs::ELECTION_TICKS`, `openraft_core::ELECTION_MS.0`,
    /// `karyos_cluster::custom::ELECTION_MIN`). A leader that does not run
    /// for that long can be deposed by a healthy follower, and a follower
    /// that does not run for that long can start an election against a
    /// healthy leader; below it no timeout of any core fires for the pause
    /// alone. Measured (the README's "Process runs on a stalled host"): no
    /// run on a Linux host without a build beside comes near it, and every
    /// run that failed on studiom4 on 2026-12-06 passes it (293 to 747 ms),
    /// where the longest timeout, 300 ms, would miss one.
    pub const STALL_MS: u64 = 15 * TICK_MS;

    /// What a run measured of a stalled host in its own servers
    /// (karyos#1383): `Some` with the figures when a pass of some
    /// server's loop took [`STALL_MS`] or longer beside the tests' own
    /// hold ([`Pause::stalled`]), each such server with how many passes,
    /// the longest, and how much of that one its disk syncs took. Read
    /// from the servers' `pause` lines and from nothing else: not the
    /// host's load, not the environment.
    pub fn stalled(extras: &[Extra], servers: usize) -> Option<String> {
        let floor = STALL_MS * 1_000_000;
        let figures: Vec<String> = extras
            .iter()
            .take(servers)
            .enumerate()
            .filter_map(|(server, extra)| {
                let long: Vec<&Pause> = extra
                    .pauses
                    .iter()
                    .filter(|pause| pause.stalled() >= floor)
                    .collect();
                let longest = long.iter().max_by_key(|pause| pause.stalled())?;
                Some(format!(
                    "server {server}: {} passes of its loop took {STALL_MS} ms or longer, the longest {:.1} ms ({:.1} ms of it in disk syncs)",
                    long.len(),
                    longest.stalled() as f64 / 1e6,
                    longest.synced as f64 / 1e6,
                ))
            })
            .collect();
        (!figures.is_empty()).then(|| figures.join("; "))
    }

    /// A run that passed, with the first run's verdict when that one was
    /// inconclusive and this is the second.
    pub struct Settled {
        /// The run that passed.
        pub ran: Ran,
        /// The inconclusive first run's verdict line, when there was one.
        pub first: Option<String>,
    }

    /// A case that failed: why, after how many runs, and how many of them
    /// were inconclusive.
    #[derive(Debug)]
    pub struct Unsettled {
        /// What it failed on, with each run's record.
        pub why: String,
        /// Runs made: 1 or 2.
        pub runs: usize,
        /// Runs judged inconclusive: 0, 1 or 2.
        pub inconclusive: usize,
    }

    /// The verdict line's start for a run of the gate: what
    /// `check.sh` counts at the end of `make raft-eval`.
    const VERDICT: &str = "raft-eval verdict:";

    /// The same for a run under a fault a test injected, which is no
    /// verdict on the host and is not counted.
    const INJECTED: &str = "raft-eval injected-fault verdict:";

    /// Runs `what` through `attempt` until it is settled, at most twice
    /// (karyos#1383). `attempt` makes run 0 or 1 and judges it.
    ///
    /// - A run that passes settles it.
    /// - A run that fails anything but liveness ([`Judged::Failed`])
    ///   fails it, at once, whatever the host did.
    /// - A run that fails liveness ([`Judged::Waited`]) on a host its own
    ///   servers did not measure as stalled ([`stalled`]) fails it, at
    ///   once: on a healthy host the judgement is what it was.
    /// - A run that fails liveness with a stall measured is
    ///   **inconclusive: host stalled**. That is not a pass: its verdict
    ///   is printed with the figures, and the case is run once more. The
    ///   second run settles it: a pass passes, and anything else fails
    ///   with both runs' records, a second inconclusive run included.
    ///
    /// Every verdict goes to stdout as one line, so the gate's log shows
    /// and counts them; a test that injects the stall itself says so
    /// (`injected`), and its lines are not counted as the host's.
    ///
    /// # Errors
    ///
    /// [`Unsettled`]: the case failed.
    pub fn settled(
        what: &str,
        injected: bool,
        servers: usize,
        mut attempt: impl FnMut(usize) -> (Ran, Judged),
    ) -> Result<Settled, Unsettled> {
        use std::io::Write as _;
        let said = if injected { INJECTED } else { VERDICT };
        let record = |ran: &Ran| format!("{:?}\n{}", ran.stuck, ran.diagnosis);
        let (ran, judged) = attempt(0);
        let why = match judged {
            Judged::Passed => return Ok(Settled { ran, first: None }),
            Judged::Failed(why) => {
                return Err(Unsettled {
                    why: format!("{what}: {why}: {}", record(&ran)),
                    runs: 1,
                    inconclusive: 0,
                });
            }
            Judged::Waited(why) => why,
        };
        let Some(figures) = stalled(&ran.extras, servers) else {
            return Err(Unsettled {
                why: format!(
                    "{what}: {why}, and no server measured a stall of {STALL_MS} ms or longer: {}",
                    record(&ran)
                ),
                runs: 1,
                inconclusive: 0,
            });
        };
        let first = format!("{said} inconclusive: host stalled: {what}: {why}; {figures}");
        let _ = writeln!(std::io::stdout(), "{first}; run once more");
        let (again, judged) = attempt(1);
        let (second, inconclusive) = match judged {
            Judged::Passed => {
                let _ = writeln!(
                    std::io::stdout(),
                    "{said} passed on its second run after an inconclusive first: {what}"
                );
                return Ok(Settled {
                    ran: again,
                    first: Some(first),
                });
            }
            Judged::Failed(why) => (format!("failed: {why}"), 1),
            Judged::Waited(why) => match stalled(&again.extras, servers) {
                Some(figures) => {
                    let second =
                        format!("{said} inconclusive: host stalled: {what}: {why}; {figures}");
                    let _ = writeln!(std::io::stdout(), "{second}; inconclusive twice, failed");
                    (format!("inconclusive twice: {second}"), 2)
                }
                None => (
                    format!(
                        "failed: {why}, and no server measured a stall of {STALL_MS} ms or longer"
                    ),
                    1,
                ),
            },
        };
        Err(Unsettled {
            why: format!(
                "{what}: the second run {second}\nthe first run: {first}\nthe first run's record: {}\nthe second run's record: {}",
                record(&ran),
                record(&again)
            ),
            runs: 2,
            inconclusive,
        })
    }

    /// How many times a client sent a request again having heard nothing
    /// since it last sent it ([`Step::Retried`]), over every process's
    /// trail: what a request that waited out its retry delay leaves, on
    /// whatever host and however slow (karyos#1359).
    pub fn silent_retries(extras: &[Extra]) -> u64 {
        extras
            .iter()
            .flat_map(|extra| &extra.trail)
            .filter(|leg| matches!(leg.step, Step::Retried { .. }))
            .map(|leg| leg.count)
            .sum()
    }

    /// Judges the end of a held run
    /// (`a_deposed_leader_refuses_the_requests_it_took`, karyos#1359) on
    /// what a slow host does not change, from the ids of its unfinished
    /// client sessions (`unfinished`), each server's state line (`states`, as
    /// [`judged`] takes them) and what the processes left (`extras`, the
    /// `servers` servers first). The servers' state is compared whether
    /// or not every client finished, and a client that did not finish is
    /// accounted for as far as the servers' marks and the clients' trails
    /// go (PR #1361 review):
    ///
    /// - Every server is up, and servers at the same last applied index
    ///   hold the same state. When every client finished, every server
    ///   applied something and all end at one index with one state.
    /// - No server ends with a request it took in a term it does not lead
    ///   at the end ([`Mark::Unanswered`] against its last [`Window`]).
    ///   The refusal leaves none, so a request unanswered at the end is
    ///   with the server that still leads the term it took it in.
    /// - No proposal a core accepted is in no log entry ([`Mark::Lost`])
    ///   and no client sent a request again having heard nothing since it
    ///   last sent it ([`silent_retries`]): together with the line above,
    ///   a request that stalled is caught whether or not its client's
    ///   retry fell inside the run.
    ///
    /// The limit, which is deliberate: completion is not required, since
    /// it would bound the host (how long the cluster has no leader after
    /// the hold, how long a disk stalls). So a request that no server
    /// took, whose client's retry delay did not elapse within the run,
    /// leaves no mark and no retry, and is not accounted for: a run may
    /// end with clients unfinished and nothing said about their requests.
    /// Such a run passes, and says so: [`Held::Inconclusive`], which the
    /// held test prints, where [`Held::Accounted`] is a run whose every
    /// unfinished client has the request it sent last with a server at
    /// the end, matched by client and sequence.
    /// A leader that leads and commits nothing is not caught here either
    /// (its requests end unanswered in the term it leads, which passes);
    /// the smoke runs' completion bound ([`judged`]) and
    /// `crates/karyos-cluster/tests/consensus_model.rs` cover that.
    ///
    /// # Errors
    ///
    /// What the run failed on.
    pub fn held_judged(
        servers: usize,
        unfinished: &[NodeId],
        states: &[(NodeId, Option<u64>, u64, bool)],
        extras: &[Extra],
    ) -> Result<Held, String> {
        if states.len() != servers || extras.len() < servers {
            return Err(format!(
                "{} states and {} diagnoses of {servers} servers",
                states.len(),
                extras.len()
            ));
        }
        if !states.iter().all(|state| state.3) {
            return Err(format!("a server is down: {states:?}"));
        }
        let diverged = states.iter().any(|one| {
            states
                .iter()
                .any(|other| one.1 == other.1 && one.2 != other.2)
        });
        if diverged {
            return Err(format!(
                "servers at the same applied index disagree: {states:?}"
            ));
        }
        if unfinished.is_empty() {
            let (_, applied, digest, _) = states[0];
            if applied.is_none()
                || states
                    .iter()
                    .any(|state| state.1 != applied || state.2 != digest)
            {
                return Err(format!(
                    "every client finished and the servers disagree: {states:?}"
                ));
            }
        }
        for (server, extra) in extras.iter().take(servers).enumerate() {
            let leads = extra
                .windows
                .last()
                .filter(|window| window.leads)
                .map(|window| window.term);
            for (_, mark) in &extra.marks {
                if let Mark::Unanswered {
                    client,
                    sequence,
                    term,
                    ..
                } = *mark
                    && leads != Some(term)
                {
                    return Err(format!(
                        "server {server} ended with request {sequence} of client {client} unanswered, taken in term {term}, which it does not lead at the end (it leads {leads:?}): the refusal left it"
                    ));
                }
            }
        }
        let lost = lost_proposals(extras, servers);
        let retries = silent_retries(extras);
        if lost > 0 {
            return Err(format!(
                "{lost} proposals the core accepted are in no log entry"
            ));
        }
        if retries > 0 {
            return Err(format!(
                "clients sent a request again {retries} times having heard nothing since they sent it: each waited out its retry delay"
            ));
        }
        // The request each session sent last, from the clients' trails:
        // its latest send or retry.
        let mut last_sent = std::collections::BTreeMap::<NodeId, (u64, u64)>::new();
        for leg in extras.iter().flat_map(|extra| &extra.trail) {
            if let Step::Sent { sequence, .. } | Step::Retried { sequence, .. } = leg.step {
                let latest = last_sent.entry(leg.session).or_insert((leg.last, sequence));
                if leg.last >= latest.0 {
                    *latest = (leg.last, sequence);
                }
            }
        }
        // An unfinished session is accounted for when a server holds, at
        // the end, the request it sent last: a [`Mark::Unanswered`] of
        // that client and that sequence (those passed above: each is with
        // the server that leads its term). A mark of another client, or
        // of an earlier request of the same one, accounts for nothing
        // (PR #1361 review).
        let with_a_server = |session: NodeId| {
            last_sent.get(&session).is_some_and(|&(_, sent)| {
                extras
                    .iter()
                    .take(servers)
                    .flat_map(|extra| &extra.marks)
                    .any(|(_, mark)| {
                        matches!(
                            *mark,
                            Mark::Unanswered { client, sequence, .. }
                                if client == session && sequence == sent
                        )
                    })
            })
        };
        let unaccounted = unfinished
            .iter()
            .filter(|session| !with_a_server(**session))
            .count();
        Ok(match unaccounted {
            0 => Held::Accounted,
            sessions => Held::Inconclusive(sessions),
        })
    }

    /// Which of its two passes a held run is ([`held_judged`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Held {
        /// Every client finished, or each one that did not has the request
        /// it sent last with a server at the end, the one that leads the
        /// term it took it in: matched by the session's id and the
        /// request's sequence.
        Accounted,
        /// This many clients did not finish with no server holding, at the
        /// end, the request they sent last: nothing accounts for their
        /// requests. The
        /// run passes on what the servers left, and establishes nothing
        /// about the recovery of those clients: completion is not
        /// required of a held run, so it is said and not failed (PR #1361
        /// review).
        Inconclusive(usize),
    }

    /// What a client process did on the wire, from its trail (karyos#1359).
    /// `ms` gives a stamp's time.
    fn wire(out: &mut String, trail: &[Leg], ms: &dyn Fn(u64) -> f64) {
        use std::fmt::Write as _;
        if !trail.is_empty() {
            let _ = writeln!(out, "  on the wire:");
        }
        for leg in trail {
            let what = match leg.step {
                Step::Sent { server, sequence } => {
                    format!("sent request {sequence} to server {server}")
                }
                Step::Retried { server, sequence } => format!(
                    "sent request {sequence} to server {server} again, having heard nothing since"
                ),
                Step::Refused { server } => format!("refused by server {server}"),
                Step::Busy { server } => format!("told busy by server {server}"),
                Step::Redirected { server, to } => {
                    format!("redirected by server {server} to server {to}")
                }
            };
            let _ = if leg.count == 1 {
                writeln!(
                    out,
                    "    {:.1} session {} {what}",
                    ms(leg.first),
                    leg.session
                )
            } else {
                writeln!(
                    out,
                    "    {:.1} to {:.1} session {} {what}, {} times",
                    ms(leg.first),
                    ms(leg.last),
                    leg.session,
                    leg.count
                )
            };
        }
    }

    /// A server's part of the diagnosis from its [`Extra`] (karyos#1359):
    /// its requests and the leaderships that ended, its traffic with each
    /// other server, and its windows. `ms` gives a stamp's time.
    fn server_extra(out: &mut String, extra: &Extra, ms: &dyn Fn(u64) -> f64) {
        use std::fmt::Write as _;
        let count =
            |wanted: fn(&Mark) -> bool| extra.marks.iter().filter(|(_, mark)| wanted(mark)).count();
        let _ = write!(
            out,
            "  requests: took {}, refused once it stopped leading {}, refused when a drive error stopped it {}, accepted by its core and in no log entry {}, unanswered at the end {}",
            extra.windows.iter().map(|window| window.taken).sum::<u64>(),
            count(|mark| matches!(mark, Mark::Orphaned { .. })),
            count(|mark| matches!(mark, Mark::Stopped { .. })),
            count(|mark| matches!(mark, Mark::Lost { .. })),
            count(|mark| matches!(mark, Mark::Unanswered { .. })),
        );
        let deposed: Vec<String> = extra
            .marks
            .iter()
            .filter_map(|(stamp, mark)| match mark {
                Mark::Deposed { term } => Some(format!("term {term} at {:.1}", ms(*stamp))),
                _ => None,
            })
            .collect();
        let _ = write!(out, "; stopped leading [{}]", deposed.join(", "));
        for (stamp, mark) in &extra.marks {
            if let Mark::Held { ticks, elected } = mark {
                let _ = write!(
                    out,
                    "; held {ticks} ticks at {:.1}, {}",
                    ms(*stamp),
                    if *elected {
                        "until another server led a later term"
                    } else {
                        "to its bound: no other server led a later term"
                    }
                );
            }
        }
        out.push('\n');
        // What it measured of a stalled host (karyos#1383).
        if extra.paused.is_some() || !extra.pauses.is_empty() {
            let kept: Vec<String> = extra
                .pauses
                .iter()
                .map(|pause| {
                    let mut text = format!(
                        "{:.1} ending at {:.1}",
                        pause.nanos as f64 / 1e6,
                        ms(pause.stamp)
                    );
                    if pause.synced > 0 {
                        let _ = write!(text, " ({:.1} in disk syncs)", pause.synced as f64 / 1e6);
                    }
                    if pause.held > 0 {
                        let _ = write!(text, " ({:.1} held by the test)", pause.held as f64 / 1e6);
                    }
                    text
                })
                .collect();
            let _ = writeln!(
                out,
                "  passes of its loop of {PAUSE_FLOOR_MS} ms or longer: {}, kept {}: [{}]",
                extra
                    .paused
                    .map_or_else(|| "not said".to_owned(), |paused| paused.to_string()),
                kept.len(),
                kept.join(", ")
            );
        }
        for (stamp, mark) in &extra.marks {
            let _ = match *mark {
                Mark::Orphaned {
                    client,
                    sequence,
                    term,
                    taken,
                } => writeln!(
                    out,
                    "  refused at {:.1}: client {client} request {sequence}, taken in term {term} at {:.1}",
                    ms(*stamp),
                    ms(taken)
                ),
                Mark::Stopped {
                    client,
                    sequence,
                    term,
                    taken,
                } => writeln!(
                    out,
                    "  refused at {:.1}, stopped by a drive error: client {client} request {sequence}, taken in term {term} at {:.1}",
                    ms(*stamp),
                    ms(taken)
                ),
                Mark::Lost {
                    client,
                    sequence,
                    term,
                    taken,
                } => writeln!(
                    out,
                    "  in no log entry at {:.1}: client {client} request {sequence}, taken in term {term} at {:.1}",
                    ms(*stamp),
                    ms(taken)
                ),
                Mark::Unanswered {
                    client,
                    sequence,
                    term,
                    taken,
                } => writeln!(
                    out,
                    "  unanswered: client {client} request {sequence}, taken in term {term} at {:.1}",
                    ms(taken)
                ),
                _ => Ok(()),
            };
        }
        for peer in &extra.peers {
            let silence = if peer.silence.1 == 0 {
                "none".to_owned()
            } else {
                format!(
                    "{:.1} ending at {:.1}",
                    peer.silence.0 as f64 / 1e6,
                    ms(peer.silence.1)
                )
            };
            let _ = writeln!(
                out,
                "  server {}: datagrams sent {} ({} refused, the largest {} bytes), received {}; appended up to {}, acknowledged up to {}; longest silence while followed {silence}",
                peer.id,
                peer.sent,
                peer.failed,
                peer.largest,
                peer.received,
                peer.sent_to,
                peer.acknowledged
            );
        }
        if !extra.windows.is_empty() {
            let _ = writeln!(
                out,
                "  windows of {} ms, by first tick: datagrams sent (refused) and received; appends + heartbeats sent; appends received; answers accepted / rejected; requests taken / answered / turned away; then L or F, term, last index, commit; then, when any, the requests turned away by cause, its leaderships that began and ended inside the window, and the adapter calls its work budget cut short",
                WINDOW_TICKS * TICK_MS
            );
        }
        for window in &extra.windows {
            let mut more = String::new();
            for cause in Cause::ALL {
                let count = window.causes.of(cause);
                if count > 0 {
                    let _ = write!(more, "; {} {count}", cause.tag());
                }
            }
            if window.began > 0 || window.ended > 0 {
                let _ = write!(more, "; led: began {} ended {}", window.began, window.ended);
            }
            if window.overruns > 0 {
                let _ = write!(more, "; overruns {}", window.overruns);
            }
            let _ = writeln!(
                out,
                "    {}: {} ({}) {}; {} + {}; {}; {} / {}; {} / {} / {}; {} {} {} {}{more}",
                window.tick,
                window.sent,
                window.failed,
                window.received,
                window.appends,
                window.heartbeats,
                window.appended,
                window.accepted,
                window.rejected,
                window.taken,
                window.answered,
                window.turned,
                if window.leads { 'L' } else { 'F' },
                window.term,
                window.written,
                window.committed,
            );
        }
        if extra.malformed > 0 {
            let _ = writeln!(
                out,
                "  {} of its diagnosis lines did not read back",
                extra.malformed
            );
        }
    }

    /// PR A's smoke run, kept on every platform (karyos#678, karyos#690,
    /// karyos#691; macOS included, where karyos#1272's serial runs are
    /// checked): `servers` processes of `core` serve W1's case of 32
    /// clients and 32-byte payloads, and every server applies the same
    /// commands in the same order. Judged per server, never across
    /// processes by stamps ([`judged`]): every client finishes, every
    /// server is up, and all end at the same last applied index with the
    /// same state digest (the test service's digest covers every value in
    /// the order applied); the probe measured entries past its warm-up.
    /// Its diagnostic record line is written as every run's.
    ///
    /// A proposal that a core accepted and that is in no log entry
    /// ([`Mark::Lost`]) fails the run, for every variant: its request
    /// waits its client's whole retry delay, 4 s of the run's 6 s
    /// (karyos#1359). The OpenRaft adapter left such proposals until it
    /// passed OpenRaft's refusal of a write on (karyos#1363).
    pub fn processes_commit_and_apply_the_same_commands(core: &str, servers: usize) {
        let index = case_of(servers, 32, 32);
        let case = cases().into_iter().nth(index).unwrap();
        // Clients unfinished on a host the run measured as stalled is
        // inconclusive, and the case is run once more (karyos#1383).
        let ran = smoke_settled(core, index, &case, false, [Faults::default(); 2])
            .unwrap_or_else(|unsettled| panic!("{}", unsettled.why))
            .ran;
        // The processes record each term a core leads (Codex review of
        // #1291), so `check::one_leader_per_term` judges a real election.
        let outcome = ran.outcome.as_ref().unwrap();
        assert!(
            outcome
                .observations
                .iter()
                .any(|observation| matches!(observation, Observation::Leading { .. })),
            "{core} {}: no leadership recorded",
            case.name
        );
        assert!(
            ran.probes.iter().any(|probe| probe.entries > 0),
            "{core} {}: the probe measured no entry: {:?}",
            case.name,
            ran.probes
        );
        // The harness's application past the warm-up: the test service,
        // prefilled to the case's bounds, a reply's pooled bytes and its
        // kept frame, allocate nothing (historical C5 v3 baseline), shown
        // on the custom core.
        if core == "custom" {
            // The custom core on processes past the warm-up (historical
            // C5 v3 baseline): its own and the harness's stages allocate
            // and free nothing.
            for stage in [
                "step_leader",
                "step_follower",
                "tick",
                "ready_leader",
                "ready_follower",
                "apply",
                "other",
                "unattributed",
            ] {
                assert_eq!(
                    stage_total(&ran.probes, stage),
                    (0, 0),
                    "{core} {}: stage {stage}: {:?}; {:?}",
                    case.name,
                    ran.probes,
                    ran.pools
                );
            }
            // What the historical C5 v3 run record declared, capped near
            // what was measured at the historical v3 run commit, so a
            // regression shows (per entry, summed over the servers):
            // - advance: C4's persistence on the real disk (the log's
            //   append, sync and hard state), about 1.7 allocations and
            //   1.4 frees per server; capped at 2 each.
            // - propose: the leader's pooled entry buffers, which leave
            //   with each sent append and are never handed back (the
            //   frozen manifest), about 1.1 to 2.2; capped at 3, no free.
            // - encoding: those sent appends freed, about 2.6 per peer;
            //   capped at 3 per peer, no allocation.
            let servers = u64::try_from(ran.probes.len()).unwrap();
            let entries: u64 = ran
                .probes
                .iter()
                .map(|probe| probe.entries)
                .max()
                .unwrap_or(0);
            let (leader, follower) = (
                stage_total(&ran.probes, "advance_leader"),
                stage_total(&ran.probes, "advance_follower"),
            );
            let advance = (leader.0 + follower.0, leader.1 + follower.1);
            let cap = 2 * entries * servers;
            assert!(
                advance.0 <= cap && advance.1 <= cap,
                "{core} {}: advance {advance:?} over {cap}: {:?}; {:?}",
                case.name,
                ran.probes,
                ran.pools
            );
            let propose = stage_total(&ran.probes, "propose");
            assert!(
                propose.0 <= 3 * entries && propose.1 == 0,
                "{core} {}: propose {propose:?}: {:?}; {:?}",
                case.name,
                ran.probes,
                ran.pools
            );
            let encoding = stage_total(&ran.probes, "encoding");
            assert!(
                encoding.0 == 0 && encoding.1 <= 3 * entries * (servers - 1),
                "{core} {}: encoding {encoding:?}: {:?}; {:?}",
                case.name,
                ran.probes,
                ran.pools
            );
        }
    }

    /// A smoke run of `case` settled ([`settled`]): run `attempt` under
    /// `faults[attempt]` and judged by [`judged`].
    ///
    /// # Errors
    ///
    /// [`Unsettled`]: the case failed.
    pub fn smoke_settled(
        core: &str,
        index: usize,
        case: &Case,
        injected: bool,
        faults: [Faults; 2],
    ) -> Result<Settled, Unsettled> {
        let what = format!("{core} {}", case.name);
        settled(&what, injected, case.servers, |attempt| {
            let ran = run_case_with(core, index, case, &faults[attempt]);
            let judged = smoke_judged(case, &ran);
            (ran, judged)
        })
    }

    /// Whether every process of a run stamps its records from one clock:
    /// Linux's `CLOCK_MONOTONIC`, which `host_monotonic_ns` in
    /// `crates/karyos-sys/src/host_clock.rs` reads there. On every other
    /// target that function counts from each process's own first call (an
    /// `Instant` origin per process), so records of different processes
    /// merged by their stamps are in no order the run had, and nothing that
    /// orders them across processes may judge a run there
    /// (`the_simulators_checks_are_read_only_under_one_clock`).
    pub const ONE_CLOCK: bool = cfg!(target_os = "linux");

    /// The simulator's safety checks of a process run's outcome
    /// (`check::all` through `workloads::outcome`: one leader a term, a
    /// linearizable history, no divergent prefix, and the rest), which no
    /// host excuses (PR #1394 review), where the processes share one clock
    /// ([`ONE_CLOCK`]): the checks read every process's records in the
    /// order of their stamps, so elsewhere they would judge an order the
    /// run never had (a follower's durable entry after the leader's reply
    /// to it, karyos#1383's gate on studiom4), and a run there is judged
    /// per server only, as before karyos#1383. An outcome the harness
    /// could not build fails everywhere.
    ///
    /// # Errors
    ///
    /// What failed.
    pub fn simulated(ran: &Ran) -> Result<(), String> {
        match &ran.outcome {
            Err(error) => Err(format!("the harness could not judge the run: {error:?}")),
            Ok(_) if !ONE_CLOCK => Ok(()),
            Ok(outcome) => outcome
                .safety
                .clone()
                .map_err(|violation| format!("the simulator's safety checks: {violation:?}")),
        }
    }

    /// Judges a smoke run whole (karyos#1383, PR #1394 review): the
    /// simulator's safety checks first ([`simulated`]), then [`judged`] on
    /// the servers' states and lost proposals, then the requests a client
    /// sent again having heard nothing since it last sent them
    /// ([`silent_retries`]). A silent retry is [`Judged::Waited`]: on a
    /// host that did not stall it fails the run as surely, but a client
    /// waits out its retry delay (400 ticks) also when a stall outlasts
    /// it, or when the host drops the datagrams a stopped server could
    /// not read, so on a host the run measured as stalled it is
    /// inconclusive and the next run settles it. None of the 792 runs
    /// measured for karyos#1383 had one.
    pub fn smoke_judged(case: &Case, ran: &Ran) -> Judged {
        if let Err(why) = simulated(ran) {
            return Judged::Failed(why);
        }
        let lost = lost_proposals(&ran.extras, case.servers);
        match judged(case.servers, ran.waiting, &ran.states, lost) {
            Judged::Passed => match silent_retries(&ran.extras) {
                0 => Judged::Passed,
                retries => Judged::Waited(format!(
                    "clients sent a request again {retries} times having heard nothing since they last sent it"
                )),
            },
            other => other,
        }
    }

    /// Judges a held run (`a_deposed_leader_refuses_the_requests_it_took`)
    /// whole (karyos#1383). The simulator's safety checks first
    /// ([`simulated`], PR #1394 review), then its end ([`held_judged`]):
    /// what no host excuses fails it, [`Judged::Failed`]. Then the fault
    /// itself, from the servers' marks:
    ///
    /// - no server held: none took a request, so none was elected in the
    ///   run. Liveness, [`Judged::Waited`];
    /// - the held server's stop ended at its bound, no other server having
    ///   led a later term in `bound` ticks: liveness;
    /// - the held server was never deposed: liveness;
    /// - it was deposed and refused no request it had taken: failed;
    /// - more than one server held: failed.
    pub fn held_run_judged(case: &Case, bound: u64, ran: &Ran) -> Judged {
        if let Err(why) = simulated(ran) {
            return Judged::Failed(why);
        }
        if let Err(why) = held_judged(case.servers, &ran.unfinished, &ran.states, &ran.extras) {
            return Judged::Failed(format!(
                "(retry delay {} ticks, {} client sessions unfinished): {why}",
                case.retry_after, ran.waiting
            ));
        }
        let servers = || ran.extras.iter().take(case.servers).enumerate();
        let holds: Vec<(usize, u64, bool)> = servers()
            .flat_map(|(server, extra)| {
                extra.marks.iter().filter_map(move |(_, mark)| match *mark {
                    Mark::Held { ticks, elected } => Some((server, ticks, elected)),
                    _ => None,
                })
            })
            .collect();
        let (server, ticks, elected) = match holds.as_slice() {
            [] => return Judged::Waited("no server took a request, so none held".to_owned()),
            [one] => *one,
            _ => return Judged::Failed(format!("one server holds, once: {holds:?}")),
        };
        if !elected {
            return Judged::Waited(format!(
                "the held server {server} stopped {ticks} ticks, its bound of {bound}, and no other server led a later term: it was not deposed"
            ));
        }
        let marked = |wanted: fn(&Mark) -> bool| {
            ran.extras[server]
                .marks
                .iter()
                .filter(|(_, mark)| wanted(mark))
                .count()
        };
        if marked(|mark| matches!(mark, Mark::Deposed { .. })) == 0 {
            return Judged::Waited(format!("the held server {server} was not deposed"));
        }
        if marked(|mark| matches!(mark, Mark::Orphaned { .. })) == 0 {
            return Judged::Failed(format!(
                "the held server {server} refused no request it had taken"
            ));
        }
        Judged::Passed
    }

    /// A held run settled ([`settled`]): run `attempt` under
    /// `faults[attempt]`, whose hold is its bound, and judged by
    /// [`held_run_judged`].
    ///
    /// # Errors
    ///
    /// [`Unsettled`]: the case failed.
    pub fn held_settled(
        core: &str,
        injected: bool,
        faults: [Faults; 2],
    ) -> Result<(Case, Settled), Unsettled> {
        let index = case_of(5, 32, 32);
        let case = cases().into_iter().nth(index).unwrap();
        let what = format!("{core} {} with a held leader", case.name);
        let settled = settled(&what, injected, case.servers, |attempt| {
            let faults = &faults[attempt];
            let ran = run_case_with(core, index, &case, faults);
            let judged = held_run_judged(&case, faults.hold.unwrap_or(0), &ran);
            (ran, judged)
        })?;
        Ok((case, settled))
    }

    /// `stage`'s allocations and frees, summed over the servers.
    pub fn stage_total(probes: &[Probe], stage: &str) -> (u64, u64) {
        probes
            .iter()
            .flat_map(|probe| probe.stages.iter())
            .filter(|(name, _, _)| name == stage)
            .fold((0, 0), |(a, f), (_, more_a, more_f)| {
                (a + more_a, f + more_f)
            })
    }

    /// The most entries any server measured past the warm-up while it
    /// led, counting each entry once as in the historical run-record
    /// schema.
    pub fn entries_of(probes: &[Probe]) -> u64 {
        probes.iter().map(|probe| probe.entries).max().unwrap_or(0)
    }

    /// The index of the W1 case of `servers`, `payload` and `clients`.
    pub fn case_of(servers: usize, payload: usize, clients: usize) -> usize {
        w1_cases()
            .iter()
            .position(|case| {
                case.servers == servers && case.payload == payload && case.clients == clients
            })
            .unwrap()
    }
}

/// `text` as the inside of a JSON string: quotes, backslashes and control
/// characters escaped, so a run's line is always one parseable line
/// (Codex review of #1256).
pub fn json_escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                out.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out
}

/// Diagnostic record-line strings are escaped so a quote, a backslash and
/// a control character cannot break a line (Codex review of #1256).
#[test]
fn the_run_record_escapes_its_strings() {
    assert_eq!(json_escaped("plain-host"), "plain-host");
    assert_eq!(json_escaped("a\"b\\c\nd\u{1}"), "a\\\"b\\\\c\\nd\\u0001");
}

/// A malformed argument is a usage error, exit 2, never a panic: a case
/// that does not parse or is not one, a client session past the case's,
/// and on Unix an argument that is not UTF-8 (karyos#956 review).
#[test]
fn a_malformed_argument_is_a_usage_error() {
    let _serial = serial();
    for args in [
        &["raft", "0", "/tmp/unused", "many"][..],
        &["raft", "0", "/tmp/unused", "999"][..],
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_raft-eval-node"))
            .args(args)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
    for args in [
        &["many", "0", "0=127.0.0.1:7000"][..],
        &["0", "1", "0=127.0.0.1:7000"][..],
        &["0", "0"][..],
        &["0", "0", "0=192.0.2.1:7000"][..],
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_raft-eval-client"))
            .args(args)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2), "{args:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let status = Command::new(env!("CARGO_BIN_EXE_raft-eval-node"))
            .arg(std::ffi::OsStr::from_bytes(b"\xff"))
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2));
    }
}

#[test]
fn raft_three_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("raft", 3);
}

#[test]
fn raft_five_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("raft", 5);
}

/// OpenRaft on its manually pumped executor, the same type the simulator
/// tests drive.
#[test]
fn openraft_three_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("openraft", 3);
}

#[test]
fn openraft_five_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("openraft", 5);
}

/// The custom core (ADR-0105), over the runner's own encoding.
#[test]
fn custom_three_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("custom", 3);
}

#[test]
fn custom_five_processes_commit_and_apply_the_same_commands() {
    processes_commit_and_apply_the_same_commands("custom", 5);
}

/// Ticks the held leader stays stopped at most: [`HOLD_TIMEOUTS`] of the
/// longest election timeout (30 ticks). The stop ends when another server
/// leads a later term, so this bounds a run in which none does; it stays
/// under the client's retry delay (400 ticks), so the held requests are
/// refused before their clients would send them again unprompted.
const HOLD_TICKS: u64 = HOLD_TIMEOUTS * 30;

/// The longest election timeouts another server has to be elected in once
/// a leader stops (karyos#1383): three times the longest wait measured
/// from a hold to the next leader (98 ticks, OpenRaft on a loaded and
/// niced host; at most 56 on studiom4 beside a build, 26 for the custom
/// core and 23 for raft-rs; the README's "Process runs on a stalled
/// host").
const HOLD_TIMEOUTS: u64 = 10;

/// karyos#1359: a leader that stops for longer than an election with
/// requests taken, as a loaded host stops one, is deposed, and its clients
/// are not left waiting their retry delay. The first server of the run to
/// take a request stops before it writes or sends anything of it, so the
/// next leader's log never holds those requests, and stays stopped until
/// another server leads a later term (karyos#1383: as long as an election
/// takes on this host, where a constant was outlasted by a loaded one), at
/// most [`HOLD_TICKS`]. The server finds it no longer leads the term it
/// took them in and refuses each; every client sends again at once and
/// follows the redirect. Without the refusal the requests stay pending for
/// ever, each client waits its whole retry delay (400 ticks, 4 s of the
/// run's 6 s) and then sends again unprompted, and the run's commits stop
/// for that long under a leader that has nothing to commit: the stall of
/// the issue.
///
/// Judged by [`w1::held_run_judged`] on what the refusal guarantees, which
/// a slow host does not change (PR #1361 review). The run's end first
/// ([`w1::held_judged`]): no client sent a request again having heard
/// nothing since it last sent it, which is what a request that waited out
/// its retry delay leaves on the client's trail ([`w1::silent_retries`]),
/// and no proposal a core accepted is in no log entry; no server ends
/// with a request taken in a term it no longer leads, every server is up,
/// and servers at the same applied index hold the same state; when every
/// client finished, the servers agree in full. Then the fault: one server
/// held, another led a later term within the bound, the held server
/// stopped leading, and it refused at least one request it had taken.
///
/// Its liveness checks are the election (another server led within the
/// bound; the held server was deposed). When one fails on a host the
/// run's own servers measured as stalled, the run is inconclusive and is
/// made once more ([`w1::settled`], karyos#1383); on a host that did not
/// stall it fails as it did.
///
/// That every client finishes within the case's 600 steps is not asserted
/// here: the hold spends some of them and a host whose disk stalls spends
/// more, and that bound is the smoke run's
/// (`processes_commit_and_apply_the_same_commands`), which runs under the
/// same refusal. A client that did not finish is accounted for instead,
/// as far as the servers' marks and the clients' trails go: a request that
/// stalled at a server is one of the three things above (left by a server
/// that stopped leading, lost by a core, or sent again after a silence),
/// also when its client's retry would fall after the run's end; any other
/// unanswered request that a server took is with the server that still
/// leads the term it took it in. A request that no server took is neither,
/// and nothing accounts for it: that is the limit [`w1::held_judged`]
/// states, and a run that ends so passes and prints "held run inconclusive
/// on recovery" with how many clients ([`w1::Held::Inconclusive`]; not the
/// stalled host's verdict, which is never a pass). Nor is a wait from
/// invocation to return bounded: it counts the time with no leader at
/// all, when a client is refused at every tick.
fn a_deposed_leader_refuses_the_requests_it_took(core: &str) {
    let held = Faults {
        hold: Some(HOLD_TICKS),
        ..Faults::default()
    };
    let (case, settled) = w1::held_settled(core, false, [held; 2])
        .unwrap_or_else(|unsettled| panic!("{}", unsettled.why));
    let ran = settled.ran;
    if let Ok(w1::Held::Inconclusive(unfinished)) =
        w1::held_judged(case.servers, &ran.unfinished, &ran.states, &ran.extras)
    {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stdout(),
            "{core} {}: held run inconclusive on recovery: {unfinished} clients unfinished, nothing accounts for their requests",
            case.name
        );
    }
}

/// The emulated stall of a smoke acceptance run of `case` (karyos#1383):
/// every server stops once, from its start, for half a second past the
/// case's steps, so that no client can finish and the clients' end is
/// the bound's, whatever the core. The failed gates of 2026-12-06 showed
/// passes of 293 to 747 ms over and over (terms led up to 27) on a host
/// that slowed the clients too; the servers stopped alone that way still
/// finish in bursts (560 ms in every 700, each server at its own phase,
/// left raft and openraft finishing), so the stall that must leave the
/// clients unfinished is one longer than the run, and those passes are
/// judged as stalls by `a_stall_is_a_servers_pass_of_an_election_timeout_or_longer`.
fn smoke_stall(case: &karyos_sim::harness::workloads::Case) -> karyos_raft_eval::process::Stall {
    karyos_raft_eval::process::Stall {
        ms: case.steps * karyos_raft_eval::process::TICK_MS + 500,
        every: 0,
        once_held: false,
    }
}

/// karyos#1383's acceptance for the smoke runs, on `core`, with the stall
/// injected into the run's own servers, since a busy host does not stall
/// them on demand:
///
/// - a stalled first run leaves its clients unfinished, is judged
///   inconclusive, and the second run, on a host that does not stall,
///   passes. Should the host itself stall that second, clean run, as the
///   judge measures it, the scenario is made again ([`clean_scenario`]);
/// - stalled twice, the case fails, with both runs inconclusive;
/// - a cluster that cannot elect (every core datagram dropped) on a host
///   that does not stall fails at its first run: no stall is measured, so
///   nothing is run again. Should the host itself stall during that run,
///   the second run fails too, so the case fails either way.
fn a_stalled_smoke_run_is_run_again_and_a_defect_still_fails(core: &str) {
    use karyos_raft_eval::process::cases;

    let index = case_of(3, 32, 32);
    let case = cases().into_iter().nth(index).unwrap();
    a_stalled_run_is_run_again_and_a_defect_still_fails(core, &case, |faults| {
        w1::smoke_settled(core, index, &case, true, faults)
    });
}

/// The most times an acceptance test makes its clean scenario, the one
/// whose first run has a stall injected and whose second has no fault
/// (karyos#1383).
const CLEAN_TRIES: usize = 3;

/// Whether `unsettled`, the failure of a clean scenario, is the judge's
/// measured stall of the host in its second run, the one with no fault
/// injected: two runs made and both inconclusive ([`w1::settled`]). That
/// run's liveness failed and its own servers measured a pass of
/// [`w1::STALL_MS`] or longer. Any other failure is not the host's: the
/// injected run failing outright or passing, the clean run failing a
/// check no stall excuses, or failing liveness with no stall measured.
fn clean_run_stalled(unsettled: &w1::Unsettled) -> bool {
    (unsettled.runs, unsettled.inconclusive) == (2, 2)
}

/// How the last line of an acceptance whose every clean run was measured
/// stalled ends ([`clean_scenario`]): what `check.sh` counts as an
/// acceptance not shown.
const NOT_SHOWN: &str = "the acceptance not shown on this host";

/// Writes `line` to stdout, where the gate's log keeps it and `check.sh`
/// counts it.
fn to_stdout(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// Makes the clean scenario of the acceptance test `what` through
/// `settle`, at most [`CLEAN_TRIES`] times (karyos#1383).
///
/// The acceptance needs the clean run on a host that does not stall, and
/// a host can stall it: on studiom4 at load 16 beside another project's
/// CI, a clean run's servers measured passes of 271 to 662 ms.
///
/// - A scenario that settles returns at once.
/// - One whose clean run the judge measured stalled
///   ([`clean_run_stalled`]) gives `say` a verdict line and is made
///   again.
/// - When every try's clean run was measured stalled, the acceptance
///   cannot be shown on this host now: the last line ends
///   [`NOT_SHOWN`], and this returns `None`, which the test does not
///   fail on.
/// - Any other failure is returned at once.
///
/// The tests give `say` [`to_stdout`]: each line is in the count of
/// inconclusive verdicts that `check.sh` prints at the end of
/// `make raft-eval`, and a line ending [`NOT_SHOWN`] in its count of
/// acceptances not shown, both of which a SHA reply reports. A test of
/// this function collects them instead, so that no line of a run it made
/// up is counted. [`w1::STALL_MS`] and the run's bounds are unchanged.
///
/// # Errors
///
/// The scenario's [`w1::Unsettled`] when it failed for anything but a
/// measured stall of its clean run.
fn clean_scenario<T>(
    what: &str,
    mut say: impl FnMut(&str),
    mut settle: impl FnMut() -> Result<T, w1::Unsettled>,
) -> Result<Option<T>, w1::Unsettled> {
    for tried in 1..=CLEAN_TRIES {
        match settle() {
            Ok(settled) => return Ok(Some(settled)),
            Err(unsettled) if clean_run_stalled(&unsettled) => {
                let then = if tried < CLEAN_TRIES {
                    "run once more"
                } else {
                    NOT_SHOWN
                };
                let second = unsettled.why.lines().next().unwrap_or_default();
                say(&format!(
                    "raft-eval verdict: inconclusive: host stalled: acceptance {what}: its clean run, try {tried} of {CLEAN_TRIES}, stalled with no fault injected ({second}); {then}"
                ));
            }
            Err(unsettled) => return Err(unsettled),
        }
    }
    Ok(None)
}

/// The acceptance of a run whose liveness is its clients finishing (a
/// smoke run, a W1 run) on `core`, for `case` settled by `settle`: as
/// `a_stalled_smoke_run_is_run_again_and_a_defect_still_fails` states.
fn a_stalled_run_is_run_again_and_a_defect_still_fails(
    core: &str,
    case: &karyos_sim::harness::workloads::Case,
    settle: impl Fn([Faults; 2]) -> Result<w1::Settled, w1::Unsettled>,
) {
    use karyos_raft_eval::process::Sever;

    let stalled = Faults {
        stall: Some(smoke_stall(case)),
        ..Faults::default()
    };
    let what = format!("{core} {}", case.name);
    let clean = clean_scenario(&what, to_stdout, || settle([stalled, Faults::default()]))
        .unwrap_or_else(|unsettled| panic!("{}", unsettled.why));
    if let Some(settled) = clean {
        let first = settled
            .first
            .unwrap_or_else(|| panic!("{core}: the stalled run passed"));
        assert!(
            first.contains("inconclusive: host stalled") && first.contains("clients unfinished"),
            "{first}"
        );
    }
    let Err(twice) = settle([stalled; 2]) else {
        panic!("{core}: stalled twice, the case passed");
    };
    assert_eq!((twice.runs, twice.inconclusive), (2, 2), "{}", twice.why);
    assert!(twice.why.contains("inconclusive twice"), "{}", twice.why);
    let severed = Faults {
        sever: Some(Sever::Always),
        ..Faults::default()
    };
    let Err(defect) = settle([severed; 2]) else {
        panic!("{core}: a cluster that cannot elect passed");
    };
    assert!(defect.why.contains("clients unfinished"), "{}", defect.why);
    if defect.inconclusive == 0 {
        assert_eq!(defect.runs, 1, "{}", defect.why);
        assert!(
            defect.why.contains("no server measured a stall"),
            "{}",
            defect.why
        );
    }
}

/// karyos#1383: of the children a run waited on, the record names the
/// ones still running and no other (PR #1411 review), each with its state
/// and times read from the host, beside the host's load and the user's
/// process count against its limits (on Linux, the threads those limits
/// count).
#[test]
fn a_hung_runs_record_names_what_still_runs_and_the_hosts_counts() {
    let mut waited = [
        Command::new("true").spawn().unwrap(),
        Command::new("sleep").arg("30").spawn().unwrap(),
    ];
    let start = std::time::Instant::now();
    while waited[0].try_wait().unwrap().is_none()
        && start.elapsed() < std::time::Duration::from_secs(10)
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let late = hung::still_running(&mut waited);
    let mine: Vec<u32> = waited.iter().map(std::process::Child::id).collect();
    let record = hung::record(&mine, &late);
    let _ = waited[1].kill();
    let _ = waited[1].wait();
    assert_eq!(late, [waited[1].id()]);
    assert!(
        record.contains(&format!("1 unfinished: {} ", waited[1].id())),
        "{record}"
    );
    assert!(!record.contains("not listed"), "{record}");
    let mut parts = vec![
        "host: load ",
        "processes of the user ",
        "raft-eval-client processes of the user: ",
    ];
    if cfg!(target_os = "linux") {
        parts.push(", threads ");
    }
    for part in parts {
        assert!(record.contains(part), "{part}: {record}");
    }
}

/// karyos#1383 (PR #1411 review): on Linux the record reads each
/// process's threads from its `stat`: this process's entry counts the
/// tasks `/proc/self/task` lists. Other tests start and end threads
/// meanwhile, so a reading counts only when the tasks are the same before
/// and after it.
#[cfg(target_os = "linux")]
#[test]
fn the_records_threads_are_each_processs_tasks() {
    let tasks = || std::fs::read_dir("/proc/self/task").unwrap().count();
    let own = std::process::id();
    let mut seen = Vec::new();
    for _ in 0..50 {
        let before = tasks();
        let threads = hung::processes()
            .into_iter()
            .find(|proc| proc.pid == own)
            .map(|proc| proc.threads);
        if before == tasks() {
            if threads == u64::try_from(before).ok() {
                return;
            }
            seen.push((before, threads));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("no reading matched /proc/self/task: {seen:?}");
}

/// karyos#1383: the record tells a run's own clients from those of other
/// runs, one other run per set of peers.
#[test]
fn a_hung_runs_record_counts_the_clients_of_other_runs() {
    let proc = |pid: u32, command: &str| hung::Proc {
        pid,
        state: "S".to_owned(),
        elapsed: "1:06".to_owned(),
        cpu: "0:00.10".to_owned(),
        wchan: "-".to_owned(),
        command: command.to_owned(),
        threads: 1,
    };
    let client = "/t/raft-eval-client";
    let procs = [
        proc(1, &format!("{client} 4 0 0=127.0.0.1:1 1=127.0.0.1:2")),
        proc(2, &format!("{client} 4 1 0=127.0.0.1:1 1=127.0.0.1:2")),
        proc(3, &format!("{client} 4 0 0=127.0.0.1:3 1=127.0.0.1:4")),
        proc(4, &format!("{client} 4 1 0=127.0.0.1:3 1=127.0.0.1:4")),
        proc(5, &format!("{client} 9 0 0=127.0.0.1:5 1=127.0.0.1:6")),
        proc(6, "/t/raft-eval-node raft 0"),
    ];
    assert_eq!(
        hung::clients(&procs, &[1, 2, 6]),
        "raft-eval-client processes of the user: 5 (2 of this run, 3 of 2 other runs)"
    );
}

/// karyos#1383 (PR #1411 review): the record's commands answer within
/// their bound whatever they do: one that does not exit, one whose
/// output a descendant keeps open, one that fails. On the hosts where the
/// record runs commands; Linux reads `/proc`.
#[cfg(not(target_os = "linux"))]
#[test]
fn the_records_commands_answer_within_their_bound() {
    for (args, why) in [
        (["-c", "sleep 30"], "no answer in 2 s"),
        (["-c", "sleep 5 &"], "its output still open after 2 s"),
        (["-c", "exit 3"], "exit status: 3"),
    ] {
        let start = std::time::Instant::now();
        let answer = hung::bounded("sh", &args);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(4),
            "{args:?}: {:?}",
            start.elapsed()
        );
        assert!(
            answer.as_ref().is_err_and(|error| error.contains(why)),
            "{args:?}: {answer:?}"
        );
    }
    assert_eq!(
        hung::bounded("sh", &["-c", "echo answered"]).as_deref(),
        Ok("answered\n")
    );
}

#[test]
fn raft_a_stalled_smoke_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_smoke_run_is_run_again_and_a_defect_still_fails("raft");
}

#[test]
fn openraft_a_stalled_smoke_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_smoke_run_is_run_again_and_a_defect_still_fails("openraft");
}

#[test]
fn custom_a_stalled_smoke_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_smoke_run_is_run_again_and_a_defect_still_fails("custom");
}

/// karyos#1383's acceptance for W1's operating point on 3 servers (PR
/// #1394 review), as the smoke runs': W1's runs are settled the same way,
/// judged by the simulator's pass conditions ([`w1::w1_judged`]). On the
/// custom core; on Linux, where W1's runs on processes are made.
#[cfg(target_os = "linux")]
#[test]
fn custom_a_stalled_w1_run_is_run_again_and_a_defect_still_fails() {
    use karyos_raft_eval::process::w1_cases;

    let index = case_of(3, 256, 32);
    let case = w1_cases().into_iter().nth(index).unwrap();
    a_stalled_run_is_run_again_and_a_defect_still_fails("custom", &case, |faults| {
        w1::w1_settled("custom", index, &case, true, faults)
    });
}

/// The bound of the hold in the held acceptance runs, in ticks: short, so
/// that the emulated stall outlasts it and the run still ends well inside
/// the clients' retry delay.
const SHORT_HOLD_TICKS: u64 = 100;

/// karyos#1383's acceptance for the held runs, on `core`:
///
/// - every other server stalls from the moment the leader stops, for
///   longer than the hold's bound ([`SHORT_HOLD_TICKS`]): none is elected
///   in it, the run is judged inconclusive, and the second run, on a host
///   that does not stall, passes. Should the host itself stall that
///   second, clean run, as the judge measures it, the scenario is made
///   again ([`clean_scenario`]);
/// - stalled twice, the case fails, with both runs inconclusive;
/// - a leader that is never deposed (every core datagram dropped from the
///   moment it stops) on a host that does not stall fails at its first
///   run. Should the host itself stall during that run, the second run
///   fails too, so the case fails either way.
fn a_stalled_held_run_is_run_again_and_a_defect_still_fails(core: &str) {
    use karyos_raft_eval::process::{Sever, Stall};

    let stalled = Faults {
        hold: Some(SHORT_HOLD_TICKS),
        stall: Some(Stall {
            ms: SHORT_HOLD_TICKS * 13,
            every: 0,
            once_held: true,
        }),
        sever: None,
    };
    let healthy = Faults {
        hold: Some(HOLD_TICKS),
        ..Faults::default()
    };
    let clean = clean_scenario(&format!("{core} held"), to_stdout, || {
        w1::held_settled(core, true, [stalled, healthy])
    })
    .unwrap_or_else(|unsettled| panic!("{}", unsettled.why));
    if let Some((_, settled)) = clean {
        let first = settled
            .first
            .unwrap_or_else(|| panic!("{core}: the stalled run passed"));
        assert!(
            first.contains("inconclusive: host stalled")
                && first.contains("no other server led a later term"),
            "{first}"
        );
    }
    let Err(twice) = w1::held_settled(core, true, [stalled; 2]) else {
        panic!("{core}: stalled twice, the case passed");
    };
    assert_eq!((twice.runs, twice.inconclusive), (2, 2), "{}", twice.why);
    assert!(twice.why.contains("inconclusive twice"), "{}", twice.why);
    let severed = Faults {
        hold: Some(SHORT_HOLD_TICKS),
        stall: None,
        sever: Some(Sever::OnceHeld),
    };
    let Err(defect) = w1::held_settled(core, true, [severed; 2]) else {
        panic!("{core}: a leader that is never deposed passed");
    };
    if defect.inconclusive == 0 {
        assert_eq!(defect.runs, 1, "{}", defect.why);
    }
}

#[test]
fn raft_a_stalled_held_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_held_run_is_run_again_and_a_defect_still_fails("raft");
}

#[test]
fn openraft_a_stalled_held_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_held_run_is_run_again_and_a_defect_still_fails("openraft");
}

#[test]
fn custom_a_stalled_held_run_is_run_again_and_a_defect_still_fails() {
    a_stalled_held_run_is_run_again_and_a_defect_still_fails("custom");
}

/// A run with nothing in it but what its servers left, and an outcome
/// every safety check of the simulator passed: for the tests of the
/// verdicts, which read only that.
fn ran_with(extras: Vec<w1::Extra>) -> w1::Ran {
    w1::Ran {
        outcome: Ok(karyos_sim::harness::workloads::Outcome {
            safety: Ok(()),
            liveness: Ok(()),
            observations: Vec::new(),
            history: karyos_sim::lin::History::new(),
            trace: Vec::new(),
            digest: 0,
            states: Vec::new(),
            deduplicated: 0,
            promoted: false,
            faults: Vec::new(),
            waiting_on: Vec::new(),
        }),
        probes: Vec::new(),
        pools: Vec::new(),
        trace: Vec::new(),
        stuck: Vec::new(),
        states: Vec::new(),
        waiting: 0,
        unfinished: Vec::new(),
        diagnosis: String::new(),
        extras,
    }
}

/// A server that kept `pauses`, each as (milliseconds, of them in disk
/// syncs, of them held by the test).
fn paused(pauses: &[(u64, u64, u64)]) -> w1::Extra {
    w1::Extra {
        pauses: pauses
            .iter()
            .map(|&(ms, synced, held)| karyos_raft_eval::process::Pause {
                stamp: 1,
                nanos: ms * 1_000_000,
                synced: synced * 1_000_000,
                held: held * 1_000_000,
            })
            .collect(),
        ..w1::Extra::default()
    }
}

/// A host stalled when a pass of some server's loop took the shortest
/// election timeout or longer beside the tests' own hold, and only then:
/// a shorter pass, the hold itself and a client process's lines are no
/// stall (karyos#1383).
#[test]
fn a_stall_is_a_servers_pass_of_an_election_timeout_or_longer() {
    use w1::{STALL_MS, stalled};

    assert_eq!(STALL_MS, 150);
    assert_eq!(stalled(&[], 0), None);
    assert_eq!(stalled(&[paused(&[]), paused(&[(149, 0, 0)])], 2), None);
    // The held server's own stop is no stall, whatever its length; what
    // the pass took beside it is.
    assert_eq!(stalled(&[paused(&[(1_018, 0, 1_000)])], 1), None);
    assert!(stalled(&[paused(&[(1_150, 0, 1_000)])], 1).is_some());
    // Only the servers are read: the first `servers` processes.
    assert_eq!(
        stalled(&[paused(&[(60, 0, 0)]), paused(&[(900, 0, 0)])], 1),
        None
    );
    let figures = stalled(
        &[
            paused(&[(150, 0, 0)]),
            paused(&[(70, 0, 0)]),
            paused(&[(293, 0, 0), (559, 472, 0), (149, 0, 0)]),
        ],
        3,
    )
    .unwrap();
    assert_eq!(
        figures,
        "server 0: 1 passes of its loop took 150 ms or longer, the longest 150.0 ms (0.0 ms of it in disk syncs); server 2: 2 passes of its loop took 150 ms or longer, the longest 559.0 ms (472.0 ms of it in disk syncs)"
    );
}

/// A case is settled in at most two runs (karyos#1383): a pass passes; a
/// failure of anything but liveness fails at once, stalled host or not; a
/// liveness failure fails at once on a host that did not stall; on one
/// that did it is inconclusive and run once more, and then only a pass
/// passes.
#[test]
fn an_inconclusive_run_is_run_once_more_and_is_never_a_pass() {
    use w1::{Judged, settled};

    let healthy = || ran_with(vec![paused(&[(80, 0, 0)])]);
    let stalled = || ran_with(vec![paused(&[(559, 472, 0)])]);
    let waited = || Judged::Waited("32 clients unfinished".to_owned());
    let failed = || Judged::Failed("1 proposals the core accepted are in no log entry".to_owned());
    // What each case's runs are, and what it must come to: the runs made
    // and the inconclusive ones, `None` for a pass.
    type Run = (fn() -> w1::Ran, fn() -> Judged);
    type Settling = (Vec<Run>, Option<(usize, usize)>, &'static str);
    let cases: Vec<Settling> = vec![
        (vec![(healthy, || Judged::Passed)], None, ""),
        // A stalled host excuses nothing of a run that passed or of one
        // that failed safety.
        (vec![(stalled, || Judged::Passed)], None, ""),
        (vec![(stalled, failed)], Some((1, 0)), "in no log entry"),
        (vec![(healthy, failed)], Some((1, 0)), "in no log entry"),
        // Liveness on a host that did not stall: failed, as it was.
        (
            vec![(healthy, waited)],
            Some((1, 0)),
            "no server measured a stall",
        ),
        // Inconclusive, then a pass.
        (
            vec![(stalled, waited), (healthy, || Judged::Passed)],
            None,
            "",
        ),
        // Inconclusive twice.
        (
            vec![(stalled, waited), (stalled, waited)],
            Some((2, 2)),
            "inconclusive twice",
        ),
        // Inconclusive, then a failure of either kind.
        (
            vec![(stalled, waited), (healthy, waited)],
            Some((2, 1)),
            "the second run failed: 32 clients unfinished",
        ),
        (
            vec![(stalled, waited), (stalled, failed)],
            Some((2, 1)),
            "the second run failed: 1 proposals",
        ),
    ];
    for (number, (runs, wanted, why)) in cases.into_iter().enumerate() {
        let mut made = 0;
        let result = settled("a case", true, 1, |attempt| {
            assert_eq!(attempt, made, "case {number}");
            made += 1;
            let (ran, judged) = runs[attempt];
            (ran(), judged())
        });
        match (result, wanted) {
            (Ok(settled), None) => {
                assert_eq!(made, runs.len(), "case {number}");
                assert_eq!(settled.first.is_some(), made == 2, "case {number}");
            }
            (Err(unsettled), Some(wanted)) => {
                assert_eq!(
                    (unsettled.runs, unsettled.inconclusive),
                    wanted,
                    "case {number}"
                );
                assert_eq!(made, unsettled.runs, "case {number}");
                assert!(
                    unsettled.why.contains(why),
                    "case {number}: {}",
                    unsettled.why
                );
            }
            (Ok(_), Some(_)) => panic!("case {number} passed"),
            (Err(unsettled), None) => panic!("case {number}: {}", unsettled.why),
        }
    }
}

/// An acceptance test's clean scenario is made again only when the judge
/// measured the host stalled in its clean run, at most [`CLEAN_TRIES`]
/// times in all, and is then not shown rather than failed (karyos#1383).
/// Every other failure fails at once: a clean run that failed liveness
/// with no stall measured, or failed a check no stall excuses, after an
/// inconclusive first run; an injected run that failed outright. Each
/// measured stall says one line, numbered, and only the third ends
/// [`NOT_SHOWN`]; the lines are collected, not written where the gate
/// counts them (PR #1415 review).
#[test]
fn a_clean_run_is_made_again_only_on_a_measured_stall_and_three_times_at_most() {
    fn unsettled(runs: usize, inconclusive: usize, why: &str) -> w1::Unsettled {
        w1::Unsettled {
            why: why.to_owned(),
            runs,
            inconclusive,
        }
    }
    let stalled = || {
        Err(unsettled(
            2,
            2,
            "a case: the second run inconclusive twice: figures",
        ))
    };
    let not_stalled = || {
        Err(unsettled(
            2,
            1,
            "a case: the second run failed: 32 clients unfinished, and no server measured a stall of 150 ms or longer",
        ))
    };
    let unsafe_run = || {
        Err(unsettled(
            2,
            1,
            "a case: the second run failed: 1 proposals the core accepted are in no log entry",
        ))
    };
    let injected_failed = || Err(unsettled(1, 0, "a case: a server is down"));
    // Each scenario's tries, what the test comes to (`Ok(true)` shown,
    // `Ok(false)` not shown, `Err` the failure's text), and the lines it
    // says: one per measured stall.
    type Try = fn() -> Result<(), w1::Unsettled>;
    let cases: Vec<(Vec<Try>, Result<bool, &str>, usize)> = vec![
        (vec![|| Ok(())], Ok(true), 0),
        (vec![stalled, || Ok(())], Ok(true), 1),
        (vec![stalled, stalled, || Ok(())], Ok(true), 2),
        (vec![stalled, stalled, stalled], Ok(false), 3),
        (vec![not_stalled], Err("no server measured a stall"), 0),
        (vec![unsafe_run], Err("in no log entry"), 0),
        (vec![injected_failed], Err("a server is down"), 0),
        (
            vec![stalled, not_stalled],
            Err("no server measured a stall"),
            1,
        ),
        (
            vec![stalled, stalled, unsafe_run],
            Err("in no log entry"),
            2,
        ),
    ];
    for (number, (tries, wanted, said)) in cases.into_iter().enumerate() {
        let mut made = 0;
        let mut lines = Vec::new();
        let result = clean_scenario(
            "a case",
            |line| lines.push(line.to_owned()),
            || {
                made += 1;
                tries.get(made - 1).unwrap_or_else(|| {
                    panic!(
                        "case {number}: made again after its last try, {}",
                        tries.len()
                    )
                })()
            },
        );
        assert_eq!(made, tries.len(), "case {number}");
        let wanted_lines: Vec<String> = (1..=said)
            .map(|tried| {
                let then = if tried < CLEAN_TRIES { "run once more" } else { NOT_SHOWN };
                format!(
                    "raft-eval verdict: inconclusive: host stalled: acceptance a case: its clean run, try {tried} of 3, stalled with no fault injected (a case: the second run inconclusive twice: figures); {then}"
                )
            })
            .collect();
        assert_eq!(lines, wanted_lines, "case {number}");
        match (result, wanted) {
            (Ok(shown), Ok(wanted)) => assert_eq!(shown.is_some(), wanted, "case {number}"),
            (Err(failed), Err(why)) => {
                assert!(failed.why.contains(why), "case {number}: {}", failed.why)
            }
            (result, wanted) => panic!(
                "case {number}: {:?}, wanted {wanted:?}",
                result
                    .map(|shown| shown.is_some())
                    .map_err(|failed| failed.why)
            ),
        }
    }
}

/// A held run is judged whole (karyos#1383): its end first, which no host
/// excuses; then the election the hold waits for, which is its liveness.
#[test]
fn a_held_run_separates_the_election_from_what_no_host_excuses() {
    use karyos_raft_eval::process::{Mark, Window, cases};
    use w1::{Extra, Judged, held_run_judged};

    let case = cases().into_iter().nth(case_of(5, 32, 32)).unwrap();
    let orphaned = Mark::Orphaned {
        client: 9,
        sequence: 1,
        term: 2,
        taken: 5,
    };
    let server = |marks: &[Mark]| Extra {
        marks: marks.iter().map(|mark| (7, *mark)).collect(),
        windows: vec![Window::default()],
        ..Extra::default()
    };
    let run = |first: &[Mark], states_up: bool| {
        let mut ran = ran_with(vec![
            server(first),
            server(&[]),
            server(&[]),
            server(&[]),
            server(&[]),
        ]);
        ran.states = (0..5).map(|id| (id, Some(130), 7, states_up)).collect();
        ran
    };
    let held = |elected| Mark::Held { ticks: 40, elected };
    let deposed = Mark::Deposed { term: 2 };
    assert_eq!(
        held_run_judged(&case, 300, &run(&[held(true), deposed, orphaned], true)),
        Judged::Passed
    );
    // No election in the bound, and one whose loser never heard of it:
    // liveness.
    for marks in [&[held(false)][..], &[held(true)][..], &[][..]] {
        assert!(
            matches!(
                held_run_judged(&case, 300, &run(marks, true)),
                Judged::Waited(_)
            ),
            "{marks:?}"
        );
    }
    // Deposed with nothing refused, two holds, and a server down whatever
    // the election did: failed.
    for (marks, up) in [
        (&[held(true), deposed][..], true),
        (&[held(true), held(true), deposed, orphaned][..], true),
        (&[held(false)][..], false),
        (&[held(true), deposed, orphaned][..], false),
    ] {
        assert!(
            matches!(
                held_run_judged(&case, 300, &run(marks, up)),
                Judged::Failed(_)
            ),
            "{marks:?} {up}"
        );
    }
    // The simulator's safety checks come first, whatever the marks say
    // (PR #1394 review), where the processes share one clock; elsewhere
    // they are not read, and the verdict is the marks'. An outcome the
    // harness could not build fails everywhere.
    for marks in [&[held(true), deposed, orphaned][..], &[held(false)][..]] {
        let mut violated = run(marks, true);
        violated.outcome.as_mut().unwrap().safety = Err(undecided());
        let judged = held_run_judged(&case, 300, &violated);
        if w1::ONE_CLOCK {
            let Judged::Failed(why) = judged else {
                panic!("a safety violation passed: {marks:?}");
            };
            assert!(why.contains("the simulator's safety checks"), "{why}");
        } else {
            assert_eq!(judged, held_run_judged(&case, 300, &run(marks, true)));
        }
        let mut unbuilt = run(marks, true);
        unbuilt.outcome = Err(karyos_sim::harness::workloads::RunError::Count);
        assert!(
            matches!(held_run_judged(&case, 300, &unbuilt), Judged::Failed(_)),
            "{marks:?}"
        );
    }
}

/// A violation the simulator's safety checks report, for the verdicts'
/// tests: which one does not matter to them.
fn undecided() -> karyos_sim::harness::check::Violation {
    karyos_sim::harness::check::Violation::Undecided { explored: 0 }
}

/// The simulator's cross-process checks are read only where the processes
/// share one clock (PR #1394's gate of 076a594f): Linux, the one target
/// where `crates/karyos-sys/src/host_clock.rs` reads one
/// `CLOCK_MONOTONIC` for every process. On any other target each process
/// stamps from its own origin, the merged order is not the run's, and a
/// judge that read `outcome.safety` there failed OpenRaft's smoke and held
/// runs on studiom4 with a follower's durable entry after the leader's
/// reply. This pins both halves, so that neither changes alone.
#[test]
fn the_simulators_checks_are_read_only_under_one_clock() {
    use karyos_sim::harness::workloads::RunError;

    assert_eq!(w1::ONE_CLOCK, cfg!(target_os = "linux"));
    let mut violated = ran_with(Vec::new());
    violated.outcome.as_mut().unwrap().safety = Err(undecided());
    if cfg!(target_os = "linux") {
        assert!(w1::simulated(&violated).is_err());
    } else {
        assert_eq!(w1::simulated(&violated), Ok(()));
    }
    // An outcome the harness could not build fails on every target.
    let mut unbuilt = ran_with(Vec::new());
    unbuilt.outcome = Err(RunError::Count);
    assert!(w1::simulated(&unbuilt).is_err());
}

/// A smoke run and a W1 run are judged whole (PR #1394 review): the
/// simulator's safety checks fail either, whatever else holds; a smoke
/// run's silent retry is its liveness, as clients unfinished are; a W1
/// run's unfinished clients are its liveness once the servers agree.
#[test]
fn a_run_fails_the_simulators_safety_checks_and_waits_on_its_clients() {
    use karyos_raft_eval::process::{Leg, Step, cases, w1_cases};
    use karyos_sim::harness::workloads::{Liveness, RunError};
    use w1::{Extra, Judged, smoke_judged, w1_judged};

    let failed = |judged: Judged| matches!(judged, Judged::Failed(_));
    let three = || ran_with(vec![Extra::default(), Extra::default(), Extra::default()]);
    let agreed = |mut ran: w1::Ran| {
        ran.states = (0..3).map(|id| (id, Some(130), 7, true)).collect();
        ran
    };
    let smoke = cases().into_iter().nth(case_of(3, 32, 32)).unwrap();
    assert_eq!(smoke_judged(&smoke, &agreed(three())), Judged::Passed);
    // A silent retry, clients finished or not.
    for waiting in [0, 3] {
        let mut retried = agreed(three());
        retried.waiting = waiting;
        retried.extras[1].trail.push(Leg {
            session: 9,
            step: Step::Retried {
                server: 0,
                sequence: 4,
            },
            first: 4_000,
            last: 4_000,
            count: 1,
        });
        let Judged::Waited(why) = smoke_judged(&smoke, &retried) else {
            panic!("a silent retry passed or failed, {waiting} clients waiting");
        };
        if waiting == 0 {
            assert!(why.contains("again 1 times"), "{why}");
        }
        // A safety violation fails it, whatever waits, where the
        // processes share one clock; elsewhere it is not read.
        retried.outcome.as_mut().unwrap().safety = Err(undecided());
        if w1::ONE_CLOCK {
            let Judged::Failed(why) = smoke_judged(&smoke, &retried) else {
                panic!("a safety violation passed, {waiting} clients waiting");
            };
            assert!(why.contains("the simulator's safety checks"), "{why}");
        } else {
            assert!(matches!(smoke_judged(&smoke, &retried), Judged::Waited(_)));
        }
    }
    let mut unbuilt = agreed(three());
    unbuilt.outcome = Err(RunError::Count);
    assert!(failed(smoke_judged(&smoke, &unbuilt)));
    // W1: clients unfinished where the case expects every one to finish.
    let w1 = w1_cases().into_iter().nth(case_of(3, 256, 32)).unwrap();
    let waited = |second: (Option<u64>, u64)| {
        let mut ran = three();
        ran.states = vec![
            (0, Some(130), 7, true),
            (1, second.0, second.1, true),
            (2, Some(130), 7, true),
        ];
        ran.waiting = 3;
        ran.outcome.as_mut().unwrap().liveness = Err(Liveness::Stalled { waiting: 3 });
        ran
    };
    let Judged::Waited(why) = w1_judged(&w1, &waited((Some(96), 5))) else {
        panic!("unfinished clients behind a healthy cluster were not its liveness");
    };
    assert!(why.contains("3 clients unfinished"), "{why}");
    assert!(failed(w1_judged(&w1, &waited((Some(130), 8)))));
    let mut violated = waited((Some(96), 5));
    violated.outcome.as_mut().unwrap().safety = Err(undecided());
    assert!(failed(w1_judged(&w1, &violated)));
    let mut unbuilt = waited((Some(96), 5));
    unbuilt.outcome = Err(RunError::Count);
    assert!(failed(w1_judged(&w1, &unbuilt)));
}

#[test]
fn custom_a_deposed_leader_refuses_the_requests_it_took() {
    a_deposed_leader_refuses_the_requests_it_took("custom");
}

#[test]
fn raft_a_deposed_leader_refuses_the_requests_it_took() {
    a_deposed_leader_refuses_the_requests_it_took("raft");
}

/// A held run sends every client's request to a just elected leader at
/// once, and OpenRaft refuses a write until a quorum acknowledged its
/// leader. The adapter reported those writes accepted and left them in no
/// log entry (karyos#1363, found in karyos#1359: 3 of 25 held runs on a
/// Linux host, PR #1361 review); it refuses them now, so this variant is
/// judged as the others: no proposal lost and no client retrying after a
/// silence.
#[test]
fn openraft_a_deposed_leader_refuses_the_requests_it_took() {
    a_deposed_leader_refuses_the_requests_it_took("openraft");
}

/// W1's primary operating point (version 1: 3 servers, 256-byte payloads,
/// 32 clients, batch 16) and the same case on 5 servers, for `core`.
#[cfg(target_os = "linux")]
fn w1_operating_point_passes(core: &str) {
    for servers in [3, 5] {
        w1_case_passes(core, case_of(servers, 256, 32));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn raft_passes_w1_on_three_and_five_processes() {
    w1_operating_point_passes("raft");
}

/// OpenRaft on its manually pumped executor, the same type the simulator
/// tests drive: the executor runs its tasks inside the core's calls, so a
/// process needs no runtime of its own (karyos#690).
#[cfg(target_os = "linux")]
#[test]
fn openraft_passes_w1_on_three_and_five_processes() {
    w1_operating_point_passes("openraft");
}

/// The custom core (ADR-0105), the `Custom` adapter the simulator drives,
/// over the runner's own encoding (`custom_wire`).
#[cfg(target_os = "linux")]
#[test]
fn custom_passes_w1_on_three_and_five_processes() {
    w1_operating_point_passes("custom");
}

/// #1472 harness-only diagnostic check over every W1 case on 3 and 5
/// servers for every variant (not C5 comparison evidence). See the module
/// docs for the command.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "#1472 harness-only W1 matrix on processes; not C5 evidence; takes minutes, run with --ignored"]
fn w1_full_matrix() {
    for core in ["raft", "openraft", "custom"] {
        for index in 0..karyos_raft_eval::process::w1_cases().len() {
            w1_case_passes(core, index);
        }
    }
}

/// The P1 of the karyos#959 review: a restarted process draws a new
/// incarnation, whatever the clock. Two processes started one after the
/// other, as a node restarted twice, never draw the same one.
#[test]
fn every_process_draws_its_own_incarnation() {
    let _serial = serial();
    let draw = || {
        let output = Command::new(env!("CARGO_BIN_EXE_raft-eval-node"))
            .arg("incarnation")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    let draws: std::collections::BTreeSet<u64> = (0..3).map(|_| draw()).collect();
    assert_eq!(draws.len(), 3);
}

/// The karyos#956 review: a peer off the loopback is refused before any
/// socket is bound, a usage the runner does not support.
#[test]
fn a_peer_off_the_loopback_is_refused() {
    let _serial = serial();
    let output = Command::new(env!("CARGO_BIN_EXE_raft-eval-node"))
        .args(["raft", "0", "/tmp/unused", "1", "0=192.0.2.1:7000"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not a loopback address"),
        "{output:?}"
    );
}

/// The byte oracle's reading of a run's trace (C5 v2, W2's byte case):
/// the most payload bytes ever unacknowledged to one follower, and the
/// largest entry payload seen in an append.
#[cfg(target_os = "linux")]
fn bytes_in_flight(trace: &[karyos_raft_eval::record::Item]) -> (u64, u64) {
    use karyos_raft_eval::record::Item;
    let mut oracle = oracle::Trace::default();
    for item in trace {
        match item {
            Item::Sent {
                leader,
                to,
                term,
                entries,
            } => oracle.sent(*leader, *to, *term, entries),
            Item::Acked {
                leader,
                from,
                term,
                index,
            } => oracle.acked(*leader, *from, *term, *index),
            _ => {}
        }
    }
    (oracle.most, oracle.largest)
}

/// Each limit refused, once, in the order first refused.
#[cfg(target_os = "linux")]
fn distinct(refused: &[karyos_sim::harness::core::Limit]) -> Vec<karyos_sim::harness::core::Limit> {
    let mut seen = Vec::new();
    for limit in refused {
        if !seen.contains(limit) {
            seen.push(*limit);
        }
    }
    seen
}

/// Formats the `#1472` harness-only companion JSON line for a W2
/// real-process run, stamping [`w1::HARNESS_EVIDENCE`] and the canonical
/// [`w1::variant`] string while preserving the `w2` and `result` fields
/// and JSON escaping.
fn w2_result_line(core: &str, case_name: &str, summary: &str) -> String {
    let (variant, _) = w1::variant(core);
    format!(
        "{{\"evidence\":\"{}\",\"w2\":\"{}\",\"variant\":\"{}\",\"result\":\"{}\"}}",
        json_escaped(w1::HARNESS_EVIDENCE),
        json_escaped(case_name),
        json_escaped(variant),
        json_escaped(summary),
    )
}

/// W2 case `index` of `w2_cases()` for `core` on 3 processes, judged as
/// the simulator's W2 tests judge it (`tests/workloads.rs`, `w2`;
/// `tests/w2_bytes.rs`), with its result as one line (`"w2"`) beside its
/// #1472 harness-only diagnostic record line (not C5 evidence):
/// - safety holds in every case;
/// - only the queue burst is refused, each refusal a typed
///   `Backpressure(Queue)`; the byte case's candidates refuse every
///   command over their share, a typed `Backpressure(InFlightBytes)`, as
///   their diagnostic result;
/// - every case passes `workloads::pass`, but a slow follower's or a
///   log-read burst's leader may commit fewer entries than the case
///   requires while the follower is cut off: a typed
///   `Failed::NotBehind`, which the simulator's W2 tests accept of no
///   core, allowed here of any core whose real throughput falls short,
///   reported, never a pass;
/// - the custom core's byte case keeps every follower's unacknowledged
///   payload bytes at or under 262,144 and reaches 229,376 at least once
///   (the v2 oracle, from the appends the servers sent and the
///   acknowledgements they stepped).
///
/// A core that refuses the case's limits is not demonstrated: the line
/// says so and nothing else is asserted.
#[cfg(target_os = "linux")]
fn w2_case_is_judged(core: &str, index: usize) {
    use karyos_sim::harness::core::Limit;
    use karyos_sim::harness::workloads::Failed;
    use std::io::Write as _;
    let (case, result) = w2_case(core, index);
    let summary = match &result {
        Err(error) => format!("not demonstrated: {error:?}"),
        Ok(ran) => {
            let (most, largest) = bytes_in_flight(&ran.trace);
            format!(
                "{:?}; refused {:?}; most unacked {most} B, largest entry {largest} B; sessions unfinished in {} clients",
                ran.pass,
                distinct(&ran.refused),
                ran.stuck.len()
            )
        }
    };
    let _ = writeln!(
        std::io::stdout(),
        "{}",
        w2_result_line(core, &case.name, &summary)
    );
    let Ok(ran) = result else {
        return;
    };
    assert!(ran.safety, "{core} {}: {summary}", case.name);
    let bytes = case.name.starts_with("W2 v2");
    if bytes && core != "custom" {
        assert!(
            !ran.refused.is_empty()
                && ran
                    .refused
                    .iter()
                    .all(|limit| *limit == Limit::InFlightBytes),
            "{core} {}: {summary}",
            case.name
        );
        return;
    }
    if case.name.contains("burst 4x queue") {
        assert!(
            !ran.refused.is_empty() && ran.refused.iter().all(|limit| *limit == Limit::Queue),
            "{core} {}: {summary}",
            case.name
        );
    } else {
        assert!(ran.refused.is_empty(), "{core} {}: {summary}", case.name);
    }
    let short = case.name.contains("slow follower") || case.name.contains("log-read burst");
    match &ran.pass {
        Ok(None) => {}
        Err(Failed::NotBehind { .. }) if short => {}
        other => panic!("{core} {}: {other:?}; {summary}", case.name),
    }
    if bytes {
        let (most, _) = bytes_in_flight(&ran.trace);
        assert!(
            (28 * 8192..=256 * 1024).contains(&most),
            "{core} {}: {summary}",
            case.name
        );
    }
}

/// W2's nominal case on 3 processes for every variant.
#[cfg(target_os = "linux")]
#[test]
fn every_variant_passes_w2_nominal_on_three_processes() {
    for core in ["raft", "openraft", "custom"] {
        w2_case_is_judged(core, 0);
    }
}

/// #1472 harness-only diagnostic check over every W2 case (the manifest's
/// and the historical C5 v2 byte case) on 3 processes for every variant
/// (not C5 comparison evidence). See the module docs for the command.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "#1472 harness-only W2 on processes; not C5 evidence; takes many minutes, run with --ignored"]
fn w2_full() {
    for core in ["raft", "openraft", "custom"] {
        for index in 0..karyos_raft_eval::process::w2_cases().len() {
            w2_case_is_judged(core, index);
        }
    }
}

/// The custom cores replication path on W2 past the warm-up, on 3
/// Each stage's bound, in allocations and frees per hundred entries,
/// summed over every W2 case and its servers: see
/// [`custom_w2_replication_stays_near_zero_after_the_warm_up`].
#[cfg(target_os = "linux")]
const W2_BOUNDS: [(&str, u64, u64); 6] = [
    ("propose", 1, 1),
    ("ready_leader", 1, 6),
    ("step_leader", 7, 1),
    ("advance", 9, 3),
    ("encoding", 1, 5),
    ("total", 20, 20),
];

/// The custom core's leader past the warm-up on every W2 case
/// (`process::w2_cases()`), on 3 processes: the node hands each sent
/// message back to the core's pool (C5 v3, "Buffer recycling"), so the
/// pool does not drain under W2's load and the leader stops allocating a
/// fresh entry per append.
///
/// Each stage's allocations and frees are summed over every case and its
/// servers and bounded per entry (`entries` summed over the cases, each
/// the most a leader committed past the warm-up), so the bound does not
/// scale with a run's length. Measured on xaskar, 35,014 entries:
///
/// | stage            | without the hand-back (502b5973) | with it (4729f24c)      |
/// |------------------|----------------------------------|-------------------------|
/// | total            | 111,933 / 116,862 (3.20 / 3.34)  | 4,271 / 3,452 (0.12 / 0.10) |
/// | propose          | 40,445 / 0 (1.16 / 0)            | 54 / 0 (0.002 / 0)      |
/// | step_leader      | 50,913 / 76 (1.45 / 0.002)       | 1,593 / 68 (0.045 / 0.002) |
/// | ready_leader     | 17,784 / 14 (0.51 / 0.0004)      | 74 / 1,426 (0.002 / 0.041) |
/// | advance          | 2,310 / 724 (0.066 / 0.021)      | 2,117 / 658 (0.060 / 0.019) |
/// | encoding         | 0 / 115,958 (0 / 3.31)           | 0 / 1,188 (0 / 0.034)   |
///
/// The bounds ([`W2_BOUNDS`], per hundred entries) take those figures
/// with about 1.5 times their rate as margin:
/// - total: each at most 0.20 per entry;
/// - propose: at most 0.01 per entry each;
/// - ready_leader: allocations at most 0.01 per entry;
/// - named residuals:
///   - `step_leader` (at most 0.07 / 0.01) and `ready_leader`'s frees (at
///     most 0.06): in the bursts a leader steps more acknowledgements than
///     its pool holds at that moment and allocates entries that the next
///     ready frees again, at most one per stepped message, with the pool
///     no longer draining;
///   - `advance` (leader and follower, at most 0.09 / 0.03): C4's
///     persistence on the real disk (the log's append, sync and hard
///     state) and, in the byte case and the paused follower's, the
///     catch-up's log reads, which the hand-back does not touch (the same
///     with and without it);
///   - `encoding`'s frees (at most 0.05): about 198 per case whatever its
///     length, the messages that are not appends, which are not handed
///     back; without the hand-back every sent append was freed here.
///
/// Every case runs before the assertion; a failure prints every stage's
/// allocations, frees and rates per entry. `#[ignore]`d for its length
/// (about three minutes), as `w2_full`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "#1472 harness-only W2 custom regression on processes; not C5 evidence; takes minutes, run with --ignored"]
fn custom_w2_replication_stays_near_zero_after_the_warm_up() {
    let core = "custom";
    let offset = karyos_raft_eval::process::w1_cases().len();
    let names = [
        "propose",
        "step_leader",
        "step_follower",
        "tick",
        "ready_leader",
        "ready_follower",
        "advance_leader",
        "advance_follower",
        "encoding",
        "apply",
        "other",
        "unattributed",
    ];
    let mut totals: Vec<(String, u64, u64)> = names
        .iter()
        .map(|name| ((*name).to_owned(), 0, 0))
        .collect();
    let mut entries = 0;
    for (index, case) in karyos_raft_eval::process::w2_cases()
        .into_iter()
        .enumerate()
    {
        let ran = run_case(core, offset + index, &case);
        entries += entries_of(&ran.probes);
        for (name, allocated, freed) in &mut totals {
            let (more_allocated, more_freed) = stage_total(&ran.probes, name);
            *allocated += more_allocated;
            *freed += more_freed;
        }
    }
    let (leader, follower) = (
        of_all(&totals, "advance_leader"),
        of_all(&totals, "advance_follower"),
    );
    let total = totals.iter().fold((0, 0), |(a, f), (_, more_a, more_f)| {
        (a + more_a, f + more_f)
    });
    totals.push((
        "advance".to_owned(),
        leader.0 + follower.0,
        leader.1 + follower.1,
    ));
    totals.push(("total".to_owned(), total.0, total.1));
    let table: Vec<String> = totals
        .iter()
        .map(|(name, allocated, freed)| {
            #[allow(clippy::cast_precision_loss)]
            let rate = |count: u64| count as f64 / entries.max(1) as f64;
            format!(
                "{name}: {allocated} / {freed} ({:.4} / {:.4} per entry)",
                rate(*allocated),
                rate(*freed)
            )
        })
        .collect();
    assert!(entries > 0, "{core} W2: no entry measured: {table:#?}");
    let over: Vec<&str> = W2_BOUNDS
        .iter()
        .filter(|(name, allocations, frees)| {
            let (allocated, freed) = of_all(&totals, name);
            100 * allocated > allocations * entries || 100 * freed > frees * entries
        })
        .map(|(name, _, _)| *name)
        .collect();
    assert!(
        over.is_empty(),
        "{core} W2, {entries} entries: over the bound per entry: {over:?}; {table:#?}"
    );
}

/// `name`'s allocations and frees in `totals`.
#[cfg(target_os = "linux")]
fn of_all(totals: &[(String, u64, u64)], name: &str) -> (u64, u64) {
    totals
        .iter()
        .find(|(other, _, _)| other == name)
        .map(|(_, allocated, freed)| (*allocated, *freed))
        .unwrap()
}

/// The diagnosis of a stall reads one timeline only where the processes
/// share a clock; elsewhere each process's times start at its own first
/// stamp, and the header says so (Codex review of #1302).
#[test]
fn a_stall_diagnosis_compares_times_only_on_a_shared_clock() {
    use karyos_raft_eval::record::Item;
    use karyos_sim::harness::node::Observation;

    let leading = |stamp: u64| {
        (
            stamp,
            Item::Observation(Observation::Leading { node: 0, term: 2 }),
        )
    };
    // Two servers whose clocks start 5 s apart.
    let processes = vec![vec![leading(1_000_000)], vec![leading(5_002_000_000)]];
    let texts = vec![String::new(), String::new()];
    let shared = w1::diagnosis(2, &processes, &texts, &[], &[], &[], true);
    assert!(shared.contains("one clock"), "{shared}");
    assert!(shared.contains("term 2 at 0.0"), "{shared}");
    assert!(shared.contains("term 2 at 5001.0"), "{shared}");
    let local = w1::diagnosis(2, &processes, &texts, &[], &[], &[], false);
    assert!(local.contains("process-relative"), "{local}");
    assert_eq!(local.matches("term 2 at 0.0").count(), 2, "{local}");
}

/// A failed run's diagnosis names each server's longest loop gap and disk
/// sync from its `stalls` line, on the server's own times (karyos#1359),
/// and the time that gap's pass spent in disk syncs: a commit stall then
/// shows whether the server's loop or its disk held it.
#[test]
fn a_stall_diagnosis_names_each_servers_longest_loop_gap_and_disk_sync() {
    use karyos_raft_eval::process::Stalls;
    use karyos_raft_eval::record::Item;
    use karyos_sim::harness::node::Observation;

    let stalled = Stalls {
        loop_gap: (2_700_000_000, 4_800_000_000),
        sync: (2_650_000_000, 4_790_000_000),
        gap_syncs: 2_660_000_000,
    };
    let line = stalled.line(1);
    assert_eq!(Stalls::parse(&line), Some((1, stalled)), "{line}");
    assert_eq!(Stalls::parse("stalls 1 2 3"), None);
    // A malformed line is still a stalls line, never a record to decode.
    assert_eq!(w1::stalls_of("stalls 1 2 3"), Some(None));
    assert_eq!(w1::stalls_of(&line), Some(Some(stalled)));
    assert_eq!(w1::stalls_of("state 1 - 0 0 0 1"), None);
    let leading = (
        1_000_000_000,
        Item::Observation(Observation::Leading { node: 0, term: 1 }),
    );
    let processes = vec![vec![leading.clone()], vec![leading]];
    let texts = vec![String::new(), String::new()];
    let out = w1::diagnosis(
        2,
        &processes,
        &texts,
        &[],
        &[(1, Some(stalled)), (0, Some(Stalls::default()))],
        &[],
        true,
    );
    assert!(
        out.contains(
            "longest loop gap 2700.0 ending at 3800.0, longest disk sync 2650.0 ending at 3790.0, disk syncs in that gap 2660.0"
        ),
        "{out}"
    );
    assert!(
        out.contains("longest loop gap none, longest disk sync none, disk syncs in that gap 0.0"),
        "{out}"
    );
    // No extras: nothing of karyos#1359's is printed.
    assert!(!out.contains("requests"), "{out}");
    // A sync before the first observation (the log's creation) shows a
    // negative time, not 0.0; a malformed line and a missing one say so.
    let early = Stalls {
        loop_gap: (0, 0),
        sync: (5_000_000, 600_000_000),
        gap_syncs: 0,
    };
    let out = w1::diagnosis(
        2,
        &processes,
        &texts,
        &[],
        &[(0, Some(early)), (1, None)],
        &[],
        true,
    );
    assert!(
        out.contains("longest disk sync 5.0 ending at -400.0"),
        "{out}"
    );
    assert!(out.contains("its stalls line is malformed"), "{out}");
    let out = w1::diagnosis(2, &processes, &texts, &[], &[], &[], true);
    assert_eq!(out.matches("no stalls line").count(), 2, "{out}");
}

/// A failed run's diagnosis says what karyos#1359's lines hold: what the
/// servers' marks add up to; per server its requests, the leaderships
/// that ended, its traffic with each other server and its windows; and
/// what a stuck client did on the wire. A line that does not read back is
/// taken all the same and counted, and no other line is taken.
#[test]
fn a_stall_diagnosis_names_the_requests_the_traffic_and_the_clients_sends() {
    use karyos_raft_eval::process::{Causes, Leg, Mark, Pause, Peer, Step, Window, pauses_line};
    use karyos_raft_eval::record::Item;
    use karyos_sim::harness::node::{Observation, Op, Ret};

    let mut server = w1::Extra::default();
    let orphaned = Mark::Orphaned {
        client: 5,
        sequence: 1,
        term: 1,
        taken: 1_850_000_000,
    };
    let unanswered = Mark::Unanswered {
        client: 6,
        sequence: 1,
        term: 1,
        taken: 1_850_500_000,
    };
    let stopped = Mark::Stopped {
        client: 7,
        sequence: 2,
        term: 1,
        taken: 1_851_500_000,
    };
    let lost = Mark::Lost {
        client: 8,
        sequence: 3,
        term: 1,
        taken: 1_852_000_000,
    };
    let window = Window {
        tick: 80,
        sent: 12,
        failed: 1,
        received: 10,
        appends: 3,
        heartbeats: 4,
        appended: 0,
        accepted: 7,
        rejected: 2,
        taken: 2,
        answered: 1,
        turned: 5,
        leads: true,
        term: 1,
        written: 4,
        committed: 2,
        // Redirected 1, the core's refusal 2, the vote guard 1, left 1.
        causes: Causes([1, 0, 2, 1, 0, 0, 0, 1, 0]),
        began: 1,
        ended: 1,
        overruns: 3,
    };
    let pause = Pause {
        stamp: 2_900_000_000,
        nanos: 559_000_000,
        synced: 472_000_000,
        held: 0,
    };
    let peer = Peer {
        id: 1,
        sent: 310,
        failed: 1,
        received: 295,
        sent_to: 77,
        acknowledged: 70,
        silence: (62_000_000, 4_013_000_000),
        largest: 1_400,
    };
    for line in [
        Mark::Held {
            ticks: 100,
            elected: true,
        }
        .line(1_851_000_000),
        pause.line(0),
        pauses_line(0, 1),
        Mark::Deposed { term: 1 }.line(2_860_000_000),
        orphaned.line(2_861_000_000),
        unanswered.line(7_000_000_000),
        stopped.line(2_862_000_000),
        lost.line(2_863_000_000),
        window.line(0),
        peer.line(0),
        "mark 12 orphaned 5 1 1".to_owned(),
        "window 0 1 2".to_owned(),
    ] {
        assert!(server.take(&line), "{line}");
    }
    assert_eq!(server.malformed, 2);
    assert_eq!(server.marks.len(), 6);
    // Not theirs: a record, a state line, a stalls line.
    for line in [
        "5339954418 success 5 36 1",
        "state 1 - 0 0 0 1",
        "stalls 1 2 3 4 5 6",
    ] {
        assert!(!server.take(line), "{line}");
    }
    let mut client = w1::Extra::default();
    for leg in [
        Leg {
            session: 5,
            step: Step::Refused { server: 0 },
            first: 2_010_000_000,
            last: 2_840_000_000,
            count: 84,
        },
        Leg {
            session: 5,
            step: Step::Sent {
                server: 2,
                sequence: 1,
            },
            first: 2_850_000_000,
            last: 2_850_000_000,
            count: 1,
        },
        Leg {
            session: 5,
            step: Step::Redirected { server: 2, to: 1 },
            first: 6_851_000_000,
            last: 6_851_000_000,
            count: 1,
        },
        Leg {
            session: 5,
            step: Step::Busy { server: 1 },
            first: 6_860_000_000,
            last: 6_860_000_000,
            count: 1,
        },
    ] {
        assert!(client.take(&leg.line()));
    }
    let leading = (
        1_000_000_000,
        Item::Observation(Observation::Leading { node: 0, term: 1 }),
    );
    let invoked = (
        2_000_000_000,
        Item::Invoke {
            client: 5,
            op: Op::Read,
        },
    );
    // A second client finished, after 4.2 s on its first answer; a third
    // was answered at once, and is not named.
    let answered = |client, invoked: u64, returned: u64| {
        vec![
            (
                invoked,
                Item::Invoke {
                    client,
                    op: Op::Read,
                },
            ),
            (
                returned,
                Item::Return {
                    client,
                    ret: Ret::Values(Vec::new()),
                },
            ),
        ]
    };
    let mut slow = w1::Extra::default();
    for (step, at) in [
        (
            Step::Sent {
                server: 0,
                sequence: 1,
            },
            3_000_000_000,
        ),
        (
            Step::Retried {
                server: 0,
                sequence: 1,
            },
            7_000_000_000,
        ),
    ] {
        let leg = Leg {
            session: 6,
            step,
            first: at,
            last: at,
            count: 1,
        };
        assert!(slow.take(&leg.line()));
    }
    let processes = vec![
        vec![leading],
        vec![invoked],
        answered(6, 3_000_000_000, 7_200_000_000),
        answered(7, 3_000_000_000, 3_900_000_000),
    ];
    let texts = vec![
        String::new(),
        "client 5 0".to_owned(),
        "client 6 1".to_owned(),
        "client 7 1".to_owned(),
    ];
    let out = w1::diagnosis(
        1,
        &processes,
        &texts,
        &[1],
        &[],
        &[server, client, slow, w1::Extra::default()],
        false,
    );
    assert!(!out.contains("client process 3"), "{out}");
    for wanted in [
        "requests taken 2, refused by a server once it stopped leading 1, refused by a server a drive error stopped 1, accepted by a core and in no log entry 1, never answered 1, sent again by a client that had heard nothing 1; datagrams a socket refused 1, the largest sent 1400 bytes; diagnosis lines that did not read back 2",
        "requests turned away 5: redirected by a follower 1, refused by a server that knew no leader 0, refused by a leading core's own refusal of the write 2, refused by the adapter's vote guard 1, refused undecided by the adapter 0, refused by a leading core with no cause noted 0, told busy 0, taken and refused once the server stopped leading 1, refused by a server a drive error had stopped 0; leaderships begun 1 and ended 1; adapter calls its work budget cut short 3",
        "  requests: took 2, refused once it stopped leading 1, refused when a drive error stopped it 1, accepted by its core and in no log entry 1, unanswered at the end 1; stopped leading [term 1 at 1860.0]; held 100 ticks at 851.0, until another server led a later term",
        "  passes of its loop of 50 ms or longer: 1, kept 1: [559.0 ending at 1900.0 (472.0 in disk syncs)]",
        "  in no log entry at 1863.0: client 8 request 3, taken in term 1 at 852.0",
        "  refused at 1861.0: client 5 request 1, taken in term 1 at 850.0",
        "  refused at 1862.0, stopped by a drive error: client 7 request 2, taken in term 1 at 851.5",
        "  unanswered: client 6 request 1, taken in term 1 at 850.5",
        "  server 1: datagrams sent 310 (1 refused, the largest 1400 bytes), received 295; appended up to 77, acknowledged up to 70; longest silence while followed 62.0 ending at 3013.0",
        "  windows of 200 ms, by first tick",
        "    80: 12 (1) 10; 3 + 4; 0; 7 / 2; 2 / 1 / 5; L 1 4 2; redirected 1; core's refusal 2; vote guard 1; left 1; led: began 1 ended 1; overruns 3",
        "  2 of its diagnosis lines did not read back",
        "  on the wire:",
        "    10.0 to 840.0 session 5 refused by server 0, 84 times",
        "    850.0 session 5 sent request 1 to server 2",
        "    4851.0 session 5 redirected by server 2 to server 1",
        "    4860.0 session 5 told busy by server 1",
        "slow client process 2: waited 4200.0 for one answer",
        "    0.0 session 6 sent request 1 to server 0",
        "    4000.0 session 6 sent request 1 to server 0 again, having heard nothing since",
    ] {
        assert!(out.contains(wanted), "{wanted}\n{out}");
    }
}

/// A held run's end is judged on what the host does not change, with a
/// client that did not finish accounted for as far as the marks and the
/// trails go (PR #1361 review): a server down, servers that diverge, a
/// request left by a server that no longer leads the term it took it in,
/// a lost proposal and a silent retry each fail it, whether or not the
/// clients finished; a request still with the server that leads its term
/// does not. A lost proposal explains no retry: both fail, for every
/// variant (karyos#1363).
///
/// The stated limit is asserted too, so that it reads as one: clients
/// unfinished with no mark and no retry pass, since
/// completion is not required of a held run ([`w1::held_judged`]), and
/// they pass as [`w1::Held::Inconclusive`] with their number, where a run
/// whose every unfinished client has its request with a server passes as
/// [`w1::Held::Accounted`].
#[test]
fn a_held_run_accounts_for_its_unfinished_clients() {
    use karyos_raft_eval::process::{Leg, Mark, Step, Window};
    use w1::{Extra, Held, held_judged};

    let agreed = [(0, Some(130), 7, true), (1, Some(130), 7, true)];
    let behind = [(0, Some(130), 7, true), (1, Some(96), 5, true)];
    let diverged = [(0, Some(130), 7, true), (1, Some(130), 8, true)];
    let down = [(0, Some(130), 7, true), (1, Some(130), 7, false)];
    let idle = [(0, None, 0, true), (1, None, 0, true)];
    // Server 0 ends leading term 3 and server 1 following in it; two
    // client processes follow. Session 9 sent request 4 last; the
    // unfinished sessions are 9, then 8, then 7.
    let sessions = |unfinished: usize| [9, 8, 7][..unfinished].to_vec();
    let sent_of = |session, sequence, last| Leg {
        session,
        step: Step::Sent {
            server: 0,
            sequence,
        },
        first: last,
        last,
        count: 1,
    };
    let ended = |leads: bool, term: u64| Window {
        leads,
        term,
        ..Window::default()
    };
    let quiet = || -> Vec<Extra> {
        vec![
            Extra {
                windows: vec![ended(true, 2), ended(true, 3)],
                ..Extra::default()
            },
            Extra {
                windows: vec![ended(false, 3)],
                ..Extra::default()
            },
            Extra {
                trail: vec![sent_of(9, 4, 3_000)],
                ..Extra::default()
            },
            Extra::default(),
        ]
    };
    let unanswered = |term: u64| Mark::Unanswered {
        client: 9,
        sequence: 4,
        term,
        taken: 5_000,
    };
    let lost = Mark::Lost {
        client: 9,
        sequence: 4,
        term: 3,
        taken: 5_000,
    };
    let retried = || Leg {
        session: 9,
        step: Step::Retried {
            server: 0,
            sequence: 4,
        },
        first: 4_000,
        last: 4_000,
        count: 1,
    };
    // Every client finished and the servers agree.
    assert_eq!(
        held_judged(2, &sessions(0), &agreed, &quiet()),
        Ok(Held::Accounted)
    );
    // Clients unfinished: the servers may be at different indices,
    // and never at one index with two states.
    assert_eq!(
        held_judged(2, &sessions(3), &behind, &quiet()),
        Ok(Held::Inconclusive(3))
    );
    assert!(held_judged(2, &sessions(0), &behind, &quiet()).is_err());
    assert!(held_judged(2, &sessions(0), &idle, &quiet()).is_err());
    // The stated limit, not an oversight: three clients unfinished,
    // nothing applied, no mark and no retry. No server took their
    // requests and their retry delay did not elapse within the run,
    // so nothing accounts for them, and completion is not required.
    assert_eq!(
        held_judged(2, &sessions(3), &idle, &quiet()),
        Ok(Held::Inconclusive(3))
    );
    for waiting in [0, 3] {
        assert!(held_judged(2, &sessions(waiting), &diverged, &quiet()).is_err());
        assert!(held_judged(2, &sessions(waiting), &down, &quiet()).is_err());
        assert!(held_judged(3, &sessions(waiting), &agreed, &quiet()).is_err());
        assert!(held_judged(2, &sessions(waiting), &agreed, &quiet()[..1]).is_err());
    }
    // A request unanswered at the end: with the server that leads the
    // term it took it in, it is on its way; taken in a term the server
    // no longer leads, or by a server that leads nothing, the refusal
    // left it.
    let mut extras = quiet();
    extras[0].marks.push((6_000, unanswered(3)));
    assert_eq!(
        held_judged(2, &sessions(1), &agreed, &extras),
        Ok(Held::Accounted)
    );
    // Of three unfinished clients, that request accounts for its own
    // client only, and once, however many marks name the client.
    assert_eq!(
        held_judged(2, &sessions(3), &agreed, &extras),
        Ok(Held::Inconclusive(2))
    );
    extras[0].marks.push((6_100, unanswered(3)));
    assert_eq!(
        held_judged(2, &sessions(3), &agreed, &extras),
        Ok(Held::Inconclusive(2))
    );
    let mut extras = quiet();
    extras[0].marks.push((6_000, unanswered(2)));
    let why = held_judged(2, &sessions(1), &agreed, &extras).unwrap_err();
    assert!(why.contains("the refusal left it"), "{why}");
    let mut extras = quiet();
    extras[1].marks.push((6_000, unanswered(3)));
    assert!(held_judged(2, &sessions(1), &agreed, &extras).is_err());
    // A server with no window at all leads nothing.
    let mut extras = quiet();
    extras[0].windows.clear();
    extras[0].marks.push((6_000, unanswered(3)));
    assert!(held_judged(2, &sessions(1), &agreed, &extras).is_err());
    // The counts match and the identities differ: one session
    // unfinished and one request held, of another client (session 8
    // sent a request of the same sequence last, and the held one is
    // session 9's), or of the same client and not the request it sent
    // last (it sent request 5 since, or its trail holds no send at
    // all). Nothing accounts for the session.
    let mut extras = quiet();
    extras[0].marks.push((6_000, unanswered(3)));
    extras[3].trail.push(sent_of(8, 4, 3_500));
    assert_eq!(
        held_judged(2, &[8], &agreed, &extras),
        Ok(Held::Inconclusive(1))
    );
    extras[2].trail.push(sent_of(9, 5, 5_000));
    assert_eq!(
        held_judged(2, &[9], &agreed, &extras),
        Ok(Held::Inconclusive(1))
    );
    let mut extras = quiet();
    extras[2].trail.clear();
    extras[0].marks.push((6_000, unanswered(3)));
    assert_eq!(
        held_judged(2, &[9], &agreed, &extras),
        Ok(Held::Inconclusive(1))
    );
    // A client process's marks are not a server's: they fail nothing
    // and account for no client.
    let mut extras = quiet();
    extras[2].marks.push((6_000, unanswered(2)));
    assert_eq!(
        held_judged(2, &sessions(1), &agreed, &extras),
        Ok(Held::Inconclusive(1))
    );
    // A lost proposal, and a silent retry, fail the run, clients finished
    // or not: neither is a request with a server at the end, and a lost
    // proposal of the retried request does not excuse the retry.
    let mut with_lost = quiet();
    with_lost[0].marks.push((1_000, lost));
    let mut with_retry = quiet();
    with_retry[2].trail.push(retried());
    let mut with_both = with_lost.clone();
    with_both[2].trail.push(retried());
    for waiting in [0, 3] {
        let why = held_judged(2, &sessions(waiting), &agreed, &with_lost).unwrap_err();
        assert!(why.contains("1 proposals the core accepted"), "{why}");
        let why = held_judged(2, &sessions(waiting), &agreed, &with_retry).unwrap_err();
        assert!(why.contains("sent a request again 1 times"), "{why}");
        assert!(held_judged(2, &sessions(waiting), &agreed, &with_both).is_err());
    }
}

/// A smoke run passes only with every client finished, the servers at one
/// state and no proposal lost: a proposal a core accepted that is in no
/// log entry fails it for every variant, whatever else holds
/// (karyos#1359; karyos#1363 removed the OpenRaft adapter's allowance).
#[test]
fn a_smoke_run_with_a_lost_proposal_fails() {
    use w1::{Judged, judged};

    let agreed = [(0, Some(130), 7, true), (1, Some(130), 7, true)];
    let behind = [(0, Some(130), 7, true), (1, Some(96), 5, true)];
    let diverged = [(0, Some(130), 7, true), (1, Some(130), 8, true)];
    let down = [(0, Some(130), 7, true), (1, Some(130), 7, false)];
    let idle = [(0, Some(130), 7, true), (1, None, 0, true)];
    let failed = |judged: Judged| matches!(judged, Judged::Failed(_));
    assert_eq!(judged(2, 0, &agreed, 0), Judged::Passed);
    assert!(failed(judged(2, 0, &behind, 0)));
    assert!(failed(judged(2, 0, &diverged, 0)));
    assert!(failed(judged(3, 0, &agreed, 0)));
    // One lost proposal, with everything else as a run that passes.
    let Judged::Failed(why) = judged(2, 0, &agreed, 1) else {
        panic!("a lost proposal passed");
    };
    assert!(why.contains("1 proposals the core accepted"), "{why}");
    assert!(failed(judged(2, 3, &behind, 4)));
    // A server down, or one that applied nothing, fails every way.
    for lost in [0, 4] {
        assert!(failed(judged(2, 0, &down, lost)));
        assert!(failed(judged(2, 0, &idle, lost)));
    }
    // Clients unfinished is the one liveness failure, and only when
    // nothing else failed (karyos#1383): a server that is behind, or that
    // applied nothing, with clients still waiting is the same wait; a lost
    // proposal, a server down and two states at one index are never it,
    // however many clients wait.
    for states in [&agreed, &behind, &idle] {
        assert!(
            matches!(judged(2, 3, states, 0), Judged::Waited(_)),
            "{states:?}"
        );
    }
    assert!(failed(judged(2, 3, &agreed, 1)));
    assert!(failed(judged(2, 3, &down, 0)));
    assert!(failed(judged(2, 3, &diverged, 0)));
    assert!(failed(judged(3, 3, &agreed, 0)));
}

/// A process's longest wait is between an invocation and its return, per
/// client; an invocation that never returned waits to its last stamp, and
/// a server's records hold none.
#[test]
fn the_longest_wait_is_between_an_invocation_and_its_return() {
    use karyos_raft_eval::record::Item;
    use karyos_sim::harness::node::{Observation, Op, Ret};

    let invoke = |stamp: u64, client| {
        (
            stamp,
            Item::Invoke {
                client,
                op: Op::Read,
            },
        )
    };
    let ret = |stamp: u64, client| {
        (
            stamp,
            Item::Return {
                client,
                ret: Ret::Values(Vec::new()),
            },
        )
    };
    let leading = (
        50,
        Item::Observation(Observation::Leading { node: 0, term: 1 }),
    );
    assert_eq!(w1::longest_wait(std::slice::from_ref(&leading)), 0);
    assert_eq!(
        w1::longest_wait(&[
            invoke(10, 5),
            invoke(12, 6),
            ret(40, 6),
            ret(70, 5),
            invoke(80, 5)
        ]),
        60
    );
    // Open at the end: it waited until the last stamp.
    assert_eq!(
        w1::longest_wait(&[invoke(10, 5), ret(20, 5), invoke(30, 5), leading]),
        20
    );
}

/// At the #1472 OpenRaft 0.10.2 pin, real-process lines carry the #1472
/// harness-only evidence label and the 0.10.2 variant string, never C5
/// evidence or alpha.37.
#[test]
fn real_process_record_labels_are_1472_harness_only() {
    assert_eq!(w1::HARNESS_EVIDENCE, "#1472 harness-only processes");
    assert!(!w1::HARNESS_EVIDENCE.contains("C5"));
    assert!(!w1::HARNESS_EVIDENCE.contains("1471"));
    assert_eq!(
        w1::variant("raft"),
        ("raft 0.7.0, baseline", "protobuf 2.28.0 (raft-proto)")
    );
    assert_eq!(
        w1::variant("openraft"),
        (
            "openraft 0.10.2, baseline",
            "openraft_wire (eval/raft-candidates)"
        )
    );
    assert_eq!(
        w1::variant("custom"),
        (
            "custom core (karyos_cluster::consensus)",
            "custom_wire (eval/raft-candidates)"
        )
    );
}

/// The W2 real-process companion JSON line carries `w1::HARNESS_EVIDENCE`
/// and the canonical `w1::variant` string while preserving the `w2` and
/// `result` fields and JSON escaping across platforms.
#[test]
fn w2_result_line_stamps_harness_evidence_variant_and_escaping() {
    for (core, expected_variant) in [
        ("raft", "raft 0.7.0, baseline"),
        ("openraft", "openraft 0.10.2, baseline"),
        ("custom", "custom core (karyos_cluster::consensus)"),
    ] {
        let line = w2_result_line(core, "W2 nominal", "Ok(None); refused []");
        assert_eq!(
            line,
            format!(
                "{{\"evidence\":\"#1472 harness-only processes\",\"w2\":\"W2 nominal\",\"variant\":\"{expected_variant}\",\"result\":\"Ok(None); refused []\"}}"
            )
        );
        assert!(!line.contains(&format!("\"variant\":\"{core}\"")));
        assert!(!line.contains("C5"));
        assert!(!line.contains("alpha.37"));
    }

    let escaped = w2_result_line(
        "openraft",
        "W2 \"quoted\"\\case\n\u{1}",
        "not demonstrated: \"bad\"\\err\n",
    );
    assert_eq!(
        escaped,
        "{\"evidence\":\"#1472 harness-only processes\",\"w2\":\"W2 \\\"quoted\\\"\\\\case\\n\\u0001\",\"variant\":\"openraft 0.10.2, baseline\",\"result\":\"not demonstrated: \\\"bad\\\"\\\\err\\n\"}"
    );
}
