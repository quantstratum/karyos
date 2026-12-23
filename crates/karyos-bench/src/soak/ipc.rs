// SPDX-License-Identifier: Apache-2.0

//! Linux inter-process soak child management and remote subscriber runner
//! (karyos#1470).

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use karyos::{Client, Context, MessageLimit, StreamId};

use super::monitor::{ClientStats, Verdict};
use super::oracle::{INITIAL_DIGEST, Oracle};
use super::{SoakIdle, apply_idle};

/// Environment variable that launches the binary as a Linux IPC soak child.
pub const SOAK_CHILD_ENV: &str = "KARYOS_BENCH_SOAK_CHILD";

/// Test name passed when re-executing a test binary as the IPC soak child.
pub const SOAK_CHILD_TEST: &str = "soak_ipc_child";

const PROGRESS_PREFIX: &str = "karyos-bench-soak-progress ";
const DONE_PREFIX: &str = "karyos-bench-soak-done ";
const ERROR_PREFIX: &str = "karyos-bench-soak-error ";
#[cfg(feature = "test-hooks")]
const HELD_LINE: &str = "karyos-bench-soak-held";

/// Final report received from the Linux IPC subscriber child.
#[derive(Debug, Clone)]
pub struct ChildDone {
    /// Total verified messages received.
    pub received: u64,
    /// Total verified payload bytes received.
    pub bytes: u64,
    /// Total verified fragmented messages received.
    pub fragmented: u64,
    /// Subscriber rolling digest.
    pub digest: u64,
    /// Subscriber client health counters.
    pub client_stats: ClientStats,
}

/// Terminal event sent by the child reader thread.
#[derive(Debug, Clone)]
pub enum ChildEvent {
    /// Subscriber drained and verified cleanly.
    Done(ChildDone),
    /// Subscriber encountered an error or oracle failure.
    Error {
        /// Machine readable rule name.
        rule: String,
        /// Human readable detail.
        detail: String,
    },
}

/// Shared live counters updated by the parent's stdout reader thread.
#[derive(Debug)]
pub struct ChildProgress {
    /// Latest verified received message count reported by the child.
    pub received: AtomicU64,
    /// Latest verified received byte count reported by the child.
    pub bytes: AtomicU64,
    /// Latest verified fragmented message count reported by the child.
    pub fragmented: AtomicU64,
    /// Latest rolling digest reported by the child.
    pub digest: AtomicU64,
    /// Set while `SoakConfig::pad_end_after` holds the drained child.
    #[cfg(feature = "test-hooks")]
    pub held: AtomicBool,
}

impl Default for ChildProgress {
    fn default() -> Self {
        Self {
            received: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            fragmented: AtomicU64::new(0),
            digest: AtomicU64::new(INITIAL_DIGEST),
            #[cfg(feature = "test-hooks")]
            held: AtomicBool::new(false),
        }
    }
}

/// Owns the re-exec'd Linux IPC child process and guarantees bounded reaping.
pub struct ChildGuard {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pid: u32,
    progress: Arc<ChildProgress>,
    events: Receiver<ChildEvent>,
    reader: Option<thread::JoinHandle<()>>,
}

impl ChildGuard {
    /// Spawns the re-exec'd child subscriber targeting admission directory `dir`.
    ///
    /// # Errors
    ///
    /// Returns an error if the current executable cannot be resolved or spawned.
    pub fn spawn(
        dir: &Path,
        seed: u64,
        drain_timeout: Duration,
        shutdown_timeout: Duration,
        idle: SoakIdle,
        stall_after: Option<u64>,
        pad_end_after: Option<u64>,
    ) -> Result<Self, String> {
        #[cfg(not(feature = "test-hooks"))]
        if stall_after.is_some() || pad_end_after.is_some() {
            return Err("fault injection refused without test-hooks feature".to_string());
        }
        let exe = std::env::current_exe().map_err(|cause| format!("current_exe: {cause}"))?;
        #[cfg(feature = "test-hooks")]
        let stall_spec = stall_after.map_or_else(|| "none".to_string(), |v| v.to_string());
        #[cfg(feature = "test-hooks")]
        let pad_end_spec = pad_end_after.map_or_else(|| "none".to_string(), |v| v.to_string());
        #[cfg(not(feature = "test-hooks"))]
        let (stall_spec, pad_end_spec) = ("none", "none");
        let spec = format!(
            "{seed}:{}:{}:{}:{stall_spec}:{pad_end_spec}:{}",
            drain_timeout.as_millis(),
            shutdown_timeout.as_millis(),
            idle.name(),
            dir.display()
        );
        let mut child = Command::new(exe)
            .args([
                "--exact",
                SOAK_CHILD_TEST,
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(SOAK_CHILD_ENV, spec)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|cause| format!("spawn soak child: {cause}"))?;

        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "soak child missing stdout".to_string())?;

        let progress = Arc::new(ChildProgress::default());
        let progress_bg = Arc::clone(&progress);
        let (tx, events) = channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                #[cfg(feature = "test-hooks")]
                if line == HELD_LINE {
                    progress_bg.held.store(true, Ordering::Release);
                }
                if let Some(at) = line.find(PROGRESS_PREFIX)
                    && let Some(start) = at.checked_add(PROGRESS_PREFIX.len())
                    && let Some(rest) = line.get(start..)
                {
                    let mut parts = rest.split_whitespace();
                    if let (Some(r), Some(b), Some(f), Some(d)) =
                        (parts.next(), parts.next(), parts.next(), parts.next())
                        && let (Ok(received), Ok(bytes), Ok(fragmented), Ok(digest)) = (
                            r.parse::<u64>(),
                            b.parse::<u64>(),
                            f.parse::<u64>(),
                            d.parse::<u64>(),
                        )
                    {
                        progress_bg.received.store(received, Ordering::Release);
                        progress_bg.bytes.store(bytes, Ordering::Release);
                        progress_bg.fragmented.store(fragmented, Ordering::Release);
                        progress_bg.digest.store(digest, Ordering::Release);
                    }
                } else if let Some(at) = line.find(DONE_PREFIX)
                    && let Some(start) = at.checked_add(DONE_PREFIX.len())
                    && let Some(rest) = line.get(start..)
                    && let Some(done) = parse_done_line(rest)
                {
                    progress_bg.received.store(done.received, Ordering::Release);
                    progress_bg.bytes.store(done.bytes, Ordering::Release);
                    progress_bg
                        .fragmented
                        .store(done.fragmented, Ordering::Release);
                    progress_bg.digest.store(done.digest, Ordering::Release);
                    let _ = tx.send(ChildEvent::Done(done));
                } else if let Some(at) = line.find(ERROR_PREFIX)
                    && let Some(start) = at.checked_add(ERROR_PREFIX.len())
                    && let Some(rest) = line.get(start..)
                {
                    let (rule, detail) = rest.split_once(' ').unwrap_or((rest, "child error"));
                    let _ = tx.send(ChildEvent::Error {
                        rule: rule.to_string(),
                        detail: detail.to_string(),
                    });
                }
            }
        });

        Ok(Self {
            child: Some(child),
            stdin,
            pid,
            progress,
            events,
            reader: Some(reader),
        })
    }

    /// Child process identifier.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Shared live progress counters.
    #[must_use]
    pub fn progress(&self) -> &Arc<ChildProgress> {
        &self.progress
    }

    /// Checks whether the child is still running or already sent an error event.
    ///
    /// # Errors
    ///
    /// Returns a [`Verdict`] if the child reported an error or exited early.
    pub fn check_alive(&mut self) -> Result<(), Verdict> {
        while let Ok(event) = self.events.try_recv() {
            if let ChildEvent::Error { rule, detail } = event {
                return Err(verdict_from_child_rule(&rule, detail));
            }
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                // Drain stdout completely before deciding so a structured child
                // error emitted right before exit is never masked.
                if let Some(reader) = self.reader.take() {
                    let _ = reader.join();
                }
                while let Ok(event) = self.events.try_recv() {
                    if let ChildEvent::Error { rule, detail } = event {
                        return Err(verdict_from_child_rule(&rule, detail));
                    }
                }
                Err(Verdict::Fail {
                    rule: "child_exited_early",
                    detail: format!("ipc subscriber child exited early with {status}"),
                })
            }
            Ok(None) => Ok(()),
            Err(cause) => Err(Verdict::Fail {
                rule: "child_wait_error",
                detail: format!("failed to poll ipc child status {cause}"),
            }),
        }
    }

    /// Signals the child to drain up to `accepted` messages and hold its
    /// subscription until stdin closes.
    pub fn request_drain(&mut self, accepted: u64) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = writeln!(stdin, "stop {accepted}");
            let _ = stdin.flush();
        }
    }

    /// Waits up to `drain_timeout` for the child's final report while keeping
    /// the child attached for end-of-run counter checks.
    ///
    /// # Errors
    ///
    /// Returns a [`Verdict`] on drain failure, child error or timeout.
    pub fn wait_done(&mut self, drain_timeout: Duration) -> Result<ChildDone, Verdict> {
        self.wait_done_checked(drain_timeout, || Ok(()))
    }

    /// Waits up to `drain_timeout` for the child's final report while invoking
    /// `on_tick` on bounded intervals and on completion.
    ///
    /// # Errors
    ///
    /// Returns a [`Verdict`] on clock invalidation, drain failure, child error
    /// or timeout.
    pub fn wait_done_checked<F>(
        &mut self,
        drain_timeout: Duration,
        mut on_tick: F,
    ) -> Result<ChildDone, Verdict>
    where
        F: FnMut() -> Result<(), Verdict>,
    {
        let deadline = Instant::now()
            .checked_add(drain_timeout)
            .unwrap_or_else(Instant::now);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self
                .events
                .recv_timeout(remaining.min(Duration::from_millis(20)))
            {
                Ok(ChildEvent::Done(done)) => {
                    if let Err(v) = on_tick() {
                        self.kill_and_reap();
                        return Err(v);
                    }
                    return Ok(done);
                }
                Ok(ChildEvent::Error { rule, detail }) => {
                    self.kill_and_reap();
                    let v = verdict_from_child_rule(&rule, detail);
                    if matches!(v, Verdict::Timeout { .. }) {
                        on_tick()?;
                    }
                    return Err(v);
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(v) = on_tick() {
                        self.kill_and_reap();
                        return Err(v);
                    }
                    if Instant::now() >= deadline {
                        self.kill_and_reap();
                        return Err(Verdict::Timeout {
                            detail: format!(
                                "ipc child did not finish draining within {} ms",
                                drain_timeout.as_millis()
                            ),
                        });
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.kill_and_reap();
                    return Err(Verdict::Fail {
                        rule: "child_disconnected",
                        detail: "ipc child closed stdout without sending final report".to_string(),
                    });
                }
            }
        }
    }

    /// Closes stdin to release the child subscriber and waits up to
    /// `shutdown_timeout` for clean process exit.
    ///
    /// # Errors
    ///
    /// Returns a [`Verdict`] if the child exits non-zero or exceeds
    /// `shutdown_timeout`.
    pub fn release_and_wait(&mut self, shutdown_timeout: Duration) -> Result<(), Verdict> {
        self.release_and_wait_checked(shutdown_timeout, || Ok(()))
    }

    /// Closes stdin to release the child subscriber and waits up to
    /// `shutdown_timeout` for clean process exit while invoking `on_tick` on
    /// bounded intervals.
    ///
    /// # Errors
    ///
    /// Returns a [`Verdict`] if the child exits non-zero, `on_tick` fails or
    /// shutdown exceeds `shutdown_timeout`.
    pub fn release_and_wait_checked<F>(
        &mut self,
        shutdown_timeout: Duration,
        mut on_tick: F,
    ) -> Result<(), Verdict>
    where
        F: FnMut() -> Result<(), Verdict>,
    {
        drop(self.stdin.take());
        let exit_start = Instant::now();
        if let Some(mut child) = self.child.take() {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if let Some(reader) = self.reader.take() {
                            let _ = reader.join();
                        }
                        if !status.success() {
                            return Err(Verdict::Fail {
                                rule: "child_exit_status",
                                detail: format!("ipc child exited with {status}"),
                            });
                        }
                        on_tick()?;
                        break;
                    }
                    Ok(None) => {
                        if let Err(v) = on_tick() {
                            let _ = child.kill();
                            let _ = child.wait();
                            if let Some(reader) = self.reader.take() {
                                let _ = reader.join();
                            }
                            return Err(v);
                        }
                        if exit_start.elapsed() >= shutdown_timeout {
                            let _ = child.kill();
                            let _ = child.wait();
                            if let Some(reader) = self.reader.take() {
                                let _ = reader.join();
                            }
                            return Err(Verdict::Timeout {
                                detail: format!(
                                    "ipc child did not exit within {} ms",
                                    shutdown_timeout.as_millis()
                                ),
                            });
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(cause) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(reader) = self.reader.take() {
                            let _ = reader.join();
                        }
                        return Err(Verdict::Fail {
                            rule: "child_wait_error",
                            detail: format!("failed to wait for ipc child {cause}"),
                        });
                    }
                }
            }
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        Ok(())
    }

    /// Forcefully terminates and reaps the child if still running.
    pub fn kill_and_reap(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Test-only helper that closes the parent stdin pipe without killing the
    /// child and waits up to `timeout` for the child process to exit on EOF.
    ///
    /// # Errors
    ///
    /// Returns an error if the child does not exit within `timeout` or waiting
    /// fails.
    #[cfg(feature = "test-hooks")]
    pub fn close_stdin_and_wait_exit(
        &mut self,
        timeout: Duration,
    ) -> Result<std::process::ExitStatus, String> {
        drop(self.stdin.take());
        let Some(mut child) = self.child.take() else {
            return Err("ipc child already reaped".to_string());
        };
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if let Some(reader) = self.reader.take() {
                        let _ = reader.join();
                    }
                    return Ok(status);
                }
                Ok(None) if started.elapsed() >= timeout => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(reader) = self.reader.take() {
                        let _ = reader.join();
                    }
                    return Err(format!(
                        "ipc child did not exit on stdin EOF within {} ms",
                        timeout.as_millis()
                    ));
                }
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(cause) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(reader) = self.reader.take() {
                        let _ = reader.join();
                    }
                    return Err(format!("wait for ipc child failed: {cause}"));
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

static ACTIVE_PRIVATE_DIRS: std::sync::OnceLock<std::sync::Mutex<Vec<PathBuf>>> =
    std::sync::OnceLock::new();

fn active_private_dirs() -> &'static std::sync::Mutex<Vec<PathBuf>> {
    ACTIVE_PRIVATE_DIRS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn register_private_dir(path: &Path) {
    if let Ok(mut dirs) = active_private_dirs().lock() {
        dirs.push(path.to_path_buf());
    }
}

fn unregister_private_dir(path: &Path) {
    if let Ok(mut dirs) = active_private_dirs().lock() {
        dirs.retain(|p| p != path);
    }
}

/// Removes any private admission directories currently owned by this process.
///
/// Invoked by the CLI absolute watchdog right before `std::process::exit(1)`,
/// where `Drop` destructors do not run. Uses `try_lock` so it cannot deadlock
/// and removes only exact directories created by [`PrivateDir::create`].
pub fn cleanup_active_private_dirs() {
    let paths = match active_private_dirs().try_lock() {
        Ok(mut dirs) => std::mem::take(&mut *dirs),
        Err(_) => return,
    };
    for path in paths {
        let _ = std::fs::remove_dir_all(&path);
    }
}

/// Private 0700 temporary directory removed on drop.
pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    /// Creates a new private 0700 admission directory under the system temp dir.
    ///
    /// # Errors
    ///
    /// Returns an error if creation fails.
    pub fn create() -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        static SEQ: AtomicU64 = AtomicU64::new(0);
        for _ in 0..10_000u32 {
            let path = std::env::temp_dir().join(format!(
                "karyos-bench-soak-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    register_private_dir(&path);
                    return Ok(Self { path });
                }
                Err(cause) if cause.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(cause) => {
                    return Err(format!("create private dir {}: {cause}", path.display()));
                }
            }
        }
        Err("exhausted unique private dir names".to_string())
    }

    /// Directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        unregister_private_dir(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Runs the Linux IPC soak child role when [`SOAK_CHILD_ENV`] is set.
#[must_use]
pub fn child() -> Option<Result<(), String>> {
    let spec = std::env::var(SOAK_CHILD_ENV).ok()?;
    Some(run_child(&spec))
}

fn run_child(spec: &str) -> Result<(), String> {
    let mut stdout = std::io::stdout();
    let mut parts = spec.splitn(7, ':');
    let (
        Some(seed_s),
        Some(drain_ms_s),
        Some(shutdown_ms_s),
        Some(idle_s),
        Some(stall_s),
        Some(pad_end_s),
        Some(dir_s),
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        let msg = format!("bad soak child spec {spec}");
        emit_error(&mut stdout, "child_setup", &msg);
        return Err(msg);
    };

    let seed: u64 = seed_s.parse().map_err(|cause| {
        let msg = format!("bad seed {seed_s}: {cause}");
        emit_error(&mut stdout, "child_setup", &msg);
        msg
    })?;
    let drain_ms: u64 = drain_ms_s.parse().map_err(|cause| {
        let msg = format!("bad drain timeout {drain_ms_s}: {cause}");
        emit_error(&mut stdout, "child_setup", &msg);
        msg
    })?;
    let shutdown_ms: u64 = shutdown_ms_s.parse().map_err(|cause| {
        let msg = format!("bad shutdown timeout {shutdown_ms_s}: {cause}");
        emit_error(&mut stdout, "child_setup", &msg);
        msg
    })?;
    let drain_timeout = Duration::from_millis(drain_ms);
    let shutdown_timeout = Duration::from_millis(shutdown_ms);
    let idle = SoakIdle::parse(idle_s).ok_or_else(|| {
        let msg = format!("bad idle strategy {idle_s}");
        emit_error(&mut stdout, "child_setup", &msg);
        msg
    })?;
    #[cfg(feature = "test-hooks")]
    let stall_after: Option<u64> = if stall_s == "none" {
        None
    } else {
        Some(stall_s.parse().map_err(|cause| {
            let msg = format!("bad stall count {stall_s}: {cause}");
            emit_error(&mut stdout, "child_setup", &msg);
            msg
        })?)
    };
    #[cfg(feature = "test-hooks")]
    let pad_end_after: Option<u64> = if pad_end_s == "none" {
        None
    } else {
        Some(pad_end_s.parse().map_err(|cause| {
            let msg = format!("bad pad end count {pad_end_s}: {cause}");
            emit_error(&mut stdout, "child_setup", &msg);
            msg
        })?)
    };
    #[cfg(not(feature = "test-hooks"))]
    if stall_s != "none" || pad_end_s != "none" {
        let msg =
            format!("fault injection {stall_s} {pad_end_s} refused without test-hooks feature");
        emit_error(&mut stdout, "child_setup", &msg);
        return Err(msg);
    }

    // Watch stdin for `stop <accepted>` and keep reading until EOF so the child
    // holds its subscription for end checks and exits if the parent dies.
    let stop_requested = Arc::new(AtomicBool::new(false));
    let parent_eof = Arc::new(AtomicBool::new(false));
    let target_accepted = Arc::new(AtomicU64::new(0));
    {
        let stop_bg = Arc::clone(&stop_requested);
        let eof_bg = Arc::clone(&parent_eof);
        let target_bg = Arc::clone(&target_accepted);
        thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in BufReader::new(stdin).lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix("stop ")
                    && let Ok(count) = rest.trim().parse::<u64>()
                {
                    target_bg.store(count, Ordering::Release);
                    stop_bg.store(true, Ordering::Release);
                }
            }
            eof_bg.store(true, Ordering::Release);
        });
    }

    let ctx = Context::builder()
        .dir(dir_s)
        .idle_strategy(idle.into_client_idle())
        .build()
        .map_err(|cause| {
            let msg = format!("client context: {cause}");
            emit_error(&mut stdout, "child_setup", &msg);
            msg
        })?;
    let mut client = Client::connect(ctx).map_err(|cause| {
        let msg = format!("client connect: {cause}");
        emit_error(&mut stdout, "child_setup", &msg);
        msg
    })?;
    let mut sub = client
        .add_subscription("karyos:ipc", StreamId::new(1))
        .map_err(|cause| {
            let msg = format!("add subscription: {cause}");
            emit_error(&mut stdout, "child_setup", &msg);
            msg
        })?;

    let mut oracle = Oracle::new(seed);
    let mut idle_count = 0u32;
    let mut last_beat = Instant::now();
    let mut last_progress = Instant::now();
    let mut last_reported_received = 0u64;
    let mut drain_started: Option<Instant> = None;

    loop {
        if let Err(msg) = check_parent_eof_before_done(
            parent_eof.load(Ordering::Acquire),
            stop_requested.load(Ordering::Acquire),
        ) {
            return Err(msg.to_string());
        }

        if last_beat.elapsed() >= Duration::from_millis(20) {
            let _ = client.poll();
            last_beat = Instant::now();
        }

        #[cfg(feature = "test-hooks")]
        {
            let stalled = stall_after.is_some_and(|limit| oracle.received() >= limit);
            if stalled {
                if oracle.received() > last_reported_received {
                    emit_progress(&mut stdout, &oracle);
                    last_reported_received = oracle.received();
                    last_progress = Instant::now();
                }
                thread::sleep(Duration::from_millis(10));
                if stop_requested.load(Ordering::Acquire) {
                    let started = *drain_started.get_or_insert_with(Instant::now);
                    if started.elapsed() >= drain_timeout {
                        emit_error(
                            &mut stdout,
                            "drain_timeout",
                            "stalled subscriber did not drain",
                        );
                        return Err("stalled subscriber did not drain".to_string());
                    }
                }
                continue;
            }
        }

        // Loaded before the poll: the stop is sent once the publisher has
        // stopped, so an empty poll after it has read all the publisher wrote,
        // padding included (karyos#1548).
        let draining = stop_requested.load(Ordering::Acquire);

        let mut verify_err = None;
        let summary = match sub.poll(
            |payload, _info| {
                if verify_err.is_none()
                    && let Err(failure) = oracle.verify(payload)
                {
                    verify_err = Some(failure);
                }
            },
            MessageLimit::new(64),
        ) {
            Ok(summary) => summary,
            Err(cause) => {
                let msg = format!("subscription poll failed {cause}");
                emit_error(&mut stdout, "poll_error", &msg);
                return Err(msg);
            }
        };

        if let Some(failure) = verify_err {
            emit_error(&mut stdout, failure.rule(), &failure.to_string());
            return Err(failure.to_string());
        }

        if let Some(detail) = check_poll_summary(&summary) {
            emit_error(&mut stdout, "poll_anomaly", &detail);
            return Err(detail);
        }

        if summary.delivered > 0 {
            idle_count = 0;
        } else {
            apply_idle(idle, &mut idle_count);
        }

        let first_delivery = oracle.received() > 0 && last_reported_received == 0;
        if first_delivery || last_progress.elapsed() >= Duration::from_millis(100) {
            emit_progress(&mut stdout, &oracle);
            last_reported_received = oracle.received();
            last_progress = Instant::now();
        }

        #[cfg(feature = "test-hooks")]
        if summary.delivered == 0 && pad_end_after.is_some_and(|limit| oracle.received() >= limit) {
            let _ = writeln!(stdout, "\n{HELD_LINE}");
            let _ = stdout.flush();
            while !stop_requested.load(Ordering::Acquire) && !parent_eof.load(Ordering::Acquire) {
                let _ = client.poll();
                thread::sleep(Duration::from_millis(1));
            }
        }

        if draining {
            let expected = target_accepted.load(Ordering::Acquire);
            // Poll until idle at or past target so any trailing duplicate is read
            // and rejected by the oracle rather than left unread.
            if oracle.received() >= expected && summary.delivered == 0 {
                break;
            }
            let started = *drain_started.get_or_insert_with(Instant::now);
            if started.elapsed() >= drain_timeout {
                let msg = format!(
                    "drain timed out received {} of {}",
                    oracle.received(),
                    expected
                );
                emit_error(&mut stdout, "drain_timeout", &msg);
                return Err(msg);
            }
        }
    }

    let _ = client.poll();
    let stats = ClientStats {
        late_grants_released: client.late_grants_released(),
        publication_releases_failed: client.publication_releases_failed(),
        subscription_releases_failed: client.subscription_releases_failed(),
        pending_releases: client.pending_releases(),
        images_refused: sub.images_refused(),
        image_changes_lost: sub.image_changes_lost(),
    };

    let _ = writeln!(
        stdout,
        "\n{DONE_PREFIX}{} {} {} {} {} {} {} {} {} {}",
        oracle.received(),
        oracle.bytes(),
        oracle.fragmented(),
        oracle.digest(),
        stats.late_grants_released,
        stats.publication_releases_failed,
        stats.subscription_releases_failed,
        stats.pending_releases,
        stats.images_refused,
        stats.image_changes_lost,
    );
    let _ = stdout.flush();

    // Hold the subscription until the parent finishes end-of-run counter checks
    // and closes stdin.
    let wait_start = Instant::now();
    while !parent_eof.load(Ordering::Acquire) && wait_start.elapsed() < shutdown_timeout {
        let _ = client.poll();
        thread::sleep(Duration::from_millis(5));
    }

    drop(sub);
    drop(client);
    Ok(())
}

fn check_parent_eof_before_done(
    parent_eof: bool,
    stop_requested: bool,
) -> Result<(), &'static str> {
    if !parent_eof {
        return Ok(());
    }
    if stop_requested {
        Err("parent closed stdin after stop before drain completed")
    } else {
        Err("parent closed stdin before stop")
    }
}

fn emit_progress(stdout: &mut std::io::Stdout, oracle: &Oracle) {
    let _ = writeln!(
        stdout,
        "\n{PROGRESS_PREFIX}{} {} {} {}",
        oracle.received(),
        oracle.bytes(),
        oracle.fragmented(),
        oracle.digest(),
    );
    let _ = stdout.flush();
}

fn check_poll_summary(summary: &karyos::SubscriptionPoll) -> Option<String> {
    if summary.stopped.is_some() || summary.stopped_at_seal {
        return Some(format!("unexpected poll stop {summary:?}"));
    }
    None
}

fn emit_error(stdout: &mut std::io::Stdout, rule: &str, detail: &str) {
    let clean = detail.replace(['\n', '\r'], " ");
    let _ = writeln!(stdout, "\n{ERROR_PREFIX}{rule} {clean}");
    let _ = stdout.flush();
}

fn parse_done_line(rest: &str) -> Option<ChildDone> {
    let mut parts = rest.split_whitespace();
    let next_u64 = |it: &mut std::str::SplitWhitespace<'_>| it.next()?.parse::<u64>().ok();
    let received = next_u64(&mut parts)?;
    let bytes = next_u64(&mut parts)?;
    let fragmented = next_u64(&mut parts)?;
    let digest = next_u64(&mut parts)?;
    let late_grants_released = next_u64(&mut parts)?;
    let publication_releases_failed = next_u64(&mut parts)?;
    let subscription_releases_failed = next_u64(&mut parts)?;
    let pending_releases = usize::try_from(next_u64(&mut parts)?).ok()?;
    let images_refused = next_u64(&mut parts)?;
    let image_changes_lost = next_u64(&mut parts)?;
    Some(ChildDone {
        received,
        bytes,
        fragmented,
        digest,
        client_stats: ClientStats {
            late_grants_released,
            publication_releases_failed,
            subscription_releases_failed,
            pending_releases,
            images_refused,
            image_changes_lost,
        },
    })
}

fn verdict_from_child_rule(rule: &str, detail: String) -> Verdict {
    let static_rule = match rule {
        "oracle_truncated" => "oracle_truncated",
        "oracle_gap" => "oracle_gap",
        "oracle_duplicate" => "oracle_duplicate",
        "oracle_reorder" => "oracle_reorder",
        "oracle_length" => "oracle_length",
        "oracle_checksum" => "oracle_checksum",
        "oracle_payload" => "oracle_payload",
        "poll_error" => "poll_error",
        "poll_anomaly" => "poll_anomaly",
        "child_setup" => "child_setup",
        "drain_timeout" => return Verdict::Timeout { detail },
        _ => "child_error",
    };
    Verdict::Fail {
        rule: static_rule,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_eof_before_done_exits_both_before_and_after_stop() {
        assert_eq!(check_parent_eof_before_done(false, false), Ok(()));
        assert_eq!(check_parent_eof_before_done(false, true), Ok(()));
        assert!(check_parent_eof_before_done(true, false).is_err());
        assert!(check_parent_eof_before_done(true, true).is_err());
    }
}
