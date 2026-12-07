// SPDX-License-Identifier: Apache-2.0

//! The operator's head signer for `karyosd --archive` (quantstratum-docs:
//! karyos/SPEC.md §8.4, "Signed heads and custody"; karyos#966).
//!
//! The private archival key never resides on the Archive host. The Archive
//! asks a signer the operator runs, on another host or in a key service,
//! through a program the operator names with `--archive-signer`: the
//! program is run as `<program> sign`, is given the head's signed bytes as
//! lowercase hex and a newline on its standard input, and answers the
//! 64-byte Ed25519 signature as 128 hex digits on its standard output. A
//! program that reaches a remote signer (over SSH, or a key service's
//! client) is the operator's choice; this module only speaks to it.
//!
//! The agent asks from its control path, which also runs the recorders, so
//! the program never runs on the asking thread: each request runs on its
//! own thread, and the signer answers [`SignerUnavailable`] until the
//! signature is there. One request is in flight at a time: a request for
//! another head, or one past [`SIGN_TIMEOUT`], ends the program (killed and
//! reaped) before a new one starts, and the program's answer is read up to
//! [`MAX_ANSWER`] bytes.
//!
//! Cleanup (karyos#1017) keeps ownership and identity:
//!
//! - **Ownership.** A request being ended is kept by the signer until its
//!   reaper runs: when the reaper thread cannot start, the request stays
//!   in the signer, which tries again on the next ask and starts no new
//!   program meanwhile. Its child and worker are never dropped unended.
//! - **Cancellable I/O** (Linux). The worker reads the program's output without
//!   blocking, polling it with a short timeout and a cancel flag, so a
//!   descendant that holds the output open outside the group cannot keep
//!   the worker, and so the reaper, alive: cancelled, the worker ends.
//! - **Identity** (Linux, through `karyos_sys::child`; elsewhere success
//!   is read with `try_wait` and the output read blocks). The program is
//!   never reaped before its group is signalled: success is read with `waitid(WNOWAIT)`, which leaves it a
//!   zombie, and the reaper kills its group first and reaps it after. A
//!   group whose leader is unreaped cannot be reused, so the kill never
//!   reaches another group.
//!
//! The custody is [`Custody::Declared`]: a signature coming from another
//! host does not by itself prove custody separation.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use karyos_archive::integrity::Digest;
use karyos_archive::integrity::signing::{HeadSigner, SignerUnavailable};
use karyos_archive::integrity::trust::{
    ChainHead, Custody, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, key_id,
};

/// How long one signing request may take before it is asked again.
pub const SIGN_TIMEOUT: Duration = Duration::from_secs(60);

/// The most of a program's answer read: 128 hex digits and a line end,
/// with room for a carriage return and spaces.
pub const MAX_ANSWER: u64 = 256;

/// How long the worker waits for output before it looks at its cancel
/// flag again.
const READ_TICK: Duration = Duration::from_millis(10);

/// A request in flight: its program, which this request kills and reaps.
struct Request {
    bytes: Vec<u8>,
    since: Instant,
    child: Child,
    answer: Receiver<Option<[u8; SIGNATURE_LENGTH]>>,
    worker: std::thread::JoinHandle<()>,
    /// Set to stop the worker's I/O.
    cancel: Arc<AtomicBool>,
    /// The program was reaped already (off Linux, by `try_wait`): its
    /// group id may have been reused, so the group is not signalled
    /// (karyos#1084).
    reaped: bool,
}

/// Kills `child`'s process group. On Linux the leader is still unreaped
/// here, so the group id is still its (`karyos_sys::child`); elsewhere
/// through `kill`.
fn kill_group(child: &Child) {
    #[cfg(target_os = "linux")]
    let _ = karyos_sys::child::kill_group(child);
    #[cfg(all(unix, not(target_os = "linux")))]
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .stderr(Stdio::null())
        .status();
}

/// Ends `child` and everything it started, and joins `worker`: the group
/// is killed while its leader is still unreaped, then the leader is
/// reaped and the worker, cancelled, joined. A leader already `reaped`
/// is not signalled through its group, whose id may be another's now
/// (karyos#1084): only a leader that exited successfully after its
/// output closed is reaped early, so nothing of it still holds the pipe.
fn end(mut child: Child, worker: std::thread::JoinHandle<()>, cancel: &AtomicBool, reaped: bool) {
    cancel.store(true, Ordering::Release);
    if !reaped {
        kill_group(&child);
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = worker.join();
}

impl Request {
    /// Ends the program and everything it started, off the asking thread,
    /// on a reaper: [`end`]. Returns the reaper, or the request itself
    /// when no reaper thread could start, so it is never dropped unended
    /// (`None` only if the thread took it and still failed to report).
    fn end(self) -> Result<std::thread::JoinHandle<()>, Option<Self>> {
        let cancel = Arc::clone(&self.cancel);
        cancel.store(true, Ordering::Release);
        // The request is moved into the thread only once it exists.
        let slot = Arc::new(std::sync::Mutex::new(Some(self)));
        let taken = Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("karyosd-signer-reaper".to_owned())
            .spawn(move || {
                let request = taken
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(request) = request {
                    end(
                        request.child,
                        request.worker,
                        &request.cancel,
                        request.reaped,
                    );
                }
            });
        match spawned {
            Ok(reaper) => Ok(reaper),
            // No thread ran, so the request is still in the slot.
            Err(_) => Err(slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()),
        }
    }

    /// Whether the program has exited successfully, read without reaping
    /// it (`waitid` with `WNOWAIT`): its group id stays its own until the
    /// reaper has signalled the group.
    ///
    /// Elsewhere than Linux it is read with `try_wait`, which reaps: the
    /// identity guarantee is Linux's, where `karyosd` runs.
    fn succeeded(&mut self) -> Option<bool> {
        #[cfg(target_os = "linux")]
        return karyos_sys::child::exited_unreaped(&self.child);
        #[cfg(not(target_os = "linux"))]
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                Some(status.success())
            }
            Ok(None) => None,
            Err(_) => Some(false),
        }
    }
}

/// A head signer that runs the operator's signing program.
pub struct CommandSigner {
    program: PathBuf,
    key_id: Digest,
    request: Option<Request>,
    /// The reaper of the last request ended: a new program starts only
    /// once it has finished, so at most one program, worker and reaper
    /// exist at a time.
    reaper: Option<std::thread::JoinHandle<()>>,
    /// A request being ended whose reaper could not start yet: kept, and
    /// retried on the next ask (karyos#1017).
    retiring: Option<Request>,
}

impl Drop for CommandSigner {
    /// The program of a request still in flight ends with the signer; one
    /// no reaper could take is ended here, its worker cancelled first so
    /// the join is bounded.
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            self.retire(request);
        }
        if let Some(request) = self.retiring.take() {
            end(
                request.child,
                request.worker,
                &request.cancel,
                request.reaped,
            );
        }
    }
}

impl std::fmt::Debug for CommandSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandSigner")
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

impl CommandSigner {
    /// A signer running `program`, which signs with the key whose public
    /// key is `public`.
    #[must_use]
    pub fn new(program: PathBuf, public: &[u8; PUBLIC_KEY_LENGTH]) -> Self {
        Self {
            program,
            key_id: key_id(public),
            request: None,
            reaper: None,
            retiring: None,
        }
    }

    /// Starts the program for `bytes`: its input is written and its
    /// answer read on their own thread, never the asking one.
    /// Ends `request` through its reaper, kept until it finishes; a
    /// request no reaper could take is kept to be retried.
    fn retire(&mut self, request: Request) {
        match request.end() {
            Ok(reaper) => self.reaper = Some(reaper),
            Err(kept) => self.retiring = kept,
        }
    }

    /// Retries ending a request whose reaper could not start.
    fn retry_retire(&mut self) {
        if self
            .reaper
            .as_ref()
            .is_some_and(|reaper| !reaper.is_finished())
        {
            return;
        }
        if let Some(request) = self.retiring.take() {
            self.retire(request);
        }
    }

    fn start(&mut self, bytes: Vec<u8>) {
        if self.retiring.is_some()
            || self
                .reaper
                .as_ref()
                .is_some_and(|reaper| !reaper.is_finished())
        {
            // The last program is still being ended: no second one yet.
            return;
        }
        self.reaper = None;
        let mut command = Command::new(&self.program);
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let Ok(mut child) = command
            .arg("sign")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return;
        };
        // The output is read without blocking, so the worker can be
        // cancelled whoever holds the pipe open.
        #[cfg(target_os = "linux")]
        let nonblocking = karyos_sys::child::set_nonblocking(&stdout);
        // Elsewhere the read blocks, and ends when the output closes.
        #[cfg(not(target_os = "linux"))]
        let nonblocking: std::io::Result<()> = Ok(());
        let (sender, answer) = mpsc::sync_channel(1);
        let input = hex(&bytes);
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let started = nonblocking.is_ok().then(|| {
            std::thread::Builder::new()
                .name("karyosd-signer".to_owned())
                .spawn(move || {
                    let _ = sender.send(exchange(stdin, stdout, &input, &stop));
                })
        });
        if let Some(Ok(worker)) = started {
            self.request = Some(Request {
                bytes,
                since: Instant::now(),
                child,
                answer,
                worker,
                cancel,
                reaped: false,
            });
        } else {
            // No worker holds the pipes: the group is ended here, its
            // leader reaped only after.
            kill_group(&child);
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Writes `input` and a newline to the program, then reads its answer, at
/// most [`MAX_ANSWER`] bytes: the signature it states, or `None`. It ends
/// when the output closes, or once `cancel` is set, whoever holds the
/// output open.
fn exchange(
    mut stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    input: &str,
    cancel: &AtomicBool,
) -> Option<[u8; SIGNATURE_LENGTH]> {
    stdin.write_all(input.as_bytes()).ok()?;
    stdin.write_all(b"\n").ok()?;
    drop(stdin);
    answer(Cancellable {
        output: stdout,
        cancel,
    })
}

/// A non-blocking output read as a blocking one until `cancel` is set:
/// then it reads as an error, so the reader ends.
struct Cancellable<'a> {
    output: std::process::ChildStdout,
    cancel: &'a AtomicBool,
}

impl Read for Cancellable<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.cancel.load(Ordering::Acquire) {
                // Not `Interrupted`, which a reader retries.
                return Err(std::io::Error::other("cancelled"));
            }
            match self.output.read(buf) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    #[cfg(target_os = "linux")]
                    karyos_sys::child::wait_readable(&self.output, READ_TICK);
                    #[cfg(not(target_os = "linux"))]
                    std::thread::sleep(READ_TICK);
                }
                other => return other,
            }
        }
    }
}

/// The signature a program's output states: read up to one byte past
/// [`MAX_ANSWER`], so an output longer than that is refused before it is
/// trimmed or parsed, never a prefix taken for the answer.
fn answer(output: impl Read) -> Option<[u8; SIGNATURE_LENGTH]> {
    let mut text = String::new();
    output
        .take(MAX_ANSWER.checked_add(1)?)
        .read_to_string(&mut text)
        .ok()?;
    if u64::try_from(text.len()).ok()? > MAX_ANSWER {
        return None;
    }
    signature(text.trim())
}

/// `bytes` as lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The signature 128 hex digits state.
fn signature(text: &str) -> Option<[u8; SIGNATURE_LENGTH]> {
    let mut out = [0u8; SIGNATURE_LENGTH];
    if text.len() != SIGNATURE_LENGTH.checked_mul(2)? {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

impl HeadSigner for CommandSigner {
    fn key_id(&self) -> Digest {
        self.key_id
    }

    fn custody(&self) -> Custody {
        Custody::Declared
    }

    fn sign(&mut self, head: &ChainHead) -> Result<[u8; SIGNATURE_LENGTH], SignerUnavailable> {
        let bytes = head.signed_bytes(self.custody());
        self.retry_retire();
        if let Some(mut request) = self.request.take() {
            if request.bytes != bytes {
                // Another head: this request ends, killed and reaped,
                // before the new one starts.
                self.retire(request);
            } else {
                match request.answer.try_recv() {
                    // An answer: it counts once the program has exited
                    // successfully, checked without blocking the asker.
                    // Peeked, not reaped: the reaper signals the group
                    // before it reaps the leader (karyos#1017).
                    Ok(Some(signature)) => match request.succeeded() {
                        Some(true) => {
                            self.retire(request);
                            return Ok(signature);
                        }
                        None if request.since.elapsed() < SIGN_TIMEOUT => {
                            // Not exited yet: keep the answer for the next
                            // ask by putting it back.
                            let (sender, answer) = mpsc::sync_channel(1);
                            let _ = sender.send(Some(signature));
                            request.answer = answer;
                            self.request = Some(request);
                            return Err(SignerUnavailable);
                        }
                        _ => self.retire(request),
                    },
                    Ok(None) | Err(TryRecvError::Disconnected) => self.retire(request),
                    Err(TryRecvError::Empty) if request.since.elapsed() >= SIGN_TIMEOUT => {
                        self.retire(request);
                    }
                    Err(TryRecvError::Empty) => {
                        self.request = Some(request);
                        return Err(SignerUnavailable);
                    }
                }
            }
        }
        self.start(bytes);
        Err(SignerUnavailable)
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "tests, as ADR-0007 allows"
    )]

    use super::*;

    fn head() -> ChainHead {
        ChainHead {
            archive_id: [7; 32],
            journal_id: 1,
            counter: 3,
            digest: [5; 32],
        }
    }

    /// A program that answers a fixed signature, after checking it was
    /// asked to sign the head's bytes.
    fn program(dir: &std::path::Path, expected: &str, answer: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("signer");
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = sign ] || exit 2\nread input\n[ \"$input\" = \"{expected}\" ] || exit 3\necho {answer}\n"
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        settle(&path);
        path
    }

    /// Waits until `path`, just written, can be executed (karyos#1063).
    /// A test thread that forks while another holds the file open for
    /// writing gives its child a copy of that descriptor until the child
    /// execs, and an exec of the file meanwhile fails with `ETXTBSY`. The
    /// probe runs the program with the argument `probe`, which every test
    /// program answers by exiting at once.
    fn settle(path: &std::path::Path) {
        let start = Instant::now();
        loop {
            match Command::new(path)
                .arg("probe")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    let _ = child.wait();
                    return;
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && start.elapsed() < Duration::from_secs(10) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{} does not run: {error}", path.display()),
            }
        }
    }

    fn dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("karyosd-signer-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ask(signer: &mut CommandSigner) -> Result<[u8; SIGNATURE_LENGTH], SignerUnavailable> {
        let start = Instant::now();
        loop {
            match signer.sign(&head()) {
                Err(SignerUnavailable) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other,
            }
        }
    }

    #[test]
    fn the_program_signs_the_heads_bytes_off_the_asking_thread() {
        let dir = dir("signs");
        let expected = hex(&head().signed_bytes(Custody::Declared));
        let answer = "ab".repeat(SIGNATURE_LENGTH);
        let mut signer = CommandSigner::new(program(&dir, &expected, &answer), &[3; 32]);
        // The first ask only starts the request.
        assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
        assert_eq!(ask(&mut signer), Ok([0xab; SIGNATURE_LENGTH]));
        assert_eq!(signer.key_id(), key_id(&[3; 32]));
        assert_eq!(signer.custody(), Custody::Declared);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failing_or_malformed_answer_is_unavailable() {
        let dir = dir("fails");
        let mut signer = CommandSigner::new(program(&dir, "not these bytes", "00"), &[3; 32]);
        let _ = signer.sign(&head());
        std::thread::sleep(Duration::from_millis(300));
        // The failed request is dropped and asked again: still unavailable.
        assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
        assert_eq!(signature("zz"), None);
        assert_eq!(signature(&"0".repeat(127)), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// A program from `script`'s body, run as `sh`.
    fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ \"$1\" = probe ] && exit 0\n{body}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        settle(&path);
        path
    }

    /// The helpers a test starts, by the files they write their pids to:
    /// each one still running when the guard drops, a panic's unwind
    /// included, is killed with the process group it leads (karyos#1406).
    /// Only the helper itself (PR #1423 review): a process that holds its
    /// pid but started after the pid file was written is another one the
    /// pid went to once the helper ended, and is left alone; so is a
    /// process whose start cannot be read, and the guard never panics.
    /// A helper the test ended itself, or whose pid file is not written
    /// yet, is left alone too. A helper left alone, and one whose test
    /// binary is killed, which runs no drop, ends by its own bound
    /// ([`HELPER_ROUNDS`]).
    struct Helpers(Vec<PathBuf>);

    impl Helpers {
        fn new(pid_files: &[&std::path::Path]) -> Self {
            Self(pid_files.iter().map(|path| path.to_path_buf()).collect())
        }
    }

    impl Drop for Helpers {
        fn drop(&mut self) {
            for path in &self.0 {
                let (Ok(pid), Ok(written)) = (
                    std::fs::read_to_string(path),
                    std::fs::metadata(path).and_then(|meta| meta.modified()),
                ) else {
                    continue;
                };
                let pid = pid.trim();
                if !pid.is_empty()
                    && pid.bytes().all(|byte| byte.is_ascii_digit())
                    && is_the_helper(started(pid), written)
                {
                    end(pid);
                }
            }
        }
    }

    /// When the process that holds a pid started, as far as the host
    /// tells (PR #1423 review).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Started {
        /// No process holds the pid, or a zombie nobody has reaped yet,
        /// which a host with no reaper for orphans keeps.
        Ended,
        /// A running process, started then.
        At(std::time::SystemTime),
        /// Not readable: `ps` did not run, or `/proc` gave no stat line
        /// for a process that is there.
        Unknown,
    }

    /// How much later than its pid file a process may seem to have
    /// started and still be the helper, which writes its pid once it runs:
    /// the start times read are whole seconds (Linux's boot time, the
    /// elapsed time `ps` gives). A pid comes back only after the host has
    /// given out every other one in turn, never within this.
    const START_SLACK: Duration = Duration::from_secs(2);

    /// Whether the process `started` describes is the helper whose pid
    /// file was written at `written`: running, and started no later than
    /// that, within [`START_SLACK`]. An ended or unreadable one is not.
    fn is_the_helper(started: Started, written: std::time::SystemTime) -> bool {
        match started {
            Started::At(at) => written
                .checked_add(START_SLACK)
                .is_some_and(|latest| at <= latest),
            Started::Ended | Started::Unknown => false,
        }
    }

    /// Kills process `pid` and the process group it leads, if it leads
    /// one. The shell's own `kill` takes a negative pid for the group on
    /// every host.
    fn end(pid: &str) {
        let _ = Command::new("sh")
            .args(["-c", "kill -s KILL -- \"-$0\"; kill -s KILL \"$0\"", pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// The rounds of 0.05 s a helper waits for its `go` file before it
    /// gives up: about two minutes, far above the ten-second waits of the
    /// test that writes the file (karyos#1406). A helper whose test binary
    /// is killed, so no guard ends it, still ends by this bound. A check of
    /// its parent would not do: the helper is there to outlive its parent
    /// ([`a_program_left_by_an_exit_is_not_ended_by_it`]).
    const HELPER_ROUNDS: u32 = 2400;

    /// karyos#1406: a helper registered with [`Helpers`] is gone once a
    /// test body that panics has unwound.
    #[test]
    fn a_helper_is_ended_when_its_test_panics() {
        let dir = dir("guarded");
        let pid = dir.join("pid");
        let program = script(
            &dir,
            "helper",
            &format!("echo $$ > {}\nexec sleep 60", pid.display()),
        );
        let mut child = Command::new(&program)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let unwound = std::panic::catch_unwind(|| {
            let _helpers = Helpers::new(&[&pid]);
            let _ = wait_for(&pid);
            panic!("the test body fails");
        });
        assert!(unwound.is_err());
        // The helper is this child (its script execs into `sleep`): polled
        // as the child, so the check needs no `ps` (PR #1423 review).
        assert_eq!(
            std::fs::read_to_string(&pid).unwrap().trim(),
            child.id().to_string()
        );
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            child.try_wait().unwrap().is_some(),
            "the helper outlived its test"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#966 review P2: a request for another head ends the program
    /// still running for the first, killed and reaped, before the next.
    #[test]
    fn a_request_for_another_head_ends_the_running_program() {
        let dir = dir("replaced");
        let pid = dir.join("pid");
        let _helpers = Helpers::new(&[&pid]);
        let program = script(
            &dir,
            "slow",
            &format!("echo $$ > {}\nexec sleep 30", pid.display()),
        );
        let mut signer = CommandSigner::new(program, &[3; 32]);
        assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
        let start = Instant::now();
        while !pid.exists() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        let first = std::fs::read_to_string(&pid).unwrap().trim().to_owned();
        let other = ChainHead {
            counter: 4,
            ..head()
        };
        assert_eq!(signer.sign(&other), Err(SignerUnavailable));
        // The first program is ended off the asking thread, by its
        // reaper: `kill -0` soon finds no such process.
        let alive = || {
            Command::new("kill")
                .args(["-0", &first])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        let start = Instant::now();
        while alive() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!alive(), "the first program still runs");
        drop(signer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Makes [`a_process_that_exits_with_requests_in_flight`] the process
    /// that exits: the directory of its two programs.
    const EXITING: &str = "KARYOSD_SIGNER_TEST_EXITS";

    /// The process of [`a_program_left_by_an_exit_is_not_ended_by_it`]:
    /// it asks two programs to sign and exits while both run, with no
    /// destructor, as `karyosd` exits at its startup deadline with its
    /// Archive's start left behind (karyos#1355). Without the variable it
    /// does nothing.
    #[test]
    fn a_process_that_exits_with_requests_in_flight() {
        let Some(dir) = std::env::var_os(EXITING) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let mut answering = CommandSigner::new(dir.join("answering"), &[3; 32]);
        let mut silent = CommandSigner::new(dir.join("silent"), &[3; 32]);
        assert_eq!(answering.sign(&head()), Err(SignerUnavailable));
        assert_eq!(silent.sign(&head()), Err(SignerUnavailable));
        let _ = wait_for(&dir.join("answering.pid"));
        let _ = wait_for(&dir.join("silent.pid"));
        std::process::exit(0);
    }

    /// When the process holding `pid` started ([`Started`]). On Linux from
    /// `/proc`: a stat that is not there is an ended process, any other
    /// failure to read or parse it unknown. Elsewhere from `ps`: no line is
    /// an ended process, and a `ps` that does not run is unknown.
    fn started(pid: &str) -> Started {
        #[cfg(target_os = "linux")]
        {
            let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => stat,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Started::Ended;
                }
                Err(_) => return Started::Unknown,
            };
            let Some((_, rest)) = stat.rsplit_once(") ") else {
                return Started::Unknown;
            };
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.first().is_some_and(|state| state.starts_with('Z')) {
                return Started::Ended;
            }
            // Field 22, the start in clock ticks since boot; USER_HZ is
            // 100 on every Linux the tests run on.
            let ticks = fields.get(19).and_then(|ticks| ticks.parse::<u64>().ok());
            let boot = std::fs::read_to_string("/proc/stat").ok().and_then(|stat| {
                stat.lines()
                    .find_map(|line| line.strip_prefix("btime ")?.trim().parse::<u64>().ok())
            });
            match (ticks, boot) {
                (Some(ticks), Some(boot)) => std::time::UNIX_EPOCH
                    .checked_add(Duration::from_secs(boot))
                    .and_then(|at| at.checked_add(Duration::from_millis(ticks.saturating_mul(10))))
                    .map_or(Started::Unknown, Started::At),
                _ => Started::Unknown,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let Ok(output) = Command::new("ps")
                .args(["-o", "stat=,etime=", "-p", pid])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            else {
                return Started::Unknown;
            };
            let text = String::from_utf8_lossy(&output.stdout);
            let words: Vec<&str> = text.split_whitespace().collect();
            match words.as_slice() {
                [] => Started::Ended,
                [state, ..] if state.starts_with('Z') => Started::Ended,
                [_, elapsed] => seconds(elapsed)
                    .and_then(|elapsed| {
                        std::time::SystemTime::now().checked_sub(Duration::from_secs(elapsed))
                    })
                    .map_or(Started::Unknown, Started::At),
                _ => Started::Unknown,
            }
        }
    }

    /// The seconds of an elapsed time as `ps` gives it, `[[dd-]hh:]mm:ss`.
    #[cfg(not(target_os = "linux"))]
    fn seconds(elapsed: &str) -> Option<u64> {
        let (days, clock) = match elapsed.split_once('-') {
            Some((days, clock)) => (days.parse::<u64>().ok()?, clock),
            None => (0, elapsed),
        };
        let mut seconds = 0u64;
        for part in clock.split(':') {
            seconds = seconds
                .checked_mul(60)?
                .checked_add(part.parse::<u64>().ok()?)?;
        }
        seconds.checked_add(days.checked_mul(86_400)?)
    }

    /// Whether process `pid` has ended, for a test's own checks, where a
    /// start that cannot be read fails the test.
    fn ended(pid: &str) -> bool {
        match started(pid) {
            Started::Ended => true,
            Started::At(_) => false,
            Started::Unknown => panic!("the state of process {pid} cannot be read"),
        }
    }

    /// PR #1423 review: the guard kills only the helper. A process that
    /// holds the helper's pid but started after its pid file was written
    /// (the pid went to it once the helper ended) is left running; one
    /// that started before, the helper, is ended with its group. An ended
    /// or unreadable process is not the helper, and a start within
    /// [`START_SLACK`] of the file still is.
    #[test]
    fn the_guard_kills_only_the_helper_that_wrote_its_pid() {
        use std::os::unix::process::CommandExt as _;

        let now = std::time::SystemTime::now();
        let second = Duration::from_secs(1);
        assert!(is_the_helper(Started::At(now - second), now));
        assert!(is_the_helper(Started::At(now + second), now));
        assert!(!is_the_helper(Started::At(now + 3 * second), now));
        assert!(!is_the_helper(Started::Ended, now));
        assert!(!is_the_helper(Started::Unknown, now));

        let dir = dir("reused");
        let pid = dir.join("pid");
        for (reused, survives) in [(true, true), (false, false)] {
            let mut process = Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            std::fs::write(&pid, format!("{}\n", process.id())).unwrap();
            if reused {
                // Written a minute before the process started: the helper
                // that wrote it ended, and its pid went to this process.
                std::fs::File::options()
                    .write(true)
                    .open(&pid)
                    .unwrap()
                    .set_modified(now - 60 * second)
                    .unwrap();
            }
            drop(Helpers::new(&[&pid]));
            let start = Instant::now();
            while process.try_wait().unwrap().is_none()
                && start.elapsed() < Duration::from_millis(if survives { 300 } else { 10_000 })
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let status = process.try_wait().unwrap();
            assert_eq!(status.is_none(), survives, "reused {reused}: {status:?}");
            let _ = process.kill();
            let _ = process.wait();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1355: `karyosd` exits at its startup deadline without waiting
    /// for its Archive's start. The agent asks its signer only from its
    /// duty loop, which begins when its start has reported, so a program
    /// can be running at that exit only when the deadline falls between
    /// that report and the daemon's next duty cycle. What becomes of it
    /// then is what this test shows, with a process that exits while two
    /// programs run: the exit ends neither, since each is in a process
    /// group of its own and nothing signals it. One that answers ends at
    /// its answer; one that waits and never answers stays, an orphan that
    /// no timeout of the daemon ends any more, as after a crash.
    #[test]
    fn a_program_left_by_an_exit_is_not_ended_by_it() {
        let dir = dir("left");
        let go = dir.join("go");
        let _helpers = Helpers::new(&[&dir.join("answering.pid"), &dir.join("silent.pid")]);
        script(
            &dir,
            "answering",
            &format!(
                "read input\necho $$ > {}\nrounds=0\nwhile [ ! -e {} ]; do\n[ $rounds -lt {HELPER_ROUNDS} ] || exit 1\nrounds=$((rounds + 1))\nsleep 0.05\ndone\necho {}",
                dir.join("answering.pid").display(),
                go.display(),
                "ab".repeat(SIGNATURE_LENGTH)
            ),
        );
        script(
            &dir,
            "silent",
            &format!(
                "echo $$ > {}\nexec sleep 60",
                dir.join("silent.pid").display()
            ),
        );
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "archive_signer::tests::a_process_that_exits_with_requests_in_flight",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(EXITING, &dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{status:?}");
        let answering = wait_for(&dir.join("answering.pid"));
        let silent = wait_for(&dir.join("silent.pid"));

        // The process is gone and both programs run on.
        assert!(
            !ended(&answering),
            "the answering program ended with the exit"
        );
        assert!(!ended(&silent), "the silent program ended with the exit");

        // The one that answers ends there: nobody reads its answer.
        std::fs::write(&go, "").unwrap();
        let start = Instant::now();
        while !ended(&answering) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ended(&answering), "the answering program still runs");

        // The one that never answers is still there; the test ends it.
        assert!(!ended(&silent), "the silent program ended by itself");
        let killed = Command::new("kill")
            .args(["-KILL", &silent])
            .status()
            .unwrap();
        assert!(killed.success());
        let start = Instant::now();
        while !ended(&silent) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ended(&silent));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#966 review P2: an answer is read up to `MAX_ANSWER` bytes; a
    /// program that prints more is unavailable, not read without bound.
    #[test]
    fn an_oversized_answer_is_not_a_signature() {
        let dir = dir("oversized");
        let program = script(
            &dir,
            "loud",
            "read input\nhead -c 100000 /dev/zero | tr '\\0' a\necho",
        );
        let mut signer = CommandSigner::new(program, &[3; 32]);
        let _ = signer.sign(&head());
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(signer);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// karyos#966 review P2: an answer longer than `MAX_ANSWER` is refused
    /// by its length, even when it starts with a valid signature.
    #[test]
    fn an_answer_past_the_limit_is_refused_by_length() {
        let valid = "ab".repeat(SIGNATURE_LENGTH);
        assert_eq!(
            answer(format!("{valid}\n").as_bytes()),
            Some([0xab; SIGNATURE_LENGTH])
        );
        let at_limit = format!("{valid}{}", " ".repeat(256 - valid.len()));
        assert_eq!(at_limit.len(), 256);
        assert_eq!(answer(at_limit.as_bytes()), Some([0xab; SIGNATURE_LENGTH]));
        let past = format!("{at_limit} ");
        assert_eq!(answer(past.as_bytes()), None);
    }
    /// Waits for `reaper` to finish, at most ten seconds.
    fn finished(reaper: std::thread::JoinHandle<()>) {
        let start = Instant::now();
        while !reaper.is_finished() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(reaper.is_finished(), "the cleanup did not finish");
        reaper.join().unwrap();
    }

    /// A wrapper that signs `other`'s bytes at once and, for any other
    /// head, writes its pid to `pid` and runs `hold` holding its output.
    fn wrapper(
        dir: &std::path::Path,
        pid: &std::path::Path,
        other: &ChainHead,
        hold: &str,
    ) -> PathBuf {
        let expected = hex(&other.signed_bytes(Custody::Declared));
        let answer = "cd".repeat(SIGNATURE_LENGTH);
        script(
            dir,
            "wrapper",
            &format!(
                "read input\nif [ \"$input\" = \"{expected}\" ]; then echo {answer}; exit 0; fi\necho $$ > {}\n{hold}",
                pid.display()
            ),
        )
    }

    fn wait_for(path: &std::path::Path) -> String {
        let start = Instant::now();
        while !path.exists() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(200));
        std::fs::read_to_string(path).unwrap().trim().to_owned()
    }

    /// karyos#966 review P2, and karyos#1017's P3: a signer program whose
    /// own child keeps its output open is ended with its whole process
    /// group, off the asking thread, within a bound, and a replacement
    /// request then signs. Nothing here depends on the host reaping
    /// orphans: the test asserts the cleanup finished and the next request
    /// ran, not that no zombie of the group remains.
    #[test]
    fn a_wrapper_whose_child_holds_the_output_is_ended_with_its_group() {
        let dir = dir("group");
        let pid = dir.join("pid");
        let _helpers = Helpers::new(&[&pid]);
        let other = ChainHead {
            counter: 4,
            ..head()
        };
        let program = wrapper(&dir, &pid, &other, "sleep 60 &\nsleep 60");
        let mut signer = CommandSigner::new(program, &[3; 32]);
        assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
        let _ = wait_for(&pid);
        // Another head replaces the request: the asking thread returns at
        // once, and the reaper ends the group.
        let asked = Instant::now();
        assert_eq!(signer.sign(&other), Err(SignerUnavailable));
        assert!(
            asked.elapsed() < Duration::from_secs(1),
            "the asker blocked"
        );
        finished(signer.reaper.take().unwrap());
        // The replacement starts and signs.
        let start = Instant::now();
        let signed = loop {
            match signer.sign(&other) {
                Err(SignerUnavailable) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => break result,
            }
        };
        assert_eq!(signed, Ok([0xcd; SIGNATURE_LENGTH]));
        drop(signer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1017 P2: a descendant in a session of its own, outside the
    /// signer's group, keeps the output open after the group is killed.
    /// The worker's read is cancelled, so the cleanup still finishes and a
    /// replacement request runs; retries are never blocked by the pipe.
    /// Linux only: elsewhere the output read blocks until every holder
    /// closes it, as the module doc says (karyos#1091).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_descendant_outside_the_group_cannot_block_the_cleanup() {
        let dir = dir("escaped");
        let pid = dir.join("pid");
        let escaped = dir.join("escaped");
        let _helpers = Helpers::new(&[&pid, &escaped]);
        let other = ChainHead {
            counter: 4,
            ..head()
        };
        let hold = format!(
            "perl -e 'use POSIX; POSIX::setsid(); open(my $f, \">\", \"{}\"); print $f \"$$\\n\"; close $f; exec \"sleep\", \"60\"' &\nsleep 60",
            escaped.display()
        );
        let program = wrapper(&dir, &pid, &other, &hold);
        let mut signer = CommandSigner::new(program, &[3; 32]);
        assert_eq!(signer.sign(&head()), Err(SignerUnavailable));
        let _ = wait_for(&pid);
        let escaped_pid = wait_for(&escaped);
        assert_eq!(signer.sign(&other), Err(SignerUnavailable));
        finished(signer.reaper.take().unwrap());
        let start = Instant::now();
        let signed = loop {
            match signer.sign(&other) {
                Err(SignerUnavailable) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => break result,
            }
        };
        assert_eq!(signed, Ok([0xcd; SIGNATURE_LENGTH]));
        drop(signer);
        // The escaped descendant is this test's to end.
        let _ = Command::new("kill")
            .args(["-KILL", &escaped_pid])
            .stderr(Stdio::null())
            .status();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1017 P2: success is read without reaping the program, so its
    /// group id cannot be reused before the reaper signals the group.
    #[cfg(target_os = "linux")]
    #[test]
    fn success_is_read_without_reaping_the_program() {
        let dir = dir("unreaped");
        let program = script(&dir, "quick", "exit 0");
        let mut command = Command::new(&program);
        let child = command.stdout(Stdio::null()).spawn().unwrap();
        let (_sender, answer) = mpsc::sync_channel(1);
        let mut request = Request {
            bytes: Vec::new(),
            since: Instant::now(),
            child,
            answer,
            worker: std::thread::spawn(|| {}),
            cancel: Arc::new(AtomicBool::new(false)),
            reaped: false,
        };
        let start = Instant::now();
        let mut seen = None;
        while seen.is_none() && start.elapsed() < Duration::from_secs(10) {
            seen = request.succeeded();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(seen, Some(true));
        // Still unreaped: peeking again reads the same exit.
        assert_eq!(request.succeeded(), Some(true));
        let Request {
            mut child, worker, ..
        } = request;
        assert!(child.wait().unwrap().success());
        worker.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
