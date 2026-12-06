// SPDX-License-Identifier: Apache-2.0

//! What the host says of a run whose children outlived the harness's
//! deadline, read before they are killed (karyos#1383): the deadline is
//! the harness's own guarantee, and a run that breaks it fails, so the
//! failure carries what is needed to tell where the time went.
//!
//! Each unfinished child's pid, state, elapsed and CPU time and wait
//! channel; the host's load; how many processes the user runs, against
//! the host's limits; and the `raft-eval-client` processes of the user,
//! this run's and those of other runs. Every read is bounded so the
//! record never holds up the failure it is part of: on Linux each is a
//! file of `/proc` read once; elsewhere `ps` and `sysctl` are given two
//! seconds each, then killed.

use std::process::Child;

#[cfg(not(target_os = "linux"))]
use std::io::Read as _;
#[cfg(not(target_os = "linux"))]
use std::process::{Command, Stdio};
#[cfg(not(target_os = "linux"))]
use std::time::{Duration, Instant};

/// How long a command the record runs may take before it is killed.
#[cfg(not(target_os = "linux"))]
const ANSWER: Duration = Duration::from_secs(2);

/// The most processes the record names one by one.
const NAMED: usize = 8;

/// One process of the user, as the host lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    /// Its state letters (`R`, `S`, `D`/`U`, `T`, `Z`, ...).
    pub state: String,
    /// Since its start, as the host prints it.
    pub elapsed: String,
    /// The CPU time it used, as the host prints it.
    pub cpu: String,
    /// Where it waits in the kernel, `-` when not known.
    pub wchan: String,
    /// Its command line, arguments joined by spaces.
    pub command: String,
    /// Its threads: what Linux's limits on the user count. 1 where the
    /// host's limits count processes.
    pub threads: u64,
}

/// The pids of the children of `waited`, the ones a run waited on past
/// its deadline, that still run: what [`record`] names.
pub fn still_running(waited: &mut [Child]) -> Vec<u32> {
    waited
        .iter_mut()
        .filter_map(|child| matches!(child.try_wait(), Ok(None)).then(|| child.id()))
        .collect()
}

/// The record of `late`, the pids of one run's children still running
/// past the deadline, out of `mine`, the pids of every child of that run:
/// one line, for the failure's message.
pub fn record(mine: &[u32], late: &[u32]) -> String {
    let procs = processes();
    let mut said = vec![format!("host: load {}", load()), limits(&procs)];
    let named: Vec<String> = late
        .iter()
        .take(NAMED)
        .map(|pid| match procs.iter().find(|proc| proc.pid == *pid) {
            Some(proc) => format!(
                "{} {} elapsed {} cpu {} wchan {}",
                proc.pid, proc.state, proc.elapsed, proc.cpu, proc.wchan
            ),
            None => format!("{pid} not listed"),
        })
        .collect();
    said.push(format!(
        "{} unfinished: {}{}",
        late.len(),
        named.join(", "),
        if late.len() > NAMED { ", ..." } else { "" }
    ));
    said.push(clients(&procs, mine));
    said.join("; ")
}

/// The user's `raft-eval-client` processes: this run's, and those of
/// other runs, told apart by their peers (each run binds its own ports).
pub fn clients(procs: &[Proc], mine: &[u32]) -> String {
    let clients: Vec<&Proc> = procs
        .iter()
        .filter(|proc| proc.command.contains("raft-eval-client"))
        .collect();
    let ours = clients
        .iter()
        .filter(|proc| mine.contains(&proc.pid))
        .count();
    let mut others: Vec<&str> = clients
        .iter()
        .filter(|proc| !mine.contains(&proc.pid))
        .map(|proc| peers(&proc.command))
        .collect();
    let other_clients = others.len();
    others.sort_unstable();
    others.dedup();
    format!(
        "raft-eval-client processes of the user: {} ({ours} of this run, {other_clients} of {} other runs)",
        clients.len(),
        others.len()
    )
}

/// A client's peers: its arguments past the case and the client number.
fn peers(command: &str) -> &str {
    command
        .split_once("raft-eval-client")
        .map_or("", |(_, args)| args.trim_start())
        .splitn(3, ' ')
        .nth(2)
        .unwrap_or("")
}

/// Runs `program` with `args`: its standard output, read whole within
/// [`ANSWER`] of the start, or why there is none. Nothing here waits past
/// that: the exit is polled and the output received against the same
/// deadline, and a program still running then is killed and reaped off
/// this thread, as is the reader of an output a descendant keeps open.
/// An exit that is not a success, a poll or a read that fails, are
/// answers too.
#[cfg(not(target_os = "linux"))]
pub fn bounded(program: &str, args: &[&str]) -> Result<String, String> {
    let deadline = Instant::now() + ANSWER;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let (sender, received) = std::sync::mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        // Detached: it ends when the output closes, whenever that is.
        let _ = std::thread::spawn(move || {
            let mut text = String::new();
            let read = stdout.read_to_string(&mut text).map(|_| text);
            let _ = sender.send(read);
        });
    }
    let exited = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => break Err(format!("{program}: no answer in {} s", ANSWER.as_secs())),
            Err(error) => break Err(format!("{program}: {error}")),
        }
    };
    let status = match exited {
        Ok(status) => status,
        Err(why) => {
            let _ = child.kill();
            let _ = std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Err(why);
        }
    };
    if !status.success() {
        return Err(format!("{program}: {status}"));
    }
    match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(text)) => Ok(text),
        Ok(Err(error)) => Err(format!("{program}: {error}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "{program}: its output still open after {} s",
            ANSWER.as_secs()
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("{program}: no output"))
        }
    }
}

/// The host's load averages over 1, 5 and 15 minutes.
fn load() -> String {
    #[cfg(target_os = "linux")]
    let read = std::fs::read_to_string("/proc/loadavg").map_err(|error| error.to_string());
    #[cfg(not(target_os = "linux"))]
    let read = bounded("sysctl", &["-n", "vm.loadavg"]);
    match read {
        Ok(text) => text
            .split_whitespace()
            .filter(|field| *field != "{" && *field != "}")
            .take(3)
            .collect::<Vec<_>>()
            .join(" "),
        Err(why) => why,
    }
}

/// The user's process count against the host's limits on it.
fn limits(procs: &[Proc]) -> String {
    #[cfg(target_os = "linux")]
    {
        let read = |path: &str| {
            std::fs::read_to_string(path)
                .map_or_else(|_| "-".to_owned(), |text| text.trim().to_owned())
        };
        let per_user = std::fs::read_to_string("/proc/self/limits")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("Max processes"))
                    .and_then(|line| line.split_whitespace().nth(2))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "-".to_owned());
        // RLIMIT_NPROC and kernel.threads-max count tasks, threads
        // included: the threads are set against them, the processes
        // beside.
        let threads: u64 = procs.iter().map(|proc| proc.threads).sum();
        format!(
            "processes of the user {}, threads {threads} (max processes {per_user}, kernel.threads-max {}, kernel.pid_max {}, each counting threads)",
            procs.len(),
            read("/proc/sys/kernel/threads-max"),
            read("/proc/sys/kernel/pid_max")
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let read = |name: &str| {
            bounded("sysctl", &["-n", name]).map_or_else(|why| why, |text| text.trim().to_owned())
        };
        format!(
            "processes of the user {} (kern.maxprocperuid {}, kern.maxproc {})",
            procs.len(),
            read("kern.maxprocperuid"),
            read("kern.maxproc")
        )
    }
}

/// The user's processes, from `/proc`.
#[cfg(target_os = "linux")]
pub fn processes() -> Vec<Proc> {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(own) = std::fs::metadata("/proc/self").map(|meta| meta.uid()) else {
        return Vec::new();
    };
    let ticks = 100.0_f64;
    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut procs = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if entry.metadata().ok().map(|meta| meta.uid()) != Some(own) {
            continue;
        }
        let dir = entry.path();
        let Ok(stat) = std::fs::read_to_string(dir.join("stat")) else {
            continue;
        };
        // The fields after the command, which is in parentheses.
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let number = |at: usize| {
            fields
                .get(at)
                .and_then(|field| field.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        // state is field 3 of stat, utime 14, stime 15, num_threads 20,
        // starttime 22.
        let state = fields.first().copied().unwrap_or("?").to_owned();
        let threads = fields
            .get(17)
            .and_then(|field| field.parse::<u64>().ok())
            .unwrap_or(1);
        let cpu = (number(11) + number(12)) / ticks;
        let elapsed = uptime - number(19) / ticks;
        let wchan = std::fs::read_to_string(dir.join("wchan"))
            .ok()
            .filter(|text| !text.is_empty() && text != "0")
            .unwrap_or_else(|| "-".to_owned());
        let command = std::fs::read(dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|byte| *byte == 0)
                    .filter(|part| !part.is_empty())
                    .map(|part| String::from_utf8_lossy(part).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        procs.push(Proc {
            pid,
            state,
            elapsed: format!("{elapsed:.1}s"),
            cpu: format!("{cpu:.2}s"),
            wchan,
            command,
            threads,
        });
    }
    procs
}

/// The user's processes, from `ps`.
#[cfg(not(target_os = "linux"))]
pub fn processes() -> Vec<Proc> {
    let Ok(text) = bounded(
        "ps",
        &["-x", "-o", "pid=,stat=,etime=,time=,wchan=,command="],
    ) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let state = fields.next()?.to_owned();
            let elapsed = fields.next()?.to_owned();
            let cpu = fields.next()?.to_owned();
            let wchan = fields.next()?.to_owned();
            let command = fields.collect::<Vec<_>>().join(" ");
            Some(Proc {
                pid,
                state,
                elapsed,
                cpu,
                wchan,
                command,
                threads: 1,
            })
        })
        .collect()
}
