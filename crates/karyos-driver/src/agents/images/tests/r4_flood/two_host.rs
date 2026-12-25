// SPDX-License-Identifier: Apache-2.0

//! H10 R4 between two hosts: the same run as [`super::r4`], with the
//! publisher's half (endpoint A, the valid load and the forgers) on one
//! host and the receiver's half (endpoint B, its duty on its own thread,
//! the subscriber) on another, over a real link. On one host the sender,
//! the forgers and the receiver share the cores, and the publisher's
//! schedule lag exceeds [`MAX_LAG_NS`] at 1 000 000/s with 100% forged
//! (karyos#650); split, each host carries only its own side. The bounds
//! are the single-host run's, unchanged.
//!
//! Each process runs one side, named by `KARYOS_R4_SIDE` (`publisher` or
//! `receiver`), with A bound to `KARYOS_R4_PUBLISHER` and B to
//! `KARYOS_R4_RECEIVER` (`ip:port` each). The forgers duplicate A's
//! socket, so their datagrams carry the publication's source over the
//! link, as a spoofing attacker's would. The two processes exchange their
//! counts over a TCP connection to `KARYOS_R4_CONTROL` (`ip:port`, on the
//! receiver's host), outside the measured paths: the receiver says when
//! its image is installed and delivering, the publisher when it starts and
//! what it sent; the receiver then drains, and both apply
//! [`super::sustained`] to the combined counts and assert their own
//! side's properties. Start the receiver first. Ignored: run explicitly
//! in release on both hosts, for example
//!
//! ```text
//! KARYOS_R4_SIDE=receiver KARYOS_R4_PUBLISHER=192.168.2.1:40610 \
//!   KARYOS_R4_RECEIVER=192.168.2.2:40611 KARYOS_R4_CONTROL=192.168.2.2:40612 \
//!   <test binary> --ignored --exact --nocapture \
//!   agents::images::tests::r4_flood::two_host::r4_two_host_1m_invalid_tags_at_100_percent
//! ```
//!
//! and the same with `KARYOS_R4_SIDE=publisher` on the other host. Each
//! side writes its report to `r4-two-host-<rate>-<p>-<side>.txt` in the
//! directory `KARYOS_R4_OUT` names, when set.

use std::io::{BufRead, BufReader, ErrorKind, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use super::*;

/// The longest either side waits, in wall-clock time, for the other: the
/// connection, the image's establishment and the drain.
const WAIT: Duration = Duration::from_secs(120);

/// This process's half of the run, from the environment.
#[derive(Debug, Clone, Copy)]
struct Split {
    two_host: TwoHost,
    control: SocketAddr,
}

/// The split the environment names; panics naming the missing variable.
fn split() -> Split {
    let address = |name: &str| -> SocketAddr {
        std::env::var(name)
            .unwrap_or_else(|_| panic!("{name} is not set (ip:port)"))
            .parse()
            .unwrap_or_else(|error| panic!("{name}: {error}"))
    };
    let side = match std::env::var("KARYOS_R4_SIDE").as_deref() {
        Ok("publisher") => HostSide::Publisher,
        Ok("receiver") => HostSide::Receiver,
        other => panic!("KARYOS_R4_SIDE is publisher or receiver, not {other:?}"),
    };
    Split {
        two_host: TwoHost {
            side,
            publisher: address("KARYOS_R4_PUBLISHER"),
            receiver: address("KARYOS_R4_RECEIVER"),
        },
        control: address("KARYOS_R4_CONTROL"),
    }
}

/// The control connection: one line per message, read without blocking so
/// a side keeps running its duties while it waits.
struct Control {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Control {
    /// The receiver's side: accepts the publisher's connection on
    /// `listener`.
    fn accept(listener: &TcpListener) -> Self {
        let at = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + WAIT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Self::new(stream),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no publisher connected to {at}");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept on {at}: {error}"),
            }
        }
    }

    /// The publisher's side: connects to the receiver at `at`, retrying
    /// until it listens.
    fn connect(at: SocketAddr) -> Self {
        let deadline = Instant::now() + WAIT;
        loop {
            match TcpStream::connect_timeout(&at, Duration::from_secs(1)) {
                Ok(stream) => return Self::new(stream),
                Err(error) => {
                    assert!(Instant::now() < deadline, "connect to {at}: {error}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn new(stream: TcpStream) -> Self {
        stream.set_nodelay(true).unwrap();
        stream.set_nonblocking(true).unwrap();
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    fn send(&mut self, line: &str) {
        self.stream.set_nonblocking(false).unwrap();
        self.stream.write_all(line.as_bytes()).unwrap();
        self.stream.write_all(b"\n").unwrap();
        self.stream.set_nonblocking(true).unwrap();
    }

    /// The next whole line received, if any; panics if the peer closed.
    fn poll(&mut self) -> Option<String> {
        if let Some(line) = self.take_line() {
            return Some(line);
        }
        let mut reader = BufReader::new(&self.stream);
        match reader.fill_buf() {
            Ok([]) => panic!("the other side closed the control connection"),
            Ok(bytes) => {
                let length = bytes.len();
                self.pending.extend_from_slice(bytes);
                reader.consume(length);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => panic!("control read: {error}"),
        }
        self.take_line()
    }

    fn take_line(&mut self) -> Option<String> {
        let end = self.pending.iter().position(|byte| *byte == b'\n')?;
        let line = String::from_utf8(self.pending[..end].to_vec()).unwrap();
        self.pending.drain(..=end);
        Some(line)
    }

    /// Runs `step` until a line arrives, at most [`WAIT`]; returns it.
    fn wait(&mut self, what: &str, mut step: impl FnMut()) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(line) = self.poll() {
                return line;
            }
            assert!(Instant::now() < deadline, "no {what} from the other side");
            step();
        }
    }
}

/// A valid load this far behind its schedule is stalled (reported).
const STALL_NS: u64 = 5_000_000;

/// Timeline samples the receiver keeps: one a millisecond.
const TIMELINE: usize = 65_536;

/// How long the receiver lets its flow run before it reads which receive
/// queue's interrupt carries it.
const IRQ_PROBE_NS: u64 = 20_000_000;

/// The interfaces whose receive interrupts the receiver's threads avoid:
/// `KARYOS_R4_IRQ_INTERFACES`, comma separated (the bond's members), or
/// none.
fn irq_interfaces() -> Vec<String> {
    std::env::var("KARYOS_R4_IRQ_INTERFACES")
        .map(|names| {
            names
                .split(',')
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Per interrupt of `interfaces` in `/proc/interrupts` (a name that
/// contains one, as `i40e-enp5s0f0np0-TxRx-0`): its number, name and
/// count over every CPU.
#[cfg(target_os = "linux")]
fn irq_counts(interfaces: &[String]) -> Vec<(u32, String, u64)> {
    std::fs::read_to_string("/proc/interrupts")
        .map(|text| irq_lines(&text, interfaces))
        .unwrap_or_default()
}

/// [`irq_counts`] of the text of `/proc/interrupts`.
fn irq_lines(text: &str, interfaces: &[String]) -> Vec<(u32, String, u64)> {
    text.lines()
        .filter_map(|line| {
            let name = line.split_whitespace().last()?;
            if !interfaces
                .iter()
                .any(|interface| name.contains(interface.as_str()))
            {
                return None;
            }
            let (number, counts) = line.trim_start().split_once(':')?;
            let total = counts
                .split_whitespace()
                .map_while(|count| count.parse::<u64>().ok())
                .sum();
            Some((number.parse().ok()?, name.to_string(), total))
        })
        .collect()
}

/// The CPUs a list such as `0-3,8,10-11` names.
fn cpu_list(list: &str) -> Vec<usize> {
    list.trim()
        .split(',')
        .filter_map(|part| match part.split_once('-') {
            Some((from, to)) => Some(from.parse().ok()?..=to.parse().ok()?),
            None => part.parse().ok().map(|cpu| cpu..=cpu),
        })
        .flatten()
        .collect()
}

/// Per CPU, the `NET_RX` softirqs `/proc/softirqs` counts.
fn net_rx() -> Vec<u64> {
    std::fs::read_to_string("/proc/softirqs")
        .map(|text| net_rx_line(&text))
        .unwrap_or_default()
}

/// [`net_rx`] of the text of `/proc/softirqs`.
fn net_rx_line(text: &str) -> Vec<u64> {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix("NET_RX:"))
        .map(|counts| {
            counts
                .split_whitespace()
                .filter_map(|count| count.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The CPU whose `NET_RX` softirqs rose most from `before` to `now`, and
/// by how much.
fn busiest_cpu(before: &[u64], now: &[u64]) -> Option<(usize, u64)> {
    now.iter()
        .zip(before)
        .map(|(now, was)| now.saturating_sub(*was))
        .enumerate()
        .max_by_key(|(_, rise)| *rise)
        .filter(|(_, rise)| *rise > 0)
}

/// Off Linux: nothing is moved.
#[cfg(not(target_os = "linux"))]
fn avoid_receive_cpu(_: &[String], _: &[u64]) -> String {
    "not supported off Linux".to_string()
}

/// Moves every thread of this process off the CPU that served most of
/// the receive softirqs since `before` (the flow's receive queue: one
/// flow hashes to one queue, and under load its NAPI polls rather than
/// interrupts, so the softirqs name its CPU, not the interrupt counts)
/// and off that CPU's SMT siblings, with `sched_setaffinity`. A receive
/// thread sharing that CPU delays the softirq and the NIC drops datagrams
/// before any socket (its `rx_missed_errors`). The queue of `interfaces`
/// whose interrupt that CPU serves is named in the result, for the
/// report.
#[cfg(target_os = "linux")]
fn avoid_receive_cpu(interfaces: &[String], before: &[u64]) -> String {
    let Some((cpu, rise)) = busiest_cpu(before, &net_rx()) else {
        return "no receive softirqs".to_string();
    };
    let read = |path: String| std::fs::read_to_string(path).unwrap_or_default();
    let queue = irq_counts(interfaces)
        .into_iter()
        .find(|(irq, ..)| {
            cpu_list(&read(format!("/proc/irq/{irq}/effective_affinity_list"))).contains(&cpu)
        })
        .map_or_else(
            || "no named queue".to_string(),
            |(irq, name, _)| format!("irq {irq} {name}"),
        );
    let siblings = cpu_list(&read(format!(
        "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
    )));
    let avoided: Vec<usize> = if siblings.contains(&cpu) {
        siblings
    } else {
        vec![cpu]
    };
    let online = cpu_list(&read("/sys/devices/system/cpu/online".to_string()));
    let mut set = rustix::thread::CpuSet::new();
    let mut allowed = 0_usize;
    for other in online.iter().filter(|other| !avoided.contains(other)) {
        set.set(*other);
        allowed += 1;
    }
    if allowed == 0 {
        return format!("cpu {cpu} ({queue}): no other CPU");
    }
    let mut moved = 0_usize;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for task in tasks.flatten() {
            let pid = task
                .file_name()
                .to_str()
                .and_then(|tid| tid.parse().ok())
                .and_then(rustix::thread::Pid::from_raw);
            if rustix::thread::sched_setaffinity(pid, &set).is_ok() {
                moved += 1;
            }
        }
    }
    format!(
        "cpu {cpu} served the receive softirqs (+{rise} in the first {} ms; {queue}); {moved} \
         threads moved off cpus {avoided:?} to {allowed} others",
        IRQ_PROBE_NS / 1_000_000
    )
}

/// The value of `key=` in a control line of `key=value` words.
fn field(line: &str, key: &str) -> u64 {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("no {key} in {line:?}"))
        .parse()
        .unwrap()
}

/// Writes `report` to stdout and to the directory `KARYOS_R4_OUT` names.
fn publish(report: &str, rate: u64, invalid_percent: u64, side: &str) {
    let _ = std::io::Write::write_all(&mut std::io::stdout(), report.as_bytes());
    if let Some(dir) = std::env::var_os("KARYOS_R4_OUT") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("r4-two-host-{rate}-{invalid_percent}-{side}.txt")),
            report,
        )
        .unwrap();
    }
}

/// One two-host R4 run of this process's side; returns its report.
fn r4_two_host(rate: u64, invalid_percent: u64) -> String {
    let split = split();
    match split.two_host.side {
        HostSide::Publisher => publisher(split, rate, invalid_percent),
        HostSide::Receiver => receiver(split, rate, invalid_percent),
    }
}

/// The publisher's half: the valid load on its schedule, the sender duty,
/// the receiver duty of A (the SMs and NAKs it answers) and the forgers.
#[allow(clippy::too_many_lines, reason = "one measured run, read top down")]
fn publisher(split: Split, rate: u64, invalid_percent: u64) -> String {
    let (mut rig, _) = encrypted_rig_half(None, Some(split.two_host));
    crate::wire_enc::record_seals();
    let mut control = Control::connect(split.control);
    // Establishment over the link, then four messages the receiver
    // confirms: the channel is open both ways before the run.
    let deadline = Instant::now() + WAIT;
    while rig.agents.sender.role.session_counters().established == 0 {
        assert!(
            Instant::now() < deadline,
            "the publication never established"
        );
        rig.round(false);
    }
    for i in 0..4u8 {
        let _ = rig.log.as_mut().unwrap().publications[0]
            .append(&[i; 32], AppendOptions::default())
            .unwrap();
    }
    let ready = control.wait("ready", || rig.round(false));
    assert_eq!(ready, "ready");
    let last = crate::wire_enc::take_seals()
        .into_iter()
        .filter(|record| record.context.domain == Domain::Sender)
        .max_by_key(|record| record.seq)
        .unwrap();
    let pool = super::forged_pool(&last, rate);
    let forged_length = pool[0].len();
    control.send(&format!("length={forged_length}"));
    let set = control.wait("set", || rig.round(false));
    assert_eq!(set, "set");

    let receiver_address = split.two_host.receiver;
    let mut message = [0_u8; 32];
    let (mut appended, mut back_pressured, mut late_ns) = (0_u64, 0_u64, 0_u64);
    let mut sender_allocs = 0_u64;
    let base = rig.now;
    let total_ns = SECONDS * 1_000_000_000;
    let forged_rate = rate * invalid_percent / 100;
    let go = Arc::new(AtomicBool::new(false));
    let forgers = r4_forgers(forged_rate);
    let floods = super::spawn_forgers(&rig, forgers, forged_rate, &pool, receiver_address, &go);
    control.send("go");
    go.store(true, Ordering::Release);
    let start = Instant::now();
    let mut phases = Phases::default();
    // The longest stretch the valid load ran more than STALL_NS behind
    // its schedule: from, to (this host's run clock) and the sender's
    // counters at its start and end.
    let mut stall: Option<(u64, u64, String, String)> = None;
    let mut stalled: Option<(u64, String)> = None;
    loop {
        let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
        if elapsed >= total_ns {
            break;
        }
        rig.now = base + elapsed;
        let now = rig.now;
        VIRTUAL_NOW.with(|cell| cell.set(now));
        let due = elapsed * rate / 1_000_000_000;
        let timed = Instant::now();
        while appended < due {
            message[..8].copy_from_slice(&appended.to_le_bytes());
            match rig.log.as_mut().unwrap().publications[0]
                .append(&message, AppendOptions::default())
                .unwrap()
            {
                AppendOutcome::Appended { .. } => appended += 1,
                _ => {
                    back_pressured += 1;
                    break;
                }
            }
        }
        let behind = (due - appended) * 1_000_000_000 / rate;
        late_ns = late_ns.max(behind);
        match (&stalled, behind > STALL_NS) {
            (None, true) => {
                stalled = Some((elapsed, format!("{:?}", rig.agents.sender.role.counters())));
            }
            (Some((from, _)), false) => {
                let from = *from;
                if stall
                    .as_ref()
                    .is_none_or(|(a, b, ..)| elapsed - from > b - a)
                {
                    let (_, at_start) = stalled.take().unwrap();
                    let at_end = format!("{:?}", rig.agents.sender.role.counters());
                    stall = Some((from, elapsed, at_start, at_end));
                }
                stalled = None;
            }
            _ => {}
        }
        let timed = phases.lap(0, timed);
        if let Some(log) = rig.log.as_mut() {
            for conductor in &mut log.conductors {
                let _ = conductor.duty_cycle().unwrap();
            }
        }
        let timed = phases.lap(1, timed);
        let sender = &mut rig.agents.sender;
        let tx_halves = &mut rig.halves.sender;
        let (result, allocations) = count_allocations(|| sender.do_work(tx_halves, now));
        result.unwrap();
        sender_allocs += allocations;
        let timed = phases.lap(2, timed);
        // A's receiver duty: the SMs and NAKs of the image arrive here.
        rig.agents
            .receiver
            .do_work(&mut rig.halves.receiver, now)
            .unwrap();
        rig.endpoints.poll(&rig.links, now, |_| {}, |_| {});
        let _ = phases.lap(3, timed);
    }
    // A stall still open at the end counts to the end.
    if let Some((from, at_start)) = stalled.take() {
        let to = total_ns;
        if stall.as_ref().is_none_or(|(a, b, ..)| to - from > b - a) {
            let at_end = format!("{:?}", rig.agents.sender.role.counters());
            stall = Some((from, to, at_start, at_end));
        }
    }
    let (mut forged_sent, mut send_refused, mut forged_late_ns) = (0_u64, 0_u64, 0_u64);
    for flood in floods {
        let (sent, refused, late) = flood.join().unwrap();
        forged_sent += sent;
        send_refused += refused;
        forged_late_ns = forged_late_ns.max(late);
    }
    let elapsed_s = start.elapsed().as_secs_f64();
    control.send(&format!(
        "end appended={appended} forged_sent={forged_sent} late_ns={late_ns} stall_from={} \
         stall_to={}",
        stall.as_ref().map_or(0, |stall| stall.0),
        stall.as_ref().map_or(0, |stall| stall.1)
    ));
    // The receiver drains; the sender keeps answering its NAKs meanwhile.
    let done = control.wait("done", || rig.round(false));
    let (delivered, forged_received, samples) = (
        field(&done, "delivered"),
        field(&done, "forged_received"),
        field(&done, "samples"),
    );
    let mut report = String::new();
    let _ = writeln!(
        report,
        "R4 encrypted two-host, publisher side ({} to {receiver_address}): valid {rate}/s \
         for {SECONDS} s, invalid tags at {invalid_percent}% ({forged_rate}/s)",
        split.two_host.publisher
    );
    #[allow(clippy::cast_precision_loss, reason = "a reported rate")]
    let achieved = (appended as f64 / elapsed_s, forged_sent as f64 / elapsed_s);
    let _ = writeln!(
        report,
        "achieved: valid {:.0}/s forged sent {:.0}/s over {elapsed_s:.3} s (forger threads \
         {forgers}, refused send calls={send_refused} max_flood_lag={forged_late_ns}ns, \
         length {forged_length})",
        achieved.0, achieved.1
    );
    let _ = writeln!(
        report,
        "valid appended={appended} back_pressured_appends={back_pressured} \
         max_schedule_lag={late_ns}ns (limit {MAX_LAG_NS}ns); receiver: delivered={delivered} \
         forged received={forged_received} intake samples={samples}"
    );
    let _ = writeln!(report, "allocations: sender duties={sender_allocs}");
    if let Some((from, to, at_start, at_end)) = &stall {
        let _ = writeln!(
            report,
            "longest stall over {STALL_NS}ns behind schedule: {from}..{to}ns of the run \
             ({} ms)\n  sender counters at its start: {at_start}\n  at its end: {at_end}",
            (to - from) / 1_000_000
        );
    }
    let _ = writeln!(
        report,
        "publisher thread ms: append={} conductors={} sender={} control={}",
        phases.0[0] / 1_000_000,
        phases.0[1] / 1_000_000,
        phases.0[2] / 1_000_000,
        phases.0[3] / 1_000_000,
    );
    publish(&report, rate, invalid_percent, "publisher");
    let load = Load {
        appended,
        forged_sent,
        forged_received,
        late_ns,
        samples: usize::try_from(samples).unwrap(),
    };
    if let Err(why) = sustained(rate, invalid_percent, load) {
        panic!("{why}\n{report}");
    }
    assert_eq!(sender_allocs, 0, "{report}");
    assert_eq!(delivered, appended, "{report}");
    report
}

/// The receiver's half: its duty on its own thread, as
/// `ThreadingMode::Dedicated` runs it, timed; the subscriber, the image's
/// conductor and the control plane on this one.
#[allow(clippy::too_many_lines, reason = "one measured run, read top down")]
fn receiver(split: Split, rate: u64, invalid_percent: u64) -> String {
    let verify = r4_pool();
    let shards = r4_shards();
    let two_host = split.two_host;
    let (mut rig, b) = crate::agents::roles::receive_enc::with_enc_shards(shards, verify, || {
        crate::agents::roles::receive_enc::with_enc_verifiers(verify, true, || {
            encrypted_rig_half(None, Some(two_host))
        })
    });
    assert_eq!(
        rig.agents.receiver.role.enc_verifiers(),
        (verify.verifiers > 0).then_some(usize::from(verify.verifiers)),
        "the pool runs"
    );
    let mut control = Control::accept(&TcpListener::bind(split.control).unwrap());
    let deadline = Instant::now() + WAIT;
    while rig.events.is_empty() {
        assert!(Instant::now() < deadline, "no image installed");
        rig.round(true);
    }
    let Some(ImageEvent::Installed { slot, .. }) = rig.events.first().copied() else {
        panic!("{:?}", rig.events);
    };
    let (mut image_conductor, mut subscriber) = image_subscriber(&rig, slot, 0, Role::Optional);
    let mut out = vec![0_u8; 65_536];
    let mut first = 0;
    while first < 4 {
        assert!(
            Instant::now() < deadline,
            "the first messages never arrived"
        );
        rig.round(true);
        while let PollOutcome::Message { .. } = subscriber.poll(&mut out).unwrap() {
            subscriber.acknowledge();
            first += 1;
        }
    }
    control.send("ready");
    let length = control.wait("length", || rig.round(true));
    let forged_length = usize::try_from(field(&length, "length")).unwrap();
    let refusals = |rig: &Rig| {
        rig.agents
            .receiver
            .role
            .enc_rejections(b, alias().stream_id)
            .unwrap()
    };
    let before = refusals(&rig);
    let unmatched_before = unmatched_replies(&rig, slot);
    let undispatched_before = rig.agents.receiver.role.enc_too_old_undispatched();
    let rttm_ignored_before = rig.agents.receiver.counters().rttm_replies_ignored;
    let epochs = rig.agents.receiver.role.enc_epochs(slot);
    let challenges = rig.agents.receiver.role.posted_challenges().len();
    let committed_before = rig.agents.receiver.counters().data_committed;
    rig.agents.receiver.role.reserve_test_logs();
    rig.agents.receiver.role.watch_length(forged_length);
    let watched_before = rig.agents.receiver.role.watched_in();
    control.send("set");
    let go = control.wait("go", || rig.round(true));
    assert_eq!(go, "go");

    let mut intakes: Vec<u64> = Vec::with_capacity(MAX_SAMPLES);
    let mut busy: Vec<u64> = Vec::with_capacity(MAX_SAMPLES);
    let mut allocating: Vec<(u64, u64, String)> = Vec::with_capacity(32);
    let (mut delivered, mut out_of_order, mut next_expected) = (0_u64, 0_u64, 0_u64);
    let (mut receiver_allocs, mut iterations) = (0_u64, 0_u64);
    // Once a millisecond of the run: the NAKs posted and the data
    // committed so far, read around the publisher's longest stall.
    let mut timeline: Vec<(u64, usize, u64)> = Vec::with_capacity(TIMELINE);
    let base = rig.now;
    let interfaces = irq_interfaces();
    let softirqs_at_go = net_rx();
    let mut placement = None;
    let start = Instant::now();
    let done = AtomicBool::new(false);
    let mut end = None;
    {
        let receiver = &mut rig.agents.receiver;
        let (done, intakes, busy, allocating) = (&done, &mut intakes, &mut busy, &mut allocating);
        let (receiver_allocs, iterations) = (&mut receiver_allocs, &mut iterations);
        let timeline = &mut timeline;
        let rx_halves = &mut rig.halves.receiver;
        let receive = move || {
            while !done.load(Ordering::Acquire) {
                let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
                *iterations += 1;
                let now = base + elapsed;
                VIRTUAL_NOW.with(|cell| cell.set(now));
                let timed = Instant::now();
                let (work, allocations) = count_allocations(|| receiver.do_work(rx_halves, now));
                let interval = u64::try_from(timed.elapsed().as_nanos()).unwrap();
                *receiver_allocs += allocations;
                if allocations > 0 && allocating.len() < allocating.capacity() {
                    allocating.push((elapsed, allocations, format!("{:?}", receiver.counters())));
                }
                if intakes.len() < MAX_SAMPLES {
                    intakes.push(interval);
                }
                if work.unwrap() > 0 && busy.len() < MAX_SAMPLES {
                    busy.push(interval);
                }
                let ms = elapsed / 1_000_000;
                if timeline.last().is_none_or(|last| last.0 < ms) && timeline.len() < TIMELINE {
                    timeline.push((
                        ms,
                        receiver.role.posted_naks().len(),
                        receiver.counters().data_committed,
                    ));
                }
            }
        };
        // The run lasts until the publisher reports its end, the
        // receiver's duty running throughout.
        let (end, control, placement) = (&mut end, &mut control, &mut placement);
        with_receiver(done, receive, || {
            while end.is_none() {
                let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
                // The publisher's end message is due when its run ends; a
                // lost one fails the run instead of hanging it.
                assert!(
                    elapsed < (SECONDS + WAIT.as_secs()) * 1_000_000_000,
                    "no end message from the publisher within {WAIT:?} of the run's end"
                );
                rig.now = base + elapsed;
                let now = rig.now;
                VIRTUAL_NOW.with(|cell| cell.set(now));
                let _ = image_conductor.duty_cycle().unwrap();
                rig.agents
                    .sender
                    .do_work(&mut rig.halves.sender, now)
                    .unwrap();
                rig.endpoints.poll(&rig.links, now, |_| {}, |_| {});
                rig.images
                    .poll(&rig.links.sessions, &mut LaneSource::heap(), |_| {});
                while let PollOutcome::Message { length, .. } = subscriber.poll(&mut out).unwrap() {
                    subscriber.acknowledge();
                    let index = u64::from_le_bytes(out[..8].try_into().unwrap());
                    if length != 32 || index != next_expected {
                        out_of_order += 1;
                    }
                    next_expected = index + 1;
                    delivered += 1;
                }
                // Once the flow runs, its receive queue is known: every
                // thread of this process leaves that queue's interrupt
                // CPU and its siblings.
                if placement.is_none() && elapsed >= IRQ_PROBE_NS && !interfaces.is_empty() {
                    *placement = Some(avoid_receive_cpu(&interfaces, &softirqs_at_go));
                }
                if elapsed >= SECONDS * 1_000_000_000 {
                    *end = control.poll();
                }
            }
        });
    }
    let elapsed_s = start.elapsed().as_secs_f64();
    let end = end.unwrap();
    let (appended, forged_sent, late_ns) = (
        field(&end, "appended"),
        field(&end, "forged_sent"),
        field(&end, "late_ns"),
    );
    // Drain what is in flight, the forged datagrams still queued included.
    let (mut quiet, mut read) = (0_u32, rig.agents.receiver.role.watched_in());
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let now_read = rig.agents.receiver.role.watched_in();
        quiet = if now_read == read { quiet + 1 } else { 0 };
        read = now_read;
        // Done once every datagram is delivered, the socket is quiet and
        // no verifier job is still in flight, so the counters read below
        // include each forged datagram's verdict.
        if delivered == appended && quiet >= 10 && rig.agents.receiver.role.enc_in_flight() == 0 {
            break;
        }
        rig.round(true);
        let _ = image_conductor.duty_cycle().unwrap();
        while let PollOutcome::Message { length, .. } = subscriber.poll(&mut out).unwrap() {
            subscriber.acknowledge();
            let index = u64::from_le_bytes(out[..8].try_into().unwrap());
            if length != 32 || index != next_expected {
                out_of_order += 1;
            }
            next_expected = index + 1;
            delivered += 1;
        }
    }
    let forged = rig.agents.receiver.role.watched_in() - watched_before;
    let samples = intakes.len();
    control.send(&format!(
        "done delivered={delivered} forged_received={forged} samples={samples}"
    ));
    let after = refusals(&rig);
    let unmatched = unmatched_replies(&rig, slot) - unmatched_before;
    // Genuine RTTM REPLYs that gave no sample (late, duplicate or naming
    // a probe no longer pending): refused by their handler, never
    // committed (H8-38, H8-41).
    let rttm_ignored = rig.agents.receiver.counters().rttm_replies_ignored - rttm_ignored_before;
    let drops = forged_sent.saturating_sub(forged);
    let new_challenges = rig.agents.receiver.role.posted_challenges().len() - challenges;
    let counters = rig.agents.receiver.counters();
    let shard_stats = rig.agents.receiver.role.enc_shard_stats(b);
    let mut report = String::new();
    let _ = writeln!(
        report,
        "R4 encrypted two-host, receiver side ({} from {}): valid {rate}/s for {SECONDS} s, \
         invalid tags at {invalid_percent}% ({}/s)",
        two_host.receiver,
        two_host.publisher,
        rate * invalid_percent / 100
    );
    let _ = writeln!(
        report,
        "effective configuration: shards={} (KARYOS_R4_SHARDS, running {}) verifiers={} \
         (KARYOS_R4_VERIFIERS; pool {:?}, shard verifiers running {}) slots={} \
         (KARYOS_R4_SLOTS) ring={}",
        shards.shards,
        shard_stats.map_or(0, |stats| stats.shards),
        verify.verifiers,
        rig.agents.receiver.role.enc_verifiers(),
        shard_stats.map_or(0, |stats| stats.verifiers),
        verify.slots,
        shards.ring,
    );
    #[allow(clippy::cast_precision_loss, reason = "a reported rate")]
    let achieved = forged as f64 / elapsed_s;
    let _ = writeln!(
        report,
        "publisher: appended={appended} forged sent={forged_sent} max_schedule_lag={late_ns}ns \
         (limit {MAX_LAG_NS}ns)"
    );
    let _ = writeln!(
        report,
        "delivered={delivered} out_of_order={out_of_order} data_committed={} \
         forged received={forged} ({achieved:.0}/s over {elapsed_s:.3} s) udp_drops={drops} \
         length {forged_length}",
        counters.data_committed - committed_before
    );
    let _ = writeln!(
        report,
        "enc_tag={} enc_total={} (before: tag={} total={})",
        after.get(EncRejection::Tag) - before.get(EncRejection::Tag),
        after.total() - before.total(),
        before.get(EncRejection::Tag),
        before.total()
    );
    let _ = writeln!(report, "rejections after: {after:?}");
    let _ = writeln!(
        report,
        "too old: {} (of shard datagrams pushed out of the window between their receive and \
         their dispatch: {})",
        after.get(EncRejection::TooOld) - before.get(EncRejection::TooOld),
        rig.agents.receiver.role.enc_too_old_undispatched() - undispatched_before
    );
    let _ = writeln!(
        report,
        "genuine datagrams their handler refused (enc_inner={}): unmatched NAK_REPLYs={unmatched} \
         ignored RTTM REPLYs={rttm_ignored}",
        after.get(EncRejection::InnerRejected) - before.get(EncRejection::InnerRejected)
    );
    let _ = writeln!(
        report,
        "verifier pool (ADR-0126): enc_verify_busy={} in_flight_after={}",
        after.get(EncRejection::VerifyBusy) - before.get(EncRejection::VerifyBusy),
        rig.agents.receiver.role.enc_in_flight()
    );
    let _ = writeln!(report, "receive shards (ADR-0127): {shard_stats:?}");
    let _ = writeln!(
        report,
        "interrupt placement (KARYOS_R4_IRQ_INTERFACES={}): {}",
        interfaces.join(","),
        placement.as_deref().unwrap_or("not set")
    );
    let _ = writeln!(report, "allocations: receiver duties={receiver_allocs}");
    let (stall_from, stall_to) = (field(&end, "stall_from"), field(&end, "stall_to"));
    if stall_to > 0 {
        // The publisher's run clock starts one control message before
        // this one's: a diagnostic alignment, no measured property.
        let (from, to) = (stall_from / 1_000_000, stall_to / 1_000_000);
        let _ = writeln!(
            report,
            "around the publisher's longest stall ({from}..{to} ms): ms, NAKs posted, data committed"
        );
        for (ms, naks, committed) in timeline
            .iter()
            .filter(|(ms, ..)| *ms + 5 >= from && *ms <= to + 5)
            .step_by(2)
        {
            let _ = writeln!(report, "  {ms} {naks} {committed}");
        }
        let _ = writeln!(
            report,
            "loss counters: {:?}",
            rig.agents.receiver.role.loss_counters(slot)
        );
    }
    let _ = writeln!(
        report,
        "state: new challenge entries={new_challenges} epochs before={epochs:?} after={:?}",
        rig.agents.receiver.role.enc_epochs(slot)
    );
    let _ = writeln!(
        report,
        "receiver duties (own thread): iterations={iterations} (refused below \
         {MIN_SAMPLES_PER_SECOND} per second)"
    );
    for (at, allocations, counters) in &allocating {
        let _ = writeln!(
            report,
            "allocating duty at {at}ns: {allocations} ({counters})"
        );
    }
    percentiles(
        "receiver intake (socket read, forged verification, delivery), every poll",
        &mut intakes,
        &mut report,
    );
    percentiles(
        "receiver intake, polls that did work",
        &mut busy,
        &mut report,
    );
    publish(&report, rate, invalid_percent, "receiver");

    let load = Load {
        appended,
        forged_sent,
        forged_received: forged,
        late_ns,
        samples,
    };
    if let Err(why) = sustained(rate, invalid_percent, load) {
        panic!("{why}\n{report}");
    }
    assert_eq!(receiver_allocs, 0, "{report}");
    if shards.shards > 0 {
        let stats = shard_stats.expect("the receiver runs receive shards");
        assert_eq!(stats.shards, usize::from(shards.shards), "{report}");
        assert!(stats.verifiers >= 1, "{report}");
        assert!(stats.received > stats.forwarded, "{report}");
    }
    let tags = after.get(EncRejection::Tag) - before.get(EncRejection::Tag);
    let busy = after.get(EncRejection::VerifyBusy) - before.get(EncRejection::VerifyBusy);
    assert!(tags <= forged && tags + busy >= forged, "{report}");
    let inner = after.get(EncRejection::InnerRejected) - before.get(EncRejection::InnerRejected);
    // A too-old refusal is only of a shard datagram pushed out of the
    // window between its receive and its dispatch, each attributed
    // (ADR-0127 bounds the jobs in flight): any other fails the run.
    let too_old = after.get(EncRejection::TooOld) - before.get(EncRejection::TooOld);
    let undispatched = rig.agents.receiver.role.enc_too_old_undispatched() - undispatched_before;
    assert_eq!(
        too_old, undispatched,
        "{too_old} too-old refusals, {undispatched} pushed out before their dispatch\n{report}"
    );
    // A genuine RTTM REPLY that gave no sample is refused the same way: on
    // a real link a REPLY can arrive after its probe stopped pending.
    assert!(
        inner <= unmatched + rttm_ignored,
        "{inner} > {unmatched} unmatched NAK_REPLYs + {rttm_ignored} ignored RTTM REPLYs\n{report}"
    );
    assert_eq!(
        after.total() - before.total(),
        tags + busy + inner + too_old,
        "{report}"
    );
    assert_eq!(delivered, appended, "{report}");
    assert_eq!(out_of_order, 0, "{report}");
    assert!(new_challenges <= 1, "{report}");
    assert_eq!(
        rig.agents.receiver.role.enc_epochs(slot),
        epochs,
        "{report}"
    );
    report
}

#[test]
#[ignore = "H10 R4 between two hosts: run explicitly in release on both"]
fn r4_two_host_invalid_tags_at_10_percent() {
    let _ = r4_two_host(RATE_LOW, 10);
}

#[test]
#[ignore = "H10 R4 between two hosts: run explicitly in release on both"]
fn r4_two_host_invalid_tags_at_100_percent() {
    let _ = r4_two_host(RATE_LOW, 100);
}

#[test]
#[ignore = "H10 R4 between two hosts: run explicitly in release on both"]
fn r4_two_host_1m_invalid_tags_at_10_percent() {
    let _ = r4_two_host(RATE_HIGH, 10);
}

#[test]
#[ignore = "H10 R4 between two hosts: run explicitly in release on both"]
fn r4_two_host_1m_invalid_tags_at_100_percent() {
    let _ = r4_two_host(RATE_HIGH, 100);
}

#[test]
fn the_interrupts_of_the_named_interfaces_are_counted_over_every_cpu() {
    let text = "            CPU0       CPU1\n\
                \x20127:          0          0  IR-PCI-MSIX-0000:05:00.0    0-edge      i40e-0000:05:00.0:misc\n\
                \x20128:          5    2306598  IR-PCI-MSIX-0000:05:00.0    1-edge      i40e-enp5s0f0np0-TxRx-0\n\
                \x20160:          7          1  IR-PCI-MSIX-0000:05:00.1    1-edge      i40e-enp5s0f1np1-TxRx-0\n\
                \x20 NMI:          0          0   Non-maskable interrupts\n";
    let named = ["enp5s0f0np0".to_string(), "enp5s0f1np1".to_string()];
    assert_eq!(
        irq_lines(text, &named),
        vec![
            (128, "i40e-enp5s0f0np0-TxRx-0".to_string(), 2_306_603),
            (160, "i40e-enp5s0f1np1-TxRx-0".to_string(), 8),
        ]
    );
    assert_eq!(irq_lines(text, &[]), Vec::new());
}

#[test]
fn the_busiest_receive_cpu_is_the_one_whose_net_rx_rose_most() {
    let text = "                    CPU0       CPU1       CPU2\n\
                \x20         HI:          0          0          0\n\
                \x20     NET_RX:         10         20     900000\n\
                \x20      BLOCK:          5          5          5\n";
    assert_eq!(net_rx_line(text), vec![10, 20, 900_000]);
    assert_eq!(
        busiest_cpu(&[10, 20, 100], &[10, 25, 900_000]),
        Some((2, 899_900))
    );
    assert_eq!(busiest_cpu(&[1, 1], &[1, 1]), None);
    assert_eq!(net_rx_line(""), Vec::<u64>::new());
}

#[test]
fn cpu_lists_name_their_cpus() {
    assert_eq!(cpu_list("4,20\n"), vec![4, 20]);
    assert_eq!(cpu_list("0-2,8,10-11"), vec![0, 1, 2, 8, 10, 11]);
    assert_eq!(cpu_list(""), Vec::<usize>::new());
}

/// The control protocol's lines parse, and a line split over reads is
/// taken whole.
#[test]
fn control_lines_carry_the_counts_of_both_sides() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let receiving = std::thread::spawn(move || {
        let mut control = Control::accept(&listener);
        let line = control.wait("end", std::thread::yield_now);
        control.send("done delivered=7 forged_received=3 samples=11");
        line
    });
    let mut control = Control::connect(at);
    control.stream.set_nonblocking(false).unwrap();
    control.stream.write_all(b"end appended=7 forged").unwrap();
    control.stream.flush().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    control.stream.write_all(b"_sent=3 late_ns=5\n").unwrap();
    control.stream.set_nonblocking(true).unwrap();
    let done = control.wait("done", std::thread::yield_now);
    let end = receiving.join().unwrap();
    assert_eq!(field(&end, "appended"), 7);
    assert_eq!(field(&end, "forged_sent"), 3);
    assert_eq!(field(&end, "late_ns"), 5);
    assert_eq!(field(&done, "delivered"), 7);
    assert_eq!(field(&done, "forged_received"), 3);
    assert_eq!(field(&done, "samples"), 11);
}
