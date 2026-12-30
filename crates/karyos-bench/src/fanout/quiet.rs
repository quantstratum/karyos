// SPDX-License-Identifier: Apache-2.0

//! Whether the host was quiet during the measured interval: the processor time
//! that others used meanwhile, and that none was stolen. Known on Linux only.
//!
//! **On which processors.** A run whose threads are all pinned is limited on the
//! processors that it is pinned to and on their hyperthread siblings, all of them
//! together: work elsewhere does not take its processors away. A run with a thread
//! that is not pinned can be anywhere, so it is limited on the whole host. What
//! others used of the whole host is recorded for both. What reaches a pinned run
//! through the shared cache or the clock is not in the limit: the spread of the
//! runs of a set shows that.
//!
//! **What counts there.** On the processors of a pinned run, all time that was not
//! idle and that no pinned thread of the run used: other processes and interrupts. The kernel moves the datagrams of the run in interrupt time, mostly
//! while a thread of the run is in its send call. That time is in the time of the
//! thread too, unless the kernel is built to tell the two apart. So it is taken away
//! with the thread, and without the interrupts it would hide as much work of others.
//! Where the kernel tells them apart, a run is rejected rather than trusted. Then the
//! build with more interrupts loses more runs, so the comparison gives no verdict
//! when the sets lose very different numbers. Where it does not, an interrupt of
//! others that comes on top of a thread of the run is in the time of that thread and
//! is not seen here. It is in what the run measures all the same. So the interrupts
//! and soft interrupts that the processors of the run took are counted and recorded.
//! They limit nothing: most are of the run itself, and nobody can tell which are not.
//!
//! **Steal.** A run with one tick of it, on any processor of the host, does not count,
//! nor one in which the counter went back. A kernel can leave stolen time in the time
//! of the thread that it was stolen from, so no sum over the two is safe.
//!
//! On the whole host the limit is on the time of other processes, in user and in
//! system mode. Interrupt time is reported apart and does not count,
//! so there the interrupts of the run can hide as much work of others.
//!
//! It is one figure for the whole interval, so a short burst weighs little in a long
//! one.
//!
//! **The limit is on an estimate.** The time of a processor is counted in ticks, and
//! on most kernels by what runs at each of them, while that of a thread is exact. With
//! 100 ticks in a second, one tick is 0.5 percent of an interval of 2 seconds and 0.25
//! percent of one of 4 seconds. Each processor can be off by about one tick at each end,
//! and the errors of several add up. Work in step with the ticks can be off by more. No
//! margin is taken: a run close to the limit can fall on either side of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::Config;

/// The most that others may use for a run to count, in percent of one processor.
/// A compiler or a test takes a whole one, and an idle service close to none.
pub const LIMIT_PERCENT: f64 = 10.0;

/// The name of the whole host where a list of processors could be.
pub const HOST: &str = "host";

/// The processor time of others, each part in percent of one processor.
#[derive(Debug, Clone, PartialEq)]
pub struct Busy {
    /// The processors that the limit is on, as `2,3`, or [`HOST`].
    pub on: String,
    /// What the limit is on.
    pub counted: f64,
    /// What others used of the whole host, in user and in system mode.
    pub host: f64,
    /// The part of that in system mode. The kernel splits the time of a process by
    /// samples, so this is less exact than the sum.
    pub system: f64,
    /// Interrupts of the whole host, those of the run too.
    pub interrupts: f64,
    /// What a hypervisor took of the whole host, in ticks.
    pub steal_ticks: u64,
    /// How many interrupts and soft interrupts came on the processors of `on`, those
    /// of the run too. `None` if a counter went back or is not there.
    pub taken: [Option<u64>; 2],
}

impl Busy {
    /// Whether it is within [`LIMIT_PERCENT`] and nothing was stolen.
    #[must_use]
    pub fn quiet(&self) -> bool {
        self.steal_ticks == 0 && self.counted <= LIMIT_PERCENT
    }
}

impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let on = if self.on == HOST {
            "the whole host".to_string()
        } else {
            format!("processors {}", self.on)
        };
        let [hard, soft] = self
            .taken
            .map(|taken| taken.map_or_else(|| "unknown".to_string(), |all| all.to_string()));
        write!(
            f,
            "others used {:.1} percent of one processor on {on} (at most {LIMIT_PERCENT} for a run that counts); of the whole host {:.1}, {:.1} of it in system mode, and {:.1} in interrupts; {} ticks stolen; {hard} interrupts and {soft} soft ones on {on}",
            self.counted, self.host, self.system, self.interrupts, self.steal_ticks
        )
    }
}

/// The ticks of one processor, or of all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Line {
    user: u64,
    system: u64,
    idle: u64,
    interrupts: u64,
    steal: u64,
}

impl Line {
    /// `fields` are those after the name.
    fn parse<'a>(fields: impl Iterator<Item = &'a str>) -> Option<Self> {
        let fields: Vec<u64> = fields
            // Guest time, after these, is in the user time already.
            .take(8)
            .map(|field| field.parse().ok())
            .collect::<Option<_>>()?;
        let [user, nice, system, idle, wait, irq, softirq, steal] = fields.as_slice() else {
            return None;
        };
        Some(Self {
            user: user.checked_add(*nice)?,
            system: *system,
            idle: idle.checked_add(*wait)?,
            interrupts: irq.checked_add(*softirq)?,
            steal: *steal,
        })
    }

    /// The time in which it did something: not idle and not stolen.
    fn busy(&self) -> Option<u64> {
        self.user
            .checked_add(self.system)?
            .checked_add(self.interrupts)
    }

    fn all(&self) -> Option<u64> {
        self.busy()?.checked_add(self.steal)?.checked_add(self.idle)
    }
}

/// The ticks of the host and of this process at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ticks {
    host: Line,
    /// Each processor.
    each: BTreeMap<usize, Line>,
    /// Of this process.
    own_user: u64,
    own_system: u64,
}

/// `stat` is `/proc/stat` and `own` is `/proc/self/stat`.
fn parse(stat: &str, own: &str) -> Option<Ticks> {
    let mut host = None;
    let mut each = BTreeMap::new();
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next().and_then(|name| name.strip_prefix("cpu")) else {
            continue;
        };
        if name.is_empty() {
            host = Some(Line::parse(fields)?);
        } else {
            let _ = each.insert(name.parse().ok()?, Line::parse(fields)?);
        }
    }
    // The name, in parentheses, can hold spaces: `utime` is the 12th field after
    // it, and `stime` the next one.
    let mut own = own.rsplit_once(')')?.1.split_whitespace().skip(11);
    Some(Ticks {
        host: host?,
        each,
        own_user: own.next()?.parse().ok()?,
        own_system: own.next()?.parse().ok()?,
    })
}

#[allow(clippy::cast_precision_loss, reason = "a percentage for a reader")]
fn percent(part: u64, of: u64) -> f64 {
    part as f64 * 100.0 / of as f64
}

/// The whole host in the interval.
fn between(from: &Ticks, to: &Ticks) -> Option<Busy> {
    let own_system = to.own_system.checked_sub(from.own_system)?;
    let own = to
        .own_user
        .checked_sub(from.own_user)?
        .checked_add(own_system)?;
    let system = to.host.system.checked_sub(from.host.system)?;
    let others = to
        .host
        .user
        .checked_sub(from.host.user)?
        .checked_add(system)?
        .saturating_sub(own);
    let one = to
        .host
        .all()?
        .checked_sub(from.host.all()?)?
        .checked_div(u64::try_from(from.each.len()).ok()?)
        .filter(|ticks| *ticks > 0)?;
    let host = percent(others, one);
    Some(Busy {
        on: HOST.to_string(),
        counted: host,
        host,
        system: percent(system.saturating_sub(own_system), one),
        interrupts: percent(to.host.interrupts.checked_sub(from.host.interrupts)?, one),
        // It can go back on some hypervisors: then nobody knows what it was.
        steal_ticks: to.host.steal.checked_sub(from.host.steal)?,
        taken: [None; 2],
    })
}

/// What others used of the processors in `cores` together. `own` is what the pinned
/// threads of the run used of each, in ns. What one processor is short of, by the
/// size of a tick, hides nothing on another one. `None` if the time of a
/// processor went back.
fn on_cores(
    from: &Ticks,
    to: &Ticks,
    cores: &BTreeSet<usize>,
    own: &BTreeMap<usize, u64>,
    tick_ns: u64,
) -> Option<f64> {
    let mut sum = 0.0;
    for core in cores {
        let (from, to) = (from.each.get(core)?, to.each.get(core)?);
        let all = to.all()?.checked_sub(from.all()?).filter(|all| *all > 0)?;
        let busy = to.busy()?.checked_sub(from.busy()?)?;
        let own = own.get(core).copied().unwrap_or(0);
        let others = busy.checked_mul(tick_ns)?.saturating_sub(own);
        sum += percent(others, all.checked_mul(tick_ns)?);
    }
    Some(sum)
}

/// How many interrupts each processor took so far, of all kinds: `table` is
/// `/proc/interrupts` or `/proc/softirqs`. A line without a number for each processor
/// is not of the processors.
fn taken(table: &str) -> Option<BTreeMap<usize, u64>> {
    let mut lines = table.lines();
    let cores: Vec<usize> = lines
        .next()?
        .split_whitespace()
        .map(|name| name.strip_prefix("CPU")?.parse().ok())
        .collect::<Option<_>>()?;
    let mut all: BTreeMap<usize, u64> = cores.iter().map(|core| (*core, 0)).collect();
    for line in lines {
        let of_each: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .map_while(|field| field.parse().ok())
            .take(cores.len())
            .collect();
        if of_each.len() == cores.len() {
            for (sum, more) in all.values_mut().zip(of_each) {
                *sum = sum.checked_add(more)?;
            }
        }
    }
    Some(all)
}

/// Both tables now.
fn taken_now() -> [Option<BTreeMap<usize, u64>>; 2] {
    ["/proc/interrupts", "/proc/softirqs"].map(|path| taken(&std::fs::read_to_string(path).ok()?))
}

/// What the processors in `on` took between the two, or all of them.
fn taken_between(
    from: &BTreeMap<usize, u64>,
    to: &BTreeMap<usize, u64>,
    on: Option<&BTreeSet<usize>>,
) -> Option<u64> {
    let all: BTreeSet<usize>;
    let on = match on {
        Some(on) => on,
        None => {
            all = from.keys().copied().collect();
            &all
        }
    };
    on.iter().try_fold(0u64, |sum, core| {
        sum.checked_add(to.get(core)?.checked_sub(*from.get(core)?)?)
    })
}

/// The processors of a list as `0-3,8`.
pub(super) fn cores(list: &str) -> Option<BTreeSet<usize>> {
    let mut found = BTreeSet::new();
    for part in list.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
        // No host has as many.
        if first > last || last > 1 << 16 {
            return None;
        }
        found.extend(first..=last);
    }
    Some(found)
}

/// The processors that `config` pins its threads to; `None` if one is not pinned.
fn pinned(config: &Config) -> Option<BTreeSet<usize>> {
    let sender = config.sender_cpu?;
    let receivers = &config.receiver_cpus;
    (receivers.len() == config.receiver_threads)
        .then(|| receivers.iter().copied().chain([sender]).collect())
}

/// `cores` with their hyperthread siblings.
fn with_siblings(cores: &BTreeSet<usize>) -> Option<BTreeSet<usize>> {
    let mut all = BTreeSet::new();
    for core in cores {
        let path = format!("/sys/devices/system/cpu/cpu{core}/topology/thread_siblings_list");
        all.extend(self::cores(&std::fs::read_to_string(path).ok()?)?);
        let _ = all.insert(*core);
    }
    Some(all)
}

/// The processor time so far, in ns, of each thread of this process that may run on
/// one processor only, by its thread id.
fn own_threads() -> Option<BTreeMap<String, (usize, u64)>> {
    let mut found = BTreeMap::new();
    for task in std::fs::read_dir("/proc/self/task").ok()? {
        let task = task.ok()?;
        // A thread that ends meanwhile is left out: its time counts as others'.
        let read = |name: &str| std::fs::read_to_string(task.path().join(name)).ok();
        let place = read("status").and_then(|status| {
            let mut lines = status.lines();
            let list = lines.find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?;
            list.trim().parse().ok()
        });
        let used = read("schedstat").and_then(|all| all.split_whitespace().next()?.parse().ok());
        if let (Some(place), Some(used)) = (place, used) {
            let _ = found.insert(
                task.file_name().to_string_lossy().into_owned(),
                (place, used),
            );
        }
    }
    Some(found)
}

/// What the threads used of each processor between `from` and `to`.
fn used_between(
    from: &BTreeMap<String, (usize, u64)>,
    to: &BTreeMap<String, (usize, u64)>,
) -> BTreeMap<usize, u64> {
    let mut used = BTreeMap::new();
    for (thread, (core, before)) in from {
        if let Some((now_on, now)) = to.get(thread)
            && now_on == core
        {
            let sum: &mut u64 = used.entry(*core).or_default();
            *sum = sum.saturating_add(now.saturating_sub(*before));
        }
    }
    used
}

/// What a pinned run is limited on.
#[derive(Debug)]
struct Cores {
    on: BTreeSet<usize>,
    own: BTreeMap<String, (usize, u64)>,
    tick_ns: u64,
}

/// An interval being watched.
#[derive(Debug)]
pub struct Watch {
    ticks: Ticks,
    taken: [Option<BTreeMap<usize, u64>>; 2],
    /// `None` for the whole host.
    cores: Option<Cores>,
}

impl Watch {
    /// From now on, for a run of `config` whose threads are in their places; `None`
    /// where the host does not say.
    #[must_use]
    pub fn start(config: &Config) -> Option<Self> {
        let places = match pinned(config) {
            None => None,
            Some(cores) => {
                let ticks: u64 = crate::env::run("getconf", &["CLK_TCK"])
                    .ok()?
                    .trim()
                    .parse()
                    .ok()?;
                Some((with_siblings(&cores)?, 1_000_000_000u64.checked_div(ticks)?))
            }
        };
        let taken = taken_now();
        // The host first here and last in `stop`: what this process uses between
        // the two reads counts as the work of others, never the reverse.
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let own = std::fs::read_to_string("/proc/self/stat").ok()?;
        let cores = match places {
            None => None,
            Some((on, tick_ns)) => Some(Cores {
                on,
                own: own_threads()?,
                tick_ns,
            }),
        };
        Some(Self {
            ticks: parse(&stat, &own)?,
            taken,
            cores,
        })
    }

    /// What others used since; `None` for less than a tick.
    #[must_use]
    pub fn stop(self) -> Option<Busy> {
        let threads = match &self.cores {
            None => None,
            Some(cores) => Some((cores, own_threads()?)),
        };
        let own = std::fs::read_to_string("/proc/self/stat").ok()?;
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let now = parse(&stat, &own)?;
        let mut busy = between(&self.ticks, &now)?;
        let on = self.cores.as_ref().map(|cores| &cores.on);
        for ((from, to), all) in self.taken.iter().zip(taken_now()).zip(&mut busy.taken) {
            *all = from
                .as_ref()
                .zip(to)
                .and_then(|(from, to)| taken_between(from, &to, on));
        }
        if let Some((cores, threads)) = threads {
            let own = used_between(&cores.own, &threads);
            busy.counted = on_cores(&self.ticks, &now, &cores.on, &own, cores.tick_ns)?;
            let on: Vec<String> = cores.on.iter().map(ToString::to_string).collect();
            busy.on = on.join(",");
        }
        Some(busy)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;
    use crate::fanout::Kind;

    /// `host` is user, system, idle, soft interrupts and steal, all of them on the
    /// first of two processors.
    fn at(host: [u64; 5], own: [u64; 2]) -> Ticks {
        let [user, system, idle, soft, steal] = host;
        let stat = format!(
            "cpu  {user} 0 {system} {idle} 0 0 {soft} {steal} 99 0\n\
             cpu0 {user} 0 {system} {idle} 0 0 {soft} {steal} 99 0\n\
             cpu1 0 0 0 0 0 0 0 0 0 0\nintr 5\n"
        );
        let [utime, stime] = own;
        let own = format!("42 (a (b) c) S 1 1 1 0 -1 4194304 1 0 0 0 {utime} {stime} 0 0 20 0 1");
        parse(&stat, &own).unwrap()
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn others_are_what_this_process_did_not_use() {
        let from = at([100, 40, 1000, 7, 0], [50, 30]);
        assert_eq!((from.host.user, from.host.system), (100, 40));
        assert_eq!(from.each.len(), 2);
        // 200 ticks over two processors: 100 for one. This process used 90 of the
        // 95 in user mode and 20 of the 24 in system mode.
        let busy = between(&from, &at([195, 64, 1070, 18, 0], [140, 50])).unwrap();
        assert!(near(busy.counted, 9.0) && near(busy.system, 4.0), "{busy}");
        assert!(near(busy.host, 9.0) && busy.on == HOST, "{busy}");
        assert!(near(busy.interrupts, 11.0), "{busy}");
        assert!(busy.quiet());
        assert_eq!(between(&from, &from), None);
    }

    /// Work of others in the kernel is no quiet host either, nor is one tick that a
    /// hypervisor took. If its counter went back, nobody knows.
    #[test]
    fn system_time_counts_and_no_steal_is_quiet() {
        let from = at([0; 5], [0; 2]);
        let kernel = between(&from, &at([0, 11, 189, 0, 0], [0; 2])).unwrap();
        let stolen = between(&from, &at([0, 0, 199, 0, 1], [0; 2])).unwrap();
        let back = between(&at([0, 0, 0, 0, 2], [0; 2]), &at([0, 0, 200, 0, 1], [0; 2]));
        assert_eq!(back, None);
        assert!(!kernel.quiet() && near(kernel.system, 11.0), "{kernel}");
        assert!(!stolen.quiet() && near(stolen.counted, 0.0), "{stolen}");
        let interrupts = between(&from, &at([0, 0, 100, 100, 0], [0; 2])).unwrap();
        assert!(interrupts.quiet(), "{interrupts}");
    }

    /// Processors with these user, system, idle, soft interrupt and steal ticks.
    fn processors(each: &[[u64; 5]]) -> Ticks {
        let line = |[user, system, idle, soft, steal]: [u64; 5]| Line {
            user,
            system,
            idle,
            interrupts: soft,
            steal,
        };
        Ticks {
            host: line([0; 5]),
            each: each.iter().copied().map(line).enumerate().collect(),
            own_user: 0,
            own_system: 0,
        }
    }

    /// On the processors of a pinned run, each kind of work of others counts, the
    /// siblings too, and what runs elsewhere does not.
    #[test]
    fn others_on_the_processors_of_a_run_are_all_but_its_own_threads() {
        const TICK: u64 = 10_000_000;
        let from = processors(&[[0; 5]; 3]);
        let of = |each: &[[u64; 5]; 3], own: &[(usize, u64)]| {
            let own = own
                .iter()
                .map(|(core, ticks)| (*core, ticks * TICK))
                .collect();
            on_cores(
                &from,
                &processors(each),
                &BTreeSet::from([0, 1]),
                &own,
                TICK,
            )
            .unwrap()
        };
        let idle = [0, 0, 100, 0, 0];
        let busy = [100, 0, 0, 0, 0];
        // The third processor is not of the run.
        assert!(near(of(&[[60, 40, 0, 0, 0], idle, busy], &[(0, 100)]), 0.0));
        assert!(near(of(&[busy, [4, 3, 90, 2, 1], busy], &[(0, 100)]), 9.0));
        // 30 of the interrupts are in the time of the thread too, and hide nothing.
        assert!(near(
            of(&[[50, 20, 0, 30, 0], idle, idle], &[(0, 80)]),
            20.0
        ));
        // A processor that is short of its thread's time hides nothing elsewhere.
        assert!(near(
            of(&[[90, 0, 10, 0, 0], [12, 0, 88, 0, 0], idle], &[(0, 100)]),
            12.0
        ));
        // A processor whose time went back is not known to be quiet.
        let later = processors(&[[5, 0, 200, 0, 0], idle, idle]);
        let back = processors(&[[4, 0, 300, 0, 0], busy, busy]);
        let first = BTreeSet::from([0]);
        assert_eq!(
            on_cores(&later, &back, &first, &BTreeMap::new(), TICK),
            None
        );
        // A processor that the host does not name is not known to be quiet.
        let missing = BTreeSet::from([7]);
        let to = processors(&[busy; 3]);
        assert_eq!(on_cores(&from, &to, &missing, &BTreeMap::new(), TICK), None);
    }

    /// The interrupts of the processors of a run, or of all. A line that is not of the
    /// processors is none, and a counter that went back is not known.
    #[test]
    fn interrupts_are_counted_for_each_processor() {
        let table = |a: u64, b: u64| {
            taken(&format!(
                "      CPU0  CPU2\n 8:  {a}  5  IO-APIC  8-edge  rtc0\nLOC:  10  {b}  Local timer\nERR:  7\n"
            ))
            .unwrap()
        };
        let (from, to) = (table(1, 20), table(4, 90));
        assert_eq!(from, BTreeMap::from([(0, 11), (2, 25)]));
        let on = |core| BTreeSet::from([core]);
        assert_eq!(taken_between(&from, &to, Some(&on(0))), Some(3));
        assert_eq!(taken_between(&from, &to, None), Some(73));
        assert_eq!(taken_between(&from, &to, Some(&on(1))), None);
        assert_eq!(taken_between(&to, &from, Some(&on(2))), None);
        assert_eq!(taken("no table"), None);
    }

    /// Only a run with each thread in its place is limited on its processors.
    #[test]
    fn a_run_is_pinned_when_each_of_its_threads_is() {
        let config = |sender_cpu, receiver_cpus: &[usize]| Config {
            sender_cpu,
            receiver_cpus: receiver_cpus.to_vec(),
            ..Config::new(Kind::Fanout, 2)
        };
        assert_eq!(
            pinned(&config(Some(2), &[4, 6])),
            Some(BTreeSet::from([2, 4, 6]))
        );
        assert_eq!(pinned(&config(None, &[4, 6])), None);
        assert_eq!(pinned(&config(Some(2), &[])), None);
    }

    #[test]
    fn a_list_of_processors_is_read_whole() {
        assert_eq!(cores("2-3\n"), Some(BTreeSet::from([2, 3])));
        assert_eq!(cores("0,8-9"), Some(BTreeSet::from([0, 8, 9])));
        for bad in ["", "3-2", "a", "1,", "0-99999999"] {
            assert_eq!(cores(bad), None, "{bad}");
        }
    }

    /// Only a thread that was there at both ends and stayed in its place is one of
    /// the run.
    #[test]
    fn the_time_of_a_thread_is_that_of_its_processor() {
        let at = |all: &[(&str, usize, u64)]| -> BTreeMap<String, (usize, u64)> {
            all.iter()
                .map(|(thread, core, used)| ((*thread).to_string(), (*core, *used)))
                .collect()
        };
        let from = at(&[("1", 2, 100), ("2", 2, 10), ("3", 4, 5), ("4", 5, 5)]);
        let to = at(&[("1", 2, 150), ("2", 2, 17), ("4", 6, 50), ("5", 2, 900)]);
        assert_eq!(used_between(&from, &to), BTreeMap::from([(2, 57)]));
    }

    #[test]
    fn what_is_no_such_file_is_not_known() {
        assert_eq!(parse("", ""), None);
        assert_eq!(parse("cpu  1 2\n", "1 (a) S"), None);
    }
}
