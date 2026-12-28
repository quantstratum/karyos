// SPDX-License-Identifier: Apache-2.0

//! The counters that a backend names, in the driver's region (ADR-0148;
//! R-CORE-5, karyos#1688).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use karyos_io::backend::driver::{BackendCounter, BackendCountersError};
use karyos_sys::alloc_count::count_allocations;
use karyos_sys::counters::{
    CellRead, CounterKeys, CountersReader, TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE,
};

use super::*;
use crate::agents::LATE_JOINED;

/// A total and a gauge.
fn two() -> Vec<BackendCounter> {
    vec![
        BackendCounter::event("frames sent"),
        BackendCounter::gauge(String::from("frames free")),
    ]
}

/// `config` with a read in every duty cycle.
fn eager(threading: ThreadingMode) -> DriverConfig {
    DriverConfig {
        position_sample_interval: 1,
        ..config(threading)
    }
}

/// A driver over scripted sockets whose backend names `counters`.
fn naming(
    counters: Vec<BackendCounter>,
    config: DriverConfig,
) -> (EmbeddedDriver<HeapTerms, Local>, Arc<Mutex<Device>>) {
    let mut backend = Local::new();
    backend.counters = counters;
    let device = Arc::clone(&backend.device);
    let clock = Box::new(SystemClock::new());
    let driver = EmbeddedDriver::with_backend(config, clock, backend).unwrap();
    (driver, device)
}

/// Opens an endpoint for a subscription and waits until its halves are out.
fn subscribed(driver: &mut EmbeddedDriver<HeapTerms, Local>) {
    let there = channel(SocketAddr::new(LOOPBACK, 4001), true);
    let held = driver.add_network_subscription(10, &there).unwrap();
    pump(&mut [driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.endpoints.is_active(held.endpoint())
    });
}

/// The type, the label, the keys and the value of each cell in use, in order.
fn region<B: Backend>(
    driver: &EmbeddedDriver<HeapTerms, B>,
) -> Vec<(u64, String, CounterKeys, u64)> {
    let reader = driver.counters();
    (0..reader.capacity())
        .filter_map(|index| match reader.read(index) {
            CellRead::Allocated {
                metadata, value, ..
            } => {
                let label = String::from_utf8(metadata.label().to_vec()).unwrap();
                Some((metadata.type_id, label, metadata.keys, value))
            }
            _ => None,
        })
        .collect()
}

/// The cells of the backend's counters: type, name and value.
fn own<B: Backend>(driver: &EmbeddedDriver<HeapTerms, B>) -> Vec<(u64, String, u64)> {
    let cells = region(driver).into_iter();
    cells
        .filter(|(type_id, ..)| [TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE].contains(type_id))
        .map(|(type_id, label, keys, value)| {
            assert_eq!(keys, CounterKeys::DRIVER, "{label}");
            (type_id, label, value)
        })
        .collect()
}

fn shown(sent: u64, free: u64) -> Vec<(u64, String, u64)> {
    vec![
        (TYPE_BACKEND_EVENT, String::from("frames sent"), sent),
        (TYPE_BACKEND_GAUGE, String::from("frames free"), free),
    ]
}

/// In every mode: the names are there before the first read, the conductor
/// alone reads, and each read shows what the backend wrote. The close reads once
/// more, after the endpoint was retired, and frees the cells.
#[test]
fn the_counters_of_a_backend_are_in_the_region_in_every_mode() {
    let conductor = std::thread::current().id();
    for mode in MODES {
        let mut backend = Local::new();
        backend.counters = two();
        let (device, calls) = (Arc::clone(&backend.device), backend.calls.clone());
        let clock = Box::new(SystemClock::new());
        let mut driver = EmbeddedDriver::with_backend(eager(mode), clock, backend).unwrap();
        assert_eq!(own(&driver), shown(0, 0), "{mode:?}");
        assert_eq!(Device::reads(&device), 0, "{mode:?}");

        subscribed(&mut driver);
        for (sent, free) in [(7, 64), (7, 12), (u64::MAX, 0)] {
            device.lock().unwrap().values = vec![Some(sent), Some(free)];
            let _ = driver.do_work().unwrap();
            assert_eq!(own(&driver), shown(sent, free), "{mode:?}");
        }
        assert!(!device.lock().unwrap().read_after_retire, "{mode:?}");

        let reads = Device::reads(&device);
        let shutdown = driver.close_network().unwrap();
        assert!(shutdown.agents_stopped, "{mode:?}");
        assert_eq!(Device::reads(&device), reads + 1, "{mode:?}");
        assert!(device.lock().unwrap().read_after_retire, "{mode:?}");
        assert_eq!(own(&driver), [], "{mode:?}");
        assert_eq!(calls.threads(Call::ReadCounters), [conductor], "{mode:?}");
        let _ = driver.do_work();
        assert_eq!(Device::reads(&device), reads + 1, "closed: {mode:?}");
    }
}

/// A set that a backend may not have is refused before the network starts, as
/// the second error of the configuration shows, and the backend is dropped.
#[test]
fn a_refused_set_starts_no_agent_and_drops_the_backend() {
    let me = std::thread::current().id();
    let many = |count| (0..count).map(|at| BackendCounter::event(format!("counter {at}")));
    let twice = vec![BackendCounter::event("a"), BackendCounter::gauge("a")];
    for (counters, refused) in [
        (
            many(129).collect(),
            BackendCountersError::TooMany {
                count: 129,
                limit: 128,
            },
        ),
        (twice, BackendCountersError::Duplicate { index: 1 }),
        (
            vec![BackendCounter::event("")],
            BackendCountersError::EmptyName { index: 0 },
        ),
    ] {
        let mut config = config(ThreadingMode::Dedicated);
        let network = config.network.as_mut().unwrap();
        network.stream_defaults.publication_linger = u64::MAX;
        let mut backend = OsLocal::os();
        backend.counters = counters;
        let calls = backend.calls.clone();
        let error = over(backend, config).unwrap_err();
        assert_eq!(error, DriverError::BackendCounters(refused));
        assert!(error.to_string().contains(&refused.to_string()), "{error}");
        assert_eq!(calls.threads(Call::DropBackend), [me], "{refused:?}");
    }
    let (driver, _) = naming(many(128).collect(), config(ThreadingMode::Shared));
    assert_eq!(own(&driver).len(), 128);
}

/// A region with room for the first two of three: the third is left out and
/// counted, and the other values stay at their places.
#[test]
fn a_full_region_leaves_a_counter_out_and_moves_no_value() {
    let taken = region(&naming(Vec::new(), config(ThreadingMode::Shared)).0).len();
    let mut counters = two();
    counters.push(BackendCounter::event("frames lost"));
    let (mut driver, device) = naming(
        counters,
        DriverConfig {
            counters_capacity: taken + 2,
            ..eager(ThreadingMode::Shared)
        },
    );
    assert_eq!(cells(&driver, "counters unavailable")[0].0, 1);
    device.lock().unwrap().values = vec![Some(1), Some(2), Some(3)];
    for _ in 0..3 {
        let _ = driver.do_work().unwrap();
    }
    assert_eq!(own(&driver), shown(1, 2));
    assert_eq!(device.lock().unwrap().found, [1, 2, 3]);
    assert_eq!(cells(&driver, "counters unavailable")[0].0, 1);
}

/// A backend that names nothing is never asked for values, and the region has
/// the cells of a driver over the default backend.
#[test]
fn a_backend_without_counters_changes_nothing() {
    let names = |cells: Vec<(u64, String, CounterKeys, u64)>| {
        let names = cells.into_iter();
        names
            .map(|(type_id, label, keys, _)| (type_id, label, keys))
            .collect::<Vec<_>>()
    };
    for mode in MODES {
        let (mut driver, device) = naming(Vec::new(), eager(mode));
        let usual = EmbeddedDriver::with_config(eager(mode)).unwrap();
        assert_eq!(names(region(&driver)), names(region(&usual)), "{mode:?}");
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
        let _ = driver.close_network();
        assert_eq!(Device::reads(&device), 0, "{mode:?}");
    }
}

/// The reads go on after an agent has failed and after the backend has ended.
#[test]
fn the_counters_are_read_after_a_failure_and_after_the_end() {
    let (mut driver, device) = naming(two(), eager(ThreadingMode::Shared));
    subscribed(&mut driver);
    let links = driver.net.as_ref().unwrap().links();
    links.receiver.post(|_reply| AgentCommand::Panic).unwrap();
    let agent = AgentKind::Receiver;
    for sent in 1..4 {
        device.lock().unwrap().values = vec![Some(sent), Some(0)];
        assert_eq!(driver.do_work(), Err(DriverError::NetworkAgent { agent }));
        assert_eq!(own(&driver), shown(sent, 0));
    }

    let (mut driver, device) = naming(two(), eager(ThreadingMode::Shared));
    device.lock().unwrap().ended = true;
    assert_eq!(driver.do_work(), Err(DriverError::BackendEnded));
    assert!(driver.is_terminal());
    for sent in 1..4 {
        device.lock().unwrap().values = vec![Some(sent), Some(0)];
        let _ = driver.do_work().unwrap();
        assert_eq!(own(&driver), shown(sent, 0));
    }
}

/// Lets a blocked agent go on, on every way out of a test: the drop of a driver
/// waits for its agents, so this has to drop before it.
struct Release(Arc<AtomicU8>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0
            .store(crate::agents::BLOCK_RELEASED, Ordering::Release);
    }
}

/// A driver with an endpoint and no read until its close, whose sender blocks for
/// longer than the stop waits.
fn with_a_blocked_sender() -> (
    EmbeddedDriver<HeapTerms, Local>,
    Arc<Mutex<Device>>,
    Release,
) {
    let mut config = config(ThreadingMode::Dedicated);
    // No read is due between the first cycle and the close.
    config.position_sample_interval = u64::MAX;
    config.network.as_mut().unwrap().agents.stop_timeout = Duration::from_millis(1);
    let (mut driver, device) = naming(two(), config);
    subscribed(&mut driver);
    let gate = Arc::new(AtomicU8::new(crate::agents::BLOCK_ARMED));
    // After the driver, so it drops first.
    let release = Release(Arc::clone(&gate));
    let command = Arc::clone(&gate);
    let sender = &driver.net.as_ref().unwrap().links().sender;
    sender.post(|_reply| AgentCommand::Block(command)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while gate.load(Ordering::Acquire) != crate::agents::BLOCK_ENTERED {
        assert!(Instant::now() < deadline, "the sender never blocked");
        std::thread::yield_now();
    }
    (driver, device, release)
}

/// An agent that does not stop in time keeps its halves: nothing is reclaimed,
/// and the last read comes all the same, before the cells are freed.
#[test]
fn a_close_with_a_late_agent_reads_once_more() {
    let (mut driver, device, release) = with_a_blocked_sender();
    let reads = Device::reads(&device);
    let shutdown = driver.close_network().unwrap();
    drop(release);
    assert!(!shutdown.late.is_empty());
    assert_eq!(shutdown.endpoints_retired, 0);
    for late in shutdown.late {
        let _ = late.join();
    }
    assert_eq!(Device::reads(&device), reads + 1);
    assert!(!device.lock().unwrap().read_after_retire);
    assert_eq!(Device::joins(&device), 0);
    assert_eq!(own(&driver), []);
}

/// The text of the panic with which `run` ends.
fn panic_of(run: impl FnOnce()) -> String {
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    (*unwound.unwrap_err().downcast::<&str>().unwrap()).to_owned()
}

/// The backend panics in the last read, while an agent is late: the panic goes on,
/// and only after the agent was joined and every cell freed.
#[test]
fn a_panic_in_the_last_read_detaches_no_late_agent() {
    for by_drop in [true, false] {
        let (mut driver, device, release) = with_a_blocked_sender();
        let reads = Device::reads(&device);
        device.lock().unwrap().read_panics = true;
        let region = driver.counters();
        let cells: Vec<usize> = (0..region.capacity())
            .filter(|index| match region.read(*index) {
                CellRead::Allocated { metadata, .. } => {
                    [TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE].contains(&metadata.type_id)
                }
                _ => false,
            })
            .collect();
        assert_eq!(cells.len(), 2);
        // The agent can go on once the stop has found it late, which is before the
        // read. The close waits for it from then on.
        let releaser = std::thread::spawn({
            let device = Arc::clone(&device);
            move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                while Device::reads(&device) == reads && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                drop(release);
            }
        });
        LATE_JOINED.take();
        let (text, survivor) = if by_drop {
            (panic_of(|| drop(driver)), None)
        } else {
            let text = panic_of(|| {
                let _ = driver.close_network();
            });
            (text, Some(driver))
        };
        // Joined by this thread, before the panic left the close. The receiver can
        // be late too, on a busy host.
        let joined = LATE_JOINED.take();
        assert!(joined.contains(&AgentKind::Sender), "{by_drop}: {joined:?}");
        assert!(text.contains("the read"), "{text}");
        for index in cells {
            let cell = region.read(index);
            assert!(matches!(cell, CellRead::Free), "{by_drop}: {cell:?}");
        }
        if let Some(mut driver) = survivor {
            assert!(driver.net.is_none());
            assert!(driver.close_network().is_none());
            let _ = driver.do_work().unwrap();
        }
        assert_eq!(Device::reads(&device), reads + 1, "{by_drop}");
        releaser.join().unwrap();
    }
}

/// The backend panics in the last read of a driver that is dropped: a client that
/// lives on learns of the end all the same, and the positions get their last pass.
#[test]
fn a_panic_in_the_last_read_leaves_no_client_open() {
    for mode in MODES {
        let (mut driver, device) = naming(two(), eager(mode));
        let client = driver.connect().unwrap();
        let link = Arc::clone(&driver.clients[0].link);
        let broadcast = driver.broadcast.receiver();
        let _ = driver.add_stream(aggregate(10, 1, 1).stream).unwrap();
        let _ = driver.do_work().unwrap();
        let epoch = |cells: &CountersReader| {
            (0..cells.capacity()).find_map(|index| match cells.read(index) {
                CellRead::Allocated {
                    metadata, value, ..
                } if metadata.label() == b"positions epoch" => Some(value),
                _ => None,
            })
        };
        let region = driver.counters();
        let before = epoch(&region).unwrap();
        assert!(!link.driver_gone() && !broadcast.is_closed(), "{mode:?}");
        device.lock().unwrap().read_panics = true;

        let text = panic_of(|| drop(driver));
        assert!(text.contains("the read"), "{text}");
        assert!(link.driver_gone(), "{mode:?}");
        assert!(broadcast.is_closed(), "{mode:?}");
        assert_eq!(epoch(&region), Some(before + 2), "{mode:?}");
        drop(client);
    }
}

/// A driver that is dropped reads once more, but not while a panic unwinds,
/// whether it came from the read or from elsewhere.
#[test]
fn no_counter_is_read_while_a_panic_unwinds() {
    let (mut driver, device) = naming(two(), eager(ThreadingMode::Shared));
    let _ = driver.do_work().unwrap();
    drop(driver);
    assert_eq!(Device::reads(&device), 2);

    for in_the_read in [false, true] {
        let (mut driver, device) = naming(two(), eager(ThreadingMode::Shared));
        let _ = driver.do_work().unwrap();
        device.lock().unwrap().read_panics = in_the_read;
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let mut driver = driver;
            if in_the_read {
                let _ = driver.do_work();
            }
            panic!("elsewhere");
        }));
        let text = *unwound.unwrap_err().downcast::<&str>().unwrap();
        assert_eq!(text.contains("the read"), in_the_read, "{text}");
        assert_eq!(Device::reads(&device), 1 + usize::from(in_the_read));
    }
}

/// A read comes with the sampling of the positions: once when it is due,
/// however late the cycle is, and never between.
#[test]
fn a_late_duty_cycle_reads_once() {
    let hour = 3_600_000_000_000;
    let (mut driver, device) = naming(
        two(),
        DriverConfig {
            position_sample_interval: hour,
            ..config(ThreadingMode::Shared)
        },
    );
    for _ in 0..20 {
        let _ = driver.do_work().unwrap();
    }
    assert_eq!(Device::reads(&device), 1);

    let (mut driver, device) = naming(
        two(),
        DriverConfig {
            position_sample_interval: MS,
            ..config(ThreadingMode::Shared)
        },
    );
    for reads in 1..4 {
        std::thread::sleep(Duration::from_millis(10));
        let _ = driver.do_work().unwrap();
        assert_eq!(Device::reads(&device), reads);
    }
}

/// A place that the backend does not write keeps its value, as it does after a
/// sum above `u64::MAX`, which only a gauge of the backend's own shows.
#[test]
fn a_place_that_is_not_written_keeps_its_value() {
    let counters = vec![
        BackendCounter::event("frames sent"),
        BackendCounter::gauge("frames overflowed"),
    ];
    let (mut driver, device) = naming(counters, eager(ThreadingMode::Shared));
    let parts = [u64::MAX - 1, 1, 1];
    for (count, sent, overflowed) in [(2, u64::MAX, 0), (3, u64::MAX, 1), (3, u64::MAX, 1)] {
        let sum = parts[..count]
            .iter()
            .try_fold(0u64, |sum, part| sum.checked_add(*part));
        device.lock().unwrap().values = vec![sum, Some(u64::from(sum.is_none()))];
        let _ = driver.do_work().unwrap();
        let values: Vec<u64> = own(&driver).iter().map(|(.., value)| *value).collect();
        assert_eq!(values, [sent, overflowed], "{count}");
    }
    assert_eq!(device.lock().unwrap().found, [u64::MAX, 1]);
}

/// A new driver starts new totals, whatever the last one showed.
#[test]
fn a_new_driver_starts_at_zero() {
    for sent in [5, 9] {
        let (mut driver, device) = naming(two(), eager(ThreadingMode::Shared));
        let _ = driver.do_work().unwrap();
        assert_eq!(device.lock().unwrap().found, [0, 0]);
        assert_eq!(own(&driver), shown(0, 0));
        device.lock().unwrap().values = vec![Some(sent), None];
        let _ = driver.do_work().unwrap();
        assert_eq!(own(&driver), shown(sent, 0));
    }
}

/// The work that a read adds to a duty cycle allocates nothing in the core, with
/// the most counters that a backend can have.
#[test]
fn a_read_of_the_counters_allocates_nothing() {
    let counters = (0..128).map(|at| BackendCounter::event(format!("counter {at}")));
    let (mut driver, device) = naming(counters.collect(), config(ThreadingMode::Shared));
    let net = driver.net.as_mut().unwrap();
    // The test's own backend grows its record of a read at the first one.
    net.read_backend_counters();
    for value in 1..4 {
        device.lock().unwrap().values = vec![Some(value); 128];
        let ((), allocations) = count_allocations(|| net.read_backend_counters());
        assert_eq!(allocations, 0);
    }
    assert!(own(&driver).iter().all(|(.., value)| *value == 3));
    assert_eq!(Device::reads(&device), 4);
}
