// SPDX-License-Identifier: Apache-2.0

//! The destinations: a driver each, on a few threads.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use karyos_client::aggregate::AggregateSubscription;
use karyos_driver::EmbeddedDriver;
use karyos_driver::agents::data::DEFAULT_MAX_DESTINATIONS;
use karyos_protocol::channel::Destination;
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::log_buffer::Role;
use karyos_sys::term_bytes::HeapTerms;

use super::{Config, LOOPBACK, SESSION, STREAM, Trial, network, place, room};
use crate::workloads::{BenchError, error};

/// The longest wait for a thread to start.
const START_LIMIT: Duration = Duration::from_secs(60);
/// What one poll takes.
const BUDGET: Budget = Budget {
    work: 256,
    bytes: 1 << 22,
};

/// What the threads tell the sender.
#[derive(Debug, Default)]
pub(super) struct Shared {
    ready: AtomicUsize,
    /// Messages passed, over all destinations: up to the last one that each got.
    reached: AtomicU64,
    stop: AtomicBool,
}

/// What one destination got.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Arrivals {
    /// When each message arrived, in the order of the messages.
    pub(super) at: Vec<Option<u64>>,
    /// Messages that were not a next one.
    disorder: u64,
    /// The losses that its driver found, the NAKs that it sent and the losses that a
    /// repair filled, whatever the size of the datagram; `None` if it does not say.
    repaired: Option<[u64; 3]>,
}

/// The counters of a driver behind [`Arrivals::repaired`].
const REPAIRED: [&str; 3] = ["network losses", "network naks sent", "network repaired"];

impl Arrivals {
    /// Notes message `index` of `total`.
    fn take(&mut self, index: Option<u64>, now: u64, total: usize) {
        let index = index
            .and_then(|index| usize::try_from(index).ok())
            .filter(|index| *index < total);
        match index {
            Some(index) if index >= self.at.len() => {
                self.at.resize(index, None);
                self.at.push(Some(now));
            }
            _ => {
                self.disorder = self.disorder.saturating_add(1);
                if let Some(slot) = index.and_then(|index| self.at.get_mut(index)) {
                    let _ = slot.get_or_insert(now);
                }
            }
        }
    }
}

/// Why what the destinations got does not count for a run of `total` messages.
pub(super) fn faults(arrivals: &[Arrivals], total: usize) -> Vec<String> {
    let mut faults = Vec::new();
    for (at, one) in arrivals.iter().enumerate() {
        let got = one.at.iter().flatten().count();
        if got != total {
            faults.push(format!("destination {at} got {got} of {total} messages"));
        }
        if one.disorder > 0 {
            faults.push(format!(
                "destination {at} got {} messages twice or out of order",
                one.disorder
            ));
        }
        match one.repaired {
            Some([0, 0, 0]) => {}
            Some([losses, naks, repaired]) => faults.push(format!(
                "destination {at} had {losses} losses with {naks} NAKs and {repaired} repaired"
            )),
            None => faults.push(format!(
                "destination {at} does not say whether it asked for a repair"
            )),
        }
    }
    faults
}

/// What the destinations of a thread got, and where the thread may run.
type Got = Result<(Vec<Arrivals>, String), BenchError>;

/// What a thread says when it has started, or why it did not.
type Started = Result<(usize, Vec<SocketAddr>), BenchError>;

/// The threads of the destinations. They stop when this is dropped.
pub(super) struct Group {
    shared: Arc<Shared>,
    count: usize,
    threads: Vec<JoinHandle<Got>>,
    started: Receiver<Started>,
}

/// What a thread needs to know.
#[derive(Clone, Copy)]
struct Task {
    /// Its number.
    at: usize,
    /// The processor to keep it on.
    cpu: Option<usize>,
    total: usize,
    epoch: Instant,
    trial: Trial,
}

impl Drop for Group {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Group {
    pub(super) fn start(
        config: &Config,
        total: usize,
        epoch: Instant,
        trial: Trial,
    ) -> Result<Self, BenchError> {
        // Every allocation of this size comes before the first thread.
        let mut parts = Vec::with_capacity(config.receiver_threads);
        for at in 0..config.receiver_threads {
            // The first threads take one more when they do not divide evenly.
            let part = (at..config.destinations)
                .step_by(config.receiver_threads)
                .map(|_| room(total))
                .collect::<Result<Vec<_>, _>>()?;
            parts.push(part);
        }
        let (tell, started) = channel();
        let shared = Arc::new(Shared::default());
        let mut group = Self {
            shared: Arc::clone(&shared),
            count: config.destinations,
            threads: Vec::with_capacity(config.receiver_threads),
            started,
        };
        for (at, part) in parts.into_iter().enumerate() {
            let task = Task {
                at,
                cpu: config.receiver_cpus.get(at).copied(),
                total,
                epoch,
                trial,
            };
            let (shared, tell) = (Arc::clone(&shared), tell.clone());
            let thread = thread::Builder::new()
                .name(format!("fanout-rx-{at}"))
                .spawn(move || receive(task, part, &shared, &tell))
                .map_err(|cause| error("receiver thread", cause))?;
            group.threads.push(thread);
        }
        Ok(group)
    }

    /// The addresses of the destinations, in the order of [`Group::stop`]; the
    /// first error of a thread that did not start, at once.
    pub(super) fn addresses(&self) -> Result<Vec<SocketAddr>, BenchError> {
        let mut parts = Vec::with_capacity(self.threads.len());
        while parts.len() < self.threads.len() {
            let part = self
                .started
                .recv_timeout(START_LIMIT)
                .map_err(|cause| error("the receivers did not start", cause))?;
            parts.push(part?);
        }
        parts.sort_by_key(|(at, _)| *at);
        Ok(parts.into_iter().flat_map(|(_, part)| part).collect())
    }

    /// The error of a thread that ended before its time.
    pub(super) fn running(&mut self) -> Result<(), BenchError> {
        let Some(at) = self.threads.iter().position(JoinHandle::is_finished) else {
            return Ok(());
        };
        match self.threads.remove(at).join() {
            Ok(Err(cause)) => Err(cause),
            Ok(Ok(_)) => Err(BenchError("a receiver thread ended early".to_string())),
            Err(_) => Err(BenchError("a receiver thread panicked".to_string())),
        }
    }

    pub(super) fn ready_count(&self) -> usize {
        self.shared.ready.load(Ordering::Acquire)
    }

    /// Whether every destination has its image and reads it.
    pub(super) fn ready(&self) -> bool {
        self.ready_count() == self.count
    }

    /// Messages passed, over all destinations.
    pub(super) fn reached(&self) -> u64 {
        self.shared.reached.load(Ordering::Acquire)
    }

    /// Stops the threads and gives what each destination got, and where the
    /// threads could run.
    pub(super) fn stop(&mut self) -> Result<(Vec<Arrivals>, String), BenchError> {
        self.shared.stop.store(true, Ordering::Release);
        let mut all = Vec::with_capacity(self.count);
        let mut places = Vec::with_capacity(self.threads.len());
        for thread in self.threads.drain(..) {
            let (part, place) = thread
                .join()
                .map_err(|_| BenchError("a receiver thread panicked".to_string()))??;
            all.extend(part);
            places.push(place);
        }
        Ok((all, places.join("|")))
    }
}

/// One destination.
struct Place {
    driver: EmbeddedDriver,
    reader: Option<AggregateSubscription<HeapTerms>>,
    /// The registration of its image, which its counters have as their key.
    image: u64,
    got: Arrivals,
    /// The message that this destination loses, in a test.
    lose: Option<u64>,
}

impl Place {
    fn new(at: Vec<Option<u64>>, lose: Option<u64>) -> Result<(Self, SocketAddr), BenchError> {
        let mut driver = EmbeddedDriver::with_config(network(DEFAULT_MAX_DESTINATIONS))
            .map_err(|cause| error("receiver driver", cause))?;
        let any = super::channel(Destination::Unicast(SocketAddr::new(LOOPBACK, 0)));
        let _ = driver
            .add_network_subscription(STREAM, &any)
            .map_err(|cause| error("subscription", cause))?;
        let address = driver
            .network_subscription_address(STREAM)
            .ok_or_else(|| BenchError("the subscription has no address".to_string()))?;
        let place = Self {
            driver,
            reader: None,
            image: 0,
            got: Arrivals {
                at,
                ..Arrivals::default()
            },
            lose,
        };
        Ok((place, address))
    }

    /// One duty cycle and one poll; gives how many messages it passed.
    fn work(&mut self, total: usize, epoch: Instant, shared: &Shared) -> Result<u64, BenchError> {
        let _ = self
            .driver
            .do_work()
            .map_err(|cause| error("receiver duty", cause))?;
        let Some(reader) = &mut self.reader else {
            if let Some(image) = self.driver.network_image(STREAM, SESSION) {
                self.reader = Some(
                    self.driver
                        .subscribe_aggregate(&image, Role::Required)
                        .map_err(|cause| error("image", cause))?,
                );
                self.image = image.registration();
                let _ = shared.ready.fetch_add(1, Ordering::AcqRel);
            }
            return Ok(0);
        };
        let (got, lose) = (&mut self.got, self.lose);
        let before = got.at.len();
        let _ = reader.poll(
            |bytes, _, _| {
                let now = super::nanos(epoch);
                let index = bytes
                    .first_chunk::<8>()
                    .map(|head| u64::from_le_bytes(*head));
                // The messages that a close finds waiting are none of the run.
                if index == Some(u64::MAX) || (index.is_some() && index == lose) {
                    return;
                }
                got.take(index, now, total);
            },
            BUDGET,
        );
        Ok(u64::try_from(self.got.at.len().saturating_sub(before)).unwrap_or(u64::MAX))
    }

    /// What it got, with what its driver counted.
    fn done(mut self) -> Arrivals {
        let counters = self.driver.counters();
        let [losses, naks, repaired] =
            REPAIRED.map(|label| super::counted(&counters, label, self.image));
        self.got.repaired = losses
            .zip(naks)
            .zip(repaired)
            .map(|((losses, naks), repaired)| [losses, naks, repaired]);
        self.got
    }
}

/// The destinations of a thread and their addresses.
fn places(
    task: Task,
    parts: Vec<Vec<Option<u64>>>,
) -> Result<(Vec<Place>, Vec<SocketAddr>), BenchError> {
    if task.trial.no_start == Some(task.at) {
        return Err(BenchError("a receiver that does not start".to_string()));
    }
    if let Some(cpu) = task.cpu {
        place::pin(cpu)?;
    }
    let mut all = Vec::with_capacity(parts.len());
    let mut addresses = Vec::with_capacity(parts.len());
    for (at, part) in parts.into_iter().enumerate() {
        let lose = task.trial.lose.filter(|_| task.at == 0 && at == 0);
        let (place, address) = Place::new(part, lose)?;
        all.push(place);
        addresses.push(address);
    }
    Ok((all, addresses))
}

fn receive(
    task: Task,
    parts: Vec<Vec<Option<u64>>>,
    shared: &Shared,
    tell: &Sender<Started>,
) -> Got {
    let ended = || BenchError("the run ended before it began".to_string());
    let mut places = match places(task, parts) {
        Ok((places, addresses)) => {
            tell.send(Ok((task.at, addresses))).map_err(|_| ended())?;
            places
        }
        Err(cause) => {
            tell.send(Err(cause)).map_err(|_| ended())?;
            return Err(ended());
        }
    };
    while !shared.stop.load(Ordering::Acquire) {
        let mut passed = 0u64;
        for place in &mut places {
            passed = passed.saturating_add(place.work(task.total, task.epoch, shared)?);
        }
        if passed == 0 {
            thread::yield_now();
        } else {
            let _ = shared.reached.fetch_add(passed, Ordering::AcqRel);
        }
    }
    let allowed = place::allowed().unwrap_or_else(|| "unknown".to_string());
    Ok((places.into_iter().map(Place::done).collect(), allowed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arrivals(indexes: &[u64], total: usize) -> Arrivals {
        let mut got = Arrivals {
            repaired: Some([0; 3]),
            ..Arrivals::default()
        };
        for (now, index) in (1..).zip(indexes) {
            got.take(Some(*index), now, total);
        }
        got
    }

    #[test]
    fn a_loss_and_a_second_delivery_are_faults() {
        assert_eq!(faults(&[arrivals(&[0, 1, 2], 3)], 3), [""; 0]);
        let gap = arrivals(&[0, 2], 3);
        assert_eq!(gap.at, [Some(1), None, Some(2)]);
        let got = |n| format!("destination 0 got {n} of 3 messages");
        let twice = |n| format!("destination 0 got {n} messages twice or out of order");
        assert_eq!(faults(&[gap], 3), [got(2)]);
        // Late, twice, and one that nobody sent.
        assert_eq!(faults(&[arrivals(&[0, 2, 1], 3)], 3), [twice(1)]);
        assert_eq!(faults(&[arrivals(&[0, 1, 1, 2], 3)], 3), [twice(1)]);
        assert_eq!(faults(&[arrivals(&[0, 1, 2, 3], 3)], 3), [twice(1)]);
    }

    /// Every message in order is not enough: a repair of a record that carries no
    /// message shows only in the counters of the driver.
    #[test]
    fn a_repair_without_a_message_is_a_fault() {
        let mut got = arrivals(&[0], 1);
        for (repaired, clean) in [
            (Some([0, 0, 0]), true),
            (Some([1, 0, 0]), false),
            (Some([0, 1, 0]), false),
            (Some([0, 0, 1]), false),
            (None, false),
        ] {
            got.repaired = repaired;
            assert_eq!(faults(&[got.clone()], 1).is_empty(), clean, "{repaired:?}");
        }
    }
}
