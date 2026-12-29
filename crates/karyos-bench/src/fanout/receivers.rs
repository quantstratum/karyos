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

use super::{Config, LOOPBACK, SESSION, STREAM, network};
use crate::workloads::{BenchError, error};

/// What one poll takes.
const BUDGET: Budget = Budget {
    work: 256,
    bytes: 1 << 22,
};

/// What the threads tell the sender.
#[derive(Debug, Default)]
pub(super) struct Shared {
    ready: AtomicUsize,
    finished: AtomicUsize,
    delivered: AtomicU64,
    stop: AtomicBool,
}

/// What one destination got.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Arrivals {
    /// When each message arrived, in the order of the messages.
    pub(super) at: Vec<u64>,
    /// Messages that were not the next one.
    pub(super) disorder: u64,
}

/// Why what the destinations got does not count for a run of `total` messages.
pub(super) fn faults(arrivals: &[Arrivals], total: usize) -> Vec<String> {
    let mut faults = Vec::new();
    for (at, one) in arrivals.iter().enumerate() {
        if one.at.len() != total {
            faults.push(format!(
                "destination {at} got {} of {total} messages",
                one.at.len()
            ));
        }
        if one.disorder > 0 {
            faults.push(format!(
                "destination {at} got {} messages twice or out of order",
                one.disorder
            ));
        }
    }
    faults
}

type Got = Result<Vec<Arrivals>, BenchError>;

/// The threads of the destinations. They stop when this is dropped.
pub(super) struct Group {
    shared: Arc<Shared>,
    count: usize,
    threads: Vec<JoinHandle<Got>>,
    bound: Receiver<(usize, Vec<SocketAddr>)>,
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
        shared: &Arc<Shared>,
    ) -> Result<Self, BenchError> {
        let (tell, bound) = channel();
        let mut group = Self {
            shared: Arc::clone(shared),
            count: config.destinations,
            threads: Vec::with_capacity(config.receiver_threads),
            bound,
        };
        for at in 0..config.receiver_threads {
            // The first threads take one more when they do not divide evenly.
            let count = (at..config.destinations)
                .step_by(config.receiver_threads)
                .count();
            let (shared, tell) = (Arc::clone(shared), tell.clone());
            let thread = thread::Builder::new()
                .name(format!("fanout-rx-{at}"))
                .spawn(move || receive(at, count, total, epoch, &shared, &tell))
                .map_err(|cause| error("receiver thread", cause))?;
            group.threads.push(thread);
        }
        Ok(group)
    }

    /// The addresses of the destinations, in the order of [`Group::stop`].
    pub(super) fn addresses(&self) -> Result<Vec<SocketAddr>, BenchError> {
        let mut parts = Vec::with_capacity(self.threads.len());
        while parts.len() < self.threads.len() {
            match self.bound.recv_timeout(Duration::from_secs(60)) {
                Ok(part) => parts.push(part),
                Err(_) => {
                    self.running()?;
                    return Err(BenchError("the receivers did not start".to_string()));
                }
            }
        }
        parts.sort_by_key(|(at, _)| *at);
        Ok(parts.into_iter().flat_map(|(_, part)| part).collect())
    }

    /// An error once a thread ended before its time; its own is in
    /// [`Group::stop`].
    pub(super) fn running(&self) -> Result<(), BenchError> {
        if self.threads.iter().any(JoinHandle::is_finished) {
            return Err(BenchError("a receiver thread ended early".to_string()));
        }
        Ok(())
    }

    pub(super) fn ready_count(&self) -> usize {
        self.shared.ready.load(Ordering::Acquire)
    }

    /// Whether every destination has its image and reads it.
    pub(super) fn ready(&self) -> bool {
        self.ready_count() == self.count
    }

    /// Whether every destination got the last message.
    pub(super) fn finished(&self) -> bool {
        self.shared.finished.load(Ordering::Acquire) == self.count
    }

    /// Messages delivered, over all destinations.
    pub(super) fn delivered(&self) -> u64 {
        self.shared.delivered.load(Ordering::Relaxed)
    }

    /// Stops the threads and gives what each destination got.
    pub(super) fn stop(&mut self) -> Got {
        self.shared.stop.store(true, Ordering::Release);
        let mut all = Vec::with_capacity(self.count);
        for thread in self.threads.drain(..) {
            let part = thread
                .join()
                .map_err(|_| BenchError("a receiver thread panicked".to_string()))??;
            all.extend(part);
        }
        Ok(all)
    }
}

/// One destination.
struct Place {
    driver: EmbeddedDriver,
    reader: Option<AggregateSubscription<HeapTerms>>,
    got: Arrivals,
    finished: bool,
}

impl Place {
    fn new(total: usize) -> Result<(Self, SocketAddr), BenchError> {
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
            got: Arrivals {
                at: Vec::with_capacity(total),
                disorder: 0,
            },
            finished: false,
        };
        Ok((place, address))
    }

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
                let _ = shared.ready.fetch_add(1, Ordering::AcqRel);
            }
            return Ok(0);
        };
        let got = &mut self.got;
        let before = got.at.len();
        let _ = reader.poll(
            |bytes, _, _| {
                let now = super::nanos(epoch);
                let index = bytes
                    .first_chunk::<8>()
                    .map(|head| u64::from_le_bytes(*head));
                // The messages that a close finds waiting are none of the run.
                if index == Some(u64::MAX) {
                    return;
                }
                if index == u64::try_from(got.at.len()).ok() && got.at.len() < total {
                    got.at.push(now);
                } else {
                    got.disorder = got.disorder.saturating_add(1);
                }
            },
            BUDGET,
        );
        if !self.finished && self.got.at.len() == total {
            self.finished = true;
            let _ = shared.finished.fetch_add(1, Ordering::AcqRel);
        }
        Ok(u64::try_from(self.got.at.len().saturating_sub(before)).unwrap_or(u64::MAX))
    }
}

fn receive(
    at: usize,
    count: usize,
    total: usize,
    epoch: Instant,
    shared: &Shared,
    tell: &Sender<(usize, Vec<SocketAddr>)>,
) -> Got {
    let mut places = Vec::with_capacity(count);
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let (place, address) = Place::new(total)?;
        places.push(place);
        addresses.push(address);
    }
    tell.send((at, addresses))
        .map_err(|_| BenchError("the run ended before it began".to_string()))?;
    while !shared.stop.load(Ordering::Acquire) {
        let mut taken = 0u64;
        for place in &mut places {
            taken = taken.saturating_add(place.work(total, epoch, shared)?);
        }
        if taken == 0 {
            thread::yield_now();
        } else {
            let _ = shared.delivered.fetch_add(taken, Ordering::Relaxed);
        }
    }
    Ok(places.into_iter().map(|place| place.got).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_and_a_second_delivery_are_faults() {
        let whole = Arrivals {
            at: vec![1, 2],
            disorder: 0,
        };
        assert_eq!(faults(&[whole.clone(), whole.clone()], 2), [""; 0]);
        let short = Arrivals {
            at: vec![1],
            disorder: 1,
        };
        assert_eq!(
            faults(&[whole, short], 2),
            [
                "destination 1 got 1 of 2 messages",
                "destination 1 got 1 messages twice or out of order"
            ]
        );
    }
}
