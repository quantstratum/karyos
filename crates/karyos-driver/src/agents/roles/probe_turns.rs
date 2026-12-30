// SPDX-License-Identifier: Apache-2.0

//! The RTTM REQUESTs that leave from a control endpoint take turns (ADR-0154
//! decision 12).
//!
//! A publisher answers a limited number of them per second for one source, over
//! all its publications (network-control-schemas.md §7.4). All the paths that
//! send from one control endpoint are one source to it. So the receiver has one
//! budget for each control endpoint and publisher, `rttm_request_rate`, and
//! spends it on the probe that has been due for longest. A path that has sent one
//! joins again behind those that wait, and a new path has no priority.

use karyos_protocol::network::{Control, Receiver, Rttm, RttmKind};
use karyos_sys::host_clock::age_ns;
use karyos_sys::rate_limit::{Rate, RateLimiter, RatePolicy};

use super::receive_auth::ImageAuth;
use super::{
    BindingKey, ControlItem, EndpointId, Installed, ItemGuard, ReceiverCounters, ReceiverRole,
    ReportGuard, tally,
};
use crate::agents::{AgentError, AgentKind};
use crate::embedded::StreamTerms;

/// A second in ns.
const SECOND: u64 = 1_000_000_000;

/// The budget of one control endpoint toward one publisher.
#[derive(Debug, Clone, Copy)]
struct Budget {
    control: EndpointId,
    /// The publisher's `driver_id`.
    publisher: [u64; 2],
    limiter: RateLimiter,
    last: u64,
}

/// A probe that is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Due {
    since: u64,
    /// The image, by its place in the role's table.
    image: usize,
    path: usize,
}

/// The budgets of a receiver, and its queue, made anew in each cycle. Both are
/// allocated once.
#[derive(Debug)]
pub(super) struct ProbeTurns {
    policy: RatePolicy,
    budgets: Vec<Budget>,
    max_budgets: usize,
    due: Vec<Due>,
}

impl ProbeTurns {
    /// `per_second` REQUESTs for each budget, also the burst; at most `images`
    /// images of `paths` paths.
    pub(super) fn new(per_second: u64, images: usize, paths: usize) -> Self {
        // One for each image, and those of images that ended within a second.
        let max_budgets = images.saturating_mul(2);
        Self {
            policy: RatePolicy {
                messages: Rate {
                    per_second,
                    burst: per_second,
                },
                bytes: None,
            },
            budgets: Vec::with_capacity(max_budgets),
            max_budgets,
            due: Vec::with_capacity(images.saturating_mul(paths)),
        }
    }

    /// Takes one REQUEST from the budget of `control` toward `publisher` at
    /// `now`, if there is one. A budget not used for a second is full again, so
    /// its entry can serve another.
    fn take(&mut self, control: EndpointId, publisher: [u64; 2], now: u64) -> bool {
        let held = self
            .budgets
            .iter_mut()
            .find(|held| (held.control, held.publisher) == (control, publisher));
        if let Some(held) = held {
            if !held.limiter.admit_frame(now, 0, true) {
                return false;
            }
            held.last = now;
            return true;
        }
        let mut fresh = Budget {
            control,
            publisher,
            limiter: RateLimiter::new(self.policy, now),
            last: now,
        };
        if !fresh.limiter.admit_frame(now, 0, true) {
            return false;
        }
        if self.budgets.len() < self.max_budgets {
            self.budgets.push(fresh);
            return true;
        }
        let idle = self
            .budgets
            .iter_mut()
            .find(|held| age_ns(now, held.last) >= SECOND);
        if let Some(idle) = idle {
            *idle = fresh;
            return true;
        }
        false
    }

    /// The control endpoint `failed` is back at its address as `new`: to the
    /// publishers it is the same source.
    pub(super) fn replaced(&mut self, failed: EndpointId, new: EndpointId) {
        for held in &mut self.budgets {
            if held.control == failed {
                held.control = new;
            }
        }
    }
}

/// The REQUEST of `path`, `key`, of `image` at `now`, from `endpoint`, if one is
/// due. A dropped item drops its guard: it is then reported not submitted.
pub(super) fn request<T: StreamTerms>(
    image: &mut Installed<T>,
    (key, path): (&BindingKey, usize),
    endpoint: EndpointId,
    receiver_boot_id: [u64; 2],
    now: u64,
) -> Option<ControlItem> {
    let probe = image.probes.get_mut(path)?;
    let due = image.rtt.due(path, now)?;
    probe.pending = Some(due);
    Some(ControlItem::Outgoing {
        endpoint,
        destination: key.source,
        control: Control::Rttm(Rttm {
            alias: image.key.alias,
            identity: image.identity,
            receiver: Receiver {
                receiver_boot_id,
                receiver_id: image.receiver_id,
            },
            probe_id: due.probe_id,
            kind: RttmKind::Request,
        }),
        guard: Some(ItemGuard::Report(ReportGuard::take(&probe.slot))),
        seal: image
            .auth
            .as_deref()
            .map(ImageAuth::sealer)
            .or_else(|| image.enc_seal.clone()),
    })
}

impl<T: StreamTerms> ReceiverRole<T> {
    /// Sends the probes that are due from the control endpoints, as far as the
    /// budgets go; the others keep their place. Returns how many went. Nothing
    /// allocates.
    ///
    /// # Errors
    ///
    /// [`AgentError::CountOverflow`].
    pub(super) fn probe_in_turn(&mut self, now: u64) -> Result<u32, AgentError> {
        let Self {
            images,
            sessions,
            to_sender,
            counters,
            probe_turns: turns,
            ..
        } = self;
        turns.due.clear();
        for (index, image) in images.iter_mut().enumerate() {
            if image.control.is_none() {
                continue;
            }
            for path in 0..image.probes.len() {
                let on_control = sessions.paths().key(image.slot, path).is_some_and(|key| {
                    image.control == Some(image.route(&key, path)) && !image.silent(&key, path)
                });
                let busy = image.probes.get(path).is_none_or(|probe| probe.slot.busy());
                if on_control
                    && !busy
                    && let Some(since) = image.rtt.due_since(path, now)
                {
                    turns.due.push(Due {
                        since,
                        image: index,
                        path,
                    });
                }
            }
        }
        turns.due.sort_unstable();
        let receiver_boot_id = sessions.boot_id();
        let mut sent = 0u32;
        for at in 0..turns.due.len() {
            let Some(due) = turns.due.get(at).copied() else {
                break;
            };
            let Some(image) = images.get_mut(due.image) else {
                continue;
            };
            let (Some(control), Some(key)) =
                (image.control, sessions.paths().key(image.slot, due.path))
            else {
                continue;
            };
            if !turns.take(control, image.identity.driver_id, now) {
                continue;
            }
            let on = (&key, due.path);
            let Some(item) = request(image, on, control, receiver_boot_id, now) else {
                continue;
            };
            let posted = to_sender.try_post(item).is_ok();
            if due.since < now {
                tally(counters, |c| &mut c.rttm_waited);
            }
            sent = count_request(counters, posted, sent)?;
        }
        Ok(sent)
    }
}

/// Counts a REQUEST that the control ring took, or did not (`posted`). Returns
/// `sent` with it.
///
/// # Errors
///
/// [`AgentError::CountOverflow`].
pub(super) fn count_request(
    counters: &mut ReceiverCounters,
    posted: bool,
    sent: u32,
) -> Result<u32, AgentError> {
    if !posted {
        tally(counters, |c| &mut c.ring_full_rttm);
        return Ok(sent);
    }
    tally(counters, |c| &mut c.rttm_requests);
    sent.checked_add(1)
        .ok_or(AgentError::CountOverflow(AgentKind::Receiver))
}

#[cfg(all(test, target_os = "linux"))]
impl<T: StreamTerms> ReceiverRole<T> {
    /// The samples that each image has taken, by its session.
    pub(crate) fn samples_taken(&self) -> Vec<(i32, u64)> {
        let taken = |image: &Installed<T>| (image.key.alias.session_id, image.rtt.counts().samples);
        self.images.iter().map(taken).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: EndpointId = EndpointId(1);

    /// The budget is one second's REQUESTs at once and then its rate. Another
    /// control endpoint and another publisher have their own.
    #[test]
    fn a_budget_is_for_one_control_endpoint_and_one_publisher() {
        let mut turns = ProbeTurns::new(4, 2, 1);
        let left = |turns: &mut ProbeTurns, control, publisher, now| {
            (0..100)
                .take_while(|_| turns.take(control, publisher, now))
                .count()
        };
        assert_eq!(left(&mut turns, S, [1, 1], 0), 4);
        assert_eq!(left(&mut turns, S, [1, 2], 0), 4);
        assert_eq!(left(&mut turns, EndpointId(2), [1, 1], 0), 4);
        assert_eq!(left(&mut turns, S, [1, 1], SECOND / 4), 1);
        assert_eq!(left(&mut turns, S, [1, 1], SECOND / 2), 1);
    }

    /// A recovered control endpoint is the same source to the publisher.
    #[test]
    fn a_recovered_control_endpoint_keeps_its_budget() {
        let mut turns = ProbeTurns::new(1, 1, 1);
        assert!(turns.take(S, [1, 1], 0));
        turns.replaced(S, EndpointId(2));
        assert!(!turns.take(EndpointId(2), [1, 1], 1));
    }

    /// A full table gives an entry away only once it is full again.
    #[test]
    fn a_full_table_reuses_an_idle_budget() {
        let mut turns = ProbeTurns::new(1, 1, 1);
        assert!(turns.take(S, [1, 1], 0));
        assert!(turns.take(S, [1, 2], 0));
        assert!(!turns.take(S, [1, 3], SECOND - 1));
        assert!(turns.take(S, [1, 3], SECOND));
        assert_eq!(turns.budgets.len(), 2);
    }
}
