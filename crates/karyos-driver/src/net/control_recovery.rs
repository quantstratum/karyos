// SPDX-License-Identifier: Apache-2.0

//! A unicast control endpoint that failed for good comes back at its address, or
//! the paths on it are lost (ADR-0154 decisions 6 and 7).
//!
//! An image sends from one control endpoint for as long as it lives, and its
//! publisher knows it by that source. So the driver opens the endpoint again at
//! the address it had, one recovery for each address family. The first try comes
//! after 10 ms, and the pause doubles up to 1 s.
//!
//! - **It works again in time.** The images go on from it, and new ones too.
//! - **Half of `image_liveness_timeout` has passed.** The paths that send from it
//!   are lost, and an image without another path ends. The driver then opens a
//!   control endpoint at a new port, for new images. They wait for it, and use their
//!   receive endpoint only while none can be opened.
//! - **It fails again within a second.** The first deadline still holds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use karyos_io::backend::driver::Backend;
use karyos_sys::host_clock::age_ns;

use super::{
    EndpointPurpose, Groups, Network, REOPEN_RETRY_INITIAL_NS, REOPEN_RETRY_MAX_NS, SendEndpoint,
    next_reopen_pause, release,
};
use crate::agents::{AgentCommand, ControlNews, EndpointId};
use crate::embedded::StreamTerms;

/// What became of the unicast control endpoints that failed for good
/// ([`EmbeddedDriver::network_control_recoveries`](crate::embedded::EmbeddedDriver::network_control_recoveries)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ControlRecoveries {
    /// Those that work again at their address.
    pub recovered: u64,
    /// Those that did not come back in time.
    pub failed: u64,
    /// The images that ended because of that, having no other path.
    pub images_ended: u64,
}

/// The end of a recovery, for the conductor's error log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ControlOutcome {
    /// The endpoint that failed.
    pub(crate) failed: EndpointId,
    /// The address it had.
    pub(crate) address: SocketAddr,
    /// The endpoint that has it now, or how many images ended.
    pub(crate) result: Result<EndpointId, u32>,
}

/// What a recovery does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// It opens the endpoint at its address.
    Address,
    /// The deadline has passed, and the receiver is still to be told.
    Late,
    /// It opens one at any port. `told`: the receiver knows that there is none.
    AnyPort { tried: bool, told: bool },
}

/// The recovery of the control endpoint of one address family.
#[derive(Debug, Clone, Copy)]
struct Recovery {
    /// The endpoint that failed: the subscriptions hold it until the end.
    failed: EndpointId,
    address: SocketAddr,
    /// When the deadline started (network clock, ns).
    since: u64,
    last_try_at: u64,
    pause_ns: u64,
    /// Whether the receiver knows of the failure.
    told: bool,
    /// The new endpoint, until it works and the receiver knows it.
    opened: Option<EndpointId>,
    stage: Stage,
}

/// An endpoint that a recovery opened: what holds if it fails again within
/// `REOPEN_RETRY_MAX_NS`.
#[derive(Debug, Clone, Copy)]
struct Recent {
    endpoint: EndpointId,
    /// The start of the deadline, for one at its old address.
    since: Option<u64>,
    pause_ns: u64,
    at: u64,
}

/// The recoveries of a driver, IPv4 first.
#[derive(Debug)]
pub(super) struct ControlRecovery {
    /// The time for one: half of `image_liveness_timeout` (ns).
    limit: u64,
    under_way: [Option<Recovery>; 2],
    recent: [Option<Recent>; 2],
    /// Those whose lost paths the receiver has not reported yet.
    lost: Vec<(EndpointId, SocketAddr)>,
    outcomes: Vec<ControlOutcome>,
    counters: ControlRecoveries,
}

impl ControlRecovery {
    /// None is under way.
    pub(super) fn new(image_liveness_timeout: u64) -> Self {
        Self {
            limit: image_liveness_timeout / 2,
            under_way: [None; 2],
            recent: [None; 2],
            lost: Vec::with_capacity(2),
            outcomes: Vec::with_capacity(4),
            counters: ControlRecoveries::default(),
        }
    }

    /// Notes that `endpoint`, bound to `address`, failed for good at `now`.
    /// `held`: subscriptions hold it. Returns whether it is replaced.
    pub(super) fn endpoint_failed(
        &mut self,
        endpoint: EndpointId,
        address: SocketAddr,
        held: bool,
        now: u64,
    ) -> bool {
        // One that a recovery had just opened.
        if let Some(recovery) = self
            .under_way
            .iter_mut()
            .flatten()
            .find(|recovery| recovery.opened == Some(endpoint))
        {
            recovery.opened = None;
            recovery.refused(now);
            return true;
        }
        if !held {
            return false;
        }
        let family = usize::from(address.is_ipv6());
        let (Some(under_way), Some(recent)) =
            (self.under_way.get_mut(family), self.recent.get_mut(family))
        else {
            return false;
        };
        let recent = recent
            .take()
            .filter(|recent| recent.endpoint == endpoint)
            .filter(|recent| age_ns(now, recent.at) < REOPEN_RETRY_MAX_NS);
        *under_way = Some(Recovery {
            failed: endpoint,
            address,
            since: recent.and_then(|recent| recent.since).unwrap_or(now),
            last_try_at: now,
            pause_ns: recent.map_or(REOPEN_RETRY_INITIAL_NS, |recent| {
                next_reopen_pause(recent.pause_ns)
            }),
            told: false,
            opened: None,
            stage: Stage::Address,
        });
        true
    }

    /// The receiver lost the paths on `failed`, and `images` ended.
    pub(super) fn paths_lost(&mut self, failed: EndpointId, images: u32) {
        let Some(at) = self.lost.iter().position(|(held, _)| *held == failed) else {
            return;
        };
        let (_, address) = self.lost.swap_remove(at);
        let ended = &mut self.counters.images_ended;
        *ended = ended.saturating_add(u64::from(images));
        self.outcomes.push(ControlOutcome {
            failed,
            address,
            result: Err(images),
        });
    }

    /// Whether the receiver does not know yet of an endpoint that failed (tests).
    #[cfg(test)]
    pub(super) fn has_news(&self) -> bool {
        self.under_way
            .iter()
            .flatten()
            .any(|recovery| !recovery.told)
    }

    /// What they came to.
    pub(super) const fn counters(&self) -> ControlRecoveries {
        self.counters
    }

    /// The next one that ended, for the error log.
    pub(super) fn pop_outcome(&mut self) -> Option<ControlOutcome> {
        self.outcomes.pop()
    }
}

impl Recovery {
    fn due(&self, now: u64) -> bool {
        self.opened.is_none()
            && (matches!(self.stage, Stage::AnyPort { tried: false, .. })
                || age_ns(now, self.last_try_at) >= self.pause_ns)
    }

    /// The try at `now` gave no endpoint that works.
    fn refused(&mut self, now: u64) {
        self.last_try_at = now;
        self.pause_ns = next_reopen_pause(self.pause_ns);
    }
}

impl<T: StreamTerms, B: Backend> Network<T, B> {
    /// The endpoint of the recovery under way for the family of `bind`, which a
    /// new subscription holds as the others do; none if they are all gone.
    pub(super) fn recovering(&self, bind: SocketAddr) -> Option<EndpointId> {
        let family = usize::from(bind.is_ipv6());
        let recovery = self.control_recovery.under_way.get(family)?.as_ref()?;
        (self.waiting(recovery.failed) > 0).then_some(recovery.failed)
    }

    /// The subscriptions that hold `endpoint` as their control endpoint.
    fn waiting(&self, endpoint: EndpointId) -> usize {
        self.subscriptions
            .iter()
            .filter(|entry| entry.solicit == Some(endpoint))
            .count()
    }

    /// One step of each recovery at `now`. In steady state there is none.
    pub(super) fn recover_controls(&mut self, now: u64) {
        for family in 0..self.control_recovery.under_way.len() {
            let taken = self
                .control_recovery
                .under_way
                .get_mut(family)
                .and_then(Option::take);
            let Some(mut recovery) = taken else {
                continue;
            };
            if self.recover_control(family, &mut recovery, now)
                && let Some(slot) = self.control_recovery.under_way.get_mut(family)
            {
                *slot = Some(recovery);
            }
        }
    }

    /// A subscription went, and the receiver forgets its control endpoint with the
    /// last one: the recovery of an endpoint that nobody waits for ends now. What it
    /// has opened is then a control endpoint like any other: the next subscription
    /// holds it, or it retires.
    pub(super) fn end_recoveries(&mut self) {
        for family in 0..self.control_recovery.under_way.len() {
            let slot = self.control_recovery.under_way.get(family);
            let Some(recovery) = slot.copied().flatten() else {
                continue;
            };
            if self.waiting(recovery.failed) > 0 {
                continue;
            }
            if let Some(slot) = self.control_recovery.under_way.get_mut(family) {
                *slot = None;
            }
            if let Some(opened) = recovery.opened {
                release(&mut self.send_endpoints, opened);
            }
        }
    }

    /// Returns whether `recovery` goes on. A command that finds no room is posted
    /// again in the next cycle.
    fn recover_control(&mut self, family: usize, recovery: &mut Recovery, now: u64) -> bool {
        if !recovery.told {
            if !self.tell_control(recovery.failed, ControlNews::Failed) {
                return true;
            }
            recovery.told = true;
        }
        if let Some(new) = recovery.opened
            && self.endpoints.is_active(new)
        {
            if !self.tell_control(recovery.failed, ControlNews::Replaced(new)) {
                return true;
            }
            self.control_replaced(family, recovery, new, now);
            return false;
        }
        if recovery.stage == Stage::Address
            && age_ns(now, recovery.since) >= self.control_recovery.limit
        {
            if let Some(opened) = recovery.opened.take() {
                self.give_back(opened);
            }
            recovery.stage = Stage::Late;
        }
        if recovery.stage == Stage::Late {
            if !self.tell_control(recovery.failed, ControlNews::Lost) {
                return true;
            }
            recovery.stage = Stage::AnyPort {
                tried: false,
                told: false,
            };
            let state = &mut self.control_recovery;
            state.counters.failed = state.counters.failed.saturating_add(1);
            state.lost.push((recovery.failed, recovery.address));
        }
        if recovery.due(now) {
            let at = match recovery.stage {
                Stage::Address => recovery.address,
                Stage::Late | Stage::AnyPort { .. } => any_port(recovery.address),
            };
            recovery.opened = self.open_solicit_endpoint(at);
            if recovery.opened.is_none() {
                recovery.refused(now);
            }
            if let Stage::AnyPort { tried, .. } = &mut recovery.stage {
                *tried = true;
            }
        }
        if recovery.opened.is_none()
            && let Stage::AnyPort { tried: true, told } = &mut recovery.stage
            && !*told
        {
            *told = self.tell_control(recovery.failed, ControlNews::Unavailable);
        }
        true
    }

    /// The subscriptions that waited hold `new`, which works.
    fn control_replaced(&mut self, family: usize, recovery: &Recovery, new: EndpointId, now: u64) {
        let users = self.waiting(recovery.failed);
        for entry in &mut self.subscriptions {
            if entry.solicit == Some(recovery.failed) {
                entry.solicit = Some(new);
            }
        }
        if let Some(row) = self
            .send_endpoints
            .iter_mut()
            .find(|row| row.endpoint == new)
        {
            row.users = users;
        }
        let state = &mut self.control_recovery;
        let back = recovery.stage == Stage::Address;
        if back {
            state.counters.recovered = state.counters.recovered.saturating_add(1);
            state.outcomes.push(ControlOutcome {
                failed: recovery.failed,
                address: recovery.address,
                result: Ok(new),
            });
        }
        if let Some(recent) = state.recent.get_mut(family) {
            *recent = Some(Recent {
                endpoint: new,
                since: back.then_some(recovery.since),
                pause_ns: recovery.pause_ns,
                at: now,
            });
        }
    }

    /// Tells the receiver `news` of `failed`. Returns whether there was room.
    fn tell_control(&self, failed: EndpointId, news: ControlNews) -> bool {
        let post = |reply| AgentCommand::ControlEndpoint {
            reply,
            failed,
            news,
        };
        self.links.receiver.post(post).is_ok()
    }

    /// An endpoint at the old address that did not work in time: it retires, and
    /// until then no subscription may find it.
    fn give_back(&mut self, opened: EndpointId) {
        release(&mut self.send_endpoints, opened);
        let row = self.send_endpoints.iter_mut();
        for row in row.filter(|row| row.endpoint == opened) {
            row.bind = row.local;
        }
    }

    /// Opens a control endpoint at `at`, its port 0 for any. It is held once,
    /// under the key of its family: the next subscription finds it there. A
    /// refusal is counted.
    fn open_solicit_endpoint(&mut self, at: SocketAddr) -> Option<EndpointId> {
        #[cfg(test)]
        let refused = self.fail_control_endpoint;
        #[cfg(not(test))]
        let refused = false;
        let opened = (!refused)
            .then(|| {
                let purpose = EndpointPurpose::Solicit;
                self.open_at(any_port(at), at, Groups::None, purpose).ok()
            })
            .flatten();
        if opened.is_none() {
            self.count_solicit_failure();
        }
        opened
    }

    /// One more subscription holds the control endpoint of the family of `bind`
    /// although it is failing for good: it then waits with the others.
    pub(super) fn hold_failing_solicit(&mut self, bind: SocketAddr) -> Option<EndpointId> {
        let key = any_port(bind);
        let endpoints = &self.endpoints;
        let row = self
            .send_endpoints
            .iter_mut()
            .find(|row: &&mut SendEndpoint| {
                row.bind == key
                    && row.purpose == EndpointPurpose::Solicit
                    && endpoints.is_failing(row.endpoint)
            })?;
        row.users = row.users.checked_add(1)?;
        Some(row.endpoint)
    }
}

/// The unspecified address of the family of `address`, with port 0: the key under
/// which its control endpoint is shared.
pub(super) fn any_port(address: SocketAddr) -> SocketAddr {
    let any = match address {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(any, 0)
}
