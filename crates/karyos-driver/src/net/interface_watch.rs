// SPDX-License-Identifier: Apache-2.0

//! The look at the interfaces of the declared paths (ADR-0158 decision 5).
//!
//! A membership ends with its interface. One that is made again, under the same name and
//! address, has another number, and the socket gets nothing from it and no error either.
//! So the conductor asks the backend about each path of a multicast channel with two or
//! more entries in `paths`: does the interface that its receive endpoint reported still
//! exist, and does it still have the address of the path
//! ([`Backend::on_interface`](karyos_io::backend::driver::Backend::on_interface))? At a
//! no it resets the endpoint, which then waits for its interface or takes the new one,
//! and the control socket follows ([`path_socket`](super::path_socket)). The endpoint of
//! the path's NAK control group is asked about in the same way.
//!
//! Each is asked about once in [`PERIOD`], one in a duty cycle, spread over the period.
//! Without such a path nothing is asked.

use std::net::IpAddr;

use karyos_io::backend::driver::Backend;
use karyos_sys::host_clock::age_ns;

use super::path_socket::address_of;
use super::{MAX_PATHS, Network};
use crate::agents::EndpointId;
use crate::embedded::StreamTerms;

/// How often each endpoint is asked about (ns).
const PERIOD: u64 = 1_000_000_000;
/// The places of a subscription: for each path its receive endpoint, and after these for
/// each path that of its NAK control group.
const PLACES: usize = MAX_PATHS * 2;

/// Where the looks are.
#[derive(Debug, Clone, Copy)]
pub(super) struct InterfaceWatch {
    /// The last look, and the least time until the next one (ns).
    last: u64,
    pause: u64,
    /// The place after the last one, counted over all subscriptions.
    next: usize,
}

impl Default for InterfaceWatch {
    fn default() -> Self {
        Self {
            last: 0,
            pause: PERIOD,
            next: 0,
        }
    }
}

/// An endpoint to ask about: the interface that it reported, and the address of its path.
#[derive(Debug, Clone, Copy)]
struct Watched {
    endpoint: EndpointId,
    interface: u32,
    address: IpAddr,
}

impl<T: StreamTerms, B: Backend> Network<T, B> {
    /// Asks about the next endpoint if it is due at `now`, and resets it if its interface
    /// is gone or has lost its address to another one.
    pub(super) fn watch_interfaces(&mut self, now: u64) {
        let watch = self.interface_watch;
        if age_ns(now, watch.last) < watch.pause {
            return;
        }
        let (mut count, mut first, mut next) = (0_u64, None, None);
        for place in 0..self.subscriptions.len().saturating_mul(PLACES) {
            let Some(watched) = self.watched(place) else {
                continue;
            };
            count = count.saturating_add(1);
            first = first.or(Some((place, watched)));
            if place >= watch.next {
                next = next.or(Some((place, watched)));
            }
        }
        let due = next.or(first);
        self.interface_watch = InterfaceWatch {
            last: now,
            pause: PERIOD.div_ceil(count.max(1)),
            next: due.map_or(0, |(place, _)| place.saturating_add(1)),
        };
        if let Some((_, watched)) = due
            && self
                .endpoints
                .on_interface(watched.interface, watched.address)
                == Some(false)
        {
            self.endpoints.return_with_interface(watched.endpoint);
            // One that cannot be reset now is asked about again.
            let _ = self.endpoints.reset(&self.links, watched.endpoint);
        }
    }

    /// The endpoint at `place`, counted over all subscriptions, if there is one to ask
    /// about: it is active and reports its interface.
    fn watched(&self, place: usize) -> Option<Watched> {
        let entry = self.subscriptions.get(place.checked_div(PLACES)?)?;
        let place = place.checked_rem(PLACES)?;
        let path = place.checked_rem(MAX_PATHS)?;
        if entry.removing || !entry.states.declared() {
            return None;
        }
        let (receive, config) = entry.group_path(path)?;
        let endpoint = if place < MAX_PATHS {
            receive
        } else {
            entry.group_control(path)?
        };
        let interface = self.endpoints.interface(endpoint)?;
        self.endpoints.is_active(endpoint).then_some(Watched {
            endpoint,
            interface,
            address: IpAddr::V4(address_of(config)),
        })
    }
}
