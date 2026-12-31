// SPDX-License-Identifier: Apache-2.0

//! The control socket of each declared path (ADR-0158).
//!
//! A path of a multicast channel with two or more entries in `paths` sends its
//! CHALLENGE, SOLICIT, SM, NAK and RTTM REQUEST from one socket of its own, bound to
//! the path's address and to the interface that its receive endpoint reports.
//!
//! - **Shared.** Paths on one address and interface share it, whatever their
//!   subscription. It closes with the last one.
//! - **It fails for good.** It comes back at its address, or its paths are lost
//!   ([`control_recovery`](super::control_recovery)).
//! - **None can be opened.** The path sends from its receive endpoint. The driver tries
//!   again, for the next time that the path is established: a path that is bound keeps
//!   its source.
//! - **Data comes first.** A new one is opened only if a place in the endpoint table
//!   stays free for each path that still waits for its receive endpoint, and so is
//!   the endpoint of a NAK control group.
//! - **The receive endpoint moves to another interface** with a reset: the path ends, and
//!   is established again from the socket of the new interface. An interface that is
//!   deleted and made again leads to such a reset
//!   ([`interface_watch`](super::interface_watch)).
//! - **A path without an address** has the one that the backend chooses on its interface.
//!   If that has none, the path is refused at the add; later it ends and waits. It never
//!   sends from its receive endpoint for this, with an address that the kernel chooses.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;

use karyos_io::backend::driver::Backend;
use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};
use karyos_sys::host_clock::age_ns;

use super::path_state::NoPathSocket;
use super::{
    EndpointPurpose, Groups, LATER_PATHS, LaterRoute, MAX_PATHS, NetSubscription, Network,
    REOPEN_RETRY_INITIAL_NS, next_reopen_pause, release,
};
use crate::agents::{AgentCommand, EndpointId};
use crate::embedded::StreamTerms;
use crate::error::DriverError;

/// The control socket of one path.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PathSocket {
    /// Its endpoint, which other paths can hold too. One that failed for good stays
    /// until another replaces it.
    pub(super) endpoint: Option<EndpointId>,
    /// The interface that the receive endpoint reported when it was opened.
    pub(super) device: Option<u32>,
    /// The next try, while there is none.
    retry: Option<Retry>,
    /// Why the last try gave none.
    pub(super) refused: Option<NoPathSocket>,
}

/// A path without a socket: the last try and the pause after it (ns).
#[derive(Debug, Clone, Copy)]
struct Retry {
    at: u64,
    pause_ns: u64,
}

impl PathSocket {
    /// What a try at `now` gave, `pause_ns` before the next one if nothing.
    fn tried(
        opened: Result<EndpointId, NoPathSocket>,
        device: Option<u32>,
        now: u64,
        pause_ns: u64,
    ) -> Self {
        Self {
            endpoint: opened.ok(),
            device,
            retry: opened.is_err().then_some(Retry { at: now, pause_ns }),
            refused: opened.err(),
        }
    }
}

/// Whether a path has to wait for its socket, instead of sending from its receive
/// endpoint: it names no address, and there is none to give it.
pub(super) const fn waits(why: NoPathSocket) -> bool {
    matches!(
        why,
        NoPathSocket::NoAddress { .. } | NoPathSocket::UnknownInterface
    )
}

/// The address of a path to the group `config` whose control socket binds it:
/// unspecified for one that its channel does not give.
pub(super) fn address_of(config: MulticastConfig) -> Ipv4Addr {
    match config.interface {
        InterfaceSel::Address(address) => address,
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

impl NetSubscription {
    /// The control endpoints that its paths send from, one for each path that has one.
    pub(super) fn controls_from(&self) -> impl Iterator<Item = EndpointId> + '_ {
        let sockets = self.sockets.iter().filter_map(|socket| socket.endpoint);
        self.solicit.into_iter().chain(sockets)
    }

    /// Its holds of `failed` are holds of `new` from now on.
    pub(super) fn control_moves(&mut self, failed: EndpointId, new: EndpointId) {
        let sockets = self.sockets.iter_mut().map(|socket| &mut socket.endpoint);
        for held in std::iter::once(&mut self.solicit).chain(sockets) {
            if *held == Some(failed) {
                *held = Some(new);
            }
        }
    }

    /// The endpoint of the NAK control group of its path at `place`, the first one being 0.
    pub(super) fn group_control(&self, place: usize) -> Option<EndpointId> {
        match place.checked_sub(1) {
            None => self.control,
            Some(at) => self.later_controls.get(at).copied().flatten(),
        }
    }

    /// The receive endpoint and the group of its path at `place`, the first one being
    /// 0, if the path is admitted and has a group.
    pub(super) fn group_path(&self, place: usize) -> Option<(EndpointId, MulticastConfig)> {
        match place.checked_sub(1) {
            None => Some((self.endpoint, self.first_multicast?)),
            Some(at) => {
                let (_, config) = self.later_routes.get(at).copied().flatten()?;
                Some((self.later.get(at).copied().flatten()?, config?))
            }
        }
    }
}

impl<T: StreamTerms, B: Backend> Network<T, B> {
    /// Whether a path to `config` on the receive endpoint `path` could never have a
    /// control socket: it names no address, and its interface is not known.
    pub(super) fn path_has_no_place(&self, path: EndpointId, config: MulticastConfig) -> bool {
        self.control_endpoint
            && address_of(config).is_unspecified()
            && self.endpoints.interface(path).is_none()
    }

    /// The control socket of the path to `config` on the receive endpoint `path`, held
    /// once more. `awaited` places of the endpoint table are for other endpoints.
    ///
    /// # Errors
    ///
    /// - [`DriverError::NetworkBusy`]: an agent's command ring has no room for it now.
    /// - [`DriverError::NoInterfaceAddress`]: the path names no address, and its
    ///   interface has none.
    pub(super) fn hold_path_socket(
        &mut self,
        path: EndpointId,
        config: MulticastConfig,
        awaited: usize,
    ) -> Result<PathSocket, DriverError> {
        if !self.control_endpoint {
            return Ok(PathSocket {
                refused: Some(NoPathSocket::Disabled),
                ..PathSocket::default()
            });
        }
        let device = self.endpoints.interface(path);
        let opened = self.open_path_socket(device, config, awaited);
        match opened {
            Err(NoPathSocket::Busy) => return Err(DriverError::NetworkBusy),
            Err(NoPathSocket::NoAddress { interface }) => {
                return Err(DriverError::NoInterfaceAddress { interface });
            }
            _ => {}
        }
        let now = (self.clock)();
        Ok(PathSocket::tried(
            opened,
            device,
            now,
            REOPEN_RETRY_INITIAL_NS,
        ))
    }

    /// The control socket of the first path of a new subscription. A full ring leaves it
    /// without one, to be tried again.
    ///
    /// # Errors
    ///
    /// [`DriverError::NoInterfaceAddress`], as [`Self::hold_path_socket`].
    pub(super) fn first_path_socket(
        &mut self,
        path: EndpointId,
        config: MulticastConfig,
        awaited: usize,
    ) -> Result<PathSocket, DriverError> {
        match self.hold_path_socket(path, config, awaited) {
            Err(DriverError::NetworkBusy) => {
                let device = self.endpoints.interface(path);
                let busy = Err(NoPathSocket::Busy);
                let now = (self.clock)();
                Ok(PathSocket::tried(
                    busy,
                    device,
                    now,
                    REOPEN_RETRY_INITIAL_NS,
                ))
            }
            held => held,
        }
    }

    /// The control socket on the interface `device` for a path to `config`, held once
    /// more, or why there is none. That is counted, but for a full ring.
    fn open_path_socket(
        &mut self,
        device: Option<u32>,
        config: MulticastConfig,
        awaited: usize,
    ) -> Result<EndpointId, NoPathSocket> {
        let device = device.and_then(NonZeroU32::new);
        let address = address_of(config);
        let bind = SocketAddr::new(IpAddr::V4(address), 0);
        let purpose = EndpointPurpose::PathSocket { device };
        if let Some(held) = self
            .recovering(bind, purpose)
            .or_else(|| self.hold_failing(bind, purpose))
        {
            return Ok(held);
        }
        let opened = if address.is_unspecified() && device.is_none() {
            Err(NoPathSocket::UnknownInterface)
        } else if !self.has_place(bind, Groups::None, purpose, awaited) {
            Err(NoPathSocket::TableFull)
        } else {
            self.open_on(device, bind, purpose)
        };
        if opened.is_err_and(|why| why != NoPathSocket::Busy) {
            self.count_solicit_failure();
        }
        opened
    }

    /// Holds the socket of `bind` and `purpose`, if it is on `device` then: it has to be
    /// where the receive endpoint is. One that does not say it is taken at its word.
    fn open_on(
        &mut self,
        device: Option<NonZeroU32>,
        bind: SocketAddr,
        purpose: EndpointPurpose,
    ) -> Result<EndpointId, NoPathSocket> {
        #[cfg(test)]
        if self.fail_control_endpoint {
            return Err(NoPathSocket::Refused { errno: None });
        }
        let held = self
            .hold_for_open(bind, Groups::None, purpose, true)
            .map_err(|(error, errno)| match error {
                DriverError::NetworkBusy => NoPathSocket::Busy,
                DriverError::NoInterfaceAddress { interface } => {
                    NoPathSocket::NoAddress { interface }
                }
                _ => NoPathSocket::Refused { errno },
            })?;
        let on = self.endpoints.interface(held);
        if on.is_some_and(|on| device.is_some_and(|device| device.get() != on)) {
            release(&mut self.send_endpoints, held);
            return Err(NoPathSocket::OtherInterface);
        }
        Ok(held)
    }

    /// Whether an endpoint for `bind`, `groups` and `purpose` can be held without
    /// taking the place of a path that waits for its receive endpoint, or of `awaited`
    /// others: it is open already, or the table has room for all of them.
    pub(super) fn has_place(
        &self,
        bind: SocketAddr,
        groups: Groups,
        purpose: EndpointPurpose,
        awaited: usize,
    ) -> bool {
        if self
            .send_endpoints
            .iter()
            .any(|row| (row.bind, row.groups, row.purpose) == (bind, groups, purpose))
        {
            return true;
        }
        let paths = self
            .subscriptions
            .iter()
            .filter(|entry| !entry.removing)
            .flat_map(|entry| entry.pending_later.iter().flatten())
            .filter(|pending| pending.opened.data.is_none())
            .count();
        // A control endpoint that is opened again keeps its place.
        let kept = self.control_recovery.places();
        self.endpoints.free() > paths.saturating_add(kept).saturating_add(awaited)
    }

    /// The places that the receive endpoints of `routes` still need.
    pub(super) fn places_for(&self, routes: &[LaterRoute]) -> usize {
        let open = |(bind, config): &LaterRoute| {
            let key = (*bind, Groups::from(*config), EndpointPurpose::Data);
            let mut rows = self.send_endpoints.iter();
            rows.any(|row| (row.bind, row.groups, row.purpose) == key)
        };
        routes.iter().filter(|route| !open(route)).count()
    }

    /// The places that the NAK control groups of `routes` still need: only the paths of
    /// a `reliable` subscription have one.
    pub(super) fn group_places_for(&self, routes: &[LaterRoute], reliable: bool) -> usize {
        let open = |bind: SocketAddr, config: MulticastConfig, group: SocketAddr| {
            let local = SocketAddr::new(bind.ip(), group.port());
            let mut rows = self.send_endpoints.iter();
            rows.any(|row| {
                let joined = row.groups.joined();
                row.purpose == EndpointPurpose::ControlGroup
                    && row.bind == local
                    && joined.is_some_and(|joined| {
                        joined.group == group.ip() && joined.interface == config.interface
                    })
            })
        };
        let needs = |(bind, config): &&LaterRoute| {
            reliable
                && config.is_some_and(|config| {
                    self.control_group_of(*bind, config)
                        .is_some_and(|(_, group)| !open(*bind, config, group))
                })
        };
        routes.iter().filter(needs).count()
    }

    /// Tries again for each path without a control socket that is due at `now`, and
    /// tells the receiver of a new one. In steady state none waits.
    pub(super) fn retry_path_sockets(&mut self, now: u64) {
        for index in 0..self.subscriptions.len() {
            for place in 0..MAX_PATHS {
                self.retry_path_socket(index, place, now);
            }
        }
    }

    fn retry_path_socket(&mut self, index: usize, place: usize, now: u64) {
        let Some(entry) = self.subscriptions.get(index).filter(|it| !it.removing) else {
            return;
        };
        let retry = entry.sockets.get(place).and_then(|socket| socket.retry);
        let Some(retry) = retry.filter(|retry| age_ns(now, retry.at) >= retry.pause_ns) else {
            return;
        };
        let Some((path, config)) = entry.group_path(place) else {
            return;
        };
        let stream_id = entry.stream_id;
        let refused = entry.sockets.get(place).and_then(|socket| socket.refused);
        let waited = refused.is_some_and(waits);
        let device = self.endpoints.interface(path);
        // A full ring is tried again after the pause, as a refusal is.
        let mut opened = self.open_path_socket(device, config, 0);
        let waits = match opened {
            // It says nothing about the address.
            Err(NoPathSocket::Busy) => waited,
            Err(why) => waits(why),
            Ok(_) => false,
        };
        // A path that is bound keeps its source.
        if (opened.is_ok() || waits != waited)
            && !self.tell_path_socket(path, stream_id, (opened, false))
        {
            if let Ok(new) = opened {
                release(&mut self.send_endpoints, new);
            }
            opened = Err(NoPathSocket::Busy);
        }
        // What the receiver was told last stands.
        if opened == Err(NoPathSocket::Busy)
            && let Some(refused) = refused
        {
            opened = Err(refused);
        }
        let pause_ns = next_reopen_pause(retry.pause_ns);
        let socket = self
            .subscriptions
            .get_mut(index)
            .and_then(|entry| entry.sockets.get_mut(place));
        if let Some(socket) = socket {
            *socket = PathSocket::tried(opened, device, now, pause_ns);
        }
    }

    /// Ends each path whose receive endpoint is on another interface than its control
    /// socket, and gives it the socket of that interface. Asked when an endpoint became
    /// active. Returns whether one is still to be done: the ring was full.
    pub(super) fn follow_devices(&mut self) -> bool {
        let mut left = false;
        for index in 0..self.subscriptions.len() {
            for place in 0..MAX_PATHS {
                left |= !self.follow_device(index, place);
            }
        }
        left
    }

    /// Returns `false` if the ring was full.
    fn follow_device(&mut self, index: usize, place: usize) -> bool {
        let Some(entry) = self.subscriptions.get(index).filter(|it| !it.removing) else {
            return true;
        };
        let Some(socket) = entry.sockets.get(place).copied() else {
            return true;
        };
        let (Some(old), Some((path, config))) = (socket.endpoint, entry.group_path(place)) else {
            return true;
        };
        let stream_id = entry.stream_id;
        let device = self.endpoints.interface(path);
        if !self.endpoints.is_active(path) || device == socket.device {
            return true;
        }
        let opened = self.open_path_socket(device, config, 0);
        if opened == Err(NoPathSocket::Busy) {
            return false;
        }
        if !self.tell_path_socket(path, stream_id, (opened, true)) {
            if let Ok(new) = opened {
                release(&mut self.send_endpoints, new);
            }
            return false;
        }
        let now = (self.clock)();
        let socket = self
            .subscriptions
            .get_mut(index)
            .and_then(|entry| entry.sockets.get_mut(place));
        if let Some(socket) = socket {
            *socket = PathSocket::tried(opened, device, now, REOPEN_RETRY_INITIAL_NS);
        }
        release(&mut self.send_endpoints, old);
        self.end_recoveries();
        true
    }

    /// Tells the receiver that the exchanges of the path on `path` leave from the socket
    /// that was `opened` from now on, or why there is none, and with `ends` that the path
    /// is lost as it is. Returns whether there was room.
    fn tell_path_socket(
        &self,
        path: EndpointId,
        stream_id: i32,
        (opened, ends): (Result<EndpointId, NoPathSocket>, bool),
    ) -> bool {
        let post = |reply| AgentCommand::PathControl {
            reply,
            endpoint: path,
            stream_id,
            control: opened.ok(),
            waits: opened.err().is_some_and(waits),
            ends,
        };
        self.links.receiver.post(post).is_ok()
    }

    /// Releases the control socket of the later path in `slot` of the subscription at
    /// `index`, whose removal is posted.
    pub(super) fn release_path_socket(&mut self, index: usize, slot: usize) {
        debug_assert!(slot < LATER_PATHS);
        let socket = self.subscriptions.get_mut(index).and_then(|entry| {
            let socket = entry.sockets.get_mut(slot.checked_add(1)?)?;
            std::mem::take(socket).endpoint
        });
        if let Some(socket) = socket {
            release(&mut self.send_endpoints, socket);
            self.end_recoveries();
        }
    }
}
