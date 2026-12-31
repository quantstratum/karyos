// SPDX-License-Identifier: Apache-2.0

//! The capability snapshot of an endpoint and the values it holds
//! (`quantstratum-docs: karyos/design/sockets-backend.md` 3.8 and 8.1).
//!
//! They stand beside the traits of [`driver`](super) so that a backend can
//! build a snapshot without the sockets backend (ADR-0145 decision 12). The
//! sockets backend also exports them at their older path,
//! [`sockets::endpoint`](crate::sockets::endpoint). What a snapshot can
//! say is what sockets need today; R-CORE-28 decides the rest.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;

use crate::backend::{
    BackendEpoch, Capability, CapabilityState, ClockDomain, ClockEpoch, InstanceId, OpenError,
};

/// The interface of a multicast membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterfaceSel {
    /// An IPv4 interface address.
    Address(Ipv4Addr),
    /// An interface index (IPv4 or IPv6).
    Index(u32),
}

/// A set of [`Capability`] values: the capabilities a configuration
/// requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct CapabilitySet(u16);

/// Makes the table of every capability and its bit from one list. The match
/// has no wildcard, so a capability that is not in the list does not build.
macro_rules! capabilities {
    ($($name:ident = $position:literal),+ $(,)?) => {
        /// Every capability, in declaration order; its position is its bit.
        const ALL_CAPABILITIES: [Capability; [$($position),+].len()] =
            [$(Capability::$name),+];

        const fn bit(capability: Capability) -> u16 {
            1 << match capability {
                $(Capability::$name => $position),+
            }
        }
    };
}

capabilities! {
    DontFragment = 0,
    TxBatch = 1,
    RxBatch = 2,
    Gso = 3,
    Gro = 4,
    KernelStamps = 5,
    HardwareStamps = 6,
    BusyPoll = 7,
    UserObservations = 8,
    SendBuffer = 9,
    RecvBuffer = 10,
    PathMtu = 11,
    UringRing = 12,
    XdpSocket = 13,
    DeviceBinding = 14,
}

impl CapabilitySet {
    /// No capability.
    pub const EMPTY: Self = Self(0);

    /// This set plus `capability`.
    #[must_use]
    pub const fn with(self, capability: Capability) -> Self {
        Self(self.0 | bit(capability))
    }

    /// Whether the set holds `capability`.
    #[must_use]
    pub const fn contains(self, capability: Capability) -> bool {
        self.0 & bit(capability) != 0
    }

    /// The capabilities of the set, in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Capability> {
        ALL_CAPABILITIES
            .into_iter()
            .filter(move |capability| self.contains(*capability))
    }
}

/// The platform of the endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Platform {
    /// Linux, through `rustix`.
    Linux,
    /// macOS, through `std::net`.
    MacOs,
}

impl Platform {
    /// The platform of this build.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::MacOs
        }
    }
}

/// The copy mode of the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CopyMode {
    /// Copied staging: C1 to C5 of SPEC.md §16.7.
    Staged,
}

/// How NIC queues are assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueAssignment {
    /// Sockets do not choose NIC queues.
    KernelSelected,
    /// The backend gives each endpoint its queues itself, for example those of
    /// a port that it drives.
    BackendAssigned,
}

/// The observation points an endpoint supports. A backend outside this crate
/// takes [`NONE`](Self::NONE) and sets the points it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ObservationPoints {
    /// Userspace, after a send call returned. `false` for sockets: no TX
    /// path produces a `SendReturn` observation yet.
    pub send_return: bool,
    /// Userspace, after a receive call returned.
    pub recv_return: bool,
}

impl ObservationPoints {
    /// The endpoint observes no point.
    pub const NONE: Self = Self {
        send_return: false,
        recv_return: false,
    };
}

/// The clock that the endpoint's observations have, where they do not say another
/// one. Each [`Observation`](crate::backend::Observation) names its own domain, epoch
/// and uncertainty, and these count: an endpoint can observe a receive on the clock of
/// the host and a stamp on that of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClockInfo {
    /// The clock domain.
    pub domain: ClockDomain,
    /// The clock epoch the driver recorded.
    pub epoch: ClockEpoch,
    /// The step in which this clock is read, in ns, at least 1. It is no bound for
    /// the uncertainty of an observation, which can be larger and differ from one to
    /// the next. The sockets backend gives 1 for both until it probes the clock.
    pub granularity_ns: u64,
}

impl ClockInfo {
    /// The clock `domain` in `epoch`, read in steps of `granularity_ns`, at
    /// least 1.
    #[must_use]
    pub const fn new(domain: ClockDomain, epoch: ClockEpoch, granularity_ns: u64) -> Self {
        Self {
            domain,
            epoch,
            granularity_ns,
        }
    }
}

/// A kernel buffer size request and its read back. A backend outside this
/// crate takes [`NOT_REQUESTED`](Self::NOT_REQUESTED) and sets what differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BufferSize {
    /// The requested size, if any.
    pub requested: Option<NonZeroU32>,
    /// The effective size read back, when the platform reports it.
    pub effective: Option<u32>,
    /// `Active` when the effective size meets the request.
    pub state: CapabilityState,
}

impl BufferSize {
    /// No request: `NotRequested`, size unknown.
    pub const NOT_REQUESTED: Self = Self {
        requested: None,
        effective: None,
        state: CapabilityState::NotRequested,
    };
}

/// The joined multicast group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Membership {
    /// The group.
    pub group: IpAddr,
    /// The interface that joined.
    pub interface: InterfaceSel,
}

impl Membership {
    /// `group`, joined on `interface`.
    #[must_use]
    pub const fn new(group: IpAddr, interface: InterfaceSel) -> Self {
        Self { group, interface }
    }
}

/// The effective capabilities of one epoch (8.1), built at `open` and
/// `reopen` and immutable for the epoch.
///
/// A backend outside this crate begins with [`new`](Self::new), sets the
/// fields that differ, and gives the state of a capability by its field or
/// with [`set_state`](Self::set_state). A capability that it says nothing
/// about, also one that a later release adds, is `NotRequested`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapabilitySnapshot {
    /// The endpoint instance.
    pub instance: InstanceId,
    /// The backend epoch, which is also the capability epoch (A-6).
    pub epoch: BackendEpoch,
    /// Linux or macOS.
    pub platform: Platform,
    /// Staged: C1 to C5.
    pub copy_mode: CopyMode,
    /// The bound local address.
    pub local: SocketAddr,
    /// Index of the interface that carries the endpoint's groups, joined or
    /// only sent to, or that has `local`: the one that is really used in this epoch.
    /// Never 0, and never a guess. A backend that implements
    /// [`interface_index`](super::Backend::interface_index) uses the numbers of that
    /// method. `None` where the backend does not know it or leaves
    /// the choice to the system.
    ///
    /// A backend that says `true` to
    /// [`isolates_paths`](super::Backend::isolates_paths) names it in each epoch if the
    /// request selects an interface for groups:
    ///
    /// - With [`group_tx`](super::EndpointRequest::group_tx), a specified address in
    ///   `local` selects it, and so does a scope ID other than 0 in an IPv6 `local`,
    ///   also with the unspecified address. There is always one to name: an open or a
    ///   reopen that finds none is refused.
    /// - With [`multicast`](super::EndpointRequest::multicast), a specified
    ///   [`InterfaceSel::Address`] or an [`InterfaceSel::Index`] other than 0 selects
    ///   it, whatever `local` is. A backend that joined the group and cannot find out
    ///   the index says `None`.
    /// - With `multicast` and neither of them, the request selects none. A backend that
    ///   chooses one itself names it here if it joins the group on it and sends to the
    ///   group over it for the whole epoch, as the sockets backend does on Linux.
    ///
    /// An endpoint that is bound to its [`device`](super::EndpointRequest::device)
    /// names it here. One that uses the address alone in its place says `None`.
    ///
    /// The driver tells redundant paths to a group apart by it. It cannot do so for two
    /// paths on one interface, nor for a path whose request selects one while this is
    /// `None`. What it does with such paths is no promise, neither when it adds the
    /// channel nor after a reset. Today, when it compares the snapshots at the add, it
    /// refuses a publication, and skips and counts a later path of a subscription; an
    /// earlier check of the channel can refuse all of it. After a reset it compares them
    /// again, keeps them, and reports them in its error log and in a gauge.
    pub interface: Option<u32>,
    /// Sockets do not choose NIC queues: `KernelSelected`. A backend with
    /// queues of its own: `BackendAssigned`.
    pub queue_assignment: QueueAssignment,
    /// The datagram limit in bytes.
    pub max_datagram: u16,
    /// The points the endpoint observes: `RecvReturn` only in the
    /// baseline (see [`ObservationPoints`]).
    pub observation_points: ObservationPoints,
    /// The base clock of the observations: its domain, its epoch and the step in
    /// which it is read. An observation on another clock says so itself.
    pub clock: ClockInfo,
    /// Don't fragment.
    pub dont_fragment: CapabilityState,
    /// TX batching.
    pub tx_batch: CapabilityState,
    /// RX batching.
    pub rx_batch: CapabilityState,
    /// UDP segmentation offload.
    pub gso: CapabilityState,
    /// UDP receive coalescing.
    pub gro: CapabilityState,
    /// Kernel stamps.
    pub kernel_stamps: CapabilityState,
    /// Hardware stamps.
    pub hardware_stamps: CapabilityState,
    /// Busy polling.
    pub busy_poll: CapabilityState,
    /// Userspace observations.
    pub user_observations: CapabilityState,
    /// The send buffer.
    pub send_buffer: BufferSize,
    /// The receive buffer.
    pub recv_buffer: BufferSize,
    /// The joined group.
    pub multicast: Option<Membership>,
    /// `false`: `IP_RECVERR` is not set, so local `ENOBUFS` drops are not
    /// reported (S-9).
    pub enobufs_reported: bool,
    /// The path MTU, for [`state`](Self::state) alone: a route has its own.
    pub(crate) path_mtu: CapabilityState,
    /// The `io_uring` ring, for [`state`](Self::state) alone.
    pub(crate) uring_ring: CapabilityState,
    /// The AF_XDP socket, for [`state`](Self::state) alone.
    pub(crate) xdp_socket: CapabilityState,
    /// The binding to a device, for [`state`](Self::state) alone.
    pub(crate) device_binding: CapabilityState,
}

impl CapabilitySnapshot {
    /// The snapshot of one epoch of the endpoint `instance`, bound to `local`,
    /// with a datagram limit of `max_datagram` bytes and observations on
    /// `clock`.
    ///
    /// Everything else says that the backend has nothing to report: this
    /// platform, staged copies, queues that the kernel selects, no
    /// interface, observation point or group, `ENOBUFS` drops not reported,
    /// and every capability `NotRequested`.
    #[must_use]
    pub const fn new(
        instance: InstanceId,
        epoch: BackendEpoch,
        local: SocketAddr,
        max_datagram: u16,
        clock: ClockInfo,
    ) -> Self {
        Self {
            instance,
            epoch,
            platform: Platform::current(),
            copy_mode: CopyMode::Staged,
            local,
            interface: None,
            queue_assignment: QueueAssignment::KernelSelected,
            max_datagram,
            observation_points: ObservationPoints::NONE,
            clock,
            dont_fragment: CapabilityState::NotRequested,
            tx_batch: CapabilityState::NotRequested,
            rx_batch: CapabilityState::NotRequested,
            gso: CapabilityState::NotRequested,
            gro: CapabilityState::NotRequested,
            kernel_stamps: CapabilityState::NotRequested,
            hardware_stamps: CapabilityState::NotRequested,
            busy_poll: CapabilityState::NotRequested,
            user_observations: CapabilityState::NotRequested,
            send_buffer: BufferSize::NOT_REQUESTED,
            recv_buffer: BufferSize::NOT_REQUESTED,
            multicast: None,
            enobufs_reported: false,
            path_mtu: CapabilityState::NotRequested,
            uring_ring: CapabilityState::NotRequested,
            xdp_socket: CapabilityState::NotRequested,
            device_binding: CapabilityState::NotRequested,
        }
    }

    /// The state of `capability`. [`Capability::PathMtu`] is per route
    /// ([`RouteInfo`](crate::sockets::endpoint::RouteInfo)): the sockets
    /// backend leaves it `NotRequested` here, and
    /// [`check_required`](Self::check_required) does not look at it.
    #[must_use]
    pub const fn state(&self, capability: Capability) -> CapabilityState {
        match capability {
            Capability::DontFragment => self.dont_fragment,
            Capability::TxBatch => self.tx_batch,
            Capability::RxBatch => self.rx_batch,
            Capability::Gso => self.gso,
            Capability::Gro => self.gro,
            Capability::KernelStamps => self.kernel_stamps,
            Capability::HardwareStamps => self.hardware_stamps,
            Capability::BusyPoll => self.busy_poll,
            Capability::UserObservations => self.user_observations,
            Capability::SendBuffer => self.send_buffer.state,
            Capability::RecvBuffer => self.recv_buffer.state,
            Capability::PathMtu => self.path_mtu,
            Capability::UringRing => self.uring_ring,
            Capability::XdpSocket => self.xdp_socket,
            Capability::DeviceBinding => self.device_binding,
        }
    }

    /// Sets what [`state`](Self::state) answers for `capability`, also for one
    /// without a field of its own. The sizes of a buffer stay as they are.
    ///
    /// The driver has no gauge for a capability without a field, and does not
    /// count its fallback. Only [`state`](Self::state) and
    /// [`check_required`](Self::check_required) see it.
    pub const fn set_state(&mut self, capability: Capability, state: CapabilityState) {
        let held = match capability {
            Capability::DontFragment => &mut self.dont_fragment,
            Capability::TxBatch => &mut self.tx_batch,
            Capability::RxBatch => &mut self.rx_batch,
            Capability::Gso => &mut self.gso,
            Capability::Gro => &mut self.gro,
            Capability::KernelStamps => &mut self.kernel_stamps,
            Capability::HardwareStamps => &mut self.hardware_stamps,
            Capability::BusyPoll => &mut self.busy_poll,
            Capability::UserObservations => &mut self.user_observations,
            Capability::SendBuffer => &mut self.send_buffer.state,
            Capability::RecvBuffer => &mut self.recv_buffer.state,
            Capability::PathMtu => &mut self.path_mtu,
            Capability::UringRing => &mut self.uring_ring,
            Capability::XdpSocket => &mut self.xdp_socket,
            Capability::DeviceBinding => &mut self.device_binding,
        };
        *held = state;
    }

    /// Checks that every capability `require` names, except the per route
    /// path MTU, is `Active` (8.3).
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::RequiredCapability`] for the first required
    /// capability, in declaration order, that is not `Active`.
    pub fn check_required(&self, require: CapabilitySet) -> Result<(), OpenError> {
        for capability in require.iter() {
            if capability == Capability::PathMtu {
                continue;
            }
            let state = self.state(capability);
            if state != CapabilityState::Active {
                return Err(OpenError::RequiredCapability { capability, state });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
