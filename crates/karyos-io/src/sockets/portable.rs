// SPDX-License-Identifier: Apache-2.0

//! The macOS [`SocketOps`]: UDP sockets through `std::net::UdpSocket`, and
//! `rustix` for the three socket options of sends to groups that `std` does not
//! have (`quantstratum-docs: karyos/design/sockets-backend.md` section 4,
//! decisions O-2 and S-10; ADR-0150;
//! `karyos/reviews/dependency-admission-rustix-macos.md`). macOS is a functional platform (SPEC.md
//! §16.2); the gaps of `std` are recorded in the snapshot, never filled
//! with a made up value.
//!
//! - Setup (4.1): `UdpSocket::bind`, then `set_nonblocking(true)`, then
//!   the multicast membership, interface, TTL or hop limit and loop. `EINTR` is retried once on
//!   this control path (4.7). A failure drops the socket, which closes it,
//!   so no partial socket or membership is kept.
//! - Send (4.3): one `send_to` per datagram, stopping at the first error.
//!   macOS has no `sendmmsg`, so TX batching is `Fallback(Platform)` and
//!   every [`SocketOps::send`] is single sends. Each result must equal the
//!   datagram length; anything else is [`SendResult::OutOfAbi`].
//! - Receive (4.4): one `recv_from` per call into the endpoint's
//!   `max_datagram + 1` buffer. `std` passes no `MSG_TRUNC`, so a datagram
//!   that fills the buffer is reported with `truncated: None`, which the
//!   endpoint drops as `Oversize { received: None }`.
//! - `split` duplicates with `UdpSocket::try_clone` (3.10); `add_route`
//!   gets no route MTU, which selects `Fallback(Unverified)` (4.5).
//!
//! Sends to groups (ADR-0150). The interface is that of the local address, set
//! with `IP_MULTICAST_IF` by address, where the kernel takes only an address that
//! an interface has, or with `IPV6_MULTICAST_IF` by index. No call here finds the
//! interface that has an IPv6 address, so only a link-local one with a scope ID, or
//! the unspecified one, is accepted for [`SocketsConfig::group_tx`].
//!
//! What `std` cannot do, and how it is recorded (4.1, 8.1):
//!
//! - Don't fragment: no `IP_DONTFRAG` setter; `Fallback(LibraryApi)`,
//!   datagrams may fragment.
//! - Buffer sizes: no `SO_SNDBUF` or `SO_RCVBUF` setter or getter; a
//!   request is `Fallback(LibraryApi)` with no effective size, and the OS
//!   default is in use.
//! - `SO_REUSEADDR`: no setter; one receiver per group port per host.
//! - `IPV6_V6ONLY`: no setter on `UdpSocket`; an IPv6 socket is bound dual
//!   stack, the macOS default. Routes are still refused across families.
//! - IPv4 membership by interface index: `join_multicast_v4` takes an
//!   address only; a nonzero index is refused, never replaced by another
//!   interface.
//! - Close-on-exec: macOS has no `SOCK_CLOEXEC`, so `UdpSocket::bind`
//!   calls `socket` and then `ioctl(FIOCLEX)` as two separate system
//!   calls. A thread that forks and execs a child process between those
//!   two calls gives the child a copy of the socket. The child holds the
//!   copy until it exits, keeping the port in use for that time. The
//!   wait after a removal (karyos#1573) lasts one second; a child can
//!   live for hours. The driver cannot stop other threads from starting
//!   processes (karyos#1581). Linux is not affected: every socket is
//!   created with `SOCK_CLOEXEC`.
//!
//! The data calls neither allocate nor block: the socket is nonblocking
//! from creation, and `std` builds the C socket address on the stack.

#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;

use rustix::net::sockopt;

use super::endpoint::{BufferSize, InterfaceSel, Membership, MulticastConfig, SocketsConfig};
use super::ops::{
    Errno, RecvResult, RouteAddr, SendResult, SocketOps, SocketProbes, scope_chooses,
};
use super::std_results::{recv_error, retry_intr, send_step};
use crate::backend::driver::GroupTx;
use crate::backend::{CapabilityState, OpenError, Reason};

/// A UDP socket on macOS, or a closed one before [`SocketOps::open`] and
/// after [`SocketOps::close`]. A data call on a closed socket returns
/// `EBADF` without a system call.
#[derive(Debug, Default)]
pub struct PortableSocket {
    socket: Option<UdpSocket>,
    /// The index of the interface for sends to IPv6 groups; `None` where the kernel
    /// chooses one for each send.
    multicast_if6: Option<NonZeroU32>,
}

impl PortableSocket {
    /// A closed socket; [`SocketOps::open`] creates it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            socket: None,
            multicast_if6: None,
        }
    }

    /// Whether the socket is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.socket.is_some()
    }
}

/// The raw OS error number of a setup failure. `std` makes up a few errors
/// without one (an address list that resolves to nothing, which a single
/// `SocketAddr` cannot give); those are reported as 0, the value the
/// backend uses wherever a failure has no errno.
fn raw(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// Maps a setup failure to [`OpenError::Os`] naming `operation`.
fn os(operation: &'static str) -> impl Fn(io::Error) -> OpenError {
    move |error| OpenError::Os {
        operation,
        errno: raw(&error),
    }
}

/// `ENXIO` on macOS: no interface has the index.
const ENXIO: i32 = 6;

/// The failure of the bind of an endpoint for `config`. The kernel refuses there
/// already an address that no interface has, or a scope ID that names none
/// (`EINVAL`), before the option for groups can.
fn bind_failure(config: &SocketsConfig, error: io::Error) -> OpenError {
    let local = config.local;
    let nowhere = match local {
        SocketAddr::V4(_) => false,
        SocketAddr::V6(at) => at.scope_id() != 0 && raw(&error) == Errno::INVAL.raw(),
    } || raw(&error) == Errno::ADDRNOTAVAIL.raw();
    if config.group_tx.is_some() && !local.ip().is_unspecified() && nowhere {
        no_interface(local)
    } else {
        os("bind")(error)
    }
}

/// Sets the interface that carries what `socket` sends to IPv4 groups: the one that
/// has `address`.
fn set_interface_v4(socket: &UdpSocket, address: Ipv4Addr) -> io::Result<()> {
    retry_intr(|| sockopt::set_ip_multicast_if(socket, &address).map_err(io::Error::from))
}

/// Sets the interface that carries what `socket` sends to IPv6 groups.
fn set_interface_v6(socket: &UdpSocket, index: NonZeroU32) -> io::Result<()> {
    retry_intr(|| sockopt::set_ipv6_multicast_if(socket, index.get()).map_err(io::Error::from))
}

/// Sets the TTL or hop limit and the loop of what `socket` sends to groups (4.1).
fn set_multicast_tx(
    socket: &UdpSocket,
    ipv4: bool,
    ttl: u8,
    loopback: bool,
) -> Result<(), OpenError> {
    let ttl = u32::from(ttl);
    if ipv4 {
        retry_intr(|| socket.set_multicast_ttl_v4(ttl))
            .map_err(os("setsockopt IP_MULTICAST_TTL"))?;
        retry_intr(|| socket.set_multicast_loop_v4(loopback))
            .map_err(os("setsockopt IP_MULTICAST_LOOP"))
    } else {
        retry_intr(|| sockopt::set_ipv6_multicast_hops(socket, ttl).map_err(io::Error::from))
            .map_err(os("setsockopt IPV6_MULTICAST_HOPS"))?;
        retry_intr(|| socket.set_multicast_loop_v6(loopback))
            .map_err(os("setsockopt IPV6_MULTICAST_LOOP"))
    }
}

/// The interface of a sender to groups on `local` that it does not join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupInterface {
    /// The kernel chooses.
    Any,
    /// The one that has this address.
    V4(Ipv4Addr),
    V6(NonZeroU32),
}

/// The refusal of a `local` whose interface does not exist or cannot be found.
fn no_interface(local: SocketAddr) -> OpenError {
    OpenError::InvalidConfig {
        field: "group_tx.interface",
        value: match local {
            SocketAddr::V4(_) => 0,
            SocketAddr::V6(local) => u64::from(local.scope_id()),
        },
    }
}

/// The interface of `local` for sends to groups (ADR-0150). An IPv6 address is
/// refused unless a scope ID names its interface for certain: `bind` checks the
/// scope ID of a link-local address, and nothing here checks that of a wider one.
/// The kernel keeps the scope ID in the second segment of a link-local address and
/// overwrites what stands there, so one with a value is refused: the source would be
/// another address than the one asked for.
fn group_interface(local: SocketAddr) -> Result<GroupInterface, OpenError> {
    match local {
        SocketAddr::V4(local) if local.ip().is_unspecified() => Ok(GroupInterface::Any),
        SocketAddr::V4(local) => Ok(GroupInterface::V4(*local.ip())),
        SocketAddr::V6(at) => match (at.ip(), NonZeroU32::new(at.scope_id())) {
            (ip, None) if ip.is_unspecified() => Ok(GroupInterface::Any),
            (ip, Some(index))
                if ip.is_unspecified() || (ip.is_unicast_link_local() && ip.segments()[1] == 0) =>
            {
                Ok(GroupInterface::V6(index))
            }
            _ => Err(no_interface(local)),
        },
    }
}

/// Prepares `socket`, bound to `local`, for sends to groups that it does not join
/// (ADR-0150).
fn group_tx(
    socket: &UdpSocket,
    local: SocketAddr,
    interface: GroupInterface,
    group_tx: GroupTx,
) -> Result<(), OpenError> {
    match interface {
        GroupInterface::Any => Ok(()),
        GroupInterface::V4(address) => set_interface_v4(socket, address),
        GroupInterface::V6(index) => set_interface_v6(socket, index),
    }
    .map_err(|error| {
        // What the kernel says of an address or an index that no interface has.
        let none = [Errno::ADDRNOTAVAIL.raw(), Errno::INVAL.raw(), ENXIO];
        if none.contains(&raw(&error)) {
            no_interface(local)
        } else {
            os("setsockopt multicast interface")(error)
        }
    })?;
    set_multicast_tx(socket, local.is_ipv4(), group_tx.ttl, group_tx.loopback)
}

/// `std` has no API for don't fragment or buffer sizes (decision O-2):
/// the declared fallback, fragmentation possible or the OS default buffer,
/// is in use.
const LIBRARY_API: CapabilityState = CapabilityState::Fallback(Reason::LibraryApi);

/// A buffer request `std` cannot apply or read back: recorded with no
/// effective size, never a made up one (4.1).
const fn buffer(requested: Option<NonZeroU32>) -> BufferSize {
    match requested {
        None => BufferSize::NOT_REQUESTED,
        Some(_) => BufferSize {
            requested,
            effective: None,
            state: LIBRARY_API,
        },
    }
}

/// Joins the group and sets the multicast interface, TTL or hop limit and loop
/// (4.1); see the module documentation for the refusals. What the endpoint sends to
/// groups leaves over the interface of the membership.
fn join(socket: &UdpSocket, multicast: MulticastConfig) -> Result<Membership, OpenError> {
    match (multicast.group, multicast.interface) {
        (IpAddr::V4(group), interface) => {
            let address = match interface {
                InterfaceSel::Address(address) => address,
                // Index 0 is "any interface", which the unspecified address
                // also means to `IP_ADD_MEMBERSHIP`.
                InterfaceSel::Index(0) => Ipv4Addr::UNSPECIFIED,
                InterfaceSel::Index(index) => {
                    return Err(OpenError::InvalidConfig {
                        field: "multicast.interface",
                        value: u64::from(index),
                    });
                }
            };
            retry_intr(|| socket.join_multicast_v4(&group, &address))
                .map_err(os("setsockopt IP_ADD_MEMBERSHIP"))?;
            if !address.is_unspecified() {
                set_interface_v4(socket, address).map_err(os("setsockopt IP_MULTICAST_IF"))?;
            }
        }
        (IpAddr::V6(group), InterfaceSel::Index(index)) => {
            retry_intr(|| socket.join_multicast_v6(&group, index))
                .map_err(os("setsockopt IPV6_JOIN_GROUP"))?;
            if let Some(index) = NonZeroU32::new(index) {
                set_interface_v6(socket, index).map_err(os("setsockopt IPV6_MULTICAST_IF"))?;
            }
        }
        (IpAddr::V6(_), InterfaceSel::Address(_)) => {
            return Err(OpenError::InvalidConfig {
                field: "multicast.interface",
                value: 0,
            });
        }
    }
    set_multicast_tx(
        socket,
        multicast.group.is_ipv4(),
        multicast.ttl,
        multicast.loopback,
    )?;
    Ok(Membership {
        group: multicast.group,
        interface: multicast.interface,
    })
}

/// Creates, binds and configures a socket for `config` (4.1) and records
/// what `std` establishes about it (8.1). Also returns the interface for sends to
/// IPv6 groups.
fn configure(
    config: &SocketsConfig,
) -> Result<(UdpSocket, SocketProbes, Option<NonZeroU32>), OpenError> {
    // Before the bind, so what macOS cannot do is refused by name whether or not
    // the host has the address.
    let sends = match config.group_tx {
        Some(asked) => Some((group_interface(config.local)?, asked)),
        None => None,
    };
    // The declared fallback: the address alone. Without one there is nothing to use.
    let device_binding = match config.device {
        Some(device) if config.local.ip().is_unspecified() => {
            return Err(OpenError::InvalidConfig {
                field: "device",
                value: u64::from(device.get()),
            });
        }
        Some(_) => CapabilityState::Fallback(Reason::Platform),
        None => CapabilityState::NotRequested,
    };
    let socket = retry_intr(|| UdpSocket::bind(config.local))
        .map_err(|error| bind_failure(config, error))?;
    retry_intr(|| socket.set_nonblocking(true)).map_err(os("ioctl FIONBIO"))?;
    let multicast = match config.multicast {
        Some(multicast) => Some(join(&socket, multicast)?),
        None => None,
    };
    if let Some((interface, asked)) = sends {
        group_tx(&socket, config.local, interface, asked)?;
    }
    let multicast_if6 = match (sends, config.multicast) {
        (Some((GroupInterface::V6(index), _)), _) => Some(index),
        (
            None,
            Some(MulticastConfig {
                group: IpAddr::V6(_),
                interface: InterfaceSel::Index(index),
                ..
            }),
        ) => NonZeroU32::new(index),
        _ => None,
    };
    let local = socket.local_addr().map_err(os("getsockname"))?;
    // There is no lookup from an address to an interface here; the index is
    // known only when the configuration names one.
    let interface = multicast_if6.map(NonZeroU32::get);
    let probes = SocketProbes {
        local,
        interface,
        device_binding,
        dont_fragment: LIBRARY_API,
        // macOS has no `sendmmsg`: single sends, the declared fallback.
        tx_batch: CapabilityState::Fallback(Reason::Platform),
        // macOS has no `recvmmsg`: `recv_batch` is the default loop of
        // single `recv_from` calls, which is not batching.
        rx_batch: CapabilityState::Unavailable(Reason::Platform),
        send_buffer: buffer(config.send_buffer),
        recv_buffer: buffer(config.recv_buffer),
        multicast,
    };
    Ok((socket, probes, multicast_if6))
}

/// A send result with the system calls that produced it, one per
/// `send_to`, for `Spent.ops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountedSend {
    /// The result of the send.
    pub result: SendResult,
    /// System calls made; zero when the socket is closed or nothing was
    /// offered.
    pub calls: usize,
}

/// Sends `datagrams` with one `send_to` each, stopping at the first error
/// (4.3). Never returns `Sent { sent: 0, error: None }` for a non-empty
/// slice: a first failure is the call's error, and a loop that runs to the
/// end sent every datagram.
fn send_each(socket: &UdpSocket, address: SocketAddr, datagrams: &[&[u8]]) -> CountedSend {
    // `sent` datagrams before this one, and the calls including this one.
    for ((sent, calls), datagram) in (0_usize..).zip(1_usize..).zip(datagrams) {
        if let Some(result) = send_step(sent, datagram.len(), &socket.send_to(datagram, address)) {
            return CountedSend { result, calls };
        }
    }
    CountedSend {
        result: SendResult::Sent {
            sent: datagrams.len(),
            error: None,
        },
        calls: datagrams.len(),
    }
}

impl PortableSocket {
    /// [`SocketOps::send`] with the number of system calls it made.
    pub fn send_counted(&mut self, route: &RouteAddr, datagrams: &[&[u8]]) -> CountedSend {
        let Some(socket) = self.socket.as_ref() else {
            return CountedSend {
                result: SendResult::Error(Errno::BADF),
                calls: 0,
            };
        };
        // An empty slice makes no call and gives `Sent { sent: 0 }`: zero
        // of zero is exact.
        send_each(socket, route.address(), datagrams)
    }
}

impl SocketOps for PortableSocket {
    fn send(&mut self, route: &RouteAddr, datagrams: &[&[u8]]) -> SendResult {
        self.send_counted(route, datagrams).result
    }

    fn recv(&mut self, buffer: &mut [u8]) -> RecvResult {
        let Some(socket) = self.socket.as_ref() else {
            return RecvResult::Error(Errno::BADF);
        };
        match socket.recv_from(buffer) {
            // Without `MSG_TRUNC` the kernel copies at most the buffer and
            // discards the rest; a full buffer is reported as is, with no
            // length, and the endpoint drops it as oversize (4.4).
            Ok((len, source)) => RecvResult::Datagram {
                len,
                truncated: None,
                source: Some(source),
            },
            Err(error) => recv_error(&error),
        }
    }

    fn open(&mut self, config: &SocketsConfig) -> Result<SocketProbes, OpenError> {
        self.close();
        let (socket, probes, multicast_if6) = configure(config)?;
        self.socket = Some(socket);
        self.multicast_if6 = multicast_if6;
        Ok(probes)
    }

    fn close(&mut self) {
        self.socket = None;
        self.multicast_if6 = None;
    }

    fn serves_scope(&self, group: &std::net::SocketAddrV6) -> bool {
        match (NonZeroU32::new(group.scope_id()), self.multicast_if6) {
            (None, _) => true,
            (scope, Some(_)) => scope == self.multicast_if6,
            (Some(_), None) => scope_chooses(group.ip()),
        }
    }

    fn share_recv(&self) -> Result<Box<dyn super::ops::SharedRecv>, Errno> {
        Ok(Box::new(self.try_clone()?))
    }

    fn try_clone(&self) -> Result<Self, Errno> {
        let socket = self.socket.as_ref().ok_or(Errno::BADF)?;
        let duplicate =
            retry_intr(|| socket.try_clone()).map_err(|error| Errno::from_raw(raw(&error)))?;
        Ok(Self {
            socket: Some(duplicate),
            multicast_if6: self.multicast_if6,
        })
    }

    /// `std` cannot read a route MTU (no `IP_MTU` on macOS either): every
    /// route takes the declared fallback, `Fallback(Unverified)`, or fails
    /// with `PathUnverified` when the path MTU is required (4.5).
    fn route_mtu(&mut self, _route: &RouteAddr) -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests;
