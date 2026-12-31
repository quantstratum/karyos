// SPDX-License-Identifier: Apache-2.0

//! The Linux [`SocketOps`]: UDP sockets through safe `rustix` calls only
//! (`quantstratum-docs: karyos/design/sockets-backend.md` section 4,
//! decisions O-1, O-3, O-6 and O-8).
//!
//! - Setup (4.1): `socket_with(family, DGRAM, NONBLOCK | CLOEXEC, UDP)`,
//!   `IPV6_V6ONLY` for IPv6, `SO_REUSEADDR` when the endpoint joins a
//!   group, `bind`, `IP_MTU_DISCOVER` or `IPV6_MTU_DISCOVER` set to `DO`
//!   and read back, `SO_SNDBUF` and `SO_RCVBUF` set and read back, then the
//!   multicast membership, interface, TTL or hops and loop. `EINTR` is
//!   retried once on this control path (4.7). A failure drops the
//!   descriptor, which closes it, so no partial socket or membership is
//!   kept.
//! - Send (4.3): one `sendmmsg` over [`MMsgHdr::new_with_addr`] entries in
//!   fixed stack arrays when the batching probe was `Active`, otherwise one
//!   `sendmsg_addr` per datagram stopping at the first error. Each
//!   `msg_len` and each single send result must equal the datagram length;
//!   anything else is [`SendResult::OutOfAbi`].
//! - Receive (4.4): one `recvmsg` with `MSG_TRUNC` per call, the source
//!   address and the true length of a datagram that fills or exceeds the
//!   buffer; the batched receive the endpoint uses is one `recvmmsg` with
//!   the same flag and the same result per message, through the `libc`
//!   wrapper of `crate::linux_sys` (`rustix` 1.1.5 has no `recvmmsg`).
//! - `split` duplicates with `fcntl_dupfd_cloexec` (3.10); `add_route`
//!   measures `IP_MTU` or `IPV6_MTU` on a temporary connected socket (4.5),
//!   which for a group has the local address and the multicast interface of
//!   this one (karyos#1706; the limits are in [`SocketOps::route_mtu`]).
//! - Probes (8.2): `sendmmsg` with zero messages, the buffer and don't
//!   fragment read backs. RX batching is `Active`: every batched receive
//!   is one `recvmmsg`. The capabilities `rustix` 1.1.5 has no API for
//!   (GSO, GRO, `SO_TIMESTAMPING`, `SO_BUSY_POLL`) are reported
//!   `Unavailable(LibraryApi)` by the snapshot (decision O-3);
//!   `IP_PKTINFO` is not set. `IP_MULTICAST_ALL` (or `IPV6_MULTICAST_ALL`)
//!   is set off on every socket that joins a group, through the one safe
//!   `libc` wrapper of `crate::linux_sys` (owner item 12), so the sockets
//!   of redundant paths are isolated ([`SocketOps::isolates_paths`]).
//!
//! - The `etf` route (ADR-0109): an endpoint opened with
//!   [`SocketsConfig::etf_route`] sets `SO_REUSEPORT` before its bind; the
//!   first etf queue attaches the steering program `ret #0` to it
//!   (`crate::linux_sys`), then each etf queue's [`EtfSocket`] joins the
//!   group with its own `SO_TXTIME` and `SO_PRIORITY`. The etf sockets
//!   close before the endpoint socket, which so keeps group index 0.
//!
//! The data calls neither allocate nor block: the socket is nonblocking
//! from creation and every send and receive also passes `MSG_DONTWAIT`.
//! The system calls the backend needs, for a seccomp profile, are
//! `socket`, `bind`, `connect`, `getsockname`, `setsockopt`, `getsockopt`,
//! `fcntl`, `sendmsg`, `sendmmsg`, `recvmsg`, `recvmmsg` and `close` (8.2). An
//! open for a device also calls `ioctl` (`SIOCGIFNAME`). One that names an IPv4
//! interface by its address, or a device without an address, asks the kernel for its
//! list of addresses, with `sendto` and `recvfrom` on an `AF_NETLINK` socket, and
//! one for sends to IPv6 groups reads `/proc/net/if_inet6`.

#![forbid(unsafe_code)]

use std::io::{IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;

use rustix::fd::{AsFd, OwnedFd};
use rustix::io::Errno as OsErrno;
use rustix::net::sockopt::{self, Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery};
use rustix::net::{
    AddressFamily, MMsgHdr, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendFlags, SocketAddrAny, SocketFlags, SocketType, ipproto,
};

use super::endpoint::{
    BufferSize, InterfaceSel, Membership, MulticastConfig, SOCKETS_MAX_BATCH, SocketsConfig,
};
use super::errqueue::ErrEntry;
use super::etf::EtfSocket;
use super::ops::{
    Errno, RecvResult, RouteAddr, SendResult, SocketOps, SocketProbes, scope_chooses,
};
use crate::backend::driver::GroupTx;
use crate::backend::{CapabilityState, EtfQueue, OpenError, Reason};
use crate::linux_sys::{RECV_BATCH, RecvMessage};
use crate::netlink::NetlinkError;

/// Entries of one `sendmmsg`: the stack arrays of one exposure, equal to
/// [`SOCKETS_MAX_BATCH`] (checked below without a cast).
const BATCH: usize = 64;
const _: () = assert!(
    SOCKETS_MAX_BATCH == 64,
    "BATCH must equal SOCKETS_MAX_BATCH"
);

/// A UDP socket on Linux, or a closed one before [`SocketOps::open`] and
/// after [`SocketOps::close`]. A data call on a closed socket returns
/// `EBADF` without a system call.
#[derive(Debug, Default)]
pub struct LinuxSocket {
    /// The `etf` socket of each queue index: one entry per queue of an
    /// `etf_route` endpoint, allocated at open; empty otherwise and on a
    /// duplicate. Declared before `fd`, so a drop closes them first too.
    etf: Vec<Option<EtfSocket>>,
    fd: Option<OwnedFd>,
    /// Whether the `sendmmsg` probe of the last open was `Active`.
    batch: bool,
    /// Whether the steering program is attached to `fd` (ADR-0109 point
    /// 5), by the first etf queue.
    steered: bool,
    /// The multicast interface set on `fd`: `None` where the kernel chooses one
    /// for each send. Kept here because the kernel does not tell an index back for
    /// IPv4, so the probe of the route MTU measures the interface that sends.
    multicast_if: Option<MulticastIf>,
}

/// What a socket gets as its multicast interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MulticastIf {
    /// Its index. 0 for IPv4 is the one that the kernel finds by `address`.
    index: u32,
    /// For IPv4, the source address of what an unbound socket sends to groups.
    address: Ipv4Addr,
}

impl MulticastIf {
    const fn index(index: u32) -> Self {
        Self {
            index,
            address: Ipv4Addr::UNSPECIFIED,
        }
    }
}

impl LinuxSocket {
    /// A closed socket; [`SocketOps::open`] creates the descriptor.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fd: None,
            batch: false,
            etf: Vec::new(),
            steered: false,
            multicast_if: None,
        }
    }

    /// Whether the socket holds a descriptor.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.fd.is_some()
    }
}

/// The backend's errno from `rustix`'s.
fn errno(error: OsErrno) -> Errno {
    Errno::from_raw(error.raw_os_error())
}

/// Maps a setup failure to [`OpenError::Os`] naming `operation`.
fn os(operation: &'static str) -> impl Fn(OsErrno) -> OpenError {
    move |error| OpenError::Os {
        operation,
        errno: error.raw_os_error(),
    }
}

/// Runs a control path call, retrying it once after `EINTR` (4.7).
fn retry_intr<T>(mut call: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    match call() {
        Err(OsErrno::INTR) => call(),
        result => result,
    }
}

/// The reason of a failed probe (8.2): `ENOSYS` is `Unsupported`, never
/// absence; `EPERM` and `EACCES` are `Denied`; anything else
/// `ProbeFailed`.
fn probe_reason(error: OsErrno) -> Reason {
    let errno = error.raw_os_error();
    match error {
        OsErrno::NOSYS => Reason::Unsupported { errno },
        OsErrno::PERM | OsErrno::ACCESS => Reason::Denied { errno },
        _ => Reason::ProbeFailed { errno },
    }
}

/// `ProbeFailed` for a probe whose call succeeded with a value other than
/// the one set; there is no errno, so it is 0.
const MISMATCH: Reason = Reason::ProbeFailed { errno: 0 };

/// Sets `IP_MTU_DISCOVER` or `IPV6_MTU_DISCOVER` to `DO` and reads it back
/// (4.1, 8.2). A failure leaves fragmentation possible: `Fallback`.
fn dont_fragment(fd: &OwnedFd, ipv4: bool) -> CapabilityState {
    let result = if ipv4 {
        retry_intr(|| sockopt::set_ip_mtu_discover(fd, Ipv4PathMtuDiscovery::DO))
            .and_then(|()| sockopt::ip_mtu_discover(fd))
            .map(|value| value == Ipv4PathMtuDiscovery::DO)
    } else {
        retry_intr(|| sockopt::set_ipv6_mtu_discover(fd, Ipv6PathMtuDiscovery::DO))
            .and_then(|()| sockopt::ipv6_mtu_discover(fd))
            .map(|value| value == Ipv6PathMtuDiscovery::DO)
    };
    match result {
        Ok(true) => CapabilityState::Active,
        Ok(false) => CapabilityState::Fallback(MISMATCH),
        Err(error) => CapabilityState::Fallback(probe_reason(error)),
    }
}

/// The kernel buffer a [`buffer`] call sizes.
#[derive(Debug, Clone, Copy)]
enum Direction {
    Send,
    Recv,
}

impl Direction {
    fn set(self, fd: &OwnedFd, size: usize) -> rustix::io::Result<()> {
        match self {
            Self::Send => sockopt::set_socket_send_buffer_size(fd, size),
            Self::Recv => sockopt::set_socket_recv_buffer_size(fd, size),
        }
    }

    /// The privileged `SO_SNDBUFFORCE` or `SO_RCVBUFFORCE`.
    fn set_force(self, fd: &OwnedFd, size: usize) -> rustix::io::Result<()> {
        match self {
            Self::Send => sockopt::set_socket_send_buffer_size_force(fd, size),
            Self::Recv => sockopt::set_socket_recv_buffer_size_force(fd, size),
        }
    }

    /// The size read back, halved: Linux doubles the set value for its
    /// bookkeeping overhead and reports the doubled value (8.2), so half of
    /// it is in the units of the request. `None` when the halved value
    /// does not fit `u32`, which the kernel's `int` sizes cannot reach.
    fn effective(self, fd: &OwnedFd) -> Result<Option<u32>, OpenError> {
        let read = match self {
            Self::Send => sockopt::socket_send_buffer_size(fd).map_err(os("getsockopt SO_SNDBUF")),
            Self::Recv => sockopt::socket_recv_buffer_size(fd).map_err(os("getsockopt SO_RCVBUF")),
        }?;
        Ok(read
            .checked_div(2)
            .and_then(|half| u32::try_from(half).ok()))
    }

    /// The configuration field of the request.
    const fn field(self) -> &'static str {
        match self {
            Self::Send => "send_buffer",
            Self::Recv => "recv_buffer",
        }
    }

    const fn set_name(self) -> &'static str {
        match self {
            Self::Send => "setsockopt SO_SNDBUF",
            Self::Recv => "setsockopt SO_RCVBUF",
        }
    }
}

/// Sets a buffer size and reads it back (4.1, 8.2). When the read back is
/// below the request (the `wmem_max` or `rmem_max` limit), the privileged
/// `_FORCE` form is tried once; its failure is not an error, and the
/// effective size below the request is recorded as `BelowRequest`. A read
/// back that cannot be represented is recorded as `ProbeFailed` with no
/// effective size, never as a made up one.
fn buffer(
    fd: &OwnedFd,
    requested: Option<NonZeroU32>,
    direction: Direction,
) -> Result<BufferSize, OpenError> {
    let Some(request) = requested else {
        return Ok(BufferSize::NOT_REQUESTED);
    };
    // `SO_SNDBUF` and `SO_RCVBUF` take a C `int`, and `rustix` rejects a
    // larger value with `EINVAL`. `SocketsConfig::validate` already refuses
    // such a request (`MAX_BUFFER_REQUEST`); this guard keeps a caller that
    // skipped it from reaching the kernel. The `usize` is the type `rustix`
    // takes; a nonnegative `c_int` always fits it.
    let (Ok(_), Ok(size)) = (
        std::ffi::c_int::try_from(request.get()),
        usize::try_from(request.get()),
    ) else {
        return Err(OpenError::InvalidConfig {
            field: direction.field(),
            value: u64::from(request.get()),
        });
    };
    retry_intr(|| direction.set(fd, size)).map_err(os(direction.set_name()))?;
    let mut effective = direction.effective(fd)?;
    let below = |effective: Option<u32>| matches!(effective, Some(size) if size < request.get());
    if below(effective) && retry_intr(|| direction.set_force(fd, size)).is_ok() {
        effective = direction.effective(fd)?;
    }
    let state = match effective {
        Some(size) if size >= request.get() => CapabilityState::Active,
        Some(size) => CapabilityState::Fallback(Reason::BelowRequest { effective: size }),
        None => CapabilityState::Fallback(MISMATCH),
    };
    Ok(BufferSize {
        requested,
        effective,
        state,
    })
}

/// Sets the interface that carries what `fd` sends to a group of `group`'s
/// family. The kernel ignores it for unicast.
fn set_multicast_if(fd: &OwnedFd, group: IpAddr, interface: MulticastIf) -> rustix::io::Result<()> {
    let MulticastIf { index, address } = interface;
    retry_intr(|| match group {
        IpAddr::V4(group) => sockopt::set_ip_multicast_if_with_ifindex(fd, &group, &address, index),
        IpAddr::V6(_) => sockopt::set_ipv6_multicast_if(fd, index),
    })
}

/// [`inet_owner`](super::path_interface::inet_owner), its failure as one of the
/// open.
fn inet_owner(address: Ipv4Addr) -> Result<Option<u32>, OpenError> {
    super::path_interface::inet_owner(address).map_err(address_list)
}

/// A failed read of the kernel's list of addresses, as one of the open.
fn address_list(error: NetlinkError) -> OpenError {
    not_answered("netlink RTM_GETADDR", error)
}

/// A netlink `request` that failed, as a failure of the open.
fn not_answered(request: &'static str, error: NetlinkError) -> OpenError {
    let (operation, errno) = match error {
        NetlinkError::Os { operation, errno } => (operation, errno),
        NetlinkError::Kernel { errno } => (request, errno),
        // An answer that cannot be used says nothing about what was asked.
        NetlinkError::Malformed | NetlinkError::Incomplete => (request, OsErrno::IO.raw_os_error()),
    };
    OpenError::Os { operation, errno }
}

/// The interface for a group whose membership names none (ADR-0158), from the answer
/// of [`route_interface`](crate::netlink::route_interface). Without a route the open is
/// refused, as the kernel refuses such a join, and so it is without an answer. Only a
/// process that can have no netlink socket at all leaves the choice to the kernel, with
/// index 0: the endpoint then names no interface.
fn routed_interface(answer: Result<Option<u32>, NetlinkError>) -> Result<u32, OpenError> {
    const REQUEST: &str = "netlink RTM_GETROUTE";
    let absent = [OsErrno::AFNOSUPPORT, OsErrno::PROTONOSUPPORT].map(OsErrno::raw_os_error);
    match answer {
        Ok(Some(index)) => Ok(index),
        Ok(None) => Err(os(REQUEST)(OsErrno::NODEV)),
        Err(NetlinkError::Os {
            operation: "netlink_socket",
            errno,
        }) if absent.contains(&errno) => Ok(0),
        Err(error) => Err(not_answered(REQUEST, error)),
    }
}

/// Sets the TTL or hop limit and the loop of what `fd` sends to groups (4.1).
fn set_multicast_tx(fd: &OwnedFd, ipv4: bool, ttl: u8, loopback: bool) -> Result<(), OpenError> {
    let ttl = u32::from(ttl);
    if ipv4 {
        retry_intr(|| sockopt::set_ip_multicast_ttl(fd, ttl))
            .map_err(os("setsockopt IP_MULTICAST_TTL"))?;
        retry_intr(|| sockopt::set_ip_multicast_loop(fd, loopback))
            .map_err(os("setsockopt IP_MULTICAST_LOOP"))
    } else {
        retry_intr(|| sockopt::set_ipv6_multicast_hops(fd, ttl))
            .map_err(os("setsockopt IPV6_MULTICAST_HOPS"))?;
        retry_intr(|| sockopt::set_ipv6_multicast_loop(fd, loopback))
            .map_err(os("setsockopt IPV6_MULTICAST_LOOP"))
    }
}

/// The refusal of a sender to groups on `local`: no interface has the address, or
/// the scope ID names one that has not.
fn nowhere(local: SocketAddr) -> OpenError {
    OpenError::InvalidConfig {
        field: "group_tx.interface",
        value: match local {
            SocketAddr::V4(_) => 0,
            SocketAddr::V6(local) => u64::from(local.scope_id()),
        },
    }
}

/// Prepares `fd`, bound to `local`, for sends to groups that it does not join
/// (ADR-0150), and returns the interface chosen, that of `local`. `None` for the
/// unspecified address without a scope ID, where the kernel chooses.
///
/// The index comes from the kernel's list of addresses in both families.
/// `IP_MULTICAST_IF` by address would also take an address that is only routed to
/// this host and that no interface has.
fn group_tx(
    fd: &OwnedFd,
    local: SocketAddr,
    group_tx: GroupTx,
) -> Result<Option<MulticastIf>, OpenError> {
    let nowhere = nowhere(local);
    let interface = match local {
        SocketAddr::V4(local) if local.ip().is_unspecified() => None,
        SocketAddr::V4(local) => Some(MulticastIf {
            index: inet_owner(*local.ip())?.ok_or(nowhere)?,
            address: *local.ip(),
        }),
        SocketAddr::V6(local) if local.ip().is_unspecified() => {
            (local.scope_id() != 0).then_some(MulticastIf::index(local.scope_id()))
        }
        SocketAddr::V6(local) => {
            let owner = super::path_interface::inet6_owner(*local.ip(), local.scope_id()).map_err(
                |error| OpenError::Os {
                    operation: "read /proc/net/if_inet6",
                    errno: error.raw_os_error().unwrap_or(0),
                },
            )?;
            Some(MulticastIf::index(owner.ok_or(nowhere)?))
        }
    };
    if let Some(interface) = interface {
        set_multicast_if(fd, local.ip(), interface).map_err(|error| match error {
            OsErrno::ADDRNOTAVAIL | OsErrno::NODEV => nowhere,
            error => os("setsockopt multicast interface")(error),
        })?;
    }
    set_multicast_tx(fd, local.is_ipv4(), group_tx.ttl, group_tx.loopback)?;
    Ok(interface)
}

/// Joins the group and sets the multicast interface, TTL or hop limit and
/// loop (4.1). An IPv6 group takes no interface address. The interface returned is
/// the one set for sends, which the membership is on too.
///
/// An IPv4 address is resolved once for both. One that has no owner, or whose
/// owner cannot be asked for, is left to the kernel, as a join has always been.
///
/// Without an address and an index the group is joined, and sent to, on the interface
/// of the kernel's route for a UDP datagram of this process to it (ADR-0158), in both
/// families. The endpoint so knows it and keeps it for the epoch. The query decides, not
/// what the kernel would take for a join without an interface: that lookup has neither
/// the protocol nor the user, so a policy rule by one of them can give another one.
fn join(fd: &OwnedFd, multicast: MulticastConfig) -> Result<(Membership, MulticastIf), OpenError> {
    let routed = || routed_interface(crate::netlink::route_interface(multicast.group));
    let interface = match (multicast.group, multicast.interface) {
        (IpAddr::V4(group), interface) => {
            let interface = match interface {
                InterfaceSel::Index(0) => MulticastIf::index(routed()?),
                InterfaceSel::Address(address) if address.is_unspecified() => {
                    MulticastIf::index(routed()?)
                }
                InterfaceSel::Address(address) => MulticastIf {
                    index: inet_owner(address).ok().flatten().unwrap_or(0),
                    address,
                },
                InterfaceSel::Index(index) => MulticastIf::index(index),
            };
            let MulticastIf { index, address } = interface;
            retry_intr(|| sockopt::set_ip_add_membership_with_ifindex(fd, &group, &address, index))
                .map_err(os("setsockopt IP_ADD_MEMBERSHIP"))?;
            set_multicast_if(fd, multicast.group, interface)
                .map_err(os("setsockopt IP_MULTICAST_IF"))?;
            interface
        }
        (IpAddr::V6(group), InterfaceSel::Index(index)) => {
            let index = if index == 0 { routed()? } else { index };
            let interface = MulticastIf::index(index);
            retry_intr(|| sockopt::set_ipv6_add_membership(fd, &group, index))
                .map_err(os("setsockopt IPV6_ADD_MEMBERSHIP"))?;
            set_multicast_if(fd, multicast.group, interface)
                .map_err(os("setsockopt IPV6_MULTICAST_IF"))?;
            interface
        }
        (IpAddr::V6(_), InterfaceSel::Address(_)) => {
            return Err(OpenError::InvalidConfig {
                field: "multicast.interface",
                value: 0,
            });
        }
    };
    set_multicast_tx(
        fd,
        multicast.group.is_ipv4(),
        multicast.ttl,
        multicast.loopback,
    )?;
    // Only the group joined here, on the interface joined here: a socket
    // bound to the wildcard address would otherwise also receive every
    // group another socket of the host joined on this port, so one
    // redundant path's socket would count another path's datagrams
    // (owner item 12, sockets-backend.md 4.1).
    multicast_all_off(
        crate::linux_sys::set_multicast_all_off(
            std::os::fd::AsFd::as_fd(fd),
            multicast.group.is_ipv6(),
        ),
        multicast.group.is_ipv6(),
    )?;
    let membership = Membership {
        group: multicast.group,
        interface: multicast.interface,
    };
    Ok((membership, interface))
}

/// The outcome of setting the multicast-all option off. An IPv6 socket on a
/// kernel without `IPV6_MULTICAST_ALL` (before Linux 4.20, `ENOPROTOOPT`)
/// keeps its join: only redundant paths need the isolation, and the driver
/// serves IPv4 paths only, so an IPv6 path is refused there whatever this
/// answers (karyos#624). Any other failure fails the open.
fn multicast_all_off(result: std::io::Result<()>, ipv6: bool) -> Result<(), OpenError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if ipv6 && error.raw_os_error() == Some(OsErrno::NOPROTOOPT.raw_os_error()) => {
            Ok(())
        }
        Err(error) => Err(OpenError::Os {
            operation: if ipv6 {
                "setsockopt IPV6_MULTICAST_ALL"
            } else {
                "setsockopt IP_MULTICAST_ALL"
            },
            errno: error.raw_os_error().unwrap_or(0),
        }),
    }
}

/// Binds `fd` to `device` (ADR-0158), which has to exist.
fn bind_to_device(fd: &OwnedFd, device: NonZeroU32) -> Result<CapabilityState, OpenError> {
    let mut result = crate::linux_sys::bind_to_device(fd.as_fd(), device);
    if matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::Interrupted) {
        result = crate::linux_sys::bind_to_device(fd.as_fd(), device);
    }
    let state = device_binding(result)?;
    // The kernel takes an index that no interface has. The binding stays with the
    // index: an interface that is made again has another one, and one that goes after
    // this leaves a socket whose sends fail.
    device_found(retry_intr(|| {
        rustix::net::netdevice::index_to_name_inlined(fd, device.get()).map(|_| ())
    }))?;
    Ok(state)
}

/// The answer to the look for the device. Without a yes the open fails, whatever the
/// reason: the endpoint would name an interface that nobody has seen.
fn device_found(result: rustix::io::Result<()>) -> Result<(), OpenError> {
    result.map_err(os("ioctl SIOCGIFNAME"))
}

/// The state after an attempt to bind to a device. A kernel without the option, or a
/// refusal for lack of a right, leaves the address alone, which the endpoint reports.
/// Any other failure fails the open.
fn device_binding(result: std::io::Result<()>) -> Result<CapabilityState, OpenError> {
    let Err(error) = result else {
        return Ok(CapabilityState::Active);
    };
    let errno = error.raw_os_error().unwrap_or(0);
    match OsErrno::from_io_error(&error) {
        Some(OsErrno::PERM | OsErrno::ACCESS) => {
            Ok(CapabilityState::Fallback(Reason::Denied { errno }))
        }
        Some(OsErrno::NOPROTOOPT | OsErrno::NOSYS) => {
            Ok(CapabilityState::Fallback(Reason::Unsupported { errno }))
        }
        _ => Err(OpenError::Os {
            operation: "setsockopt SO_BINDTOIFINDEX",
            errno,
        }),
    }
}

/// The IPv4 address for an endpoint on `device` that names none, by
/// [`inet_address_of`](crate::netlink::inet_address_of).
fn address_on(device: NonZeroU32) -> Result<Ipv4Addr, OpenError> {
    crate::netlink::inet_address_of(device.get())
        .map_err(address_list)?
        .ok_or(OpenError::InvalidConfig {
            field: "device",
            value: u64::from(device.get()),
        })
}

/// The batching probe (8.2): `sendmmsg` with zero messages.
fn probe_batch(fd: &OwnedFd) -> CapabilityState {
    match rustix::net::sendmmsg(fd, &mut [], SendFlags::DONTWAIT) {
        Ok(0) => CapabilityState::Active,
        Ok(_) => CapabilityState::Fallback(MISMATCH),
        Err(error) => CapabilityState::Fallback(probe_reason(error)),
    }
}

/// Creates, configures and binds a socket for `config` (4.1) and probes it
/// (8.2).
fn configure(
    config: &SocketsConfig,
) -> Result<(OwnedFd, SocketProbes, Option<MulticastIf>), OpenError> {
    let ipv4 = config.local.is_ipv4();
    let family = if ipv4 {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let fd = retry_intr(|| {
        rustix::net::socket_with(
            family,
            SocketType::DGRAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            Some(ipproto::UDP),
        )
    })
    .map_err(os("socket"))?;
    if !ipv4 {
        retry_intr(|| sockopt::set_ipv6_v6only(&fd, true)).map_err(os("setsockopt IPV6_V6ONLY"))?;
    }
    if config.multicast.is_some() {
        retry_intr(|| sockopt::set_socket_reuseaddr(&fd, true))
            .map_err(os("setsockopt SO_REUSEADDR"))?;
    }
    // Before the bind, so the socket founds the group each etf queue's
    // socket joins (ADR-0109 point 5); no other endpoint sets it.
    if config.etf_route {
        retry_intr(|| sockopt::set_socket_reuseport(&fd, true))
            .map_err(os("setsockopt SO_REUSEPORT"))?;
    }
    // Before the address, so that nothing from another interface arrives in between.
    let device_binding = match config.device {
        Some(device) => bind_to_device(&fd, device)?,
        None => CapabilityState::NotRequested,
    };
    let local = match (config.device, config.local) {
        (Some(device), SocketAddr::V4(any)) if any.ip().is_unspecified() => {
            SocketAddr::from((address_on(device)?, any.port()))
        }
        _ => config.local,
    };
    retry_intr(|| rustix::net::bind(&fd, &local)).map_err(|error| {
        // Most hosts refuse the address here, before the search for its interface.
        let named = config.group_tx.is_some() && !config.local.ip().is_unspecified();
        if named && error == OsErrno::ADDRNOTAVAIL {
            nowhere(config.local)
        } else {
            os("bind")(error)
        }
    })?;
    let dont_fragment = dont_fragment(&fd, ipv4);
    let send_buffer = buffer(&fd, config.send_buffer, Direction::Send)?;
    let recv_buffer = buffer(&fd, config.recv_buffer, Direction::Recv)?;
    let (multicast, joined_if) = match config.multicast {
        Some(multicast) => join(&fd, multicast).map(|(joined, on)| (Some(joined), Some(on)))?,
        None => (None, None),
    };
    let multicast_if = match config.group_tx {
        // From the request: `getsockname` drops the scope ID of a global address.
        Some(asked) => group_tx(&fd, config.local, asked)?,
        None => joined_if,
    };
    let tx_batch = probe_batch(&fd);
    let local = rustix::net::getsockname(&fd)
        .and_then(SocketAddr::try_from)
        .map_err(os("getsockname"))?;
    // Only what was set for groups: a unicast endpoint does not look it up, and
    // index 0 leaves the choice to the kernel.
    let interface = match config.device {
        Some(device) => (device_binding == CapabilityState::Active).then_some(device.get()),
        None => multicast_if.map(|on| on.index).filter(|index| *index != 0),
    };
    let probes = SocketProbes {
        local,
        interface,
        device_binding,
        dont_fragment,
        tx_batch,
        // `recv_batch` is always one `recvmmsg` (`crate::linux_sys`).
        rx_batch: CapabilityState::Active,
        send_buffer,
        recv_buffer,
        multicast,
    };
    Ok((fd, probes, multicast_if))
}

/// One `sendmmsg` entry's buffers.
struct Entry<'d> {
    iov: [IoSlice<'d>; 1],
    control: SendAncillaryBuffer<'static, 'static, 'static>,
}

/// A send result with the system calls that produced it: one per
/// `sendmmsg` and one per single `sendmsg_addr`, for `Spent.ops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountedSend {
    /// The result of the send.
    pub result: SendResult,
    /// System calls made; zero when the socket is closed or nothing was
    /// offered.
    pub calls: usize,
}

/// Sends up to [`BATCH`] datagrams with one `sendmmsg` (4.3).
fn send_batch(fd: &OwnedFd, address: &SocketAddrAny, datagrams: &[&[u8]]) -> CountedSend {
    let count = datagrams.len().min(BATCH);
    let mut entries: [Entry<'_>; BATCH] = std::array::from_fn(|at| Entry {
        iov: [IoSlice::new(datagrams.get(at).copied().unwrap_or_default())],
        control: SendAncillaryBuffer::default(),
    });
    let mut headers = entries.each_mut().map(|entry| {
        let Entry { iov, control } = entry;
        MMsgHdr::new_with_addr(address, &*iov, control)
    });
    let batch = headers.get_mut(..count).unwrap_or_default();
    let result = match rustix::net::sendmmsg(fd, batch, SendFlags::DONTWAIT) {
        Ok(sent) => {
            let lengths = batch.iter().zip(datagrams).take(sent);
            let short = lengths
                .enumerate()
                .find(|(_, (header, datagram))| header.bytes_sent() != datagram.len());
            match short {
                Some((proven, _)) => SendResult::OutOfAbi { proven },
                None => SendResult::Sent { sent, error: None },
            }
        }
        Err(error) => SendResult::Error(errno(error)),
    };
    CountedSend { result, calls: 1 }
}

/// Sends `datagrams` with one `sendmsg_addr` each, stopping at the first
/// error (4.3). Never returns `Sent { sent: 0, error: None }`: a first
/// failure is the call's error, and a loop that runs to the end sent every
/// datagram of a non-empty slice.
fn send_each(fd: &OwnedFd, address: &SocketAddrAny, datagrams: &[&[u8]]) -> CountedSend {
    // `sent` datagrams before this one, and the calls including this one.
    for ((sent, calls), datagram) in (0_usize..).zip(1_usize..).zip(datagrams) {
        let iov = [IoSlice::new(datagram)];
        let mut control = SendAncillaryBuffer::default();
        let result =
            match rustix::net::sendmsg_addr(fd, address, &iov, &mut control, SendFlags::DONTWAIT) {
                Ok(len) if len == datagram.len() => continue,
                Ok(_) => SendResult::OutOfAbi { proven: sent },
                Err(error) if sent == 0 => SendResult::Error(errno(error)),
                Err(error) => SendResult::Sent {
                    sent,
                    error: Some(errno(error)),
                },
            };
        return CountedSend { result, calls };
    }
    CountedSend {
        result: SendResult::Sent {
            sent: datagrams.len(),
            error: None,
        },
        calls: datagrams.len(),
    }
}

impl LinuxSocket {
    /// [`SocketOps::send`] with the number of system calls it made.
    pub fn send_counted(&mut self, route: &RouteAddr, datagrams: &[&[u8]]) -> CountedSend {
        let Some(fd) = self.fd.as_ref() else {
            return CountedSend {
                result: SendResult::Error(Errno::BADF),
                calls: 0,
            };
        };
        if datagrams.is_empty() {
            // Nothing offered, nothing called: zero of zero is exact.
            return CountedSend {
                result: SendResult::Sent {
                    sent: 0,
                    error: None,
                },
                calls: 0,
            };
        }
        if self.batch {
            send_batch(fd, route.os(), datagrams)
        } else {
            send_each(fd, route.os(), datagrams)
        }
    }
}

impl SocketOps for LinuxSocket {
    /// `true`: every socket that joins a group sets `IP_MULTICAST_ALL`
    /// (`IPV6_MULTICAST_ALL`) off, so it receives only its own group on its
    /// own interface (owner item 12), proven by the two-interface test and
    /// its negative control in `tests/path_isolation.rs`.
    fn isolates_paths() -> bool {
        true
    }

    fn etf_supported() -> bool {
        true
    }

    /// `true`: the send calls are synchronous, so the kernel has taken the
    /// datagrams when one returns (ADR-0128, decision 2).
    fn bounds_handoffs() -> bool {
        true
    }

    fn send(&mut self, route: &RouteAddr, datagrams: &[&[u8]]) -> SendResult {
        self.send_counted(route, datagrams).result
    }

    fn recv(&mut self, buffer: &mut [u8]) -> RecvResult {
        let Some(fd) = self.fd.as_ref() else {
            return RecvResult::Error(Errno::BADF);
        };
        let capacity = buffer.len();
        let mut iov = [IoSliceMut::new(buffer)];
        let mut control = RecvAncillaryBuffer::new(&mut []);
        let flags = RecvFlags::DONTWAIT | RecvFlags::TRUNC;
        match rustix::net::recvmsg(fd, &mut iov, &mut control, flags) {
            Ok(message) => {
                // A datagram that fills the buffer reports its length too:
                // `max_datagram + 1` bytes is oversize, and `MSG_TRUNC`
                // makes the length exact (4.4).
                let truncated =
                    message.flags.contains(ReturnFlags::TRUNC) || message.bytes >= capacity;
                RecvResult::Datagram {
                    len: message.bytes.min(capacity),
                    truncated: truncated.then_some(message.bytes),
                    source: message
                        .address
                        .and_then(|address| SocketAddr::try_from(address).ok()),
                }
            }
            Err(error) => RecvResult::Error(errno(error)),
        }
    }

    /// One `recvmmsg` with `MSG_TRUNC` (`crate::linux_sys::recv_batch`),
    /// each message mapped as [`recv`](SocketOps::recv) maps its one.
    fn recv_batch(&mut self, slab: &mut [u8], stride: usize, results: &mut [RecvResult]) -> usize {
        let Some(fd) = self.fd.as_ref() else {
            return results.first_mut().map_or(0, |first| {
                *first = RecvResult::Error(Errno::BADF);
                1
            });
        };
        let mut messages = [RecvMessage::EMPTY; RECV_BATCH];
        let want = results.len().min(RECV_BATCH);
        let Some(messages) = messages.get_mut(..want) else {
            return 0;
        };
        match crate::linux_sys::recv_batch(std::os::fd::AsFd::as_fd(fd), slab, stride, messages) {
            Ok(received) => {
                for (result, message) in results.iter_mut().zip(messages.iter()).take(received) {
                    // As in `recv`: a datagram that fills the buffer reports
                    // its length too (4.4).
                    let truncated = message.truncated || message.bytes >= stride;
                    *result = RecvResult::Datagram {
                        len: message.bytes.min(stride),
                        truncated: truncated.then_some(message.bytes),
                        source: message.source,
                    };
                }
                received
            }
            Err(raw) => results.first_mut().map_or(0, |first| {
                *first = RecvResult::Error(Errno::from_raw(raw));
                1
            }),
        }
    }

    fn open(&mut self, config: &SocketsConfig) -> Result<SocketProbes, OpenError> {
        self.close();
        let (fd, probes, multicast_if) = configure(config)?;
        self.batch = probes.tx_batch == CapabilityState::Active;
        self.fd = Some(fd);
        self.multicast_if = multicast_if;
        if config.etf_route {
            self.etf = std::iter::repeat_with(|| None)
                .take(usize::from(config.max_queues.get()))
                .collect();
        }
        Ok(probes)
    }

    fn close(&mut self) {
        // The etf sockets first: the endpoint socket keeps index 0 of the
        // group for its whole life (ADR-0109 point 5).
        self.etf = Vec::new();
        self.steered = false;
        self.multicast_if = None;
        self.fd = None;
    }

    fn serves_scope(&self, group: &std::net::SocketAddrV6) -> bool {
        match (group.scope_id(), self.multicast_if) {
            (0, _) => true,
            (scope, Some(MulticastIf { index, .. })) if index != 0 => scope == index,
            _ => scope_chooses(group.ip()),
        }
    }

    fn share_recv(&self) -> Result<Box<dyn super::ops::SharedRecv>, Errno> {
        Ok(Box::new(self.try_clone()?))
    }

    fn try_clone(&self) -> Result<Self, Errno> {
        let fd = self.fd.as_ref().ok_or(Errno::BADF)?;
        let duplicate = retry_intr(|| rustix::io::fcntl_dupfd_cloexec(fd, 0)).map_err(errno)?;
        Ok(Self {
            fd: Some(duplicate),
            batch: self.batch,
            etf: Vec::new(),
            steered: self.steered,
            multicast_if: self.multicast_if,
        })
    }

    fn open_etf(&mut self, queue: u16, etf: &EtfQueue) -> Result<(), Reason> {
        let Some(fd) = self.fd.as_ref() else {
            return Err(Reason::ProbeFailed {
                errno: Errno::BADF.raw(),
            });
        };
        let Some(entry) = self.etf.get_mut(usize::from(queue)) else {
            // Not an `etf_route` socket: it founded no group to join.
            return Err(Reason::ProbeFailed {
                errno: Errno::INVAL.raw(),
            });
        };
        if !self.steered {
            crate::linux_sys::attach_reuseport_first(std::os::fd::AsFd::as_fd(fd)).map_err(
                |error| {
                    probe_reason(OsErrno::from_raw_os_error(
                        error.raw_os_error().unwrap_or(0),
                    ))
                },
            )?;
            self.steered = true;
        }
        let local = rustix::net::getsockname(fd)
            .and_then(SocketAddr::try_from)
            .map_err(probe_reason)?;
        let socket =
            EtfSocket::open_in_group(local, etf.priority).map_err(|error| match error {
                OpenError::Os { errno, .. } => probe_reason(OsErrno::from_raw_os_error(errno)),
                _ => Reason::ProbeFailed { errno: 0 },
            })?;
        *entry = Some(socket);
        Ok(())
    }

    fn close_etf(&mut self, queue: u16) {
        if let Some(entry) = self.etf.get_mut(usize::from(queue)) {
            *entry = None;
        }
    }

    fn send_etf(
        &mut self,
        queue: u16,
        route: &RouteAddr,
        datagram: &[u8],
        txtime_ns: u64,
    ) -> SendResult {
        let Some(socket) = self.etf.get(usize::from(queue)).and_then(Option::as_ref) else {
            return SendResult::Error(Errno::BADF);
        };
        match socket.send(route.os(), datagram, txtime_ns) {
            Ok(len) if len == datagram.len() => SendResult::Sent {
                sent: 1,
                error: None,
            },
            Ok(_) => SendResult::OutOfAbi { proven: 0 },
            Err(error) => SendResult::Error(Errno::from_raw(error.0)),
        }
    }

    fn drain_etf(&mut self, queue: u16, out: &mut [ErrEntry]) -> Result<usize, Errno> {
        let socket = self
            .etf
            .get(usize::from(queue))
            .and_then(Option::as_ref)
            .ok_or(Errno::BADF)?;
        socket
            .drain_errors(out)
            .map_err(|error| Errno::from_raw(error.0))
    }

    fn monotonic_now_ns(&mut self) -> Option<u64> {
        Some(karyos_sys::host_clock::host_monotonic_ns())
    }

    fn tai_now_ns(&mut self) -> Option<u64> {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Tai);
        u64::try_from(now.tv_sec)
            .ok()?
            .checked_mul(1_000_000_000)?
            .checked_add(u64::try_from(now.tv_nsec).ok()?)
    }

    fn route_mtu(&mut self, route: &RouteAddr) -> Option<u32> {
        let ipv4 = route.address().is_ipv4();
        let family = if ipv4 {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let probe = retry_intr(|| {
            rustix::net::socket_with(
                family,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                Some(ipproto::UDP),
            )
        })
        .ok()?;
        let group = route.address().ip();
        if group.is_multicast() {
            // The way to a group depends on the socket: on its multicast
            // interface, and for IPv4 without one on the address it is bound to
            // (karyos#1706). The probe takes both from this socket, or measures
            // nothing. It does not take the port: the limit in
            // `SocketOps::route_mtu`.
            let fd = self.fd.as_ref()?;
            let mut local = rustix::net::getsockname(fd)
                .and_then(SocketAddr::try_from)
                .ok()?;
            local.set_port(0);
            retry_intr(|| rustix::net::bind(&probe, &local)).ok()?;
            if let Some(interface) = self.multicast_if {
                set_multicast_if(&probe, group, interface).ok()?;
            }
        }
        retry_intr(|| rustix::net::connect(&probe, route.os())).ok()?;
        let mtu = if ipv4 {
            sockopt::ip_mtu(&probe)
        } else {
            sockopt::ipv6_mtu(&probe)
        };
        mtu.ok()
    }
}

#[cfg(test)]
mod tests;
