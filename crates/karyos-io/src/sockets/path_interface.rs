// SPDX-License-Identifier: Apache-2.0

//! The two questions about interfaces that the driver asks before it opens a
//! channel (karyos#624, ADR-0150): which one has an address
//! ([`interface_index`]), and over which one a datagram leaves
//! ([`route_interface`]). Two paths of a channel on one interface would be one
//! physical path counted twice: both sockets of a group then hold a membership on
//! that interface and receive every datagram even with `IP_MULTICAST_ALL` off. The
//! driver refuses such a channel.
//!
//! On Linux the first answer comes from the kernel's list of addresses, as the
//! sockets have it for their sends and joins, and the second one from
//! `/proc/net/route`, by longest prefix match. Elsewhere nothing resolves.

use std::net::{IpAddr, Ipv4Addr};

use crate::backend::driver::OnInterface;

/// The index of the interface that has `address`: the one that an endpoint on
/// `address` takes now for its groups, by the same lookup (ADR-0150). If several
/// have it, any one of them. A loopback address that no interface has is on `lo`,
/// where the kernel joins it; a sender to groups refuses it. `None` when no
/// interface has `address`, for the unspecified address, when the list of addresses
/// cannot be read, and off Linux.
#[must_use]
pub fn interface_index(address: IpAddr) -> Option<u32> {
    if address.is_unspecified() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        match address {
            IpAddr::V4(v4) => match inet_owner(v4) {
                Ok(None) if v4.is_loopback() => index_of("lo"),
                owner => owner.ok().flatten(),
            },
            IpAddr::V6(v6) => inet6_owner(v6, 0).ok().flatten(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Whether the interface `index` exists and has `address`: its existence alone for the
/// unspecified address. `None` when the kernel does not answer, for an IPv6 address, which
/// is not looked up, and off Linux. It allocates nothing: a duty cycle asks it (ADR-0158).
///
/// The kernel finds the entry of its local table for the address without a lock that
/// others can hold for long. Only if that names another interface, or none, is the list of
/// the addresses read, since several interfaces can have the address.
#[must_use]
pub fn on_interface(index: u32, address: IpAddr) -> Option<OnInterface> {
    #[cfg(target_os = "linux")]
    {
        use rustix::io::Errno;
        let probe = probe_socket().ok()?;
        match rustix::net::netdevice::index_to_name_inlined(&probe, index) {
            Ok(_) => {}
            Err(Errno::NODEV | Errno::NXIO) => return Some(OnInterface::No),
            Err(_) => return None,
        }
        let IpAddr::V4(address) = address else {
            return address.is_unspecified().then_some(OnInterface::Yes);
        };
        let named = || crate::netlink::local_interface(address);
        if address.is_unspecified() || named() == Ok(Some(index)) {
            return Some(OnInterface::Yes);
        }
        let owned = crate::netlink::inet_owned_by(address, index).ok()?;
        Some(match owned {
            Some(true) => OnInterface::Yes,
            Some(false) => OnInterface::No,
            None => OnInterface::Nowhere,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (index, address);
        None
    }
}

/// Whether the interface `index` has an IPv4 address for an endpoint on it that names none:
/// the one of `inet_address_of`. `None` when the kernel does not answer, and off Linux. It
/// allocates nothing: a duty cycle asks it (ADR-0158).
#[must_use]
pub fn has_address(index: u32) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let address = crate::netlink::inet_address_of(index).ok()?;
        Some(address.is_some())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = index;
        None
    }
}

/// The index of the interface over which a datagram to `target` leaves. For a group
/// the kernel is asked, by the query of an endpoint that joins the group without an
/// interface (ADR-0158), which has the policy rules too. If it gives no answer the
/// interface is not known, and nothing else is asked. For another address it is the
/// one by the main routing table; a loopback address, which only the local table has,
/// is on `lo`. `None` without a route, without an answer, for an IPv6 address, which is
/// not looked up, and off Linux.
#[must_use]
pub fn route_interface(target: IpAddr) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let IpAddr::V4(target) = target else {
            return None;
        };
        if target.is_multicast() {
            let route = crate::netlink::route_interface(target.into());
            return route.ok().flatten();
        }
        let table = std::fs::read_to_string("/proc/net/route").ok();
        index_of(&resolve(table.as_deref().unwrap_or(""), target)?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
        None
    }
}

/// The interface of `target` in a `/proc/net/route` `table`, by longest
/// prefix match; a loopback `target` is `lo`.
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "Linux only")
)]
fn resolve(table: &str, target: Ipv4Addr) -> Option<String> {
    // Loopback addresses are routed in the local table, which this file
    // does not list; the main table's default route would match them too.
    if target.is_loopback() {
        return Some("lo".to_owned());
    }
    let target = u32::from_ne_bytes(target.octets());
    let mut best: Option<(u32, &str)> = None;
    for line in table.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(destination)) = (fields.next(), fields.next()) else {
            continue;
        };
        // Gateway, flags, refcount, use, metric, then the mask.
        let Some(mask) = fields.nth(5) else {
            continue;
        };
        let (Ok(destination), Ok(mask)) = (
            u32::from_str_radix(destination, 16),
            u32::from_str_radix(mask, 16),
        ) else {
            continue;
        };
        if target & mask != destination {
            continue;
        }
        let length = mask.count_ones();
        if best.is_none_or(|(held, _)| length > held) {
            best = Some((length, name));
        }
    }
    best.map(|(_, name)| name.to_owned())
}

/// The index of the interface `name`.
#[cfg(target_os = "linux")]
fn index_of(name: &str) -> Option<u32> {
    let socket = probe_socket().ok()?;
    rustix::net::netdevice::name_to_index(socket, name).ok()
}

/// An IPv4 socket for a question to the kernel, never for a datagram.
#[cfg(target_os = "linux")]
fn probe_socket() -> rustix::io::Result<rustix::fd::OwnedFd> {
    rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::DGRAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
}

/// The index of an interface that has the IPv4 `address`, for sends to groups
/// (ADR-0150): from the kernel's list of addresses, as `/proc/net/route` and
/// `IP_MULTICAST_IF` by address also know addresses that are only routed to this
/// host. If several interfaces have it, one that can send now is preferred. `None`
/// when none has it.
///
/// # Errors
///
/// [`NetlinkError`](crate::netlink::NetlinkError) when the list cannot be read.
#[cfg(target_os = "linux")]
pub(crate) fn inet_owner(address: Ipv4Addr) -> Result<Option<u32>, crate::netlink::NetlinkError> {
    let owners = crate::netlink::inet_owners(address)?;
    let up = match owners.as_slice() {
        [] | [_] => None,
        several => several.iter().find(|index| sends_to_groups(**index)),
    };
    Ok(up.or(owners.first()).copied())
}

/// Whether the interface `index` can send to IPv4 groups now: the kernel finds no
/// way over one that is down. Connects a socket and sends nothing.
#[cfg(target_os = "linux")]
fn sends_to_groups(index: u32) -> bool {
    use rustix::net::{connect, sockopt};
    let hosts = Ipv4Addr::new(224, 0, 0, 1);
    probe_socket()
        .and_then(|probe| {
            let any = Ipv4Addr::UNSPECIFIED;
            sockopt::set_ip_multicast_if_with_ifindex(&probe, &hosts, &any, index)?;
            connect(&probe, &std::net::SocketAddrV4::new(hosts, 9))
        })
        .is_ok()
}

/// The index of an interface that has `address`, for sends to groups (ADR-0150):
/// the one with the index `scope` if that is not 0, else any one. `None` when no
/// such interface has it.
///
/// # Errors
///
/// When the list of addresses cannot be read.
#[cfg(target_os = "linux")]
pub(crate) fn inet6_owner(address: std::net::Ipv6Addr, scope: u32) -> std::io::Result<Option<u32>> {
    let table = std::fs::read("/proc/net/if_inet6")?;
    Ok(owner_in(&table, address, scope))
}

/// [`inet6_owner`] in a `/proc/net/if_inet6` `table`: after the address and the
/// index come the prefix length, the scope and the flags. An address that is
/// still tentative, or that failed the check for duplicates, is not in use on
/// its interface. The name at the end of a line can be any bytes and is not read.
#[cfg(any(target_os = "linux", test))]
fn owner_in(table: &[u8], address: std::net::Ipv6Addr, scope: u32) -> Option<u32> {
    /// `IFA_F_DADFAILED` and `IFA_F_TENTATIVE`.
    const NOT_IN_USE: u32 = 0x08 | 0x40;
    let wanted = u128::from(address);
    table.split(|byte| *byte == b'\n').find_map(|line| {
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty())
            .map(|field| std::str::from_utf8(field).ok());
        let listed = u128::from_str_radix(fields.next()??, 16).ok()?;
        let index = u32::from_str_radix(fields.next()??, 16).ok()?;
        let flags = u32::from_str_radix(fields.nth(2)??, 16).ok()?;
        (listed == wanted && (scope == 0 || scope == index) && flags & NOT_IN_USE == 0)
            .then_some(index)
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{owner_in, resolve};

    /// The scope ID chooses among the interfaces with the address, and an address
    /// that is not in use on its interface does not count. The name of an interface
    /// need not be UTF-8, neither the one of the owner nor another one.
    #[test]
    fn the_owner_of_an_ipv6_address_follows_the_scope() {
        let table = b"fe800000000000000000000000000001 01 40 20 80       \xff\xfe\n\
                     fd840000000000000000000000000001 02 40 00 c0       g0\n\
                     fd840000000000000000000000000001 03 40 00 80       g\xe9\n\
                     fd840000000000000000000000000001 0a 40 00 80       g2\n\
                     fd840000000000000000000000000002 04 40 00 88       g3\n\
                     fd840000000000000000000000000001 05\n";
        let at = |last| std::net::Ipv6Addr::new(0xfd84, 0, 0, 0, 0, 0, 0, last);
        assert_eq!(owner_in(table, at(1), 0), Some(3), "not the tentative one");
        assert_eq!(owner_in(table, at(1), 10), Some(10));
        assert_eq!(owner_in(table, at(1), 2), None);
        assert_eq!(owner_in(table, at(1), 4), None, "it has another address");
        assert_eq!(owner_in(table, at(2), 0), None, "a duplicate");
        assert_eq!(owner_in(table, at(3), 0), None);
    }

    /// An address is on the interface that has it, and any loopback address on `lo`.
    /// One that no interface has (RFC 5737) is on none, also if a default route
    /// covers it, and neither is the unspecified one.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_address_is_on_the_interface_that_has_it() {
        let of = |address: [u8; 4]| super::interface_index(address.into());
        let lo = super::index_of("lo");
        assert!(lo.is_some());
        assert_eq!(of([127, 0, 0, 1]), lo);
        assert_eq!(of([127, 0, 0, 2]), lo);
        assert_eq!(of([192, 0, 2, 99]), None);
        assert_eq!(of([0, 0, 0, 0]), None);
        assert_eq!(super::route_interface([127, 0, 0, 2].into()), lo);
        let ipv6 = std::net::Ipv6Addr::LOCALHOST.into();
        assert_eq!(super::route_interface(ipv6), None);
    }

    /// An interface that does not exist has nothing, and one that exists has its own
    /// address and not that of another. One that no interface has (RFC 5737) is nowhere, also with a route to it.
    /// The answers allocate nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_interface_is_asked_whether_it_still_has_an_address() {
        use super::OnInterface::{No, Nowhere, Yes};
        use std::net::IpAddr;
        let lo = super::index_of("lo").unwrap();
        let home = IpAddr::from([127, 0, 0, 1]);
        let any = IpAddr::from([0, 0, 0, 0]);
        let nobody = IpAddr::from([192, 0, 2, 99]);
        let asked = [
            (lo, home, Some(Yes)),
            (lo, any, Some(Yes)),
            (lo, nobody, Some(Nowhere)),
            (0x7fff_fff0, home, Some(No)),
            (0x7fff_fff0, any, Some(No)),
            (lo, std::net::Ipv6Addr::LOCALHOST.into(), None),
        ];
        for (index, address, expected) in asked {
            let (answer, allocations) =
                karyos_sys::alloc_count::count_allocations(|| super::on_interface(index, address));
            assert_eq!(answer, expected, "{address} on {index}");
            assert_eq!(allocations, 0, "{address} on {index}");
        }
        // The interface of the route there does not have it for that.
        if let Some(over) = super::route_interface(nobody) {
            assert_eq!(super::on_interface(over, nobody), Some(Nowhere));
        }
    }

    /// An endpoint that names no address finds one on `lo`, and none on an interface that
    /// does not exist.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_interface_is_asked_whether_it_has_an_address_at_all() {
        let lo = super::index_of("lo").unwrap();
        assert_eq!(super::has_address(lo), Some(true));
        assert_eq!(super::has_address(0x7fff_fff0), Some(false));
    }

    /// A `/proc/net/route` table as Linux prints it on a little-endian
    /// host: the default route and 172.17.0.0/16 on `eth0`, 10.1.0.0/24 on
    /// `eth1`, and 224.0.0.0/4 on `eth1`.
    fn table() -> String {
        let row = |name: &str, destination: [u8; 4], mask: [u8; 4]| {
            format!(
                "{name}\t{:08X}\t00000000\t0001\t0\t0\t0\t{:08X}\t0\t0\t0\n",
                u32::from_ne_bytes(destination),
                u32::from_ne_bytes(mask)
            )
        };
        let mut table = String::from(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
        );
        table.push_str(&row("eth0", [0, 0, 0, 0], [0, 0, 0, 0]));
        table.push_str(&row("eth0", [172, 17, 0, 0], [255, 255, 0, 0]));
        table.push_str(&row("eth1", [10, 1, 0, 0], [255, 255, 255, 0]));
        table.push_str(&row("eth1", [224, 0, 0, 0], [240, 0, 0, 0]));
        table
    }

    #[test]
    fn an_address_resolves_to_the_interface_of_its_longest_prefix() {
        let table = table();
        assert_eq!(
            resolve(&table, Ipv4Addr::new(172, 17, 0, 2)).as_deref(),
            Some("eth0")
        );
        assert_eq!(
            resolve(&table, Ipv4Addr::new(10, 1, 0, 5)).as_deref(),
            Some("eth1")
        );
        // A group follows the multicast route, longer than the default.
        assert_eq!(
            resolve(&table, Ipv4Addr::new(239, 1, 2, 3)).as_deref(),
            Some("eth1")
        );
        assert_eq!(resolve(&table, Ipv4Addr::LOCALHOST).as_deref(), Some("lo"));
        assert_eq!(resolve("", Ipv4Addr::new(10, 1, 0, 5)), None);
    }

    /// Codex's example: the unspecified address and the explicit address of
    /// the interface the group routes through are one interface.
    #[test]
    fn the_unspecified_path_resolves_through_the_groups_route() {
        let table = table();
        let group = Ipv4Addr::new(239, 1, 2, 3);
        assert_eq!(
            resolve(&table, group),
            resolve(&table, Ipv4Addr::new(10, 1, 0, 5))
        );
    }
}
