// SPDX-License-Identifier: Apache-2.0

//! The interface a multicast path joins on (karyos#624): the kernel joins
//! a group on the interface that owns the path's address, or, for the
//! unspecified address, on the interface of the route to the group. Two
//! paths that resolve to one interface would be one physical path counted
//! twice, since both sockets then hold a membership on that interface and
//! receive every datagram even with `IP_MULTICAST_ALL` off; the driver
//! refuses such a channel.
//!
//! On Linux [`group_interface`] asks the kernel's list of addresses for the
//! owner, as the sockets do for their sends and joins (ADR-0150).
//! [`path_interface`] is for unicast paths, whose datagrams follow the routes,
//! and for the unspecified address: it reads `/proc/net/route` by longest
//! prefix match, and loopback addresses, routed in the local table only,
//! resolve to `lo`. Elsewhere nothing resolves.

use std::net::Ipv4Addr;

/// The name of the interface a path of `address` joins `group` on: the
/// interface owning `address`, or, when `address` is unspecified, the one
/// of the route to `group`. `None` when it cannot be resolved here.
#[must_use]
pub fn path_interface(address: Ipv4Addr, group: Ipv4Addr) -> Option<String> {
    let target = if address.is_unspecified() {
        group
    } else {
        address
    };
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok();
        resolve(table.as_deref().unwrap_or(""), target)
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

/// The index of the interface that owns `address` (an etf leaf's
/// interface, ADR-0109 point 2), resolved without `libc` or netlink: an
/// IPv4 address by [`path_interface`] and the interface's name, an IPv6
/// one from `/proc/net/if_inet6`, which lists each address with its
/// interface index. `None` when it cannot be resolved here (off Linux,
/// an unassigned address, or the unspecified address).
#[must_use]
pub fn interface_index(address: std::net::IpAddr) -> Option<u32> {
    if address.is_unspecified() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        match address {
            std::net::IpAddr::V4(v4) => index_of(&path_interface(v4, v4)?),
            std::net::IpAddr::V6(v6) => {
                let table = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
                inet6_index(&table, v6)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The index of the interface that a path of `address` uses for `group`, for
/// joins and for sends: the one that the sockets take now, by the same lookup
/// (ADR-0150). For the unspecified address it is that of the route to `group`.
/// A loopback address that no interface has is on `lo`, where the kernel joins
/// it; a sender refuses it. `None` when no interface has `address`, when the
/// list of addresses cannot be read, and off Linux.
#[must_use]
pub fn group_interface(address: Ipv4Addr, group: Ipv4Addr) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if address.is_unspecified() {
            return index_of(&path_interface(address, group)?);
        }
        match inet_owner(address) {
            Ok(None) if address.is_loopback() => index_of("lo"),
            owner => owner.ok().flatten(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (address, group);
        None
    }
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

/// The interface index of `address` in a `/proc/net/if_inet6` `table`:
/// lines of the address in 32 hex digits, then the index in hex.
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "Linux only")
)]
fn inet6_index(table: &str, address: std::net::Ipv6Addr) -> Option<u32> {
    let wanted = u128::from(address);
    table.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let listed = u128::from_str_radix(fields.next()?, 16).ok()?;
        let index = u32::from_str_radix(fields.next()?, 16).ok()?;
        (listed == wanted).then_some(index)
    })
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

    use super::{inet6_index, owner_in, resolve};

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

    /// `/proc/net/if_inet6` lists an address with its interface index in
    /// hex; another address, or a malformed line, resolves nothing.
    #[test]
    fn an_ipv6_address_resolves_to_its_listed_index() {
        let table = "00000000000000000000000000000001 01 80 10 80       lo\n\
                     fe80000000000000021122fffe334455 0a 40 20 80     eth0\n\
                     garbage\n";
        assert_eq!(inet6_index(table, std::net::Ipv6Addr::LOCALHOST), Some(1));
        assert_eq!(
            inet6_index(
                table,
                std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455)
            ),
            Some(10)
        );
        assert_eq!(
            inet6_index(table, std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            None
        );
    }

    /// The loopback address resolves to `lo`'s index on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_resolves_to_an_index() {
        assert!(super::interface_index(Ipv4Addr::LOCALHOST.into()).is_some());
        assert_eq!(super::interface_index(Ipv4Addr::UNSPECIFIED.into()), None);
    }

    /// A path to a group is on the interface that has its address, and on `lo` with
    /// any loopback address. One that no interface has (RFC 5737) is on none, also
    /// if a default route covers it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_to_a_group_is_on_the_owner_of_its_address() {
        let group = Ipv4Addr::new(239, 1, 2, 3);
        let of = |address: [u8; 4]| super::group_interface(address.into(), group);
        assert_eq!(of([127, 0, 0, 1]), super::index_of("lo"));
        assert!(of([127, 0, 0, 1]).is_some());
        assert_eq!(of([127, 0, 0, 2]), of([127, 0, 0, 1]));
        assert_eq!(of([192, 0, 2, 99]), None);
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
