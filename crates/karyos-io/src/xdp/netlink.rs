// SPDX-License-Identifier: Apache-2.0

//! The neighbour table for the AF_XDP backend (`quantstratum-docs:
//! karyos/design/af-xdp-backend.md` 4.1 and 7.2): one query over the read-only
//! netlink adapter of ADR-0038 (`crate::netlink`), the rtnetlink neighbour dump
//! that gives a next hop's MAC. Control path only. An accepted neighbour record
//! consumes exactly its schema.
//!
//! Link facts (MAC, MTU, operational state) come from sysfs instead, read
//! only ([`link_mac`], [`link_mtu`]).

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{AF_INET, dump, dump_header, u16_at, u32_at};
pub use crate::netlink::{
    Attr, Attrs, Message, Messages, NLA_HDR, NLMSG_HDR, NetlinkError, attrs, messages,
};

/// Bytes of `struct ndmsg`.
pub const NDMSG: usize = 12;

const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const AF_INET6: u8 = 10;

/// Neighbour states that give a usable MAC (design 7.2).
const NUD_USABLE: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;

/// One neighbour entry of an `RTM_NEWNEIGH` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbour {
    /// The interface index.
    pub ifindex: u32,
    /// `ndm_state`.
    pub state: u16,
    /// `NDA_DST`.
    pub destination: IpAddr,
    /// `NDA_LLADDR`, when the entry has a 6-byte one.
    pub mac: Option<[u8; 6]>,
}

impl Neighbour {
    /// Whether the entry gives a usable MAC (design 7.2).
    #[must_use]
    pub fn usable_mac(&self) -> Option<[u8; 6]> {
        if self.state & NUD_USABLE == 0 {
            return None;
        }
        self.mac
    }
}

/// Parses the payload of an `RTM_NEWNEIGH` message: the 12-byte `ndmsg`,
/// then attributes, every one of which must parse. `NDA_DST` is required
/// and must match the family's length; an `NDA_LLADDR` of 6 bytes is the
/// MAC, any other length leaves it `None`.
///
/// # Errors
///
/// [`NetlinkError::Malformed`].
pub fn parse_neighbour(payload: &[u8]) -> Result<Neighbour, NetlinkError> {
    let header = payload.get(..NDMSG).ok_or(NetlinkError::Malformed)?;
    let family = *header.first().ok_or(NetlinkError::Malformed)?;
    let ifindex = u32_at(header, 4).ok_or(NetlinkError::Malformed)?;
    let state = u16_at(header, 8).ok_or(NetlinkError::Malformed)?;
    let mut destination = None;
    let mut mac = None;
    for attr in attrs(payload.get(NDMSG..).ok_or(NetlinkError::Malformed)?) {
        let attr = attr?;
        match attr.kind {
            NDA_DST => {
                destination = Some(match (family, attr.payload.len()) {
                    (AF_INET, 4) => IpAddr::V4(Ipv4Addr::from(
                        <[u8; 4]>::try_from(attr.payload).map_err(|_| NetlinkError::Malformed)?,
                    )),
                    (AF_INET6, 16) => IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(attr.payload).map_err(|_| NetlinkError::Malformed)?,
                    )),
                    _ => return Err(NetlinkError::Malformed),
                });
            }
            NDA_LLADDR => mac = <[u8; 6]>::try_from(attr.payload).ok(),
            _ => {}
        }
    }
    Ok(Neighbour {
        ifindex,
        state,
        destination: destination.ok_or(NetlinkError::Malformed)?,
        mac,
    })
}

/// The `RTM_GETNEIGH` dump request of `family` with sequence `seq`.
#[must_use]
pub fn neighbour_request(family: u8, seq: u32) -> [u8; NLMSG_HDR + NDMSG] {
    let mut request = [0_u8; NLMSG_HDR + NDMSG];
    request[..NLMSG_HDR].copy_from_slice(&dump_header(RTM_GETNEIGH, NDMSG, seq));
    request[NLMSG_HDR] = family;
    request
}

/// The usable MAC of `next_hop` on `ifindex`, if `message` is its entry.
fn note(
    message: &Message<'_>,
    ifindex: u32,
    next_hop: IpAddr,
    found: &mut Option<[u8; 6]>,
) -> Result<(), NetlinkError> {
    if message.kind == RTM_NEWNEIGH {
        let neighbour = parse_neighbour(message.payload)?;
        if neighbour.ifindex == ifindex && neighbour.destination == next_hop {
            *found = neighbour.usable_mac();
        }
    }
    Ok(())
}

/// Looks `next_hop` up in the kernel's neighbour table of `ifindex`: a
/// read-only `RTM_GETNEIGH` dump, bounded in receives, messages and time.
/// `Ok(None)` when the dump completed with no usable entry.
///
/// # Errors
///
/// [`NetlinkError`]; `Incomplete` is never absence.
pub fn lookup_neighbour(ifindex: u32, next_hop: IpAddr) -> Result<Option<[u8; 6]>, NetlinkError> {
    let family = match next_hop {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let seq = 1;
    let mut found = None;
    dump(&neighbour_request(family, seq), seq, |message| {
        note(message, ifindex, next_hop, &mut found)
    })?;
    Ok(found)
}

fn sysfs(interface: &str, file: &str) -> Option<String> {
    if interface.is_empty() || interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    std::fs::read_to_string(format!("/sys/class/net/{interface}/{file}"))
        .ok()
        .map(|text| text.trim().to_owned())
}

/// The interface's MAC from `/sys/class/net/<if>/address` (design 4.1).
#[must_use]
pub fn link_mac(interface: &str) -> Option<[u8; 6]> {
    let text = sysfs(interface, "address")?;
    let mut mac = [0_u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// The interface's MTU from `/sys/class/net/<if>/mtu`.
#[must_use]
pub fn link_mtu(interface: &str) -> Option<u32> {
    sysfs(interface, "mtu")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::absorb;
    use crate::netlink::tests::{attr, message};
    use proptest::prelude::*;

    const NLMSG_DONE: u16 = 3;

    fn neighbour_payload(neighbour: &Neighbour) -> Vec<u8> {
        let mut out = vec![0_u8; NDMSG];
        out[0] = match neighbour.destination {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        out[4..8].copy_from_slice(&neighbour.ifindex.to_ne_bytes());
        out[8..10].copy_from_slice(&neighbour.state.to_ne_bytes());
        let destination = match neighbour.destination {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        out.extend(attr(NDA_DST, &destination));
        if let Some(mac) = neighbour.mac {
            out.extend(attr(NDA_LLADDR, &mac));
        }
        out
    }

    fn any_neighbour() -> impl Strategy<Value = Neighbour> {
        (
            any::<u32>(),
            any::<u16>(),
            prop_oneof![
                any::<[u8; 4]>().prop_map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                any::<[u8; 16]>().prop_map(|b| IpAddr::V6(Ipv6Addr::from(b))),
            ],
            proptest::option::of(any::<[u8; 6]>()),
        )
            .prop_map(|(ifindex, state, destination, mac)| Neighbour {
                ifindex,
                state,
                destination,
                mac,
            })
    }

    proptest! {
        #[test]
        fn neighbour_parsing_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            for message in messages(&bytes) {
                let Ok(message) = message else { break };
                let _ = parse_neighbour(message.payload);
            }
            let _ = parse_neighbour(&bytes);
        }

        #[test]
        fn an_accepted_neighbour_record_consumes_exactly_its_schema(neighbour in any_neighbour()) {
            let payload = neighbour_payload(&neighbour);
            prop_assert_eq!(parse_neighbour(&payload), Ok(neighbour));
            // One byte short of the last attribute's declared length (its
            // padding excluded) is refused, never read past.
            let padding = if neighbour.mac.is_some() { 2 } else { 0 };
            let declared_end = payload.len() - padding;
            prop_assert_eq!(parse_neighbour(&payload[..declared_end - 1]).is_err(), true);
        }

        #[test]
        fn a_reply_dump_finds_the_entry_it_names(neighbour in any_neighbour(), seq in any::<u32>()) {
            let mut datagram = message(RTM_NEWNEIGH, 2, seq, &neighbour_payload(&neighbour));
            datagram.extend(message(NLMSG_DONE, 2, seq, &[0; 4]));
            let mut found = None;
            let mut seen = 0;
            let done = absorb(&datagram, seq, &mut seen, &mut |message| {
                note(message, neighbour.ifindex, neighbour.destination, &mut found)
            });
            prop_assert_eq!(done, Ok(true));
            prop_assert_eq!(found, neighbour.usable_mac());
        }
    }

    #[test]
    fn the_request_is_a_dump_of_the_family() {
        let request = neighbour_request(AF_INET6, 9);
        let parsed: Vec<_> = messages(&request).collect();
        assert_eq!(parsed.len(), 1);
        let message = parsed[0].unwrap();
        assert_eq!(
            (message.kind, message.flags, message.seq),
            (RTM_GETNEIGH, 0x301, 9)
        );
        assert_eq!(message.payload[0], AF_INET6);
    }
}
