// SPDX-License-Identifier: Apache-2.0

//! The read-only netlink adapter of ADR-0038: a bounded parser of netlink
//! messages and attributes, the exchange of one dump, and the query for the
//! interfaces that have an IPv4 address (ADR-0150) and the one for the route to an
//! IPv4 address (ADR-0158). The AF_XDP backend adds the
//! neighbour table (`xdp::netlink`). Control path only; safe code over `rustix`
//! `net`.
//!
//! Every length, alignment and nesting is validated (ADR-0038, "Adapter
//! contract"): a message or attribute that does not fit its slice is an
//! error, never a short read. Replies are correlated by sequence number and must
//! come from the kernel (port id 0). A truncated message, an interrupted
//! dump or a budget overrun is [`NetlinkError::Incomplete`], never
//! evidence of absence. The `proptest` harnesses below cover each parser
//! (ADR-0062 decision 1).

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Bytes of `struct nlmsghdr`.
pub const NLMSG_HDR: usize = 16;
/// Bytes of `struct nlattr`.
pub const NLA_HDR: usize = 4;
/// Bytes of `struct ifaddrmsg`.
const IFADDRMSG: usize = 8;
/// Bytes of `struct rtmsg`.
const RTMSG: usize = 12;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
/// The address of the interface itself. `IFA_ADDRESS` is the one of the other end
/// on a point to point link.
const IFA_LOCAL: u16 = 2;
/// The bit of `ifa_flags` of an address that is not the first of its network on the
/// interface.
const IFA_F_SECONDARY: u8 = 1;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
/// The type bits of `nla_type` (`NLA_TYPE_MASK`).
const NLA_TYPE_MASK: u16 = 0x3fff;
pub(crate) const AF_INET: u8 = 2;

/// The bounds of one dump (ADR-0038: bounded bytes, messages, time).
const RECV_BUFFER: usize = 16384;
const MAX_RECVS: u32 = 64;
const MAX_MESSAGES: u32 = 4096;
const DUMP_TIMEOUT: Duration = Duration::from_millis(500);
/// How often an incomplete dump of the addresses is asked for: the kernel
/// interrupts one when an address changes meanwhile.
const DUMPS: u32 = 3;

/// Why a netlink read or parse failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkError {
    /// A header or length that does not fit its slice.
    Malformed,
    /// Truncated, interrupted or over budget: not evidence of absence.
    Incomplete,
    /// The kernel answered with this errno.
    Kernel {
        /// Raw OS error number.
        errno: i32,
    },
    /// A socket call failed.
    Os {
        /// The call.
        operation: &'static str,
        /// Raw OS error number.
        errno: i32,
    },
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn align4(len: usize) -> Option<usize> {
    len.checked_add(3).map(|len| len & !3)
}

/// One netlink message header and its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// `nlmsg_type`.
    pub kind: u16,
    /// `nlmsg_flags`.
    pub flags: u16,
    /// `nlmsg_seq`.
    pub seq: u32,
    /// `nlmsg_pid`.
    pub pid: u32,
    /// The bytes after the header, `nlmsg_len - 16` of them.
    pub payload: &'a [u8],
}

/// The messages of one datagram, in order; stops at the first malformed
/// header with an error.
#[derive(Debug, Clone)]
pub struct Messages<'a> {
    rest: &'a [u8],
}

/// Iterates the messages of `datagram`.
#[must_use]
pub fn messages(datagram: &[u8]) -> Messages<'_> {
    Messages { rest: datagram }
}

impl<'a> Iterator for Messages<'a> {
    type Item = Result<Message<'a>, NetlinkError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let parsed = (|| {
            let len = usize::try_from(u32_at(self.rest, 0)?).ok()?;
            if len < NLMSG_HDR || len > self.rest.len() {
                return None;
            }
            let message = Message {
                kind: u16_at(self.rest, 4)?,
                flags: u16_at(self.rest, 6)?,
                seq: u32_at(self.rest, 8)?,
                pid: u32_at(self.rest, 12)?,
                payload: self.rest.get(NLMSG_HDR..len)?,
            };
            let advance = align4(len)?.min(self.rest.len());
            Some((message, self.rest.get(advance..)?))
        })();
        match parsed {
            Some((message, rest)) => {
                self.rest = rest;
                Some(Ok(message))
            }
            None => {
                self.rest = &[];
                Some(Err(NetlinkError::Malformed))
            }
        }
    }
}

/// One attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr<'a> {
    /// The type, without the nested and byte order flags.
    pub kind: u16,
    /// `NLA_F_NESTED`.
    pub nested: bool,
    /// The payload, `nla_len - 4` bytes.
    pub payload: &'a [u8],
}

/// The attributes of one payload, in order; stops at the first malformed
/// header with an error.
#[derive(Debug, Clone)]
pub struct Attrs<'a> {
    rest: &'a [u8],
}

/// Iterates the attributes in `bytes`.
#[must_use]
pub fn attrs(bytes: &[u8]) -> Attrs<'_> {
    Attrs { rest: bytes }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<Attr<'a>, NetlinkError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let parsed = (|| {
            let len = usize::from(u16_at(self.rest, 0)?);
            if len < NLA_HDR || len > self.rest.len() {
                return None;
            }
            let raw = u16_at(self.rest, 2)?;
            let attr = Attr {
                kind: raw & NLA_TYPE_MASK,
                nested: raw & 0x8000 != 0,
                payload: self.rest.get(NLA_HDR..len)?,
            };
            let advance = align4(len)?.min(self.rest.len());
            Some((attr, self.rest.get(advance..)?))
        })();
        match parsed {
            Some((attr, rest)) => {
                self.rest = rest;
                Some(Ok(attr))
            }
            None => {
                self.rest = &[];
                Some(Err(NetlinkError::Malformed))
            }
        }
    }
}

/// The header of a dump request of `kind` with `body` bytes after it.
pub(crate) fn dump_header(kind: u16, body: usize, seq: u32) -> [u8; NLMSG_HDR] {
    let len = u32::try_from(NLMSG_HDR.saturating_add(body)).unwrap_or(0);
    let mut header = [0_u8; NLMSG_HDR];
    header[0..4].copy_from_slice(&len.to_ne_bytes());
    header[4..6].copy_from_slice(&kind.to_ne_bytes());
    header[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    header[8..12].copy_from_slice(&seq.to_ne_bytes());
    header
}

/// Gives the messages of one reply datagram that answer request `seq` to `each`:
/// `Ok(true)` once the dump is done.
pub(crate) fn absorb(
    datagram: &[u8],
    seq: u32,
    messages_seen: &mut u32,
    each: &mut impl FnMut(&Message<'_>) -> Result<(), NetlinkError>,
) -> Result<bool, NetlinkError> {
    for message in messages(datagram) {
        let message = message?;
        *messages_seen = messages_seen.saturating_add(1);
        if *messages_seen > MAX_MESSAGES {
            return Err(NetlinkError::Incomplete);
        }
        if message.seq != seq {
            continue;
        }
        if message.flags & NLM_F_DUMP_INTR != 0 {
            return Err(NetlinkError::Incomplete);
        }
        match message.kind {
            NLMSG_DONE => {
                // A dump ends with the kernel's status: nonzero is an error,
                // never a complete answer.
                let status = message
                    .payload
                    .get(..4)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(i32::from_ne_bytes)
                    .ok_or(NetlinkError::Malformed)?;
                if status != 0 {
                    return Err(NetlinkError::Kernel {
                        errno: status.checked_neg().unwrap_or(i32::MAX),
                    });
                }
                return Ok(true);
            }
            NLMSG_ERROR => {
                let error = message
                    .payload
                    .get(..4)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(i32::from_ne_bytes)
                    .ok_or(NetlinkError::Malformed)?;
                if error != 0 {
                    return Err(NetlinkError::Kernel {
                        errno: error.checked_neg().unwrap_or(i32::MAX),
                    });
                }
            }
            _ => each(&message)?,
        }
    }
    Ok(false)
}

/// Sends the dump `request`, which has the sequence number `seq`, and gives each
/// message of the answer to `each`; bounded in receives, messages and time.
///
/// # Errors
///
/// [`NetlinkError`]; `Incomplete` is never absence.
pub(crate) fn dump(
    request: &[u8],
    seq: u32,
    each: impl FnMut(&Message<'_>) -> Result<(), NetlinkError>,
) -> Result<(), NetlinkError> {
    exchange(request, seq, Answer::Dump, each)
}

/// How the answer to a request ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// With a message that says so.
    Dump,
    /// With its first message.
    One,
}

/// [`dump`], for a request that is answered as `answer` says.
fn exchange(
    request: &[u8],
    seq: u32,
    answer: Answer,
    mut each: impl FnMut(&Message<'_>) -> Result<(), NetlinkError>,
) -> Result<(), NetlinkError> {
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

    let os = |operation| {
        move |errno: rustix::io::Errno| NetlinkError::Os {
            operation,
            errno: errno.raw_os_error(),
        }
    };
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(os("netlink_socket"))?;
    rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).map_err(os("netlink_bind"))?;
    rustix::net::sendto(
        &socket,
        request,
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )
    .map_err(os("netlink_send"))?;
    let mut buffer = vec![0_u8; RECV_BUFFER];
    let mut messages_seen = 0;
    let began = Instant::now();
    for _ in 0..MAX_RECVS {
        // One bound for the whole dump: each receive gets what is left of it.
        let left = DUMP_TIMEOUT.saturating_sub(began.elapsed());
        if left.is_zero() {
            return Err(NetlinkError::Incomplete);
        }
        rustix::net::sockopt::set_socket_timeout(
            &socket,
            rustix::net::sockopt::Timeout::Recv,
            Some(left),
        )
        .map_err(os("netlink_timeout"))?;
        // MSG_TRUNC makes the kernel report the datagram's real length, so
        // a reply larger than the buffer is caught, never read short.
        let (len, total, from) = match rustix::net::recvfrom(&socket, &mut buffer, RecvFlags::TRUNC)
        {
            Ok(received) => received,
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::AGAIN) => return Err(NetlinkError::Incomplete),
            Err(errno) => return Err(os("netlink_recv")(errno)),
        };
        if total > buffer.len() || len > buffer.len() {
            return Err(NetlinkError::Incomplete);
        }
        let from_kernel = from
            .and_then(|from| SocketAddrNetlink::try_from(from).ok())
            .is_some_and(|from| from.pid() == 0);
        if !from_kernel {
            continue;
        }
        let datagram = buffer.get(..len).ok_or(NetlinkError::Incomplete)?;
        let mut answered = false;
        let done = absorb(datagram, seq, &mut messages_seen, &mut |message| {
            answered = true;
            each(message)
        })?;
        if done || (answered && answer == Answer::One) {
            return Ok(());
        }
    }
    Err(NetlinkError::Incomplete)
}

/// An IPv4 address of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InetAddress {
    /// The index of the interface.
    index: u32,
    /// Its own address.
    local: Ipv4Addr,
    /// `ifa_scope`, a smaller one for a wider use: 0 global, 253 link, 254 host.
    scope: u8,
    /// Whether the interface has a primary address in the same network.
    secondary: bool,
}

/// Parses the payload of an `RTM_NEWADDR` message: the 8-byte `ifaddrmsg`, then
/// attributes, every one of which must parse. `None` for a message of another family
/// or without an own IPv4 address.
fn parse_inet_address(payload: &[u8]) -> Result<Option<InetAddress>, NetlinkError> {
    let header = payload.get(..IFADDRMSG).ok_or(NetlinkError::Malformed)?;
    let family = *header.first().ok_or(NetlinkError::Malformed)?;
    let flags = *header.get(2).ok_or(NetlinkError::Malformed)?;
    let scope = *header.get(3).ok_or(NetlinkError::Malformed)?;
    let index = u32_at(header, 4).ok_or(NetlinkError::Malformed)?;
    let mut local = None;
    for attr in attrs(payload.get(IFADDRMSG..).ok_or(NetlinkError::Malformed)?) {
        let attr = attr?;
        if family == AF_INET && attr.kind == IFA_LOCAL {
            let octets = <[u8; 4]>::try_from(attr.payload).map_err(|_| NetlinkError::Malformed)?;
            local = Some(Ipv4Addr::from(octets));
        }
    }
    Ok(local.map(|local| InetAddress {
        index,
        local,
        scope,
        secondary: flags & IFA_F_SECONDARY != 0,
    }))
}

/// The `RTM_GETADDR` dump request for IPv4 with sequence `seq`.
fn inet_address_request(seq: u32) -> [u8; NLMSG_HDR + IFADDRMSG] {
    let mut request = [0_u8; NLMSG_HDR + IFADDRMSG];
    request[..NLMSG_HDR].copy_from_slice(&dump_header(RTM_GETADDR, IFADDRMSG, seq));
    request[NLMSG_HDR] = AF_INET;
    request
}

/// The indexes of the interfaces that have `address`, in the kernel's order and
/// also of those that are down: a read-only `RTM_GETADDR` dump. Empty when the
/// dump completed and no interface has it.
///
/// # Errors
///
/// [`NetlinkError`]; `Incomplete` is never absence.
pub fn inet_owners(address: Ipv4Addr) -> Result<Vec<u32>, NetlinkError> {
    inet_addresses(|held| (held.local == address).then_some(held.index))
}

/// The IPv4 address of the interface `index` for an endpoint that names none
/// (ADR-0158): a primary one of global scope, else of link scope, else of host scope,
/// and the first in the kernel's order within a scope. The kernel can list a narrower
/// scope first, and an address of that scope is no source for other hosts. A secondary
/// address is not taken: its primary one has the same scope. `None` when there is none.
///
/// # Errors
///
/// As [`inet_owners`].
pub fn inet_address_of(index: u32) -> Result<Option<Ipv4Addr>, NetlinkError> {
    Ok(preferred(&inet_addresses(|held| {
        (held.index == index).then_some(held)
    })?))
}

/// The one of `addresses`, all of one interface, that [`inet_address_of`] gives.
fn preferred(addresses: &[InetAddress]) -> Option<Ipv4Addr> {
    let primary = addresses.iter().filter(|held| !held.secondary);
    // Of several with the least scope it is the first.
    primary.min_by_key(|held| held.scope).map(|held| held.local)
}

/// What `pick` takes of the interfaces and their addresses.
fn inet_addresses<T>(pick: impl Fn(InetAddress) -> Option<T>) -> Result<Vec<T>, NetlinkError> {
    for seq in 1..=DUMPS {
        let mut picked = Vec::new();
        match dump(&inet_address_request(seq), seq, |message| {
            if message.kind == RTM_NEWADDR
                && let Some(held) = parse_inet_address(message.payload)?
            {
                picked.extend(pick(held));
            }
            Ok(())
        }) {
            Ok(()) => return Ok(picked),
            Err(NetlinkError::Incomplete) => {}
            Err(error) => return Err(error),
        }
    }
    Err(NetlinkError::Incomplete)
}

/// The request for the route of a datagram to `target`, with sequence `seq`.
fn inet_route_request(target: Ipv4Addr, seq: u32) -> [u8; NLMSG_HDR + RTMSG + NLA_HDR + 4] {
    /// The attribute with an IPv4 address: its header and 4 bytes.
    const DESTINATION: u16 = 8;
    /// Where it begins.
    const AT: usize = NLMSG_HDR + RTMSG;
    let mut request = [0_u8; NLMSG_HDR + RTMSG + NLA_HDR + 4];
    let header = dump_header(RTM_GETROUTE, RTMSG + NLA_HDR + 4, seq);
    request[..NLMSG_HDR].copy_from_slice(&header);
    // One route, not a dump of the tables.
    request[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    request[NLMSG_HDR] = AF_INET;
    // `rtm_dst_len`: the whole address.
    request[NLMSG_HDR + 1] = 32;
    request[AT..AT + 2].copy_from_slice(&DESTINATION.to_ne_bytes());
    request[AT + 2..AT + 4].copy_from_slice(&RTA_DST.to_ne_bytes());
    request[AT + 4..AT + 8].copy_from_slice(&target.octets());
    request
}

/// Parses the payload of an `RTM_NEWROUTE` message: the 12-byte `rtmsg`, then
/// attributes, every one of which must parse. The index of the interface that the
/// route leaves over; `None` for one of another family or without an interface.
fn parse_inet_route(payload: &[u8]) -> Result<Option<u32>, NetlinkError> {
    let header = payload.get(..RTMSG).ok_or(NetlinkError::Malformed)?;
    let family = *header.first().ok_or(NetlinkError::Malformed)?;
    let mut leaves_over = None;
    for attr in attrs(payload.get(RTMSG..).ok_or(NetlinkError::Malformed)?) {
        let attr = attr?;
        if family == AF_INET && attr.kind == RTA_OIF {
            let index = <[u8; 4]>::try_from(attr.payload).map_err(|_| NetlinkError::Malformed)?;
            leaves_over = Some(u32::from_ne_bytes(index)).filter(|index| *index != 0);
        }
    }
    Ok(leaves_over)
}

/// The index of the interface over which the kernel sends a datagram to `target` now,
/// by its own lookup, policy rules included: a read-only `RTM_GETROUTE` request.
/// `None` when it has no route.
///
/// # Errors
///
/// [`NetlinkError`]; `Incomplete` is never absence.
pub fn inet_route_interface(target: Ipv4Addr) -> Result<Option<u32>, NetlinkError> {
    use rustix::io::Errno;
    /// The sequence number of the one request on its socket.
    const SEQ: u32 = 1;
    let mut leaves_over = None;
    let request = inet_route_request(target, SEQ);
    let asked = exchange(&request, SEQ, Answer::One, |message| {
        if message.kind == RTM_NEWROUTE {
            leaves_over = parse_inet_route(message.payload)?;
        }
        Ok(())
    });
    match asked {
        Ok(()) => Ok(leaves_over),
        Err(NetlinkError::Kernel { errno })
            if [Errno::NETUNREACH, Errno::HOSTUNREACH]
                .iter()
                .any(|none| none.raw_os_error() == errno) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(crate) fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(NLA_HDR + payload.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    pub(crate) fn message(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(NLMSG_HDR + payload.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0_u32.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn address_payload(family: u8, index: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = vec![0_u8; IFADDRMSG];
        out[0] = family;
        out[4..8].copy_from_slice(&index.to_ne_bytes());
        for (kind, payload) in attributes {
            out.extend(attr(*kind, payload));
        }
        out
    }

    proptest! {
        #[test]
        fn message_and_attribute_parsing_never_panics_or_overreads(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut consumed = 0_usize;
            for message in messages(&bytes) {
                let Ok(message) = message else { break };
                consumed += NLMSG_HDR + message.payload.len();
                prop_assert!(consumed <= bytes.len());
                for attr in attrs(message.payload) {
                    let Ok(attr) = attr else { break };
                    prop_assert!(attr.payload.len() <= message.payload.len());
                }
                let _ = parse_inet_address(message.payload);
                let _ = parse_inet_route(message.payload);
            }
            for attr in attrs(&bytes) {
                let Ok(attr) = attr else { break };
                prop_assert!(attr.payload.len() + NLA_HDR <= bytes.len());
            }
            let _ = parse_inet_address(&bytes);
            let _ = parse_inet_route(&bytes);
        }

        /// The own address counts, not the one of the other end, wherever it
        /// stands; a record that is cut short is refused.
        #[test]
        fn an_address_record_gives_the_own_address(
            index in any::<u32>(),
            own in any::<[u8; 4]>(),
            other in any::<[u8; 4]>(),
            own_first in any::<bool>(),
            scope in any::<u8>(),
            secondary in any::<bool>(),
        ) {
            let mut attributes: Vec<(u16, &[u8])> = vec![(1, &other), (IFA_LOCAL, &own), (3, b"g0\0")];
            if own_first {
                attributes.swap(0, 1);
            }
            let mut payload = address_payload(AF_INET, index, &attributes);
            // The flags of a record have more than the one that is read.
            payload[2] = 0x80 | u8::from(secondary);
            payload[3] = scope;
            let held = InetAddress { index, local: own.into(), scope, secondary };
            prop_assert_eq!(parse_inet_address(&payload), Ok(Some(held)));
            // The last attribute has one byte of padding.
            prop_assert!(parse_inet_address(&payload[..payload.len() - 2]).is_err());
        }
    }

    #[test]
    fn another_record_is_no_ipv4_address() {
        let none = address_payload(AF_INET, 3, &[(1, &[10, 0, 0, 1])]);
        assert_eq!(parse_inet_address(&none), Ok(None));
        let six = address_payload(10, 3, &[(IFA_LOCAL, &[0; 16])]);
        assert_eq!(parse_inet_address(&six), Ok(None));
        let long = address_payload(AF_INET, 3, &[(IFA_LOCAL, &[0; 16])]);
        assert_eq!(parse_inet_address(&long), Err(NetlinkError::Malformed));
        assert_eq!(parse_inet_address(&[2; 7]), Err(NetlinkError::Malformed));
    }

    /// The widest scope wins wherever it stands, the kernel's order decides within
    /// one, a secondary address is never taken, and loopback alone is enough.
    #[test]
    fn an_interface_gives_its_first_primary_address_of_the_widest_scope() {
        const GLOBAL: u8 = 0;
        const LINK: u8 = 253;
        const HOST: u8 = 254;
        let at = |last: u8, scope, secondary| InetAddress {
            index: 3,
            local: Ipv4Addr::new(10, 0, 0, last),
            scope,
            secondary,
        };
        let (host, link) = (at(1, HOST, false), at(2, LINK, false));
        let (first, second) = (at(3, GLOBAL, false), at(4, GLOBAL, false));
        let also = at(5, GLOBAL, true);
        for (held, wanted) in [
            (&[host, link, first, second][..], Some(first)),
            (&[second, link, first, host], Some(second)),
            (&[also, host, link, first], Some(first)),
            (&[host, link], Some(link)),
            (&[also, host], Some(host)),
            (&[host], Some(host)),
            (&[also], None),
            (&[], None),
        ] {
            assert_eq!(preferred(held), wanted.map(|held| held.local), "{held:?}");
        }
    }

    #[test]
    fn an_interrupted_or_failed_dump_is_no_answer() {
        let absorb = |datagram: &[u8]| absorb(datagram, 7, &mut 0, &mut |_| Ok(()));
        let interrupted = message(RTM_NEWADDR, NLM_F_DUMP_INTR, 7, &[0; IFADDRMSG]);
        assert_eq!(absorb(&interrupted), Err(NetlinkError::Incomplete));
        let refused = message(NLMSG_ERROR, 0, 7, &(-13_i32).to_ne_bytes());
        assert_eq!(absorb(&refused), Err(NetlinkError::Kernel { errno: 13 }));
        let failed = message(NLMSG_DONE, 2, 7, &(-16_i32).to_ne_bytes());
        assert_eq!(absorb(&failed), Err(NetlinkError::Kernel { errno: 16 }));
        let done = message(NLMSG_DONE, 2, 7, &[0; 4]);
        assert_eq!(absorb(&done), Ok(true));
        for short in [&[][..], &[0; 3]] {
            let short = message(NLMSG_DONE, 2, 7, short);
            assert_eq!(absorb(&short), Err(NetlinkError::Malformed));
        }
        let of_another = message(NLMSG_DONE, 2, 6, &[0; 4]);
        assert_eq!(absorb(&of_another), Ok(false));
    }

    #[test]
    fn the_request_is_a_dump_of_ipv4_addresses() {
        let request = inet_address_request(9);
        let parsed: Vec<_> = messages(&request).collect();
        assert_eq!(parsed.len(), 1);
        let message = parsed[0].unwrap();
        assert_eq!(
            (message.kind, message.flags, message.seq),
            (RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 9)
        );
        assert_eq!(message.payload[0], AF_INET);
    }

    #[test]
    fn the_request_for_a_route_asks_for_one_address() {
        let request = inet_route_request(Ipv4Addr::new(239, 1, 2, 3), 9);
        let message = messages(&request).next().unwrap().unwrap();
        assert_eq!(
            (message.kind, message.flags, message.seq),
            (RTM_GETROUTE, NLM_F_REQUEST, 9)
        );
        assert_eq!(message.payload[..2], [AF_INET, 32]);
        let attributes: Vec<_> = attrs(&message.payload[RTMSG..])
            .map(Result::unwrap)
            .collect();
        assert_eq!(attributes.len(), 1);
        assert_eq!(
            (attributes[0].kind, attributes[0].payload),
            (RTA_DST, &[239, 1, 2, 3][..])
        );
    }

    #[test]
    fn a_route_record_gives_the_interface_that_it_leaves_over() {
        let record = |family: u8, attributes: &[(u16, &[u8])]| {
            let mut out = vec![0_u8; RTMSG];
            out[0] = family;
            for (kind, payload) in attributes {
                out.extend(attr(*kind, payload));
            }
            out
        };
        let index = 7_u32.to_ne_bytes();
        let found = record(AF_INET, &[(RTA_DST, &[239, 1, 2, 3]), (RTA_OIF, &index)]);
        assert_eq!(parse_inet_route(&found), Ok(Some(7)));
        for none in [
            record(AF_INET, &[(RTA_DST, &[239, 1, 2, 3])]),
            record(AF_INET, &[(RTA_OIF, &[0; 4])]),
            record(10, &[(RTA_OIF, &index)]),
        ] {
            assert_eq!(parse_inet_route(&none), Ok(None));
        }
        let short = record(AF_INET, &[(RTA_OIF, &[7, 0])]);
        assert_eq!(parse_inet_route(&short), Err(NetlinkError::Malformed));
        assert_eq!(parse_inet_route(&[2; 11]), Err(NetlinkError::Malformed));
    }

    #[test]
    fn a_loopback_address_leaves_over_the_loopback_interface() {
        let lo = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        let lo: u32 = lo.trim().parse().unwrap();
        assert_eq!(inet_route_interface(Ipv4Addr::LOCALHOST), Ok(Some(lo)));
    }

    /// The kernel routes all of 127.0.0.0/8 to this host, and `lo` has one address
    /// of it.
    #[test]
    fn an_address_that_is_only_routed_here_has_no_owner() {
        let lo = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        let lo: u32 = lo.trim().parse().unwrap();
        assert_eq!(inet_owners(Ipv4Addr::LOCALHOST), Ok(vec![lo]));
        assert_eq!(inet_owners(Ipv4Addr::new(127, 45, 67, 89)), Ok(vec![]));
        assert_eq!(inet_address_of(lo), Ok(Some(Ipv4Addr::LOCALHOST)));
        assert_eq!(inet_address_of(u32::MAX), Ok(None));
    }
}
