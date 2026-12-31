// SPDX-License-Identifier: Apache-2.0

//! The read-only netlink adapter of ADR-0038: a bounded parser of netlink
//! messages and attributes, the exchange of one dump, and the query for the
//! interfaces that have an IPv4 address (ADR-0150) and the one for the route to an
//! address (ADR-0158). The AF_XDP backend adds the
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

use std::net::{IpAddr, Ipv4Addr};

/// Bytes of `struct nlmsghdr`.
pub const NLMSG_HDR: usize = 16;
/// Bytes of `struct nlattr`.
pub const NLA_HDR: usize = 4;
/// Bytes of `struct ifaddrmsg`.
const IFADDRMSG: usize = 8;
/// Bytes of `struct rtmsg`.
const RTMSG: usize = 12;
/// The most bytes of a request for a route: the headers, an attribute of 16 bytes and one of
/// a byte.
const ROUTE_REQUEST: usize = NLMSG_HDR + RTMSG + (NLA_HDR + 16) + (NLA_HDR + 4);
/// Bytes of a request for the local entry of an IPv4 address: the headers, and an
/// attribute of 4 bytes.
const LOCAL_REQUEST: usize = NLMSG_HDR + RTMSG + NLA_HDR + 4;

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
/// `RTM_F_FIB_MATCH`: the answer is the entry of the table and not the route made of it,
/// which for an address of this host leaves over the loopback interface. Since Linux 4.13;
/// an older kernel gives the route.
const RTM_F_FIB_MATCH: u32 = 0x2000;
/// `RTN_LOCAL`, the kind of a route to an address of this host, and where `rtmsg` has it.
const RTN_LOCAL: u8 = 2;
const RTM_TYPE: usize = 7;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_IP_PROTO: u16 = 27;
const IPPROTO_UDP: u8 = 17;
/// The type bits of `nla_type` (`NLA_TYPE_MASK`).
const NLA_TYPE_MASK: u16 = 0x3fff;
pub(crate) const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// The bounds of one dump (ADR-0038: bounded bytes and messages). It waits for nothing, so it
/// needs none in time.
const RECV_BUFFER: usize = 16384;
const MAX_RECVS: u32 = 64;
const MAX_MESSAGES: u32 = 4096;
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
/// message of the answer to `each`; bounded in receives and messages.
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
///
/// No receive waits: a duty cycle asks too. The kernel serves a request within the send, and
/// each further part of a dump within the receive before it, so an answer that is not there
/// does not come.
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
    // On the stack: a duty cycle asks for an interface, and it does not allocate.
    let mut buffer = [0_u8; RECV_BUFFER];
    let mut messages_seen = 0;
    for _ in 0..MAX_RECVS {
        // MSG_TRUNC makes the kernel report the datagram's real length, so
        // a reply larger than the buffer is caught, never read short.
        let (len, total, from) = match rustix::net::recvfrom(
            &socket,
            &mut buffer,
            RecvFlags::TRUNC | RecvFlags::DONTWAIT,
        ) {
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
    inet_addresses(|owners: &mut Vec<u32>, held| {
        if held.local == address {
            owners.push(held.index);
        }
    })
}

/// Whether the interface `index` is one of those that have `address`; `None` when no
/// interface has it. One read-only `RTM_GETADDR` dump, which allocates nothing.
///
/// # Errors
///
/// As [`inet_owners`].
pub fn inet_owned_by(address: Ipv4Addr, index: u32) -> Result<Option<bool>, NetlinkError> {
    /// The sequence number of the one request on its socket.
    const SEQ: u32 = 1;
    let mut owned = None;
    dump(&inet_address_request(SEQ), SEQ, |message| {
        if message.kind == RTM_NEWADDR
            && let Some(held) = parse_inet_address(message.payload)?
            && held.local == address
        {
            owned = Some(owned == Some(true) || held.index == index);
        }
        Ok(())
    })?;
    Ok(owned)
}

/// The request for the entry of the routing tables that serves a datagram to `address`.
fn local_request(address: Ipv4Addr, seq: u32) -> [u8; LOCAL_REQUEST] {
    let mut request = [0_u8; LOCAL_REQUEST];
    let mut header = dump_header(RTM_GETROUTE, RTMSG + NLA_HDR + 4, seq);
    header[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    request[..NLMSG_HDR].copy_from_slice(&header);
    // The family and `rtm_dst_len`; `rtm_flags` are the last 4 bytes.
    request[NLMSG_HDR] = AF_INET;
    request[NLMSG_HDR + 1] = 32;
    request[NLMSG_HDR + 8..NLMSG_HDR + RTMSG].copy_from_slice(&RTM_F_FIB_MATCH.to_ne_bytes());
    const ATTRIBUTE: usize = NLMSG_HDR + RTMSG;
    const VALUE: usize = ATTRIBUTE + NLA_HDR;
    request[ATTRIBUTE..ATTRIBUTE + 2].copy_from_slice(&8_u16.to_ne_bytes());
    request[ATTRIBUTE + 2..VALUE].copy_from_slice(&RTA_DST.to_ne_bytes());
    request[VALUE..].copy_from_slice(&address.octets());
    request
}

/// The index of the interface that the kernel's routing tables name for `address` of this
/// host: the one that has it, or one of them. `None` for any other address, whatever route
/// leads there. A read-only `RTM_GETROUTE` request, which does not wait for a change of the interfaces that is
/// under way, as the dump of the addresses does on older kernels. It allocates nothing.
///
/// # Errors
///
/// [`NetlinkError`], also without a route.
pub fn local_interface(address: Ipv4Addr) -> Result<Option<u32>, NetlinkError> {
    /// The sequence number of the one request on its socket.
    const SEQ: u32 = 1;
    let mut found = Err(NetlinkError::Malformed);
    exchange(&local_request(address, SEQ), SEQ, Answer::One, |message| {
        let index = parse_route(message, AF_INET)?;
        found = Ok((message.payload.get(RTM_TYPE) == Some(&RTN_LOCAL)).then_some(index));
        Ok(())
    })?;
    found
}

/// The IPv4 address of the interface `index` for an endpoint that names none
/// (ADR-0158): a primary one, the widest scope first (global, then those between, link,
/// host), and the first in the kernel's order within a scope. The kernel can list a narrower
/// scope first, and an address of that scope is no source for other hosts. A secondary
/// address is not taken: its primary one has the same scope. `None` when there is none.
///
/// # Errors
///
/// As [`inet_owners`].
pub fn inet_address_of(index: u32) -> Result<Option<Ipv4Addr>, NetlinkError> {
    let found = inet_addresses(|best: &mut Option<InetAddress>, held| {
        if held.index == index {
            *best = preferred(*best, held);
        }
    })?;
    Ok(found.map(|held| held.local))
}

/// The one that [`inet_address_of`] takes of `best`, the best of those before it on the
/// interface, and `held`.
fn preferred(best: Option<InetAddress>, held: InetAddress) -> Option<InetAddress> {
    // Of several with the least scope it is the first.
    let better = best.is_none_or(|best| held.scope < best.scope);
    if better && !held.secondary {
        return Some(held);
    }
    best
}

/// What `each` makes of the interfaces and their addresses, one after the other. It
/// allocates only what `each` does.
fn inet_addresses<T: Default>(
    mut each: impl FnMut(&mut T, InetAddress),
) -> Result<T, NetlinkError> {
    for seq in 1..=DUMPS {
        let mut found = T::default();
        match dump(&inet_address_request(seq), seq, |message| {
            if message.kind == RTM_NEWADDR
                && let Some(held) = parse_inet_address(message.payload)?
            {
                each(&mut found, held);
            }
            Ok(())
        }) {
            Ok(()) => return Ok(found),
            Err(NetlinkError::Incomplete) => {}
            Err(error) => return Err(error),
        }
    }
    Err(NetlinkError::Incomplete)
}

/// The request for the route of a UDP datagram to `target`, with sequence `seq`. It
/// names the protocol: without it the kernel looks up an IPv4 route as one for UDP, but
/// an IPv6 route for no protocol, which a policy rule by `ipproto` does not match.
///
/// Returns the bytes and how many of them count.
fn route_request(target: IpAddr, seq: u32) -> ([u8; ROUTE_REQUEST], usize) {
    let (v4, v6);
    let (family, octets): (u8, &[u8]) = match target {
        IpAddr::V4(target) => {
            v4 = target.octets();
            (AF_INET, &v4)
        }
        IpAddr::V6(target) => {
            v6 = target.octets();
            (AF_INET6, &v6)
        }
    };
    // An IP address has 4 or 16 bytes: neither length floors.
    let bytes = u8::try_from(octets.len()).unwrap_or(0);
    let attribute = u16::from(bytes).saturating_add(4);
    // One byte of value in an attribute of 5 bytes, padded to a multiple of 4.
    let mut protocol = [0_u8; 8];
    protocol[0..2].copy_from_slice(&5_u16.to_ne_bytes());
    protocol[2..4].copy_from_slice(&RTA_IP_PROTO.to_ne_bytes());
    protocol[4] = IPPROTO_UDP;
    let body = RTMSG
        .saturating_add(usize::from(attribute))
        .saturating_add(protocol.len());
    let mut header = dump_header(RTM_GETROUTE, body, seq);
    // One route, not a dump of the tables.
    header[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    // The family and `rtm_dst_len`, the whole address; the kernel fills the rest.
    let mut route = [0_u8; RTMSG];
    route[0] = family;
    route[1] = bytes.saturating_mul(8);
    let (length, kind) = (attribute.to_ne_bytes(), RTA_DST.to_ne_bytes());
    let parts: [&[u8]; 6] = [&header, &route, &length, &kind, octets, &protocol];
    let mut request = [0_u8; ROUTE_REQUEST];
    let mut written = 0;
    for (place, byte) in request.iter_mut().zip(parts.into_iter().flatten()) {
        *place = *byte;
        written = usize::saturating_add(written, 1);
    }
    (request, written)
}

/// Parses `message` as the answer to a request for the route to an address of
/// `family`: `RTM_NEWROUTE` with the 12-byte `rtmsg`, then attributes, every one of
/// which must parse. The index of the interface that the route leaves over. An answer
/// without one, or of another kind, says nothing of the route: it is an error.
fn parse_route(message: &Message<'_>, family: u8) -> Result<u32, NetlinkError> {
    let payload = message.payload;
    let header = payload.get(..RTMSG).ok_or(NetlinkError::Malformed)?;
    if message.kind != RTM_NEWROUTE || header.first() != Some(&family) {
        return Err(NetlinkError::Malformed);
    }
    let mut leaves_over = None;
    for attr in attrs(payload.get(RTMSG..).ok_or(NetlinkError::Malformed)?) {
        let attr = attr?;
        if attr.kind == RTA_OIF {
            let index = <[u8; 4]>::try_from(attr.payload).map_err(|_| NetlinkError::Malformed)?;
            leaves_over = Some(u32::from_ne_bytes(index)).filter(|index| *index != 0);
        }
    }
    leaves_over.ok_or(NetlinkError::Malformed)
}

/// The index of the interface over which the kernel sends a UDP datagram of this
/// process to `target` now, by its own lookup, policy rules included: a read-only
/// `RTM_GETROUTE` request that names UDP, which the kernel takes as one for the user of
/// the process. `None` when it has no route.
///
/// # Errors
///
/// [`NetlinkError`]; no other failure is taken for the absence of a route.
pub fn route_interface(target: IpAddr) -> Result<Option<u32>, NetlinkError> {
    /// The sequence number of the one request on its socket.
    const SEQ: u32 = 1;
    let family = match target {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let mut leaves_over = None;
    let (request, length) = route_request(target, SEQ);
    let request = request.get(..length).unwrap_or_default();
    let asked = exchange(request, SEQ, Answer::One, |message| {
        leaves_over = Some(parse_route(message, family)?);
        Ok(())
    });
    routed(asked, leaves_over)
}

/// What [`route_interface`] says after the exchange `asked` that found `leaves_over`.
fn routed(
    asked: Result<(), NetlinkError>,
    leaves_over: Option<u32>,
) -> Result<Option<u32>, NetlinkError> {
    use rustix::io::Errno;
    let none = [Errno::NETUNREACH, Errno::HOSTUNREACH].map(Errno::raw_os_error);
    match asked {
        // An end without a route is no answer to this request.
        Ok(()) => leaves_over.map(Some).ok_or(NetlinkError::Malformed),
        Err(NetlinkError::Kernel { errno }) if none.contains(&errno) => Ok(None),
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
                for family in [AF_INET, AF_INET6] {
                    let _ = parse_route(&message, family);
                }
            }
            for attr in attrs(&bytes) {
                let Ok(attr) = attr else { break };
                prop_assert!(attr.payload.len() + NLA_HDR <= bytes.len());
            }
            let _ = parse_inet_address(&bytes);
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
            assert_eq!(
                held.iter().copied().fold(None, preferred),
                wanted,
                "{held:?}"
            );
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
    fn the_request_for_a_route_asks_for_udp_to_one_address() {
        let six = std::net::Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, 0, 1);
        for (target, family, bits, octets) in [
            (
                IpAddr::from([239, 1, 2, 3]),
                AF_INET,
                32,
                vec![239, 1, 2, 3],
            ),
            (IpAddr::V6(six), AF_INET6, 128, six.octets().to_vec()),
        ] {
            let (request, length) = route_request(target, 9);
            let parsed: Vec<_> = messages(&request[..length]).map(Result::unwrap).collect();
            assert_eq!(parsed.len(), 1);
            assert_eq!(
                (parsed[0].kind, parsed[0].flags, parsed[0].seq),
                (RTM_GETROUTE, NLM_F_REQUEST, 9)
            );
            assert_eq!(parsed[0].payload[..2], [family, bits]);
            let attributes: Vec<_> = attrs(&parsed[0].payload[RTMSG..])
                .map(Result::unwrap)
                .collect();
            let attributes: Vec<_> = attributes.iter().map(|a| (a.kind, a.payload)).collect();
            assert_eq!(
                attributes,
                [(RTA_DST, &octets[..]), (RTA_IP_PROTO, &[IPPROTO_UDP][..])]
            );
        }
    }

    #[test]
    fn the_request_for_a_local_entry_asks_for_the_entry_itself() {
        let request = local_request(Ipv4Addr::new(10, 1, 2, 3), 9);
        let parsed: Vec<_> = messages(&request).map(Result::unwrap).collect();
        assert_eq!(parsed.len(), 1);
        let one = parsed[0];
        assert_eq!(
            (one.kind, one.flags, one.seq),
            (RTM_GETROUTE, NLM_F_REQUEST, 9)
        );
        assert_eq!(one.payload[..2], [AF_INET, 32]);
        assert_eq!(u32_at(one.payload, 8), Some(RTM_F_FIB_MATCH));
        let attributes: Vec<_> = attrs(&one.payload[RTMSG..]).map(Result::unwrap).collect();
        assert_eq!(attributes.len(), 1);
        assert_eq!(
            (attributes[0].kind, attributes[0].payload),
            (RTA_DST, &[10, 1, 2, 3][..])
        );
    }

    /// Only a record of a route with its interface is an answer.
    #[test]
    fn a_route_record_gives_the_interface_that_it_leaves_over() {
        let read = |kind: u16, family: u8, attributes: &[(u16, &[u8])]| {
            let mut payload = vec![0_u8; RTMSG];
            payload[0] = family;
            for (kind, value) in attributes {
                payload.extend(attr(*kind, value));
            }
            let datagram = message(kind, 0, 1, &payload);
            parse_route(&messages(&datagram).next().unwrap().unwrap(), AF_INET)
        };
        let index = 7_u32.to_ne_bytes();
        let to: (u16, &[u8]) = (RTA_DST, &[239, 1, 2, 3]);
        let found = read(RTM_NEWROUTE, AF_INET, &[to, (RTA_OIF, &index)]);
        assert_eq!(found, Ok(7));
        for refused in [
            read(RTM_NEWROUTE, AF_INET, &[to]),
            read(RTM_NEWROUTE, AF_INET, &[(RTA_OIF, &[0; 4])]),
            read(RTM_NEWROUTE, AF_INET, &[(RTA_OIF, &[7, 0])]),
            read(RTM_NEWROUTE, AF_INET6, &[(RTA_OIF, &index)]),
            read(RTM_NEWADDR, AF_INET, &[(RTA_OIF, &index)]),
        ] {
            assert_eq!(refused, Err(NetlinkError::Malformed));
        }
        let short = message(RTM_NEWROUTE, 0, 1, &[AF_INET; 11]);
        let short = messages(&short).next().unwrap().unwrap();
        assert_eq!(parse_route(&short, AF_INET), Err(NetlinkError::Malformed));
    }

    #[test]
    fn only_an_unreachable_target_has_no_route() {
        use rustix::io::Errno;
        let kernel = |errno: Errno| NetlinkError::Kernel {
            errno: errno.raw_os_error(),
        };
        assert_eq!(routed(Ok(()), Some(7)), Ok(Some(7)));
        assert_eq!(routed(Ok(()), None), Err(NetlinkError::Malformed));
        for none in [Errno::NETUNREACH, Errno::HOSTUNREACH] {
            assert_eq!(routed(Err(kernel(none)), None), Ok(None));
        }
        for error in [
            kernel(Errno::ACCESS),
            kernel(Errno::INVAL),
            NetlinkError::Incomplete,
            NetlinkError::Malformed,
        ] {
            assert_eq!(routed(Err(error), None), Err(error));
        }
    }

    #[test]
    fn a_loopback_address_leaves_over_the_loopback_interface() {
        let lo = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        let lo: u32 = lo.trim().parse().unwrap();
        assert_eq!(route_interface(Ipv4Addr::LOCALHOST.into()), Ok(Some(lo)));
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
        assert_eq!(local_interface(Ipv4Addr::LOCALHOST), Ok(Some(lo)));
        let owned = |last, index| inet_owned_by(Ipv4Addr::new(127, 0, 0, last), index);
        assert_eq!(owned(1, lo), Ok(Some(true)));
        assert_eq!(owned(1, u32::MAX), Ok(Some(false)));
        assert_eq!(owned(99, lo), Ok(None));
    }

    /// A duty cycle asks these: for a path that waits, again and again.
    #[test]
    fn the_questions_of_a_path_that_waits_allocate_nothing() {
        use karyos_sys::alloc_count::count_allocations;
        let lo = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        let lo: u32 = lo.trim().parse().unwrap();
        for target in [
            IpAddr::from([127, 0, 0, 1]),
            std::net::Ipv6Addr::LOCALHOST.into(),
        ] {
            let (route, allocations) = count_allocations(|| route_interface(target));
            assert_eq!((route, allocations), (Ok(Some(lo)), 0));
        }
        let (address, allocations) = count_allocations(|| inet_address_of(lo));
        assert_eq!((address, allocations), (Ok(Some(Ipv4Addr::LOCALHOST)), 0));
        let nobody = Ipv4Addr::new(192, 0, 2, 99);
        let (owners, allocations) = count_allocations(|| inet_owners(nobody));
        assert_eq!((owners, allocations), (Ok(vec![]), 0));
    }
}
