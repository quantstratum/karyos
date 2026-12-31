// SPDX-License-Identifier: Apache-2.0

//! Tests of [`LinuxSocket`] on the loopback interface (`quantstratum-docs:
//! karyos/design/sockets-backend.md` section 9, "Loopback, Linux"):
//! setup, probes, the send and receive results the kernel really returns,
//! duplication and close. Unprivileged; the endpoint level rows of section
//! 12 run in `endpoint/tests/loopback.rs`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use super::*;
use crate::sockets::endpoint::MAX_BUFFER_REQUEST;

fn ipv4_any_port() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// A configuration on `local` with no buffer requests.
fn config(local: SocketAddr) -> SocketsConfig {
    let mut config = SocketsConfig::new(local);
    config.send_buffer = None;
    config.recv_buffer = None;
    config
}

/// An open socket on an ephemeral loopback port, and its address.
fn open_ipv4() -> (LinuxSocket, SocketAddr) {
    let mut socket = LinuxSocket::new();
    let probes = socket.open(&config(ipv4_any_port())).unwrap();
    (socket, probes.local)
}

/// How long [`recv_one`] waits for loopback traffic that should already be
/// there: a time limit rather than a number of tries, so a loaded host
/// (parallel tests, an emulated container) does not fail the test.
const PATIENCE: Duration = Duration::from_secs(10);

/// Receives one datagram, retrying `EAGAIN` until [`PATIENCE`] runs out:
/// loopback delivery is synchronous, so the first call normally succeeds.
/// Neither the clock nor the yield allocates, so the no allocation test
/// uses it too.
fn recv_one(socket: &mut LinuxSocket, buffer: &mut [u8]) -> RecvResult {
    let start = Instant::now();
    loop {
        match socket.recv(buffer) {
            RecvResult::Error(Errno::AGAIN) if start.elapsed() < PATIENCE => {
                std::thread::yield_now();
            }
            result => return result,
        }
    }
}

/// Records a skipped case with its reason (section 9), on a line that a
/// log of the run holds (karyos#1401).
pub(crate) fn skip(reason: &str) {
    crate::test_skip::skipped("host", reason);
}

/// The hand typed errno values of `ops.rs` equal `rustix`'s on Linux.
#[test]
fn errno_values_match_rustix() {
    let pairs = [
        (Errno::PERM, OsErrno::PERM),
        (Errno::INTR, OsErrno::INTR),
        (Errno::BADF, OsErrno::BADF),
        (Errno::AGAIN, OsErrno::AGAIN),
        (Errno::AGAIN, OsErrno::WOULDBLOCK),
        (Errno::NOMEM, OsErrno::NOMEM),
        (Errno::ACCES, OsErrno::ACCESS),
        (Errno::FAULT, OsErrno::FAULT),
        (Errno::INVAL, OsErrno::INVAL),
        (Errno::NOSYS, OsErrno::NOSYS),
        (Errno::NOTSOCK, OsErrno::NOTSOCK),
        (Errno::MSGSIZE, OsErrno::MSGSIZE),
        (Errno::ADDRINUSE, OsErrno::ADDRINUSE),
        (Errno::ADDRNOTAVAIL, OsErrno::ADDRNOTAVAIL),
        (Errno::NETDOWN, OsErrno::NETDOWN),
        (Errno::NETUNREACH, OsErrno::NETUNREACH),
        (Errno::NOBUFS, OsErrno::NOBUFS),
        (Errno::CONNREFUSED, OsErrno::CONNREFUSED),
        (Errno::HOSTUNREACH, OsErrno::HOSTUNREACH),
    ];
    for (ours, rustix) in pairs {
        assert_eq!(ours.raw(), rustix.raw_os_error(), "{rustix:?}");
        assert_eq!(errno(rustix), ours);
    }
}

#[test]
fn open_binds_probes_and_reports_the_library_gaps_elsewhere() {
    let mut socket = LinuxSocket::new();
    assert!(!socket.is_open());
    let probes = socket.open(&config(ipv4_any_port())).unwrap();
    assert!(socket.is_open());
    assert_eq!(probes.local.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(
        probes.local.port(),
        0,
        "getsockname reports the chosen port"
    );
    assert_eq!(probes.interface, None);
    assert_eq!(probes.dont_fragment, CapabilityState::Active);
    // Docker's default seccomp profile and an unconfined host allow
    // `sendmmsg`; a refusal would be `Unsupported` or `Denied`, never
    // absence.
    assert_eq!(probes.tx_batch, CapabilityState::Active);
    assert_eq!(probes.rx_batch, CapabilityState::Active);
    assert!(socket.batch);
    assert_eq!(probes.send_buffer, BufferSize::NOT_REQUESTED);
    assert_eq!(probes.recv_buffer, BufferSize::NOT_REQUESTED);
    assert_eq!(probes.multicast, None);
}

#[test]
fn open_ipv6_loopback_sets_v6only_and_dont_fragment() {
    let mut socket = LinuxSocket::new();
    let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
    match socket.open(&config(local)) {
        Ok(probes) => {
            assert!(probes.local.is_ipv6());
            assert_eq!(probes.dont_fragment, CapabilityState::Active);
            let fd = socket.fd.as_ref().unwrap();
            assert!(sockopt::ipv6_v6only(fd).unwrap());
        }
        // A container without IPv6 has no `::1`: a recorded skip.
        Err(OpenError::Os { operation, errno }) => {
            skip(&format!(
                "IPv6 loopback unavailable ({operation}: os error {errno})"
            ));
        }
        Err(other) => panic!("unexpected {other:?}"),
    }
}

/// Section 12, buffer sizes: the effective sizes are read back. A request
/// within `wmem_max` and `rmem_max` is met; one far above them is recorded
/// as `BelowRequest` with the effective size, unless the privileged
/// `_FORCE` form succeeded.
#[test]
fn buffer_sizes_are_read_back() {
    let small = NonZeroU32::new(64 * 1024).unwrap();
    let mut wanted = config(ipv4_any_port());
    wanted.send_buffer = Some(small);
    wanted.recv_buffer = Some(small);
    let mut socket = LinuxSocket::new();
    let probes = socket.open(&wanted).unwrap();
    for buffer in [probes.send_buffer, probes.recv_buffer] {
        assert_eq!(buffer.requested, Some(small));
        assert!(buffer.effective.unwrap() >= small.get());
        assert_eq!(buffer.state, CapabilityState::Active);
    }

    let huge = NonZeroU32::new(1 << 30).unwrap();
    wanted.send_buffer = Some(huge);
    wanted.recv_buffer = Some(huge);
    let probes = socket.open(&wanted).unwrap();
    for buffer in [probes.send_buffer, probes.recv_buffer] {
        let effective = buffer.effective.unwrap();
        assert_eq!(buffer.requested, Some(huge));
        if effective >= huge.get() {
            assert_eq!(buffer.state, CapabilityState::Active);
        } else {
            assert_eq!(
                buffer.state,
                CapabilityState::Fallback(Reason::BelowRequest { effective })
            );
        }
    }
    // Linux reports twice the set value; the read back of a met request is
    // twice the request, halved by the probe.
    let fd = socket.fd.as_ref().unwrap();
    let read = sockopt::socket_recv_buffer_size(fd).unwrap();
    assert_eq!(
        u32::try_from(read / 2).unwrap(),
        probes.recv_buffer.effective.unwrap()
    );
}

/// S3 review P3: a request above `c_int::MAX` never reaches `rustix`,
/// which would reject it with `EINVAL`; the largest valid request is set
/// and read back like any other.
#[test]
fn a_buffer_request_beyond_a_c_int_is_a_configuration_error() {
    let (socket, _) = open_ipv4();
    let fd = socket.fd.as_ref().unwrap();
    for (request, direction) in [(1_u32 << 31, Direction::Send), (u32::MAX, Direction::Recv)] {
        assert_eq!(
            buffer(fd, NonZeroU32::new(request), direction),
            Err(OpenError::InvalidConfig {
                field: direction.field(),
                value: u64::from(request),
            })
        );
    }
    let largest = NonZeroU32::new(MAX_BUFFER_REQUEST).unwrap();
    for direction in [Direction::Send, Direction::Recv] {
        let size = buffer(fd, Some(largest), direction).unwrap();
        let effective = size.effective.unwrap();
        assert_eq!(size.requested, Some(largest));
        if effective >= largest.get() {
            assert_eq!(size.state, CapabilityState::Active);
        } else {
            assert_eq!(
                size.state,
                CapabilityState::Fallback(Reason::BelowRequest { effective })
            );
        }
    }
}

/// `open` on an open socket closes the old descriptor before it binds
/// again: reopening on the same address succeeds without a `close` call,
/// which would fail with `EADDRINUSE` if the old descriptor were still
/// open. The port stays held by this socket until `open` itself closes
/// it, so a parallel test binding port 0 cannot take it in between (only
/// the instant inside `open`, between its close and its bind, is open to
/// that race).
#[test]
fn reopen_closes_the_old_descriptor_and_a_failed_open_keeps_none() {
    let (mut socket, local) = open_ipv4();
    // Binding the same address again fails while the first socket is
    // open; that open leaves no socket.
    let mut second = LinuxSocket::new();
    assert_eq!(
        second.open(&config(local)),
        Err(OpenError::Os {
            operation: "bind",
            errno: OsErrno::ADDRINUSE.raw_os_error(),
        })
    );
    assert!(!second.is_open());
    // Reopen without `close`: the old descriptor is closed first.
    let probes = socket.open(&config(local)).unwrap();
    assert_eq!(probes.local, local);
    assert!(socket.is_open());
    // The reopened socket is the one bound to `local`.
    let (mut peer, _) = open_ipv4();
    assert_eq!(
        peer.send(&RouteAddr::new(local), &[b"reopened"]),
        SendResult::Sent {
            sent: 1,
            error: None
        }
    );
    let mut buffer = [0_u8; 16];
    assert!(matches!(
        recv_one(&mut socket, &mut buffer),
        RecvResult::Datagram { len: 8, .. }
    ));
    socket.close();
    assert!(!socket.is_open());
}

#[test]
fn an_ipv6_group_needs_an_interface_index() {
    let mut wanted = config(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
    wanted.multicast = Some(MulticastConfig::new(
        "ff02::1:2".parse().unwrap(),
        InterfaceSel::Address(Ipv4Addr::LOCALHOST),
    ));
    let mut socket = LinuxSocket::new();
    match socket.open(&wanted) {
        Err(OpenError::InvalidConfig { field, .. }) => assert_eq!(field, "multicast.interface"),
        Err(OpenError::Os { operation, errno }) => {
            skip(&format!(
                "IPv6 loopback unavailable ({operation}: os error {errno})"
            ));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!socket.is_open());
}

#[test]
fn a_closed_socket_makes_no_call() {
    let mut socket = LinuxSocket::new();
    let route = RouteAddr::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
    assert_eq!(socket.send(&route, &[b"x"]), SendResult::Error(Errno::BADF));
    assert_eq!(socket.recv(&mut [0; 8]), RecvResult::Error(Errno::BADF));
    assert_eq!(socket.try_clone().err(), Some(Errno::BADF));
    assert_eq!(socket.send_counted(&route, &[b"x"]).calls, 0);
}

#[test]
fn an_idle_socket_would_block() {
    let (mut socket, _) = open_ipv4();
    assert_eq!(socket.recv(&mut [0; 64]), RecvResult::Error(Errno::AGAIN));
}

/// Loopback round trip at the seam, batched and single: bytes, order and
/// source address.
#[test]
fn batched_and_single_sends_arrive_in_order_with_their_source() {
    let (mut sender, from) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let payloads: [&[u8]; 3] = [b"one", b"two two", b"three three three"];
    for batch in [true, false] {
        sender.batch = batch;
        assert_eq!(
            sender.send_counted(&route, &payloads),
            CountedSend {
                result: SendResult::Sent {
                    sent: 3,
                    error: None
                },
                calls: if batch { 1 } else { 3 },
            }
        );
        for payload in payloads {
            let mut buffer = [0_u8; 64];
            assert_eq!(
                recv_one(&mut receiver, &mut buffer),
                RecvResult::Datagram {
                    len: payload.len(),
                    truncated: None,
                    source: Some(from),
                }
            );
            assert_eq!(buffer.get(..payload.len()).unwrap(), payload);
        }
    }
    assert_eq!(receiver.recv(&mut [0; 8]), RecvResult::Error(Errno::AGAIN));
}

/// A full batch of `SOCKETS_MAX_BATCH` datagrams in one `sendmmsg`.
#[test]
fn a_full_batch_is_one_call() {
    let (mut sender, _) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let bytes: Vec<[u8; 2]> = (0..BATCH)
        .map(|at| [u8::try_from(at).unwrap(), 0xAB])
        .collect();
    let datagrams: Vec<&[u8]> = bytes.iter().map(<[u8; 2]>::as_slice).collect();
    assert_eq!(
        sender.send(&route, &datagrams),
        SendResult::Sent {
            sent: BATCH,
            error: None
        }
    );
    for expected in &bytes {
        let mut buffer = [0_u8; 8];
        assert!(matches!(
            recv_one(&mut receiver, &mut buffer),
            RecvResult::Datagram { len: 2, .. }
        ));
        assert_eq!(buffer.get(..2).unwrap(), expected);
    }
}

/// Section 12, partial `sendmmsg`, provoked for real: a datagram above the
/// UDP limit of 65,535 bytes fails with `EMSGSIZE` after the first was
/// sent. `sendmmsg` returns the count and loses the error; the single send
/// path reports it.
#[test]
fn a_partial_sendmmsg_returns_the_count_and_loses_the_error() {
    let (mut sender, _) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let oversized = vec![0_u8; 70_000];
    let datagrams: [&[u8]; 3] = [b"first", &oversized, b"third"];

    // One op per `sendmmsg`, one per single `sendmsg`.
    sender.batch = true;
    assert_eq!(
        sender.send_counted(&route, &datagrams),
        CountedSend {
            result: SendResult::Sent {
                sent: 1,
                error: None
            },
            calls: 1,
        }
    );
    sender.batch = false;
    assert_eq!(
        sender.send_counted(&route, &datagrams),
        CountedSend {
            result: SendResult::Sent {
                sent: 1,
                error: Some(Errno::MSGSIZE)
            },
            calls: 2,
        }
    );
    // A failing head is the call's error in both paths, after one call.
    for batch in [true, false] {
        sender.batch = batch;
        assert_eq!(
            sender.send_counted(&route, &datagrams[1..]),
            CountedSend {
                result: SendResult::Error(Errno::MSGSIZE),
                calls: 1,
            }
        );
    }
    let mut buffer = [0_u8; 16];
    for _ in 0..2 {
        assert!(matches!(
            recv_one(&mut receiver, &mut buffer),
            RecvResult::Datagram { len: 5, .. }
        ));
        assert_eq!(buffer.get(..5).unwrap(), b"first");
    }
    assert_eq!(receiver.recv(&mut buffer), RecvResult::Error(Errno::AGAIN));
}

/// Section 4.4: `MSG_TRUNC` reports the true length of a datagram longer
/// than the buffer.
#[test]
fn a_long_datagram_reports_its_true_length() {
    let (mut sender, from) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let long = vec![7_u8; 9000];
    assert_eq!(
        sender.send(&route, &[&long]),
        SendResult::Sent {
            sent: 1,
            error: None
        }
    );
    let mut buffer = [0_u8; 257];
    assert_eq!(
        recv_one(&mut receiver, &mut buffer),
        RecvResult::Datagram {
            len: 257,
            truncated: Some(9000),
            source: Some(from),
        }
    );
}

/// Section 12, `ECONNREFUSED`: an unconnected UDP socket gets no ICMP
/// error without `IP_RECVERR` (S-9), so a send to a port nobody listens on
/// succeeds and nothing is reported later on either direction. The
/// `PeerError` mapping of a reported `ECONNREFUSED` is covered by the
/// scripted tests.
#[test]
fn a_closed_port_reports_nothing_on_an_unconnected_socket() {
    // Port 9 (discard) is below every ephemeral range: no other test's bind
    // of port 0 gets it, and the datagrams with it (karyos#1574).
    let closed = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let (mut socket, _) = open_ipv4();
    let route = RouteAddr::new(closed);
    for _ in 0..3 {
        assert_eq!(
            socket.send(&route, &[b"anyone?"]),
            SendResult::Sent {
                sent: 1,
                error: None
            }
        );
        assert_eq!(socket.recv(&mut [0; 16]), RecvResult::Error(Errno::AGAIN));
    }
}

/// `split`'s duplicate (3.10): both descriptors work, and closing one
/// leaves the other working.
#[test]
fn a_duplicate_outlives_the_closed_original() {
    let (mut original, from) = open_ipv4();
    let (mut peer, to) = open_ipv4();
    let mut duplicate = original.try_clone().unwrap();
    assert_eq!(duplicate.batch, original.batch);
    original.close();
    let route = RouteAddr::new(to);
    assert_eq!(
        original.send(&route, &[b"x"]),
        SendResult::Error(Errno::BADF)
    );
    assert_eq!(
        duplicate.send(&route, &[b"dup"]),
        SendResult::Sent {
            sent: 1,
            error: None
        }
    );
    let mut buffer = [0_u8; 8];
    assert_eq!(
        recv_one(&mut peer, &mut buffer),
        RecvResult::Datagram {
            len: 3,
            truncated: None,
            source: Some(from),
        }
    );
    // The duplicate receives on the shared socket as well.
    assert_eq!(
        peer.send(&RouteAddr::new(from), &[b"back"]),
        SendResult::Sent {
            sent: 1,
            error: None
        }
    );
    assert!(matches!(
        recv_one(&mut duplicate, &mut buffer),
        RecvResult::Datagram { len: 4, .. }
    ));
}

/// Section 4.5: the loopback route is measured (`lo` has an MTU of
/// 65,536); a destination the temporary socket cannot connect to, the
/// broadcast address without `SO_BROADCAST` (`EACCES`), is unmeasured.
#[test]
fn route_mtu_is_measured_on_loopback_and_none_when_connect_fails() {
    let (mut socket, local) = open_ipv4();
    let mtu = socket.route_mtu(&RouteAddr::new(local)).unwrap();
    assert!(mtu >= 1500, "loopback MTU {mtu}");
    let broadcast = SocketAddr::from((Ipv4Addr::BROADCAST, 9));
    assert_eq!(socket.route_mtu(&RouteAddr::new(broadcast)), None);
}

/// karyos#1706: the route MTU of a group is measured over the interface that
/// carries what the socket sends to it: here `lo`, by the address the socket is
/// bound to or by the interface it joined on, also on a duplicate. Two
/// interfaces of different MTU, and IPv6, are in the privileged gate.
#[test]
fn route_mtu_of_a_group_is_that_of_its_interface() {
    let read = |name: &str| {
        let text = std::fs::read_to_string(format!("/sys/class/net/lo/{name}")).unwrap();
        text.trim().parse::<u32>().unwrap()
    };
    let group = Ipv4Addr::new(239, 255, 81, 2);
    let route = RouteAddr::new(SocketAddr::from((group, 9)));
    // The kernel gives an IPv4 route at most 65,535, one less than `lo` has.
    let mtu = Some(read("mtu").min(u32::from(u16::MAX)));
    let (mut bound, _) = open_ipv4();
    assert_eq!(bound.route_mtu(&route), mtu, "bound");
    for interface in [
        InterfaceSel::Address(Ipv4Addr::LOCALHOST),
        InterfaceSel::Index(read("ifindex")),
    ] {
        let mut wanted = config(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        wanted.multicast = Some(MulticastConfig::new(group.into(), interface));
        let mut joined = LinuxSocket::new();
        joined.open(&wanted).unwrap();
        let mut duplicate = joined.try_clone().unwrap();
        for socket in [&mut joined, &mut duplicate] {
            assert_eq!(socket.route_mtu(&route), mtu, "{interface:?}");
        }
    }
}

/// Section 4.3 and 4.4: the data calls allocate nothing, batched, single
/// or receiving.
#[test]
fn data_calls_do_not_allocate() {
    let (mut sender, _) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let datagrams: [&[u8]; 4] = [b"a", b"bb", b"ccc", b"dddd"];
    let mut buffer = [0_u8; 64];
    let ((), allocations) = karyos_sys::alloc_count::count(|| {
        for batch in [true, false] {
            sender.batch = batch;
            assert!(matches!(
                sender.send(&route, &datagrams),
                SendResult::Sent {
                    sent: 4,
                    error: None
                }
            ));
            for _ in 0..4 {
                assert!(matches!(
                    recv_one(&mut receiver, &mut buffer),
                    RecvResult::Datagram { .. }
                ));
            }
        }
        assert_eq!(receiver.recv(&mut buffer), RecvResult::Error(Errno::AGAIN));
    });
    assert_eq!(allocations, 0);
}

/// How long a socket that must not receive a datagram is watched after the
/// socket that must receive it did: loopback delivery to every matching
/// socket happens in the same send, so a leak shows at once; the window
/// only covers scheduling.
const LEAK_WINDOW: Duration = Duration::from_millis(300);

/// The address of the host's interface toward a public route, for a second
/// interface beside loopback; `None` on a host with no such route.
fn lan_address() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match probe.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(address) if !address.is_loopback() => Some(address),
        _ => None,
    }
}

/// A Karyos socket bound to the wildcard address on `port` (0 for any),
/// joining `group` on the interface of `interface`; `None` when the host
/// cannot join there (recorded by the caller as a skip).
fn joined(port: u16, group: Ipv4Addr, interface: Ipv4Addr) -> Option<(LinuxSocket, u16)> {
    let mut wanted = config(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
    let mut multicast = MulticastConfig::new(group.into(), InterfaceSel::Address(interface));
    multicast.ttl = 1;
    multicast.loopback = true;
    wanted.multicast = Some(multicast);
    let mut socket = LinuxSocket::new();
    let probes = socket.open(&wanted).ok()?;
    Some((socket, probes.local.port()))
}

/// The negative control: a plain socket set up as the Karyos one is but
/// without `IP_MULTICAST_ALL` off, so the kernel's default (on) applies.
fn leaky(port: u16, group: Ipv4Addr, interface: Ipv4Addr) -> Option<OwnedFd> {
    let fd = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        Some(ipproto::UDP),
    )
    .ok()?;
    sockopt::set_socket_reuseaddr(&fd, true).ok()?;
    rustix::net::bind(&fd, &SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).ok()?;
    sockopt::set_ip_add_membership(&fd, &group, &interface).ok()?;
    Some(fd)
}

/// Whether `fd` receives a datagram within [`LEAK_WINDOW`].
fn leaky_receives(fd: &OwnedFd) -> bool {
    let mut buffer = [0_u8; 64];
    let start = Instant::now();
    while start.elapsed() < LEAK_WINDOW {
        if rustix::net::recv(fd, &mut buffer, RecvFlags::DONTWAIT).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Whether `socket` receives a datagram within [`LEAK_WINDOW`].
fn receives_within_window(socket: &mut LinuxSocket) -> bool {
    let mut buffer = [0_u8; 64];
    let start = Instant::now();
    while start.elapsed() < LEAK_WINDOW {
        if matches!(socket.recv(&mut buffer), RecvResult::Datagram { .. }) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Sends one datagram to `group` on `port`, out of the interface of
/// `interface`, looped back to this host's members.
fn send_to_group(group: Ipv4Addr, port: u16, interface: Ipv4Addr) -> bool {
    let Some((mut sender, _)) = joined(0, group, interface) else {
        return false;
    };
    let route = RouteAddr::new(SocketAddr::from((group, port)));
    matches!(
        sender.send(&route, &[b"path"]),
        SendResult::Sent {
            sent: 1,
            error: None
        }
    )
}

/// Owner item 12 (karyos#624): sockets bound to the wildcard address on one
/// port, each joining its own group, receive only their own group. The
/// negative control, a socket joined the same way with the kernel's
/// default `IP_MULTICAST_ALL`, receives the other group's datagram: the
/// leak the option prevents is real on this host, so the positive result
/// cannot pass vacuously.
#[test]
fn a_socket_receives_only_the_group_it_joined() {
    let Some(lan) = lan_address() else {
        skip("no interface toward a public route");
        return;
    };
    let (first, second) = (
        Ipv4Addr::new(239, 255, 62, 41),
        Ipv4Addr::new(239, 255, 62, 42),
    );
    let Some((mut own, port)) = joined(0, first, lan) else {
        skip("this host cannot join a group on its LAN interface");
        return;
    };
    let (mut other, _) = joined(port, second, lan).unwrap();
    let control = leaky(port, second, lan).unwrap();
    assert!(send_to_group(first, port, lan));
    let mut buffer = [0_u8; 64];
    assert!(matches!(
        recv_one(&mut own, &mut buffer),
        RecvResult::Datagram { len: 4, .. }
    ));
    assert!(
        leaky_receives(&control),
        "negative control: without the option the other group's datagram arrives"
    );
    assert!(
        !receives_within_window(&mut other),
        "a socket received a group it did not join"
    );
}

/// Owner item 12's two-interface proof (karyos#624): two sockets on one
/// port join the same group, one on loopback and one on the LAN interface;
/// a datagram sent out of loopback reaches the loopback path's socket only.
/// The negative control, joined on the LAN interface with the kernel's
/// default, receives it: a path socket without the option would count the
/// other path's datagrams.
#[test]
fn a_path_socket_receives_only_its_own_interface() {
    let Some(lan) = lan_address() else {
        skip("no interface toward a public route");
        return;
    };
    let group = Ipv4Addr::new(239, 255, 62, 43);
    let Some((mut loopback_path, port)) = joined(0, group, Ipv4Addr::LOCALHOST) else {
        skip("this host cannot join a group on loopback");
        return;
    };
    let Some((mut lan_path, _)) = joined(port, group, lan) else {
        skip("this host cannot join a group on its LAN interface");
        return;
    };
    let control = leaky(port, group, lan).unwrap();
    assert!(send_to_group(group, port, Ipv4Addr::LOCALHOST));
    let mut buffer = [0_u8; 64];
    assert!(matches!(
        recv_one(&mut loopback_path, &mut buffer),
        RecvResult::Datagram { len: 4, .. }
    ));
    assert!(
        leaky_receives(&control),
        "negative control: without the option the loopback datagram reaches the LAN path"
    );
    assert!(
        !receives_within_window(&mut lan_path),
        "the LAN path's socket received a datagram of the loopback path"
    );
}

/// Codex review of #1218 (karyos#624): a kernel without `IPV6_MULTICAST_ALL`
/// (`ENOPROTOOPT`, before Linux 4.20) keeps an IPv6 join, without the
/// isolation; an IPv4 socket, or any other error, still fails the open,
/// naming the option.
#[test]
fn an_ipv6_join_survives_a_kernel_without_ipv6_multicast_all() {
    let missing = || std::io::Error::from_raw_os_error(OsErrno::NOPROTOOPT.raw_os_error());
    assert_eq!(multicast_all_off(Err(missing()), true), Ok(()));
    assert!(matches!(
        multicast_all_off(Err(missing()), false),
        Err(OpenError::Os {
            operation: "setsockopt IP_MULTICAST_ALL",
            ..
        })
    ));
    let other = std::io::Error::from_raw_os_error(OsErrno::BADF.raw_os_error());
    assert!(matches!(
        multicast_all_off(Err(other), true),
        Err(OpenError::Os {
            operation: "setsockopt IPV6_MULTICAST_ALL",
            ..
        })
    ));
    assert_eq!(multicast_all_off(Ok(()), true), Ok(()));
}

/// Receives a batch into `results`, retrying `EAGAIN` until [`PATIENCE`]
/// runs out, like [`recv_one`].
fn recv_batch_some(
    socket: &mut LinuxSocket,
    slab: &mut [u8],
    stride: usize,
    results: &mut [RecvResult],
) -> usize {
    let start = Instant::now();
    loop {
        let filled = socket.recv_batch(slab, stride, results);
        match results.first() {
            Some(RecvResult::Error(Errno::AGAIN)) if filled == 1 && start.elapsed() < PATIENCE => {
                std::thread::yield_now();
            }
            _ => return filled,
        }
    }
}

/// Section 4.4 batched: one `recvmmsg` returns several datagrams in order,
/// each with its own source, length and truncation exactly as `recv`
/// reports them; a batch smaller than the queue leaves the rest for the
/// next call, and an empty queue is `EAGAIN`.
#[test]
fn a_batched_receive_returns_each_datagram_with_its_source() {
    let (mut first, from_first) = open_ipv4();
    let (mut second, from_second) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let long = vec![7_u8; 9000];
    let exact = vec![8_u8; 257];
    let sends: [(bool, &[u8]); 5] = [
        (true, b"one"),
        (false, b"two"),
        (true, &long),
        (false, &exact),
        (true, b"five"),
    ];
    for (from_first_socket, datagram) in sends {
        let socket = if from_first_socket {
            &mut first
        } else {
            &mut second
        };
        assert_eq!(
            socket.send(&route, &[datagram]),
            SendResult::Sent {
                sent: 1,
                error: None
            }
        );
    }
    let stride = 257;
    let mut slab = vec![0_u8; stride * 8];
    let mut results = [RecvResult::Error(Errno::INVAL); 8];
    // A partial batch: two slots of the five queued.
    assert_eq!(
        recv_batch_some(&mut receiver, &mut slab, stride, &mut results[..2]),
        2
    );
    assert_eq!(
        results[..2],
        [
            RecvResult::Datagram {
                len: 3,
                truncated: None,
                source: Some(from_first),
            },
            RecvResult::Datagram {
                len: 3,
                truncated: None,
                source: Some(from_second),
            },
        ]
    );
    assert_eq!(
        (&slab[..3], &slab[stride..stride + 3]),
        (&b"one"[..], &b"two"[..])
    );
    // The rest: truncation by MSG_TRUNC, a datagram that fills the slot.
    let filled = recv_batch_some(&mut receiver, &mut slab, stride, &mut results);
    assert_eq!(filled, 3);
    assert_eq!(
        results[..3],
        [
            RecvResult::Datagram {
                len: 257,
                truncated: Some(9000),
                source: Some(from_first),
            },
            RecvResult::Datagram {
                len: 257,
                truncated: Some(257),
                source: Some(from_second),
            },
            RecvResult::Datagram {
                len: 4,
                truncated: None,
                source: Some(from_first),
            },
        ]
    );
    assert_eq!(&slab[2 * stride..2 * stride + 4], b"five");
    assert_eq!(receiver.recv_batch(&mut slab, stride, &mut results), 1);
    assert_eq!(results[0], RecvResult::Error(Errno::AGAIN));
    // Nothing to fill makes no call; a closed socket is EBADF.
    assert_eq!(receiver.recv_batch(&mut slab, stride, &mut []), 0);
    receiver.close();
    assert_eq!(receiver.recv_batch(&mut slab, stride, &mut results), 1);
    assert_eq!(results[0], RecvResult::Error(Errno::BADF));
}

/// The batched receive of an IPv6 socket reports the IPv6 source, as
/// `recv` does.
#[test]
fn a_batched_receive_reports_an_ipv6_source() {
    let mut receiver = LinuxSocket::new();
    let Ok(probes) = receiver.open(&config(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))) else {
        skip("no IPv6 loopback");
        return;
    };
    let mut sender = LinuxSocket::new();
    let from = sender
        .open(&config(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))))
        .unwrap()
        .local;
    let route = RouteAddr::new(probes.local);
    assert!(matches!(
        sender.send(&route, &[b"six"]),
        SendResult::Sent { sent: 1, .. }
    ));
    let mut slab = [0_u8; 64];
    let mut results = [RecvResult::Error(Errno::INVAL); 1];
    assert_eq!(
        recv_batch_some(&mut receiver, &mut slab, 64, &mut results),
        1
    );
    assert_eq!(
        results[0],
        RecvResult::Datagram {
            len: 3,
            truncated: None,
            source: Some(from),
        }
    );
}

/// The batched receive does not allocate.
#[test]
fn a_batched_receive_does_not_allocate() {
    let (mut sender, from) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    let mut slab = vec![0_u8; 257 * 64];
    let mut results = [RecvResult::Error(Errno::INVAL); 64];
    for _ in 0..4 {
        assert_eq!(
            sender.send(&route, &[b"x"]),
            SendResult::Sent {
                sent: 1,
                error: None
            }
        );
    }
    let (filled, allocations) = karyos_sys::alloc_count::count_allocations(|| {
        recv_exactly(
            &mut receiver,
            &mut slab,
            257,
            &mut results,
            (64, 4),
            (b"x", from),
        )
    });
    assert_eq!((filled, allocations), (4, 0));
}

/// Receives exactly `want` datagrams in batches of at most `batch`
/// results, each checked to be a whole datagram of `payload` from `from`
/// in its slot of `slab`. Any other result (an error, or `EAGAIN` after
/// `PATIENCE`) fails the test instead of counting as progress. Allocates
/// nothing unless it fails.
fn recv_exactly(
    socket: &mut LinuxSocket,
    slab: &mut [u8],
    stride: usize,
    results: &mut [RecvResult],
    (batch, want): (usize, usize),
    (payload, from): (&[u8], SocketAddr),
) -> usize {
    let expected = RecvResult::Datagram {
        len: payload.len(),
        truncated: None,
        source: Some(from),
    };
    let mut received = 0;
    while received < want {
        let ask = batch.min(want - received);
        let filled = recv_batch_some(socket, slab, stride, &mut results[..ask]);
        assert!(filled > 0, "no result after {received} datagrams");
        for (index, result) in results[..filled].iter().enumerate() {
            assert_eq!(*result, expected, "result {index} after {received}");
            let slot = index * stride;
            assert_eq!(&slab[slot..slot + payload.len()], payload);
        }
        received += filled;
    }
    received
}

/// Steady state: once a warm-up batch has run, repeated batched receives,
/// full and then on an empty queue, allocate nothing.
#[test]
fn a_batched_receive_does_not_allocate_in_steady_state() {
    let (mut sender, from) = open_ipv4();
    let (mut receiver, to) = open_ipv4();
    let route = RouteAddr::new(to);
    for _ in 0..32 {
        assert_eq!(
            sender.send(&route, &[b"steady"]),
            SendResult::Sent {
                sent: 1,
                error: None
            }
        );
    }
    let stride = 257;
    let mut slab = vec![0_u8; stride * 8];
    let mut results = [RecvResult::Error(Errno::INVAL); 8];
    let datagram: (&[u8], SocketAddr) = (b"steady", from);
    let warm = recv_exactly(
        &mut receiver,
        &mut slab,
        stride,
        &mut results,
        (8, 8),
        datagram,
    );
    assert_eq!(warm, 8);
    let (filled, allocations) = karyos_sys::alloc_count::count(|| {
        let filled = recv_exactly(
            &mut receiver,
            &mut slab,
            stride,
            &mut results,
            (8, 24),
            datagram,
        );
        for _ in 0..4 {
            assert_eq!(receiver.recv_batch(&mut slab, stride, &mut results), 1);
            assert_eq!(results[0], RecvResult::Error(Errno::AGAIN));
        }
        filled
    });
    assert_eq!((filled, allocations), (24, 0));
}

/// ADR-0150: an endpoint that sends to groups without a join has the interface of
/// its address, and the TTL and the loopback that were asked for, in both
/// families. The unicast TTL stays.
#[test]
fn group_tx_sets_the_interface_the_ttl_and_the_loopback() {
    let lo = rustix::net::netdevice::name_to_index(
        rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).unwrap(),
        "lo",
    )
    .unwrap();
    for (ttl, loopback) in [(0, true), (1, true), (5, false), (255, true)] {
        let mut group_tx = GroupTx::new();
        group_tx.ttl = ttl;
        group_tx.loopback = loopback;

        let mut asked = config(ipv4_any_port());
        asked.group_tx = Some(group_tx);
        let mut socket = LinuxSocket::new();
        let probes = socket.open(&asked).unwrap();
        assert_eq!(probes.multicast, None, "it joins nothing");
        assert_eq!(probes.interface, Some(lo));
        let fd = socket.fd.as_ref().unwrap();
        assert_eq!(sockopt::ip_multicast_ttl(fd), Ok(u32::from(ttl)));
        assert_eq!(sockopt::ip_multicast_loop(fd), Ok(loopback));
        assert_eq!(sockopt::ip_ttl(fd), Ok(64));
        assert_eq!(
            socket.multicast_if,
            Some(MulticastIf {
                index: lo,
                address: Ipv4Addr::LOCALHOST,
            })
        );

        asked.local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let mut socket = LinuxSocket::new();
        match socket.open(&asked) {
            Ok(_) => {}
            Err(error) => {
                skip(&format!("no IPv6 loopback: {error}"));
                continue;
            }
        }
        let fd = socket.fd.as_ref().unwrap();
        assert_eq!(sockopt::ipv6_multicast_if(fd), Ok(lo));
        assert_eq!(sockopt::ipv6_multicast_hops(fd), Ok(u32::from(ttl)));
        assert_eq!(sockopt::ipv6_multicast_loop(fd), Ok(loopback));
        assert_eq!(socket.multicast_if, Some(MulticastIf::index(lo)));
        // A scope ID of a group has to name that interface.
        let group = |segment, scope| {
            std::net::SocketAddrV6::new(Ipv6Addr::new(segment, 0, 0, 0, 0, 0, 0, 1), 1, 0, scope)
        };
        for segment in [0xff12, 0xff15] {
            assert!(socket.serves_scope(&group(segment, 0)));
            assert!(socket.serves_scope(&group(segment, lo)));
            assert!(!socket.serves_scope(&group(segment, lo + 1)));
        }
    }
}

/// The interfaces on which this network namespace has joined `group`, by
/// `/proc/net/igmp`: a line for each interface, then an indented one for each of
/// its groups.
fn joined_on(group: Ipv4Addr) -> Vec<u32> {
    let wanted = format!("{:08X}", u32::from_ne_bytes(group.octets()));
    let table = std::fs::read_to_string("/proc/net/igmp").unwrap();
    let (mut on, mut found) = (0, Vec::new());
    for line in table.lines().skip(1) {
        let first = line.split_whitespace().next().unwrap_or("");
        if line.starts_with(char::is_whitespace) {
            if first == wanted {
                found.push(on);
            }
        } else {
            on = first.parse().unwrap();
        }
    }
    found
}

/// ADR-0158: an endpoint for a group that names no interface joins the group on the
/// one of the kernel's route to it, names it, and sends over it.
#[test]
fn a_group_without_an_interface_is_joined_on_the_one_that_is_reported() {
    let group = Ipv4Addr::new(239, 255, 62, 46);
    if crate::netlink::route_interface(group.into())
        .unwrap()
        .is_none()
    {
        skip("this host has no route to a group");
        return;
    }
    for interface in [
        InterfaceSel::Address(Ipv4Addr::UNSPECIFIED),
        InterfaceSel::Index(0),
    ] {
        let mut wanted = config(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        wanted.multicast = Some(MulticastConfig::new(group.into(), interface));
        let mut socket = LinuxSocket::new();
        let named = socket.open(&wanted).unwrap().interface.unwrap();
        assert_eq!(joined_on(group), [named], "{interface:?}");
        assert_eq!(socket.multicast_if, Some(MulticastIf::index(named)));
        assert_eq!(
            super::super::path_interface::route_interface(group.into()),
            Some(named)
        );
    }
}

/// The same for an IPv6 group: the membership and the sends have one interface, and a
/// scope that names another one is refused.
#[test]
fn an_ipv6_group_without_an_interface_keeps_the_one_of_its_route() {
    let group: Ipv6Addr = "ff15::62:46".parse().unwrap();
    let Ok(Some(route)) = crate::netlink::route_interface(group.into()) else {
        skip("this host has no route to an IPv6 group");
        return;
    };
    let mut wanted = config(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)));
    wanted.multicast = Some(MulticastConfig::new(group.into(), InterfaceSel::Index(0)));
    let mut socket = LinuxSocket::new();
    assert_eq!(socket.open(&wanted).unwrap().interface, Some(route));
    assert_eq!(socket.multicast_if, Some(MulticastIf::index(route)));
    let table = std::fs::read_to_string("/proc/net/igmp6").unwrap();
    let wide: String = group.octets().iter().map(|b| format!("{b:02x}")).collect();
    let on: Vec<u32> = table
        .lines()
        .filter(|line| line.contains(&wide))
        .map(|line| line.split_whitespace().next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(on, [route]);
    let link_local = |scope| {
        let group = Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0, 1);
        socket.serves_scope(&std::net::SocketAddrV6::new(group, 1, 0, scope))
    };
    assert!(link_local(0) && link_local(route));
    assert!(!link_local(route + 1), "it leaves over another interface");
}

/// Only a route decides, and only a process without netlink leaves the choice to the
/// kernel. Every other failure refuses the open and names its cause.
#[test]
fn a_lookup_of_the_route_that_fails_refuses_the_open() {
    let refused = |operation, errno: OsErrno| {
        Err(OpenError::Os {
            operation,
            errno: errno.raw_os_error(),
        })
    };
    let socket = |errno: OsErrno| NetlinkError::Os {
        operation: "netlink_socket",
        errno: errno.raw_os_error(),
    };
    let request = "netlink RTM_GETROUTE";
    assert_eq!(routed_interface(Ok(Some(7))), Ok(7));
    assert_eq!(routed_interface(Ok(None)), refused(request, OsErrno::NODEV));
    for absent in [OsErrno::AFNOSUPPORT, OsErrno::PROTONOSUPPORT] {
        assert_eq!(routed_interface(Err(socket(absent))), Ok(0));
    }
    assert_eq!(
        routed_interface(Err(socket(OsErrno::PERM))),
        refused("netlink_socket", OsErrno::PERM)
    );
    let kernel = NetlinkError::Kernel {
        errno: OsErrno::ACCESS.raw_os_error(),
    };
    assert_eq!(
        routed_interface(Err(kernel)),
        refused(request, OsErrno::ACCESS)
    );
    for unusable in [NetlinkError::Incomplete, NetlinkError::Malformed] {
        assert_eq!(
            routed_interface(Err(unusable)),
            refused(request, OsErrno::IO)
        );
    }
}

/// With the unspecified address nothing is chosen, unless a scope ID names an
/// interface. The kernel then follows the scope ID of a link-local group and
/// ignores that of a wider one, which is refused.
#[test]
fn group_tx_leaves_the_interface_of_an_unspecified_address_to_the_kernel() {
    let mut asked = config(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    asked.group_tx = Some(GroupTx::new());
    let mut socket = LinuxSocket::new();
    assert_eq!(socket.open(&asked).unwrap().interface, None);
    assert_eq!(socket.multicast_if, None);

    asked.local = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    if let Err(error) = socket.open(&asked) {
        skip(&format!("no IPv6: {error}"));
        return;
    }
    assert_eq!(socket.multicast_if, None);
    let group =
        |segment| std::net::SocketAddrV6::new(Ipv6Addr::new(segment, 0, 0, 0, 0, 0, 0, 1), 1, 0, 1);
    assert!(socket.serves_scope(&group(0xff12)));
    assert!(!socket.serves_scope(&group(0xff15)));

    asked.local = SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 1));
    socket.open(&asked).unwrap();
    assert_eq!(socket.multicast_if, Some(MulticastIf::index(1)));
    assert!(socket.serves_scope(&group(0xff15)));
}

/// The kernel takes all of 127.0.0.0/8 as its own, for a bind and for
/// `IP_MULTICAST_IF` by address, and `lo` has only one address of it. An address
/// that no interface has is refused by name. A join by it stays as it was.
#[test]
fn group_tx_refuses_an_ipv4_address_that_is_only_routed_here() {
    let address = Ipv4Addr::new(127, 45, 67, 89);
    let mut asked = config(SocketAddr::from((address, 0)));
    let mut socket = LinuxSocket::new();
    let _ = socket.open(&asked).unwrap();
    asked.group_tx = Some(GroupTx::new());
    assert_eq!(
        socket.open(&asked),
        Err(OpenError::InvalidConfig {
            field: "group_tx.interface",
            value: 0,
        })
    );
    assert!(!socket.is_open());

    asked.group_tx = None;
    let group = IpAddr::V4(Ipv4Addr::new(239, 255, 45, 67));
    asked.multicast = Some(MulticastConfig::new(group, InterfaceSel::Address(address)));
    // The kernel finds an interface for it, and nobody says which: no guess.
    assert_eq!(socket.open(&asked).unwrap().interface, None);
    assert_eq!(socket.multicast_if, Some(MulticastIf { index: 0, address }));
}

/// An address that no interface has and no local route covers (RFC 5737, RFC 3849):
/// the bind refuses it before the interface is looked for, and a sender to groups
/// gets the same refusal by name, at the open and at a reopen. Another endpoint
/// gets the error of the bind, and so does a sender whose port is taken.
#[test]
fn group_tx_names_an_address_that_cannot_be_bound() {
    use crate::backend::{InstanceId, TxReport};
    use crate::sockets::endpoint::SocketsEndpoint;

    let refused = Err(OpenError::InvalidConfig {
        field: "group_tx.interface",
        value: 0,
    });
    let mut sender = config(ipv4_any_port());
    sender.group_tx = Some(GroupTx::new());
    for address in [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99)),
    ] {
        let mut asked = config(SocketAddr::new(address, 0));
        match LinuxSocket::new().open(&asked).map(|_| ()) {
            Err(OpenError::Os {
                operation: "bind",
                errno,
            }) if errno == OsErrno::ADDRNOTAVAIL.raw_os_error() => {}
            other => {
                skip(&format!("{address} is not refused by the bind: {other:?}"));
                continue;
            }
        }
        asked.group_tx = Some(GroupTx::new());
        assert_eq!(LinuxSocket::new().open(&asked).map(|_| ()), refused);

        let mut endpoint =
            SocketsEndpoint::open(&sender, InstanceId::FIRST, LinuxSocket::new()).unwrap();
        while endpoint.reset(&mut TxReport::new()).more {}
        assert_eq!(endpoint.reopen(&asked).map(|_| ()), refused);
    }

    let taken = std::net::UdpSocket::bind(ipv4_any_port()).unwrap();
    sender.local = taken.local_addr().unwrap();
    assert_eq!(
        LinuxSocket::new().open(&sender).map(|_| ()),
        Err(OpenError::Os {
            operation: "bind",
            errno: OsErrno::ADDRINUSE.raw_os_error(),
        })
    );
}

/// An index that no interface has, unless somebody asked for exactly this one: it is the
/// highest there can be. The kernel counts up from 1 and uses no index again before it
/// gets there, so a host that makes many interfaces reaches a smaller number.
const NO_INTERFACE: u32 = i32::MAX as u32;

/// A scope ID that names an interface without the address, or none at all, is
/// refused by name: never another interface.
#[test]
fn group_tx_refuses_an_interface_that_has_not_the_address() {
    for ip in [Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED] {
        let mut asked = config(SocketAddr::from((ip, 0)));
        asked.group_tx = Some(GroupTx::new());
        if let Err(error) = LinuxSocket::new().open(&asked) {
            skip(&format!("no IPv6 loopback: {error}"));
            return;
        }
        asked.local = SocketAddr::V6(std::net::SocketAddrV6::new(ip, 0, 0, NO_INTERFACE));
        let mut socket = LinuxSocket::new();
        assert_eq!(
            socket.open(&asked),
            Err(OpenError::InvalidConfig {
                field: "group_tx.interface",
                value: u64::from(NO_INTERFACE),
            }),
            "{ip}"
        );
        assert!(!socket.is_open());
    }
}

/// ADR-0158: an endpoint bound to an interface names it, whether or not it asked for
/// an address, and has its traffic there. One without a device says nothing of it.
#[test]
fn an_endpoint_is_bound_to_its_device() {
    let lo = NonZeroU32::new(inet_owner(Ipv4Addr::LOCALHOST).unwrap().unwrap()).unwrap();
    let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    for local in [ipv4_any_port(), any] {
        let mut asked = config(local);
        asked.device = Some(lo);
        let mut socket = LinuxSocket::new();
        // Again on a new descriptor: a reopen needs no more rights than the open.
        for _ in 0..2 {
            let probes = socket.open(&asked).unwrap();
            assert_eq!(probes.device_binding, CapabilityState::Active);
            assert_eq!(probes.interface, Some(lo.get()));
            assert_eq!(probes.local.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_ne!(probes.local.port(), 0);
            let (mut peer, to) = open_ipv4();
            let route = RouteAddr::new(to);
            let sent = SendResult::Sent {
                sent: 1,
                error: None,
            };
            assert_eq!(socket.send(&route, &[b"karyos"]), sent);
            let mut buffer = [0; 16];
            let RecvResult::Datagram { source, .. } = recv_one(&mut peer, &mut buffer) else {
                panic!("nothing came");
            };
            assert_eq!(source, Some(probes.local));
            socket.close();
        }
    }
    let probes = LinuxSocket::new().open(&config(ipv4_any_port())).unwrap();
    assert_eq!(probes.device_binding, CapabilityState::NotRequested);
    assert_eq!(probes.interface, None);
}

/// An interface that does not exist is no reason to open without it.
#[test]
fn an_unknown_device_fails_the_open() {
    for (index, operation) in [
        (i32::MAX.unsigned_abs(), "ioctl SIOCGIFNAME"),
        (u32::MAX, "setsockopt SO_BINDTOIFINDEX"),
    ] {
        let mut asked = config(ipv4_any_port());
        asked.device = NonZeroU32::new(index);
        let mut socket = LinuxSocket::new();
        let refused = OpenError::Os {
            operation,
            errno: OsErrno::NODEV.raw_os_error(),
        };
        assert_eq!(socket.open(&asked), Err(refused));
        assert!(!socket.is_open());
    }
}

/// Without a yes to the look for the device the open fails, whatever the reason.
#[test]
fn a_device_that_cannot_be_looked_up_fails_the_open() {
    assert_eq!(device_found(Ok(())), Ok(()));
    for error in [OsErrno::NODEV, OsErrno::NXIO, OsErrno::PERM, OsErrno::NOTTY] {
        let refused = OpenError::Os {
            operation: "ioctl SIOCGIFNAME",
            errno: error.raw_os_error(),
        };
        assert_eq!(device_found(Err(error)), Err(refused));
    }
}

/// Only a host that cannot bind, or refuses the right, leaves the address alone.
#[test]
fn a_refused_binding_is_a_fallback_with_its_reason() {
    let after = |errno: OsErrno| device_binding(Err(errno.into()));
    for error in [OsErrno::PERM, OsErrno::ACCESS] {
        let errno = error.raw_os_error();
        let reason = Reason::Denied { errno };
        assert_eq!(after(error), Ok(CapabilityState::Fallback(reason)));
    }
    for error in [OsErrno::NOPROTOOPT, OsErrno::NOSYS] {
        let errno = error.raw_os_error();
        let reason = Reason::Unsupported { errno };
        assert_eq!(after(error), Ok(CapabilityState::Fallback(reason)));
    }
    for error in [OsErrno::NODEV, OsErrno::INVAL, OsErrno::NOMEM] {
        assert!(after(error).is_err(), "{error:?}");
    }
}
