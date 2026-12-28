// SPDX-License-Identifier: Apache-2.0

//! The AF_XDP endpoint over [`ScriptedXsk`], and over a real socket on the
//! loopback interface in generic mode with the `xdp` feature on Linux.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests and their helpers, as ADR-0007 allows"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};

use super::*;
use crate::backend::{Authority, RxDropReason, TxOptions};
use crate::xdp::headers::{Addressing, write_headers};
use crate::xdp::scripted::ScriptedXsk;

const FRAME: u32 = 2048;
const TX: u16 = 8;
const RX: u32 = 8;
const MAC_LOCAL: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_PEER: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn nz(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).unwrap()
}

fn local() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 5000))
}

fn peer() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 6000))
}

fn config(local: SocketAddr, local_mac: [u8; 6]) -> XdpEndpointConfig {
    XdpEndpointConfig {
        local,
        local_mac,
        mtu: 1500,
        max_datagram: nz(1408),
        max_queues: nz(2),
        max_routes: nz(2),
        max_batch: nz(16),
        hop_limit: 64,
        path: PathId::new(1),
    }
}

struct Fixture<O: XskOps> {
    endpoint: XdpEndpoint<O>,
    queue: TxQueueId,
}

fn fixture_over<O: XskOps>(
    xsk: O,
    local: SocketAddr,
    local_mac: [u8; 6],
    to: SocketAddr,
    next_hop: [u8; 6],
    max_pending: u16,
) -> Fixture<O> {
    let mut endpoint = XdpEndpoint::open(
        config(local, local_mac),
        InstanceId::new(NonZeroU32::MIN),
        xsk,
    )
    .unwrap();
    let route = endpoint.add_route(to, next_hop).unwrap();
    let queue = endpoint
        .open_queue(TxQueueConfig {
            authority: Authority::new(NonZeroU64::MIN),
            route,
            max_pending: nz(max_pending),
            etf: None,
        })
        .unwrap();
    Fixture { endpoint, queue }
}

fn fixture() -> Fixture<ScriptedXsk> {
    fixture_over(
        ScriptedXsk::new(FRAME, TX, RX, 8),
        local(),
        MAC_LOCAL,
        peer(),
        MAC_PEER,
        TX,
    )
}

struct Permit;

impl SenderGate for Permit {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        match NonZeroU16::new(u16::try_from(candidate.tokens.len()).unwrap()) {
            Some(count) => GateDecision::Permit { count },
            None => GateDecision::Deny,
        }
    }
}

#[derive(Default, Debug)]
struct Events(Vec<TxEvent>);

impl CompletionHandler for Events {
    fn event(&mut self, event: TxEvent) {
        self.0.push(event);
    }
}

#[derive(Default)]
struct Sink {
    datagrams: Vec<(Vec<u8>, SocketAddr)>,
    drops: Vec<RxDrop>,
}

impl RxHandler for Sink {
    fn datagram(&mut self, datagram: RxDatagram<'_>) -> ControlFlow<()> {
        self.datagrams
            .push((datagram.bytes().to_vec(), datagram.source()));
        ControlFlow::Continue(())
    }

    fn dropped(&mut self, drop: RxDrop) {
        self.drops.push(drop);
    }
}

fn send<O: XskOps>(fixture: &mut Fixture<O>, payload: &[u8], token: u64) -> TxTicket {
    let mut frame = fixture
        .endpoint
        .claim_tx(fixture.queue, payload.len())
        .unwrap();
    frame.bytes_mut().copy_from_slice(payload);
    frame
        .commit(Commit {
            len: payload.len(),
            token: SenderToken::new(token),
            options: TxOptions::none(),
        })
        .map_err(|rejected| rejected.error)
        .unwrap()
}

fn request(queue: TxQueueId) -> FlushRequest {
    FlushRequest {
        queue,
        max_datagrams: nz(64),
        max_bytes: u32::MAX,
    }
}

fn budget() -> Budget {
    Budget::new(64, u64::MAX, 4)
}

fn drain(report: &mut TxReport) -> Vec<TxEntry> {
    std::iter::from_fn(|| report.pop_front()).collect()
}

#[test]
fn a_datagram_goes_out_with_its_headers_and_is_released_by_its_completion() {
    let mut f = fixture();
    let ticket = send(&mut f, b"karyos", 7);
    let mut report = TxReport::new();
    let outcome = f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
    assert_eq!(outcome.stop, FlushStop::Exposed);
    assert_eq!(outcome.submitted, 1);
    assert_eq!(
        drain(&mut report)[0].outcome,
        TxItemOutcome::Submitted {
            release: Release::Deferred
        }
    );
    assert_eq!(
        f.endpoint.xsk().unwrap().kicks(),
        1,
        "need_wakeup is set: one kick"
    );
    let xsk = f.endpoint.xsk_mut().unwrap();
    xsk.transmit();
    let (_, bytes) = xsk.sent()[0].clone();
    // The kernel reads a valid frame: it validates back on the peer.
    match headers::validate(&bytes, peer(), MAC_PEER, 1408) {
        Checked::Datagram {
            offset,
            len,
            source,
        } => {
            assert_eq!(&bytes[offset..offset + len], b"karyos");
            assert_eq!(source, local());
        }
        other => panic!("{other:?}"),
    }
    let mut events = Events::default();
    f.endpoint.poll_completions(budget(), &mut events);
    assert_eq!(
        events.0,
        vec![TxEvent::Released {
            id: ticket.id(),
            token: SenderToken::new(7)
        }],
        "a release and no send result"
    );
    assert_eq!(f.endpoint.submitted(), 0);
}

#[test]
fn a_completion_that_is_not_a_release_is_not_treated_as_one() {
    let mut f = fixture();
    send(&mut f, b"one", 1);
    let mut report = TxReport::new();
    f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
    drain(&mut report);
    // An address naming no Submitted frame: an RX frame's.
    let rx_frame = u64::from(TX) * u64::from(FRAME);
    f.endpoint.xsk_mut().unwrap().complete_addr(rx_frame);
    let mut events = Events::default();
    f.endpoint.poll_completions(budget(), &mut events);
    assert!(events.0.is_empty(), "nothing released");
    assert_eq!(f.endpoint.counters().invalid_completions, 1);
    assert_eq!(
        f.endpoint.xsk().unwrap().tx_kernel_owned(),
        1,
        "still the kernel's"
    );
    assert_eq!(
        f.endpoint.failure(),
        Some(BackendFailure::Invariant {
            operation: "xsk_completion"
        })
    );
    // The real completion of the quarantined frame infers no release.
    f.endpoint.xsk_mut().unwrap().transmit();
    f.endpoint.poll_completions(budget(), &mut events);
    assert!(events.0.is_empty());
    // A misaligned address is not a release either.
    let mut g = fixture();
    send(&mut g, b"two", 2);
    g.endpoint.flush(request(g.queue), &mut Permit, &mut report);
    drain(&mut report);
    g.endpoint.xsk_mut().unwrap().complete_addr(1);
    g.endpoint.poll_completions(budget(), &mut events);
    assert!(events.0.is_empty());
}

#[test]
fn a_kernel_owned_frame_is_never_claimed_or_written() {
    let mut f = fixture();
    let sent = send(&mut f, b"held", 1);
    let mut report = TxReport::new();
    f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
    drain(&mut report);
    for token in 0..u64::from(TX - 1) {
        let ticket = send(&mut f, b"x", token);
        assert_ne!(ticket.id().slot(), sent.id().slot());
    }
    assert!(f.endpoint.claim_tx(f.queue, 1).is_err());
    assert_eq!(f.endpoint.xsk().unwrap().touches_while_owned(), 0);
}

fn frame_to_local(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0_u8; 256];
    let header = headers::header_len(&local());
    frame[header..header + payload.len()].copy_from_slice(payload);
    let addressing = Addressing {
        source_mac: MAC_PEER,
        destination_mac: MAC_LOCAL,
        source: peer(),
        destination: local(),
        hop_limit: 64,
    };
    let len = write_headers(&mut frame, &addressing, payload.len()).unwrap();
    frame.truncate(len);
    frame
}

#[test]
fn a_received_frame_is_validated_lent_and_its_frame_reposted() {
    let mut f = fixture();
    let xsk = f.endpoint.xsk_mut().unwrap();
    assert!(xsk.receive(&frame_to_local(b"inbound")));
    let mut corrupt = frame_to_local(b"bad");
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    assert!(xsk.receive(&corrupt));
    xsk.push_rx_desc(RxDesc { addr: 0, len: 64 });
    let mut sink = Sink::default();
    let outcome = f.endpoint.poll_rx(budget(), &mut sink);
    assert_eq!(outcome.delivered, 1);
    assert_eq!(outcome.dropped, 1);
    assert_eq!(sink.datagrams, vec![(b"inbound".to_vec(), peer())]);
    assert_eq!(sink.drops[0].reason, RxDropReason::Checksum);
    assert_eq!(
        f.endpoint.counters().invalid_rx,
        1,
        "a TX frame address is never lent"
    );
    assert_eq!(
        f.endpoint.xsk().unwrap().rx_posted(),
        RX,
        "every frame back in the fill ring"
    );
}

#[test]
fn teardown_reports_unknown_and_leaves_no_owned_frame() {
    let mut f = fixture();
    send(&mut f, b"sent", 1);
    let mut report = TxReport::new();
    f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
    drain(&mut report);
    send(&mut f, b"pending", 2);
    let teardown = f.endpoint.retire(&mut report);
    assert_eq!(
        teardown,
        Teardown::Complete {
            returned: 1,
            unknown: 1,
            kernel_owned_frames: 1
        }
    );
    let outcomes: Vec<_> = drain(&mut report)
        .into_iter()
        .map(|entry| entry.outcome)
        .collect();
    assert_eq!(
        outcomes,
        vec![
            TxItemOutcome::Returned {
                reason: ReturnReason::Reset
            },
            TxItemOutcome::Unknown
        ]
    );
    assert!(f.endpoint.xsk().is_none(), "the socket core is gone");
    assert!(matches!(
        f.endpoint.claim_tx(f.queue, 1),
        Err(ClaimError::NotActive)
    ));
}

#[test]
fn retire_reports_quarantined_items_unknown_and_refuses_new_work() {
    let mut f = fixture();
    send(&mut f, b"one", 1);
    let mut report = TxReport::new();
    f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
    drain(&mut report);
    // An invalid completion quarantines the submitted item.
    f.endpoint.xsk_mut().unwrap().complete_addr(1);
    f.endpoint
        .poll_completions(budget(), &mut Events::default());
    // A full report keeps the retirement going: nothing new is accepted.
    let teardown = f.endpoint.retire(&mut report);
    assert_eq!(
        teardown,
        Teardown::Complete {
            returned: 0,
            unknown: 1,
            kernel_owned_frames: 1
        }
    );
    assert_eq!(drain(&mut report)[0].outcome, TxItemOutcome::Unknown);
}

#[test]
fn rx_admits_only_what_fits_the_byte_and_op_budget() {
    let mut f = fixture();
    let xsk = f.endpoint.xsk_mut().unwrap();
    for _ in 0..3 {
        assert!(xsk.receive(&frame_to_local(b"0123456789")));
    }
    let mut sink = Sink::default();
    let none = f.endpoint.poll_rx(Budget::new(64, u64::MAX, 0), &mut sink);
    assert_eq!(none.stop, RxStop::Budget);
    assert_eq!(none.delivered, 0);
    // Room for one largest payload (1408) but not two.
    let one = f.endpoint.poll_rx(Budget::new(64, 1417, 4), &mut sink);
    assert_eq!(one.delivered, 1);
    assert!(one.spent.bytes <= 1417);
}

#[test]
fn the_frame_bound_of_design_6_1_is_checked() {
    let mut big = config(local(), MAC_LOCAL);
    // 42 header bytes and the 256 byte RX headroom in a 2048 byte frame.
    big.max_datagram = nz(2048 - 256 - 42 + 1);
    big.mtu = 9000;
    assert!(
        XdpEndpoint::open(
            big,
            InstanceId::new(NonZeroU32::MIN),
            ScriptedXsk::new(FRAME, TX, RX, 8)
        )
        .is_err()
    );
    let mut mtu = config(local(), MAC_LOCAL);
    mtu.mtu = 1000;
    assert!(
        XdpEndpoint::open(
            mtu,
            InstanceId::new(NonZeroU32::MIN),
            ScriptedXsk::new(FRAME, TX, RX, 8)
        )
        .is_err()
    );
}

#[test]
fn flush_completions_and_rx_do_not_allocate() {
    let mut f = fixture();
    send(&mut f, b"a", 1);
    let mut report = TxReport::new();
    let (_, allocations) = karyos_sys::alloc_count::count_allocations(|| {
        f.endpoint.flush(request(f.queue), &mut Permit, &mut report)
    });
    assert_eq!(allocations, 0);
    drain(&mut report);
    f.endpoint.xsk_mut().unwrap().transmit();
    let mut events = Events(Vec::with_capacity(4));
    let (_, allocations) = karyos_sys::alloc_count::count_allocations(|| {
        f.endpoint.poll_completions(budget(), &mut events)
    });
    assert_eq!(allocations, 0);
    f.endpoint
        .xsk_mut()
        .unwrap()
        .receive(&frame_to_local(b"in"));
    let mut sink = Sink {
        datagrams: Vec::with_capacity(4),
        drops: Vec::with_capacity(4),
    };
    sink.datagrams.push((Vec::with_capacity(8), peer()));
    sink.datagrams.clear();
    let mut counting = Counting(0);
    let (_, allocations) =
        karyos_sys::alloc_count::count_allocations(|| f.endpoint.poll_rx(budget(), &mut counting));
    assert_eq!(allocations, 0);
    assert_eq!(counting.0, 1);
}

struct Counting(u32);

impl RxHandler for Counting {
    fn datagram(&mut self, _: RxDatagram<'_>) -> ControlFlow<()> {
        self.0 += 1;
        ControlFlow::Continue(())
    }

    fn dropped(&mut self, _: RxDrop) {}
}

/// The real socket on `lo`, generic XDP: a datagram the endpoint sends to
/// its own address leaves through the TX ring, loops back, is redirected
/// by the program to the socket and arrives through the RX ring. Needs `CAP_NET_RAW`, `CAP_NET_ADMIN`,
/// `CAP_BPF`; skipped where missing unless `KARYOS_XDP_REQUIRED` is set.
#[cfg(all(feature = "xdp", target_os = "linux"))]
mod kernel {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::xdp::attach::{AttachMode, XdpAttachment};
    use crate::xdp::ring::{OsXsk, XskSizes};

    /// The kernel tests that map a UMEM run one at a time: the UMEM byte
    /// count they check is process wide.
    static UMEM: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn umem_lock() -> std::sync::MutexGuard<'static, ()> {
        UMEM.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn required() -> bool {
        std::env::var_os("KARYOS_XDP_REQUIRED").is_some()
    }

    fn lo() -> u32 {
        rustix::net::netdevice::name_to_index(
            rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::DGRAM,
                None,
            )
            .unwrap(),
            "lo",
        )
        .unwrap()
    }

    /// A socket on queue 0 of `lo`, or `None`, reported as a skip, where
    /// AF_XDP is missing and not required. The kernel gives a queue back in
    /// deferred work after the socket on it is closed
    /// (`xp_release_deferred`), so a bind right after another test's teardown
    /// can answer `EBUSY` for some milliseconds: it is tried again, for that
    /// error only and two seconds at most.
    fn open_lo(tx_frames: u16) -> Option<OsXsk> {
        let sizes = XskSizes {
            frame_len: FRAME,
            tx_frames,
            rx_frames: RX,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match OsXsk::open(lo(), 0, sizes) {
                Ok(xsk) => return Some(xsk),
                Err(crate::backend::OpenError::Os {
                    operation: "xsk_bind",
                    errno: 16,
                }) if Instant::now() < deadline => {
                    // The UMEM of a failed try is given back in deferred work
                    // too: tries without a pause run into the memlock limit.
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    assert!(!required(), "AF_XDP is required here: {error}");
                    crate::test_skip::skipped("xdp", format_args!("AF_XDP unavailable: {error}"));
                    return None;
                }
            }
        }
    }

    #[test]
    fn a_datagram_loops_through_the_copy_mode_backend_and_teardown_releases_the_umem() {
        let _umem = umem_lock();
        let ifindex = lo();
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 47_001));
        // The port reservation socket of design 7.6.
        let reservation = UdpSocket::bind(local).unwrap();
        let Some(xsk) = open_lo(TX) else {
            return;
        };
        let mut attachment = match XdpAttachment::attach(ifindex, AttachMode::Generic, &[local]) {
            Ok(attachment) => attachment,
            Err(error) if !required() => {
                crate::test_skip::skipped("xdp", format_args!("XDP attach unavailable: {error}"));
                return;
            }
            Err(error) => panic!("attach: {error}"),
        };
        assert!(attachment.is_linked(), "a bpf_link, never a netlink attach");
        attachment.set_socket(0, xsk.socket()).unwrap();
        let umem = xsk.umem_len();
        assert!(umem > 0);
        // lo has the all zero MAC.
        let mut f = fixture_over(xsk, local, [0; 6], local, [0; 6], TX);
        // To ourselves: TX ring, lo, the program, the RX ring.
        let ticket = send(&mut f, b"through xdp", 1);
        let mut report = TxReport::new();
        let outcome = f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
        assert_eq!(outcome.submitted, 1, "{outcome:?}");
        drain(&mut report);
        let mut events = Events::default();
        let mut sink = Sink::default();
        let deadline = Instant::now() + Duration::from_secs(5);
        while (events.0.is_empty() || sink.datagrams.is_empty()) && Instant::now() < deadline {
            f.endpoint.poll_completions(budget(), &mut events);
            f.endpoint.poll_rx(budget(), &mut sink);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            events.0,
            vec![TxEvent::Released {
                id: ticket.id(),
                token: SenderToken::new(1)
            }]
        );
        assert_eq!(
            sink.datagrams,
            vec![(b"through xdp".to_vec(), local)],
            "drops: {:?}",
            sink.drops
        );

        // A frame the backend sends on `lo` to an address the program
        // passes is transmitted and released, but in generic mode the
        // kernel does not deliver such a self-transmitted skb to an
        // ordinary socket (no IP or UDP error counter moves): the kernel
        // stack's acceptance of these headers is checked on a veth pair
        // with the release work of #643, not here.
        // Teardown: no frame owned, the UMEM unmapped.
        let before = karyos_sys::xsk_map::live_umem_bytes();
        assert!(before >= u64::try_from(umem).unwrap());
        attachment.unset_socket(0).unwrap();
        let teardown = f.endpoint.retire(&mut report);
        assert!(
            matches!(
                teardown,
                Teardown::Complete {
                    kernel_owned_frames: 0,
                    unknown: 0,
                    ..
                }
            ),
            "{teardown:?}"
        );
        assert_eq!(
            karyos_sys::xsk_map::live_umem_bytes(),
            before - u64::try_from(umem).unwrap(),
            "the UMEM is unmapped by teardown"
        );
        drop(attachment);
        drop(reservation);
    }

    /// Minimal rtnetlink writes for the test environment only: a veth pair,
    /// links up, IPv4 addresses. Never part of the backend, whose adapter
    /// is read-only (ADR-0038).
    mod veth {
        use rustix::net::netlink::SocketAddrNetlink;
        use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

        fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&u16::try_from(4 + payload.len()).unwrap().to_ne_bytes());
            out.extend_from_slice(&kind.to_ne_bytes());
            out.extend_from_slice(payload);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out
        }

        fn ifinfo(index: i32, flags: u32, change: u32) -> Vec<u8> {
            let mut out = vec![0_u8; 16];
            out[4..8].copy_from_slice(&index.to_ne_bytes());
            out[8..12].copy_from_slice(&flags.to_ne_bytes());
            out[12..16].copy_from_slice(&change.to_ne_bytes());
            out
        }

        fn request(kind: u16, flags: u16, payload: &[u8]) -> Result<(), i32> {
            let socket = rustix::net::socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|errno| errno.raw_os_error())?;
            let mut message = Vec::new();
            message.extend_from_slice(&u32::try_from(16 + payload.len()).unwrap().to_ne_bytes());
            message.extend_from_slice(&kind.to_ne_bytes());
            message.extend_from_slice(&(flags | 0x1 | 0x4).to_ne_bytes());
            message.extend_from_slice(&1_u32.to_ne_bytes());
            message.extend_from_slice(&0_u32.to_ne_bytes());
            message.extend_from_slice(payload);
            rustix::net::sendto(
                &socket,
                &message,
                SendFlags::empty(),
                &SocketAddrNetlink::new(0, 0),
            )
            .map_err(|errno| errno.raw_os_error())?;
            let mut buffer = [0_u8; 4096];
            let (len, _) = rustix::net::recv(&socket, &mut buffer[..], RecvFlags::empty())
                .map_err(|errno| errno.raw_os_error())?;
            if len >= 20 && u16::from_ne_bytes([buffer[4], buffer[5]]) == 2 {
                let error = i32::from_ne_bytes(buffer[16..20].try_into().unwrap());
                if error != 0 {
                    return Err(-error);
                }
            }
            Ok(())
        }

        /// Deletes link `name`; deleting one end of a veth pair deletes
        /// both. Errors are ignored: the link may not exist.
        pub fn delete(name: &str) {
            let mut link = ifinfo(0, 0, 0);
            link.extend(attr(3, format!("{name}\0").as_bytes()));
            let _ = request(17, 0, &link);
        }

        /// Removes the pair when dropped, on every exit of the test.
        pub struct Pair(pub &'static str);

        impl Drop for Pair {
            fn drop(&mut self) {
                delete(self.0);
            }
        }

        /// Creates `a` and `b`, brings both up and gives each an address
        /// of `10.77.0.0/24`.
        pub fn create(a: &str, b: &str, a_host: u8, b_host: u8) -> Result<(), i32> {
            let mut peer = ifinfo(0, 0, 0);
            peer.extend(attr(3, format!("{b}\0").as_bytes()));
            let info = [attr(1, b"veth"), attr(2 | 0x8000, &attr(1 | 0x8000, &peer))].concat();
            let mut link = ifinfo(0, 0, 0);
            link.extend(attr(3, format!("{a}\0").as_bytes()));
            link.extend(attr(18 | 0x8000, &info));
            request(16, 0x400 | 0x200, &link)?;
            for (name, host) in [(a, a_host), (b, b_host)] {
                let index = rustix::net::netdevice::name_to_index(
                    rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
                        .map_err(|e| e.raw_os_error())?,
                    name,
                )
                .map_err(|errno| errno.raw_os_error())?;
                request(16, 0, &ifinfo(i32::try_from(index).unwrap(), 1, 1))?;
                let mut address = vec![2_u8, 24, 0, 0];
                address.extend_from_slice(&index.to_ne_bytes());
                address.extend(attr(2, &[10, 77, 0, host]));
                address.extend(attr(1, &[10, 77, 0, host]));
                request(20, 0x400 | 0x200, &address)?;
            }
            Ok(())
        }
    }

    /// The kernel stack accepts the frames the backend writes: on a veth
    /// pair, a datagram leaves `kx0`'s TX ring and an ordinary UDP socket
    /// bound on `kx1` receives it (the check `lo` cannot make, karyos#642).
    #[test]
    fn the_kernel_stack_accepts_the_headers_the_backend_writes() {
        let _umem = umem_lock();
        // A pair left by an earlier run would make the creation fail.
        veth::delete("kx0");
        let _pair = veth::Pair("kx0");
        if let Err(errno) = veth::create("kx0", "kx1", 1, 2) {
            if required() {
                panic!("veth setup failed with errno {errno}");
            }
            crate::test_skip::skipped("xdp", format_args!("veth setup unavailable: errno {errno}"));
            return;
        }
        let kx0 = rustix::net::netdevice::name_to_index(
            rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::DGRAM,
                None,
            )
            .unwrap(),
            "kx0",
        )
        .unwrap();
        let (Some(mac0), Some(mac1)) = (
            crate::xdp::netlink::link_mac("kx0"),
            crate::xdp::netlink::link_mac("kx1"),
        ) else {
            panic!("sysfs MACs");
        };
        let receiver = UdpSocket::bind((Ipv4Addr::new(10, 77, 0, 2), 47_002)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let sizes = XskSizes {
            frame_len: FRAME,
            tx_frames: TX,
            rx_frames: RX,
        };
        let xsk = OsXsk::open(kx0, 0, sizes).unwrap();
        // A source outside the host's addresses: a frame arriving with a
        // local source address would be dropped as martian.
        let source = SocketAddr::from((Ipv4Addr::new(10, 77, 0, 9), 47_003));
        let to = receiver.local_addr().unwrap();
        let mut f = fixture_over(xsk, source, mac0, to, mac1, TX);
        let ticket = send(&mut f, b"kernel accepts", 1);
        let mut report = TxReport::new();
        f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
        drain(&mut report);
        let mut events = Events::default();
        for _ in 0..200 {
            f.endpoint.poll_completions(budget(), &mut events);
            if !events.0.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            events.0,
            vec![TxEvent::Released {
                id: ticket.id(),
                token: SenderToken::new(1)
            }]
        );
        let mut buffer = [0_u8; 64];
        let (len, from) = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"kernel accepts");
        assert_eq!(from, source);
    }

    /// A real failed bind (an interface that does not exist) fails the
    /// configuration under either choice: the explicit copy-mode bind is
    /// never a fallback trigger (SPEC §16.3).
    #[test]
    fn a_real_failed_bind_fails_under_both_choices() {
        use crate::xdp::select::{XdpChoice, select};
        let _umem = umem_lock();
        let sizes = XskSizes {
            frame_len: FRAME,
            tx_frames: TX,
            rx_frames: RX,
        };
        let missing = 0x7fff_fff0;
        // Unprivileged (no CAP_NET_RAW, or no AF_XDP), the open stops
        // before the bind: there is nothing to check here then.
        if let Err(crate::backend::OpenError::Os { operation, errno }) =
            OsXsk::open(missing, 0, sizes)
            && operation != "xsk_bind"
            && !required()
        {
            crate::test_skip::skipped(
                "xdp",
                format_args!("AF_XDP unavailable: {operation}, errno {errno}"),
            );
            return;
        }
        for choice in [XdpChoice::AfXdp, XdpChoice::AfXdpOrSockets] {
            let selected = select(choice, || OsXsk::open(missing, 0, sizes), || Ok(()));
            assert!(
                matches!(
                    selected,
                    Err(crate::backend::OpenError::Os {
                        operation: "xsk_bind",
                        ..
                    })
                ),
                "{choice:?}: {:?}",
                selected.map(|_| ())
            );
        }
    }

    /// The kernel takes a bounded number of descriptors in a kick (32 on
    /// Linux 6.8): two flushes and one poll a cycle still send 128 datagrams
    /// in that cycle, so none stays behind (karyos#1653).
    #[test]
    fn a_poll_takes_what_the_flushes_left_in_the_ring() {
        let _umem = umem_lock();
        let Some(xsk) = open_lo(256) else {
            return;
        };
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, 47_004));
        let mut f = wide_fixture(xsk, to, [0; 6], to, [0; 6], 256);
        for cycle in 0..16 {
            fill_ring(&mut f, 128);
            let outcome = f
                .endpoint
                .poll_completions(Budget::new(256, u64::MAX, 8), &mut Events::default());
            assert!(outcome.spent.ops <= 8);
            assert_eq!(f.endpoint.submitted(), 0, "cycle {cycle}: {outcome:?}");
        }
    }

    /// Under Docker's default capabilities (no `CAP_BPF`, no
    /// `CAP_NET_ADMIN`; the default job of CI) loading the program is
    /// denied with `EPERM`, reported as a denial, never as absence. Without
    /// `KARYOS_XDP_EXPECT_DENIED` the test checks nothing, and says so: the
    /// `xdp-denied` step of `scripts/linux-gate.sh` sets it.
    #[test]
    fn a_missing_privilege_is_reported_as_denied() {
        if std::env::var_os("KARYOS_XDP_EXPECT_DENIED").is_none() {
            crate::test_skip::skipped(
                "xdp",
                "KARYOS_XDP_EXPECT_DENIED is not set: the denial is not checked",
            );
            return;
        }
        let attached = XdpAttachment::attach(1, AttachMode::Generic, &[]);
        let Err(error) = attached else {
            panic!("the program loaded without the BPF capabilities");
        };
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
        let mut denied = false;
        while let Some(current) = source {
            if let Some(io) = current.downcast_ref::<std::io::Error>() {
                denied |= io.raw_os_error() == Some(1);
            }
            source = current.source();
        }
        assert!(
            denied || error.to_string().contains("Operation not permitted"),
            "{error}"
        );
    }
}

#[test]
fn an_etf_queue_is_an_unavailable_capability() {
    let mut endpoint = XdpEndpoint::open(
        config(local(), MAC_LOCAL),
        InstanceId::new(NonZeroU32::MIN),
        ScriptedXsk::new(FRAME, TX, RX, 8),
    )
    .unwrap();
    let route = endpoint.add_route(peer(), MAC_PEER).unwrap();
    let etf = crate::backend::EtfQueue {
        interface: 1,
        priority: 3,
        delta_ns: 300_000,
    };
    assert_eq!(
        endpoint.open_queue(TxQueueConfig {
            authority: Authority::new(NonZeroU64::MIN),
            route,
            max_pending: nz(1),
            etf: Some(etf),
        }),
        Err(QueueError::EtfUnavailable {
            reason: crate::backend::Reason::Platform
        })
    );
}

#[test]
fn poll_completions_drains_more_than_reap_batch_within_budget() {
    let tx_frames = 160u16;
    let mut cfg = config(local(), MAC_LOCAL);
    cfg.max_batch = nz(64);
    let mut endpoint = XdpEndpoint::open(
        cfg,
        InstanceId::new(NonZeroU32::MIN),
        ScriptedXsk::new(FRAME, tx_frames, RX, 256),
    )
    .unwrap();
    let route = endpoint.add_route(peer(), MAC_PEER).unwrap();
    let queue = endpoint
        .open_queue(TxQueueConfig {
            authority: Authority::new(NonZeroU64::MIN),
            route,
            max_pending: nz(tx_frames),
            etf: None,
        })
        .unwrap();
    let mut f = Fixture { endpoint, queue };

    for _ in 0..4 {
        for i in 0..128u64 {
            send(&mut f, b"karyos", i);
        }
        let mut report = TxReport::new();
        for _ in 0..2 {
            let flushed = f.endpoint.flush(
                FlushRequest {
                    queue: f.queue,
                    max_datagrams: nz(64),
                    max_bytes: u32::MAX,
                },
                &mut Permit,
                &mut report,
            );
            assert_eq!(flushed.submitted, 64);
            drain(&mut report);
        }
        f.endpoint.xsk_mut().unwrap().transmit();

        let mut events = Events::default();
        let outcome = f
            .endpoint
            .poll_completions(Budget::new(128, u64::MAX, 8), &mut events);
        assert_eq!(outcome.spent.datagrams, 128);
        assert_eq!(outcome.events, 128);
        assert_eq!(f.endpoint.submitted(), 0);
    }
}

#[test]
fn poll_completions_stops_at_smaller_budget_above_reap_batch() {
    let tx_frames = 160u16;
    let mut cfg = config(local(), MAC_LOCAL);
    cfg.max_batch = nz(64);
    let mut endpoint = XdpEndpoint::open(
        cfg,
        InstanceId::new(NonZeroU32::MIN),
        ScriptedXsk::new(FRAME, tx_frames, RX, 256),
    )
    .unwrap();
    let route = endpoint.add_route(peer(), MAC_PEER).unwrap();
    let queue = endpoint
        .open_queue(TxQueueConfig {
            authority: Authority::new(NonZeroU64::MIN),
            route,
            max_pending: nz(tx_frames),
            etf: None,
        })
        .unwrap();
    let mut f = Fixture { endpoint, queue };

    for i in 0..128u64 {
        send(&mut f, b"karyos", i);
    }
    let mut report = TxReport::new();
    for _ in 0..2 {
        f.endpoint.flush(
            FlushRequest {
                queue: f.queue,
                max_datagrams: nz(64),
                max_bytes: u32::MAX,
            },
            &mut Permit,
            &mut report,
        );
        drain(&mut report);
    }
    f.endpoint.xsk_mut().unwrap().transmit();

    let mut events = Events::default();
    let first = f
        .endpoint
        .poll_completions(Budget::new(80, u64::MAX, 8), &mut events);
    assert_eq!(first.spent.datagrams, 80);
    assert_eq!(f.endpoint.submitted(), 48);

    let second = f
        .endpoint
        .poll_completions(Budget::new(80, u64::MAX, 8), &mut events);
    assert_eq!(second.spent.datagrams, 48);
    assert_eq!(f.endpoint.submitted(), 0);
}

/// An endpoint of `slots` slots that flushes 64 datagrams at a time.
fn wide_fixture<O: XskOps>(
    xsk: O,
    local: SocketAddr,
    local_mac: [u8; 6],
    to: SocketAddr,
    next_hop: [u8; 6],
    slots: u16,
) -> Fixture<O> {
    let mut cfg = config(local, local_mac);
    cfg.max_batch = nz(64);
    let mut endpoint = XdpEndpoint::open(cfg, InstanceId::new(NonZeroU32::MIN), xsk).unwrap();
    let route = endpoint.add_route(to, next_hop).unwrap();
    let queue = endpoint
        .open_queue(TxQueueConfig {
            authority: Authority::new(NonZeroU64::MIN),
            route,
            max_pending: nz(slots),
            etf: None,
        })
        .unwrap();
    Fixture { endpoint, queue }
}

/// Over a scripted kernel that takes `per_kick` descriptors in a kick.
fn bounded_kernel(per_kick: usize) -> Fixture<ScriptedXsk> {
    let mut xsk = ScriptedXsk::new(FRAME, 256, RX, 256);
    xsk.take_per_kick(per_kick);
    wide_fixture(xsk, local(), MAC_LOCAL, peer(), MAC_PEER, 256)
}

/// Sends `datagrams` in flushes of 64, each of which kicks once.
fn fill_ring<O: XskOps>(f: &mut Fixture<O>, datagrams: u64) {
    for token in 0..datagrams {
        send(f, b"karyos", token);
    }
    let mut report = TxReport::new();
    for _ in 0..datagrams.div_ceil(64) {
        f.endpoint.flush(request(f.queue), &mut Permit, &mut report);
        drain(&mut report);
    }
}

fn poll_ops(f: &mut Fixture<ScriptedXsk>, ops: u32) -> u32 {
    let before = f.endpoint.xsk().unwrap().kicks();
    let outcome = f
        .endpoint
        .poll_completions(Budget::new(256, u64::MAX, ops), &mut Events::default());
    let kicks = f.endpoint.xsk().unwrap().kicks() - before;
    assert_eq!(outcome.spent.ops, kicks, "each kick is counted");
    kicks
}

#[test]
fn a_poll_kicks_until_the_ring_is_empty() {
    let mut f = bounded_kernel(32);
    for cycle in 0..40 {
        // Two flushes make the kernel take 64 of the 128.
        fill_ring(&mut f, 128);
        assert_eq!(poll_ops(&mut f, 8), 2, "cycle {cycle}");
        assert_eq!(f.endpoint.submitted(), 0, "cycle {cycle}");
    }
}

#[test]
fn a_poll_kicks_no_more_than_its_budget_allows() {
    let mut f = bounded_kernel(32);
    fill_ring(&mut f, 256);
    // Four flushes made the kernel take 128.
    assert_eq!(poll_ops(&mut f, 0), 0);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 128);
    assert_eq!(poll_ops(&mut f, 1), 1);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 96);
    assert_eq!(poll_ops(&mut f, 2), 2);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 32);
    assert_eq!(poll_ops(&mut f, 8), 1);
    assert_eq!(f.endpoint.submitted(), 0);
}

#[test]
fn a_poll_does_not_kick_for_an_empty_ring() {
    let mut f = bounded_kernel(32);
    assert_eq!(poll_ops(&mut f, 8), 0, "nothing was sent");
    // The kick of the flush emptied the ring; the completions are due.
    fill_ring(&mut f, 32);
    assert_eq!(f.endpoint.submitted(), 32);
    assert_eq!(poll_ops(&mut f, 8), 0);
    assert_eq!(f.endpoint.submitted(), 0);
}

#[test]
fn a_poll_does_not_kick_a_ring_that_asks_for_none() {
    let mut f = bounded_kernel(32);
    fill_ring(&mut f, 128);
    f.endpoint.xsk_mut().unwrap().set_need_wakeup(false);
    assert_eq!(poll_ops(&mut f, 8), 0);
}

#[test]
fn a_kernel_that_takes_nothing_bounds_the_kicks_of_a_poll() {
    let mut f = bounded_kernel(0);
    fill_ring(&mut f, 100);
    // As many as 100 descriptors need, not all that the budget allows.
    assert_eq!(poll_ops(&mut f, 64), 4);
    assert_eq!(f.endpoint.submitted(), 100);
}

#[test]
fn a_poll_stops_when_the_device_drops_a_frame() {
    let mut f = bounded_kernel(32);
    f.endpoint.xsk_mut().unwrap().drop_frames(true);
    fill_ring(&mut f, 64);
    // The kick of the flush lost one of the 64. A poll loses one more, not
    // the rest: the queue of the device is full.
    assert_eq!(poll_ops(&mut f, 64), 1);
    assert_eq!(f.endpoint.counters().tx_dropped, 2);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 62);
    // The queue has room again: the frames that waited are sent.
    f.endpoint.xsk_mut().unwrap().drop_frames(false);
    assert_eq!(poll_ops(&mut f, 64), 2);
    assert_eq!(f.endpoint.submitted(), 0);
    assert_eq!(f.endpoint.counters().tx_dropped, 2);
}

#[test]
fn a_full_send_buffer_gets_the_kicks_that_its_completions_make_room_for() {
    let mut f = bounded_kernel(32);
    f.endpoint.xsk_mut().unwrap().bound_send_buffer(64);
    // The flushes fill the buffer; 192 frames wait and the consumer shows none
    // of the 64 taken.
    fill_ring(&mut f, 256);
    assert_eq!(poll_ops(&mut f, 64), 8, "every kick that the ring needs");
    assert_eq!(poll_ops(&mut f, 64), 1, "the buffer is full");
    assert_eq!(poll_ops(&mut f, 64), 1, "and nothing came back");
    let xsk = f.endpoint.xsk_mut().unwrap();
    assert_eq!(xsk.tx_outstanding(), 192);
    xsk.complete_sent(64);
    assert_eq!(poll_ops(&mut f, 0), 0, "takes the 64 back");
    assert_eq!(poll_ops(&mut f, 64), 2);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 128);
    // Room that comes back is used by this poll and the next one.
    f.endpoint.xsk_mut().unwrap().complete_sent(64);
    assert_eq!(poll_ops(&mut f, 64), 1);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 96);
    assert_eq!(poll_ops(&mut f, 64), 2);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 64);
}

#[test]
fn a_full_send_buffer_shows_over_polls_that_end_at_their_budget() {
    let mut f = bounded_kernel(32);
    f.endpoint.xsk_mut().unwrap().bound_send_buffer(64);
    fill_ring(&mut f, 256);
    // The ring needs eight kicks, and a poll may make three.
    let kicks: Vec<u32> = (0..5).map(|_| poll_ops(&mut f, 3)).collect();
    assert_eq!(kicks, [3, 3, 2, 1, 1]);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 192);
}

#[test]
fn a_flush_adds_to_the_kicks_that_a_poll_left() {
    let mut f = bounded_kernel(0);
    fill_ring(&mut f, 64);
    f.endpoint.xsk_mut().unwrap().take_per_kick(32);
    assert_eq!(poll_ops(&mut f, 1), 1, "one of the two that the ring needs");
    f.endpoint.xsk_mut().unwrap().take_per_kick(0);
    fill_ring(&mut f, 64);
    f.endpoint.xsk_mut().unwrap().take_per_kick(32);
    assert_eq!(poll_ops(&mut f, 64), 3);
    assert_eq!(f.endpoint.submitted(), 0);
}

#[test]
fn the_end_of_the_ring_ends_the_wait_for_a_full_send_buffer() {
    let mut f = bounded_kernel(32);
    f.endpoint.xsk_mut().unwrap().bound_send_buffer(64);
    fill_ring(&mut f, 128);
    assert_eq!(poll_ops(&mut f, 64), 4, "the buffer is full");
    // It grows, and nothing comes back: one kick a poll, up to the end.
    f.endpoint.xsk_mut().unwrap().bound_send_buffer(512);
    assert_eq!(poll_ops(&mut f, 64), 1);
    assert_eq!(poll_ops(&mut f, 64), 1);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 0);
    fill_ring(&mut f, 128);
    assert_eq!(poll_ops(&mut f, 64), 2, "as many as the ring needs again");
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 0);
}

#[test]
fn a_poll_stops_at_a_kick_that_fails() {
    // ENOBUFS, EINTR, ENETDOWN.
    for errno in [105, 4, 100] {
        let mut f = bounded_kernel(32);
        fill_ring(&mut f, 128);
        f.endpoint.xsk_mut().unwrap().fail_next_kick(errno);
        assert_eq!(poll_ops(&mut f, 8), 1, "errno {errno}");
        assert_eq!(f.endpoint.failure().is_some(), errno == 100);
    }
}

#[test]
fn a_poll_does_not_kick_for_quarantined_items() {
    let mut f = bounded_kernel(32);
    fill_ring(&mut f, 128);
    f.endpoint.xsk_mut().unwrap().complete_addr(1);
    poll_ops(&mut f, 0);
    assert_eq!(f.endpoint.submitted(), 0);
    assert_eq!(f.endpoint.xsk().unwrap().tx_outstanding(), 64);
    assert_eq!(poll_ops(&mut f, 8), 0);
}
