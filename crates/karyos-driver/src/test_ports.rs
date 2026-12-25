// SPDX-License-Identifier: Apache-2.0

//! Loopback UDP ports for tests that name an endpoint before any socket
//! binds it (karyos#520).
//!
//! A port read back from a socket bound to port 0 and then dropped is the
//! kernel's ephemeral port: until the driver binds it, any other bind to
//! port 0, of a test running in parallel or of the test's own publisher,
//! may be handed the same number, and the driver's bind then fails
//! (`ResourcesUnavailable`). The longer the test waits and the busier the
//! host, the likelier that is. [`test_port`] picks from a range below every
//! ephemeral range in use (Linux 32768 to 60999, macOS 49152 to 65535), so
//! no bind to port 0 ever takes it. What remains is another explicit
//! binder of the same range, such as another test process using this
//! helper: each process starts at an offset of its own and walks the range
//! once, skipping ports that a socket holds on any address, a host address
//! other than the loopback included. On Linux the check reads the kernel's
//! tables of UDP sockets; elsewhere it binds the port on the wildcard
//! address, `0.0.0.0`, without `SO_REUSEADDR`, which fails for such a port.
//! A multicast endpoint binds the wildcard (with `SO_REUSEADDR`) and fails
//! on exactly such a holder, which a loopback check passes (the
//! `nak_control` flake of the full Linux run).
//! A port is still only checked, not held, before the driver binds it: a
//! near certainty, not a guarantee.
//! The race goes away only when a subscription can take `endpoint=host:0`
//! and report the port it bound, owner item 26 (quantstratum-docs:
//! `karyos/design/ephemeral-subscription-port.md`, docs#181).
//!
//! The premise is the host's default ephemeral range. A host whose
//! `net.ipv4.ip_local_port_range` was widened over the test range (1024 to
//! 65535, say) hands test ports to binds of port 0: the range test below
//! fails there and says so, and a run made directly on such a host is no
//! evidence for the tests that take a test port. A container has the
//! default range whatever its host's is (karyos#1370).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::EmbeddedDriver;
use crate::agents::endpoints::EndpointError;
use crate::error::DriverError;

/// Says that a test did not run its assertions, on a line that a log of
/// the run holds: `KARYOS-SKIP <family>: <test>: <reason>` written on the
/// process's standard error directly, which libtest does not keep to
/// itself as it does what a passing test prints (karyos#1401;
/// `scripts/linux-gate.sh` counts these lines). `family` names what the
/// test lacked; `host` for what a host may not have.
pub(crate) fn skipped(family: &str, reason: impl core::fmt::Display) {
    use std::io::Write as _;
    let thread = std::thread::current();
    let test = thread.name().unwrap_or("?");
    let line = format!("KARYOS-SKIP {family}: {test}: {reason}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// The first port of the range.
const FIRST: u32 = 20_000;
/// Ports in the range: 20000 to 31999.
const COUNT: u32 = 12_000;

/// A UDP port no socket holds now on any address, outside the ephemeral
/// range: free for a loopback endpoint and for a multicast group's
/// wildcard endpoint alike.
///
/// # Panics
///
/// When every port of the range was handed out or found taken.
#[must_use]
#[allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]
pub(crate) fn test_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // A process's own starting point, so that test processes running at
    // once rarely walk the same ports.
    let start = std::process::id().wrapping_mul(2_654_435_761) % COUNT;
    loop {
        let taken = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(taken < COUNT, "no free test port left in the range");
        // The range ends at 31999, within a u16: a failure here is loud.
        let port = u16::try_from(FIRST + (start + taken) % COUNT).unwrap();
        if free(port) {
            return port;
        }
    }
}

/// How many ports [`on_test_port`] tries.
const TRIES: u32 = 5;

/// What `open` returns for a port of [`test_port`] that `driver` binds in
/// it, and that port. When another socket took the port before the driver
/// bound it, `open` runs again with another one, [`TRIES`] times in all
/// (karyos#1576).
///
/// # Panics
///
/// At once when `open` fails for any other reason, and when every port
/// tried was taken.
#[allow(clippy::panic, reason = "tests, as ADR-0007 allows")]
pub(crate) fn on_test_port<T>(
    driver: &mut EmbeddedDriver,
    mut open: impl FnMut(&mut EmbeddedDriver, u16) -> Result<T, DriverError>,
) -> (T, u16) {
    for _ in 0..TRIES {
        let port = test_port();
        match open(driver, port) {
            Ok(opened) => return (opened, port),
            Err(DriverError::NetworkEndpoint) if found_taken(driver, port) => {}
            Err(error) => panic!(
                "port {port}: {error:?}; the endpoint that could not open: {:?}",
                driver.net.as_ref().and_then(|net| net.last_open_failure())
            ),
        }
    }
    panic!("{TRIES} test ports were taken before the driver bound them");
}

/// Whether the last endpoint `driver` could not open was on `port`, and
/// the address was in use.
fn found_taken(driver: &EmbeddedDriver, port: u16) -> bool {
    let failure = driver.net.as_ref().and_then(|net| net.last_open_failure());
    let Some((address, error)) = failure else {
        return false;
    };
    address.port() == port && matches!(error, EndpointError::Open(open) if open.address_in_use())
}

/// Whether no socket holds `port` on any address, read from the kernel's
/// tables of UDP sockets. No socket is bound to find out: a child process that
/// another test starts at that moment would hold a copy of it until its
/// `exec`, and the bind of the test that got the port would then find it in
/// use (karyos#1573).
#[cfg(target_os = "linux")]
#[allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]
fn free(port: u16) -> bool {
    let held = |table: &str| {
        table.lines().skip(1).any(|line| {
            // The second column is the local address, `0100007F:4E20`.
            let local = line.split_whitespace().nth(1).unwrap();
            let (_, held) = local.rsplit_once(':').unwrap();
            u16::from_str_radix(held, 16).unwrap() == port
        })
    };
    // A host without IPv6 has no second table.
    !held(&std::fs::read_to_string("/proc/thread-self/net/udp").unwrap())
        && !std::fs::read_to_string("/proc/thread-self/net/udp6").is_ok_and(|table| held(&table))
}

/// Whether no socket holds `port` on any IPv4 address: a bind of the
/// wildcard address succeeds only then.
#[cfg(not(target_os = "linux"))]
fn free(port: u16) -> bool {
    UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).is_ok()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "tests, as ADR-0007 allows"
    )]

    use super::*;

    /// The range is the point: a thousand binds to port 0, the race of
    /// karyos#520, never land in it on this host, and the ports handed out
    /// are in it and distinct. One socket at a time, within any limit of
    /// open files.
    #[test]
    fn ephemeral_binds_never_land_in_the_test_range() {
        let range = FIRST..FIRST + COUNT;
        for _ in 0..1000 {
            let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            let port = u32::from(socket.local_addr().unwrap().port());
            assert!(
                !range.contains(&port),
                "ephemeral port {port} in the test range, {FIRST} to {}: this host's \
                 ephemeral range overlaps it (on Linux `net.ipv4.ip_local_port_range`, \
                 32768 to 60999 by default), so a bind to port 0 can take a port a \
                 test checked and has not bound yet, and a run made here is no \
                 evidence for the tests that take a test port. Run them in the \
                 container (`scripts/linux-test.sh`), which has the default range \
                 (karyos#1370)",
                FIRST + COUNT - 1
            );
        }
        let (first, second) = (test_port(), test_port());
        assert!(free(first) && free(second));
        assert!(range.contains(&u32::from(first)) && range.contains(&u32::from(second)));
        assert_ne!(first, second);
    }

    /// A port held on a host address other than the loopback is taken:
    /// a multicast endpoint's wildcard bind would fail on it, though a
    /// bind of the loopback succeeds (the `nak_control` flake). Skipped on
    /// a host with no non-loopback IPv4 address.
    #[test]
    fn a_port_held_on_another_host_address_is_not_free() {
        // The host's source address towards TEST-NET-1: no datagram is
        // sent, the route alone picks it.
        let probe = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).unwrap();
        let Ok(()) = probe.connect(SocketAddr::from(([192, 0, 2, 1], 9))) else {
            skipped("host", "no IPv4 route");
            return;
        };
        let local = probe.local_addr().unwrap().ip();
        if local.is_loopback() || local.is_unspecified() {
            skipped("host", "no non-loopback IPv4 address");
            return;
        }
        let port = test_port();
        let holder = UdpSocket::bind(SocketAddr::new(local, port)).unwrap();
        assert!(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).is_ok(),
            "the loopback is still free: the old check passed here"
        );
        assert!(!free(port), "{port} is held on {local}");
        drop(holder);
        // A child process that another test starts can hold a copy of the
        // socket until its `exec` (karyos#1573).
        let freed = (0..5000).any(|_| {
            let freed = free(port);
            if !freed {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            freed
        });
        assert!(freed, "{port} is still held");
    }

    /// A driver with a network, for a subscription that binds a port.
    fn driver() -> EmbeddedDriver {
        EmbeddedDriver::with_config(crate::DriverConfig {
            network: Some(crate::net::NetworkConfig {
                threading: crate::agents::ThreadingMode::Shared,
                ..crate::net::NetworkConfig::default()
            }),
            ..crate::DriverConfig::default()
        })
        .unwrap()
    }

    /// A trusted channel to `address`, for a subscription to bind.
    fn channel(address: SocketAddr) -> karyos_protocol::channel::UdpConfig {
        let uri = format!("karyos:udp?endpoint={address}");
        match karyos_protocol::channel::ChannelConfig::parse(&uri)
            .unwrap()
            .media
        {
            karyos_protocol::channel::Media::Udp(channel) => channel,
            _ => panic!("not udp: {uri}"),
        }
    }

    /// karyos#1576: a port that another socket takes between the choice and
    /// the driver's bind is left, and the driver binds the next one.
    #[test]
    fn a_port_taken_before_the_bind_is_replaced() {
        let mut driver = driver();
        let mut holder = None;
        let mut tried = Vec::new();
        let (_, port) = on_test_port(&mut driver, |driver, port| {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if holder.is_none() {
                holder = Some(UdpSocket::bind(address).unwrap());
            }
            tried.push(port);
            driver.add_network_subscription(11, &channel(address))
        });
        assert_eq!(tried.len(), 2, "{tried:?}");
        assert_eq!(tried[1], port);
        assert_eq!(
            driver.network_subscription_address(11),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        );
    }

    /// karyos#1576: a bind that fails for another reason, here an address
    /// that this host does not have (TEST-NET-1), is not tried again.
    #[test]
    fn a_bind_that_fails_for_another_reason_is_not_tried_again() {
        let mut driver = driver();
        let mut tries = 0;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            on_test_port(&mut driver, |driver, port| {
                tries += 1;
                let address = SocketAddr::from(([192, 0, 2, 77], port));
                let added = driver.add_network_subscription(11, &channel(address));
                assert_eq!(added.err(), Some(DriverError::NetworkEndpoint));
                Err::<(), _>(DriverError::NetworkEndpoint)
            })
        }));
        let message = *outcome.unwrap_err().downcast::<String>().unwrap();
        assert!(message.contains("192.0.2.77"), "{message}");
        assert_eq!(tries, 1);
    }
}
