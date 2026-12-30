// SPDX-License-Identifier: Apache-2.0

//! What an image keeps when one of the two interfaces it has goes down, with its
//! controls from the control endpoint and from the receive endpoints (ADR-0154,
//! karyos#1745). The test makes the interfaces in a user and a network namespace
//! of its own, so it takes nothing down that others use.

use std::process::Command;
use std::time::Instant;

use super::*;

const STREAM: i32 = 10;
const LIVENESS: u64 = 2_000_000_000;
/// Two liveness times and a half: a binding without SMs has expired.
const WATCHED: Duration = Duration::from_secs(5);
/// Set for the run inside the namespaces.
const INSIDE: &str = "KARYOS_LOST_INTERFACE_INSIDE";
/// Makes a host without these namespaces a failure.
const REQUIRED: &str = "KARYOS_NETNS_REQUIRED";
const LINKS: [(&str, Ipv4Addr); 2] = [
    ("k0", Ipv4Addr::new(10, 91, 0, 1)),
    ("k1", Ipv4Addr::new(10, 92, 0, 1)),
];

/// What went on after an interface was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    /// The image is the one from before.
    image: bool,
    /// Every message was read, those of the time after the loss too.
    data: bool,
    /// A datagram that was dropped afterwards came again after a NAK.
    repair: bool,
    /// A path had another round trip sample.
    samples: bool,
    /// The publisher took SMs at the end of the watch.
    membership: bool,
}

impl Kept {
    fn each(self) -> [bool; 5] {
        [
            self.image,
            self.data,
            self.repair,
            self.samples,
            self.membership,
        ]
    }

    /// Nothing that `before` kept is missing here.
    fn no_worse_than(self, before: Self) -> bool {
        self.each()
            .iter()
            .zip(before.each())
            .all(|(now, before)| *now || !before)
    }
}

/// Writes `line` to the standard output, where the log of the job keeps it.
fn say(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// `unshare` into a user and a network namespace, as root there.
fn in_namespaces() -> Command {
    let mut command = Command::new("unshare");
    let _ = command.args(["--user", "--map-root-user", "--net"]);
    command
}

/// Runs `ip` with `args`, separated by spaces, which must succeed.
fn ip(args: &str) {
    let output = Command::new("ip").args(args.split(' ')).output().unwrap();
    assert!(output.status.success(), "ip {args}: {output:?}");
}

/// Both links, with their addresses and the route of the groups.
fn links_up() {
    for (name, address) in LINKS {
        ip(&format!("link add {name} type veth peer name {name}p"));
        ip(&format!("addr add {address}/24 dev {name}"));
        ip(&format!("link set {name} up"));
        ip(&format!("link set {name}p up"));
    }
    ip(&format!("route add 239.0.0.0/8 dev {}", LINKS[0].0));
}

fn links_gone() {
    for (name, _) in LINKS {
        ip(&format!("link del {name}"));
    }
}

fn on(interface: Option<Ipv4Addr>, port: u16) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 45, 12], port)),
            ttl: None,
        },
        interface: interface.map(|address| Interface::Address(IpAddr::V4(address))),
        ..channel(ANY_PORT, true)
    }
}

/// Publishes over `interfaces` to one image that two subscriptions made, runs
/// `lose`, and says what the image kept. The subscriptions name an interface each,
/// or, if `mixed`, one names none and the other declares both as its paths.
fn kept_after(interfaces: [Ipv4Addr; 2], control: bool, mixed: bool, lose: impl FnOnce()) -> Kept {
    let agents = AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    };
    let mut a = driver_with(ThreadingMode::Shared, agents);
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            control_endpoint: control,
            agents,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let port = free_port();
    let both = UdpConfig {
        paths: interfaces
            .map(|address| Interface::Address(IpAddr::V4(address)))
            .to_vec(),
        ..on(None, port)
    };
    let subscriptions = if mixed {
        [on(None, port), both.clone()]
    } else {
        interfaces.map(|address| on(Some(address), port))
    };
    for to in &subscriptions {
        let _ = b.add_network_subscription(STREAM, to).unwrap();
    }
    let publication = a
        .add_network_publication(aggregate(STREAM, 12, 1), &both)
        .unwrap();
    let paths = if mixed { 3 } else { 2 };
    let samples = |b: &mut EmbeddedDriver| shared(b).receiver.path_samples();
    pump(&mut [&mut a, &mut b], |drivers| {
        let taken = samples(&mut *drivers[1]);
        taken.iter().filter(|samples| **samples > 0).count() >= paths
    });
    assert_eq!(b.network_solicit_endpoints().len(), usize::from(control));
    let image = b.network_image(STREAM, 12).unwrap();
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut read) = (0u32, 0u32);
    let mut run = |a: &mut EmbeddedDriver, b: &mut EmbeddedDriver, time: Duration, offers: bool| {
        let begin = Instant::now();
        let mut next = begin;
        while begin.elapsed() < time {
            if offers && Instant::now() >= next {
                next += Duration::from_millis(5);
                let mut message = [0u8; 1000];
                message[..4].copy_from_slice(&sent.to_le_bytes());
                if matches!(lane.offer(&message), Ok(OfferOutcome::Accepted { .. })) {
                    sent += 1;
                }
            }
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, read, "in order, exactly once");
                    read += 1;
                },
                BUDGET,
            );
            std::thread::sleep(Duration::from_micros(100));
        }
        (sent, read)
    };
    let counters = |b: &EmbeddedDriver| b.net.as_ref().unwrap().receiver_counters().unwrap();
    let before = run(&mut a, &mut b, Duration::from_millis(500), true);
    assert!(before.1 > 0, "{before:?}");
    lose();
    let _ = run(&mut a, &mut b, WATCHED, true);
    // From here on only what works without the lost interface counts.
    let (naks, sampled) = (counters(&b).naks, counters(&b).rttm_samples);
    let accepted = shared(&mut a).sender.counters().sm_accepted;
    // Each path has its own copy of a datagram: a few in a row are lost on all.
    shared(&mut b).receiver.drop_data(&[1, 2, 3, 4, 5, 6]);
    let last = run(&mut a, &mut b, Duration::from_secs(2), true);
    let (sent, read) = run(&mut a, &mut b, Duration::from_secs(1), false);
    let now = b.network_image(STREAM, 12);
    let kept = Kept {
        image: now.is_some_and(|now| now.registration() == image.registration()),
        data: sent == read && last.0 > before.0,
        repair: counters(&b).naks > naks && sent == read,
        samples: counters(&b).rttm_samples > sampled,
        membership: shared(&mut a).sender.counters().sm_accepted > accepted,
    };
    let publisher = shared(&mut a).sender.counters();
    say(&format!(
        "control {control}, mixed {mixed}: {kept:?}; sent {sent} read {read}, adopted {}, \
         expired {}, sm_unbound {}, failed endpoints {} and {}, recoveries {:?}",
        publisher.bindings_adopted,
        publisher.bindings_expired,
        publisher.sm_unbound,
        a.net.as_ref().unwrap().endpoints_failed(),
        b.net.as_ref().unwrap().endpoints_failed(),
        b.network_control_recoveries(),
    ));
    kept
}

/// Either of two interfaces goes down, under two subscriptions that name one each
/// and under mixed ones. With the controls from the control endpoint the image
/// keeps all that it keeps with those of the receive endpoints. It needs a host
/// that lets this user make a user and a network namespace. Elsewhere it says so on
/// a `KARYOS-SKIP` line and returns, unless `KARYOS_NETNS_REQUIRED` is set, when it
/// fails: a job of `.github/workflows/ci.yml` sets it, on a machine that permits it.
#[test]
fn an_image_keeps_what_it_kept_when_an_interface_is_lost() {
    if std::env::var_os(INSIDE).is_none() {
        let probe = in_namespaces().args(["ip", "link", "show", "lo"]).output();
        let refused = match &probe {
            Ok(output) if output.status.success() => None,
            Ok(output) => Some(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
            Err(error) => Some(error.to_string()),
        };
        if let Some(refused) = refused {
            assert!(
                std::env::var_os(REQUIRED).is_none(),
                "{REQUIRED} is set and this user cannot make the namespaces: {refused}"
            );
            crate::test_ports::skipped(
                "host",
                format_args!("this user cannot make a network namespace here: {refused}"),
            );
            return;
        }
        let output = in_namespaces()
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .args(["--nocapture", "--test-threads=1"])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        say(&said);
        assert!(
            output.status.success() && said.contains("test result: ok. 1 passed"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    ip("link set lo up");
    let mut worse = Vec::new();
    for mixed in [false, true] {
        for (lost, _) in LINKS {
            let [before, now] = [false, true].map(|control| {
                links_up();
                say(&format!("{lost} goes down"));
                let down = || ip(&format!("link set {lost} down"));
                let kept = kept_after(LINKS.map(|(_, address)| address), control, mixed, down);
                links_gone();
                kept
            });
            if !now.no_worse_than(before) {
                worse.push((mixed, lost, before, now));
            }
        }
    }
    assert!(worse.is_empty(), "{worse:#?}");
}
