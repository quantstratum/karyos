// SPDX-License-Identifier: Apache-2.0

//! Network streams on IPC drivers (network-shared-terms n3 and n4): a
//! driver A, heap or IPC, publishes on loopback; an IPC driver B
//! subscribes, installs each image in shared regions and exposes it as an
//! aggregate, which an in-process subscriber reads and a remote client
//! fetches. On an IPC A, the publication's lanes are A's regions.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use karyos_client::ipc::{AttachError, RemoteClient, attach};
use karyos_client::{MessageLimit, OfferOutcome, Outcome};
use karyos_protocol::cnc::{ErrorCode, StreamKey, SubscriberRole};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{Role, SealReason};
use karyos_sys::sizing::{MIN_TERM_LENGTH, TermLength};
use karyos_sys::term_bytes::SharedTerms;

use super::{ANY_PORT, BUDGET, aggregate, channel, driver};
use crate::admission::IpcConfig;
use crate::agents::ThreadingMode;
use crate::clock::SystemClock;
use crate::embedded::{AggregateHandle, DriverConfig, EmbeddedDriver, StreamTerms};
use crate::error::DriverError;
use crate::net::{NetworkConfig, NetworkSubscription};

type IpcDriver = EmbeddedDriver<SharedTerms>;

fn dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("karyos-n3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    TempDir(dir)
}

/// A test's directory, removed when the test ends, passed or not.
struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An IPC driver with a network, on the system clock, timeouts of 5 s.
fn ipc_driver(dir: &Path) -> IpcDriver {
    ipc_driver_with(
        dir,
        NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        },
    )
}

/// As [`ipc_driver`], with `network`.
fn ipc_driver_with(dir: &Path, network: NetworkConfig) -> IpcDriver {
    ipc_driver_configured(
        dir,
        DriverConfig {
            network: Some(network),
            ..DriverConfig::default()
        },
    )
}

/// As [`ipc_driver`], with `config`.
fn ipc_driver_configured(dir: &Path, config: DriverConfig) -> IpcDriver {
    let timeout = 5_000_000_000;
    EmbeddedDriver::with_ipc(
        config,
        IpcConfig {
            dir: dir.to_path_buf(),
            max_pending_hellos: 2,
            hello_timeout: timeout,
            max_outbound_per_client: 8,
            fetch_deadline: timeout,
            max_exports_per_client: 16,
            max_fetches_per_client: 4,
            max_regions_per_fetch: 4,
            max_fetch_bytes: 1 << 30,
            max_tools: crate::admission::DEFAULT_MAX_TOOLS,
            client_send_buffer: None,
        },
        Box::new(SystemClock::new()),
    )
    .unwrap()
}

/// Runs both drivers until `done`.
fn pump<P: StreamTerms>(
    a: &mut EmbeddedDriver<P>,
    b: &mut IpcDriver,
    mut done: impl FnMut(&mut IpcDriver) -> bool,
) {
    let start = Instant::now();
    while !done(b) {
        assert!(start.elapsed() < Duration::from_secs(20), "not reached");
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// A's publication of `lanes` lanes and B's image of it, exposed.
fn exposed<P: StreamTerms>(
    a: &mut EmbeddedDriver<P>,
    b: &mut IpcDriver,
    lanes: usize,
) -> (AggregateHandle, AggregateHandle, NetworkSubscription) {
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = b.network_subscription_address(10).unwrap();
    let publication = a
        .add_network_publication(aggregate(10, 3, lanes), &channel(address))
        .unwrap();
    let mut image = None;
    pump(a, b, |b| {
        image = b.exposed_network_image(10, 3);
        image.is_some()
    });
    (publication, image.unwrap(), subscription)
}

/// Offers `count` numbered messages on lane `lane` of `publication`,
/// running both drivers while the publisher is held.
fn offer<P: StreamTerms>(
    a: &mut EmbeddedDriver<P>,
    b: &mut IpcDriver,
    publication: &AggregateHandle,
    lane: u8,
    count: u32,
) {
    let mut handle = a
        .publication(publication.lane(Lane::try_new(lane).unwrap()).unwrap())
        .unwrap();
    let mut sent = 0u32;
    pump(a, b, |_| {
        while sent < count {
            let mut payload = [0u8; 600];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match handle.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        sent == count
    });
}

/// An IPC driver's image: each lane is a shared region of the driver's
/// instance, with fresh increasing ids; an in-process subscriber of the
/// exposed aggregate reads every lane's exact sequence; and the image
/// refuses a cutover (`ImageCutover`, N-4a).
#[test]
fn an_ipc_drivers_image_lives_in_regions_and_is_read_in_process() {
    let dir = dir("in-process");
    let (mut a, mut b) = (driver(ThreadingMode::Shared), ipc_driver(&dir));
    let (publication, image, _subscription) = exposed(&mut a, &mut b, 2);
    let instance = b.instance().unwrap();
    let mut ids = Vec::new();
    for stream in image.streams() {
        let lane = b.stream_ref(stream).unwrap();
        let record = lane.buffer.region().unwrap().record();
        assert_eq!((record.instance, record.generation), (instance, 0));
        ids.push(record.region);
    }
    assert_eq!(ids.len(), 2);
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    offer(&mut a, &mut b, &publication, 0, 40);
    offer(&mut a, &mut b, &publication, 1, 10);
    let mut seen = [0u32; 2];
    pump(&mut a, &mut b, |_| {
        let _ = reader.poll(
            |bytes, lane, _| {
                let lane = usize::from(lane.get());
                let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(index, seen[lane], "lane {lane} in order");
                seen[lane] += 1;
            },
            BUDGET,
        );
        seen == [40, 10]
    });
    let reconfiguration = crate::generations::Reconfiguration {
        term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
        spare_slots: 5,
    };
    assert!(matches!(
        b.reconfigure_aggregate(&image, reconfiguration),
        Err(DriverError::ImageCutover { .. })
    ));
    // A lane of this two-lane image names the image as the reason, before
    // the aggregate-lane refusal any other aggregate's lane gets.
    assert!(matches!(
        b.reconfigure_stream(image.lane(Lane::ZERO).unwrap(), reconfiguration),
        Err(DriverError::ImageCutover { .. })
    ));
    drop(reader);
    let _ = (a.close_network(), b.close_network());
}

/// Two IPC drivers over the network (network-shared-terms n4): A's
/// network publication, made by the public call, has its lanes in A's
/// regions; B subscribes by the public call, and an in-process subscriber
/// of B's image reads every lane's exact sequence.
#[test]
fn an_ipc_drivers_publication_lives_in_regions_and_reaches_an_ipc_image() {
    let (a_dir, b_dir) = (dir("pair-a"), dir("pair-b"));
    let (mut a, mut b) = (ipc_driver(&a_dir), ipc_driver(&b_dir));
    let (publication, image, _subscription) = exposed(&mut a, &mut b, 2);
    let instance = a.instance().unwrap();
    for stream in publication.streams() {
        let lane = a.stream_ref(stream).unwrap();
        let record = lane.buffer.region().unwrap().record();
        assert_eq!(record.instance, instance);
    }
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    offer(&mut a, &mut b, &publication, 0, 40);
    offer(&mut a, &mut b, &publication, 1, 10);
    let mut seen = [0u32; 2];
    pump(&mut a, &mut b, |_| {
        let _ = reader.poll(
            |bytes, lane, _| {
                let lane = usize::from(lane.get());
                let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(index, seen[lane], "lane {lane} in order");
                seen[lane] += 1;
            },
            BUDGET,
        );
        seen == [40, 10]
    });
    drop(reader);
    let _ = (a.close_network(), b.close_network());
}

/// E5 on shared terms (network-shared-terms n4): between two IPC drivers,
/// a steady network cycle on either side allocates nothing, so the
/// sender's staging and NAK reads and the receive owner's writes into
/// regions allocate nothing either. The receiver loses one DATA datagram
/// in the counted phase, so a NAK and its repair happen inside the count.
#[test]
fn a_steady_ipc_network_cycle_allocates_nothing() {
    use karyos_sys::alloc_count::count;

    let ((), made) = count(|| drop(std::hint::black_box(vec![0_u8; 8])));
    assert!(made > 0, "the counting allocator counts in this binary");
    let (a_dir, b_dir) = (dir("alloc-a"), dir("alloc-b"));
    let (mut a, mut b) = (ipc_driver(&a_dir), ipc_driver(&b_dir));
    let (publication, image, _subscription) = exposed(&mut a, &mut b, 1);
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    // Warm up: every buffer the path keeps is sized by real traffic.
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(&mut a, &mut b, |_| {
        while sent < 128 {
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        seen == 128
    });
    // Then traffic keeps flowing while only the network cycles are counted,
    // and the receiver loses its third DATA datagram from here on.
    let warm = a.net.as_ref().unwrap().sender_counters().unwrap();
    b.net.as_mut().unwrap().drop_receiver_data(&[2]);
    let mut work = [0u64; 2];
    for _ in 0..2_000 {
        while sent < 384 {
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&payload).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let ((units, error), made) = count(|| a.serve_network());
        assert!(error.is_none());
        assert_eq!(made, 0, "publisher: {units} units allocated");
        work[0] += u64::from(units);
        let ((units, error), made) = count(|| b.serve_network());
        assert!(error.is_none());
        assert_eq!(made, 0, "subscriber: {units} units allocated");
        work[1] += u64::from(units);
        let _ = (a.do_work().unwrap(), b.do_work().unwrap());
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        if seen == 384 {
            break;
        }
        std::thread::sleep(Duration::from_micros(50));
    }
    assert_eq!(seen, 384);
    assert!(
        work[0] > 0 && work[1] > 0,
        "counted cycles did work: {work:?}"
    );
    let counted = a.net.as_ref().unwrap().sender_counters().unwrap();
    assert!(
        counted.naks > warm.naks && counted.repairs > warm.repairs,
        "a NAK and a repair inside the count: {counted:?}"
    );
    drop(reader);
    let _ = (a.close_network(), b.close_network());
}

/// Attaches a remote client to `b` while both drivers run.
fn attach_running<P: StreamTerms>(
    a: &mut EmbeddedDriver<P>,
    b: &mut IpcDriver,
    dir: &Path,
) -> Result<RemoteClient, AttachError> {
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| attach(dir, Duration::from_secs(5), 16));
        while !handle.is_finished() {
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::yield_now();
        }
        handle.join().unwrap()
    })
}

/// A remote client subscribes to an IPC driver's image by its stream key,
/// fetches its lane (a manifest and the lane's region), reads the exact
/// sequence the remote publisher sent, and, once the subscription is
/// removed, reports closed at the image's seal, `ImageRetired`.
#[test]
fn a_remote_client_fetches_an_image_and_closes_at_its_retirement() {
    let dir = dir("remote");
    let (mut a, mut b) = (driver(ThreadingMode::Shared), ipc_driver(&dir));
    let (publication, _image, subscription) = exposed(&mut a, &mut b, 1);
    let mut client = attach_running(&mut a, &mut b, &dir).unwrap();
    let subscribed = Arc::new(AtomicBool::new(false));
    let retired = Arc::new(AtomicBool::new(false));
    let (client_subscribed, client_retired) = (Arc::clone(&subscribed), Arc::clone(&retired));
    let count = 30u32;
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let key = StreamKey {
                stream_id: 10,
                session_id: 3,
            };
            let _ = client
                .add_subscription(key, SubscriberRole::Required)
                .unwrap();
            let mut fetchable = None;
            let start = Instant::now();
            while fetchable.is_none() {
                assert!(start.elapsed() < Duration::from_secs(10), "no completion");
                let _ = client.poll(usize::MAX, |completion| match completion.outcome {
                    Outcome::Fetchable(grant) => fetchable = Some(grant),
                    other => panic!("expected a fetchable grant, got {other:?}"),
                });
            }
            let mut subscription = client.take_subscription(&fetchable.unwrap()).unwrap();
            client_subscribed.store(true, Ordering::Release);
            let mut seen = 0u32;
            let mut closed = None;
            let start = Instant::now();
            while closed.is_none() {
                assert!(start.elapsed() < Duration::from_secs(20), "never closed");
                let summary = subscription
                    .poll(
                        |payload, _| {
                            let index = u32::from_le_bytes(payload[..4].try_into().unwrap());
                            assert_eq!(index, seen, "in order");
                            seen += 1;
                        },
                        MessageLimit::new(64),
                    )
                    .unwrap();
                if seen == count {
                    client_retired.store(true, Ordering::Release);
                }
                if summary.closed.is_some() {
                    closed = summary.close_reason;
                }
            }
            drop(subscription);
            drop(client);
            (seen, closed)
        });
        let start = Instant::now();
        while !subscribed.load(Ordering::Acquire) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "never subscribed"
            );
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        offer(&mut a, &mut b, &publication, 0, count);
        while !retired.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(20), "never read");
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        // Every message read: the image retires and seals.
        assert!(b.unsubscribe_network(subscription).unwrap());
        while !reader.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(30), "client stuck");
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        let (seen, closed) = reader.join().unwrap();
        assert_eq!(seen, count);
        assert_eq!(closed, Some(SealReason::ImageRetired));
    });
    let _ = (a.close_network(), b.close_network());
}

mod processes;

/// Whether descriptor `fd` still names the file of inode `ino`: other tests
/// of this process open regions too, and may take a closed number again.
fn still_open((fd, ino): (i32, u64)) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::metadata(format!("/proc/self/fd/{fd}")).is_ok_and(|meta| meta.ino() == ino)
}

/// The descriptor and inode of the region behind each lane of the image
/// `handle` on `driver`.
fn image_descriptors(driver: &IpcDriver, handle: &AggregateHandle) -> Vec<(i32, u64)> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    driver
        .streams
        .iter()
        .filter(|stream| stream.aggregate.registration == handle.registration())
        .map(|stream| {
            let fd = stream
                .buffer
                .region()
                .unwrap()
                .descriptor()
                .unwrap()
                .as_raw_fd();
            let ino = std::fs::metadata(format!("/proc/self/fd/{fd}"))
                .unwrap()
                .ino();
            (fd, ino)
        })
        .collect()
}

/// How the remote reader lets go of each image's handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LetGo {
    /// Dropped: its export is detached, its registration stays.
    Drop,
    /// Removed with `RemoveSubscription`, then dropped.
    Remove,
}

/// A long-lived remote subscriber of an IPC driver, still connected, takes
/// one image per round: install, fetch and adopt, read, the remote
/// publication removed, the image retired, the handle let go. Each round's
/// streams free, the image table empties, and every region descriptor the
/// images opened is closed, with the client attached throughout: a
/// registration no longer pins a retiring stream.
fn images_free_while_a_remote_subscriber_stays(let_go: LetGo) {
    let dir = dir(match let_go {
        LetGo::Drop => "rounds-drop",
        LetGo::Remove => "rounds-remove",
    });
    let mut a = driver(ThreadingMode::Shared);
    let mut b = ipc_driver(&dir);
    let subscription = b.add_network_subscription(10, &channel(ANY_PORT)).unwrap();
    let address = b.network_subscription_address(10).unwrap();
    let mut client = attach_running(&mut a, &mut b, &dir).unwrap();
    for _ in 0..50 {
        let _ = b.do_work().unwrap();
    }
    let mut opened = Vec::new();
    let rounds = 4i32;
    let (to_client, rounds_in) = std::sync::mpsc::channel::<Option<i32>>();
    let (done_out, from_client) = std::sync::mpsc::channel::<u32>();
    let (taken_out, taken_in) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        // Owned here, so a failed assertion drops it and ends the reader.
        let to_client = to_client;
        let reader = scope.spawn(move || {
            while let Ok(Some(session_id)) = rounds_in.recv() {
                let key = StreamKey {
                    stream_id: 10,
                    session_id,
                };
                let _ = client
                    .add_subscription(key, SubscriberRole::Required)
                    .unwrap();
                let mut fetchable = None;
                let start = Instant::now();
                while fetchable.is_none() {
                    assert!(start.elapsed() < Duration::from_secs(10), "no completion");
                    let _ = client.poll(usize::MAX, |completion| match completion.outcome {
                        Outcome::Fetchable(grant) => fetchable = Some(grant),
                        Outcome::Succeeded => {}
                        other => panic!("expected a fetchable grant, got {other:?}"),
                    });
                }
                let mut subscription = client.take_subscription(&fetchable.unwrap()).unwrap();
                // Attached: the round's messages are offered only now.
                taken_out.send(()).unwrap();
                let mut seen = 0u32;
                let start = Instant::now();
                loop {
                    assert!(start.elapsed() < Duration::from_secs(20), "never closed");
                    let summary = subscription
                        .poll(|_, _| seen += 1, MessageLimit::new(64))
                        .unwrap();
                    let _ = client.poll(usize::MAX, |_| {});
                    if summary.closed.is_some() {
                        break;
                    }
                }
                match let_go {
                    LetGo::Drop => drop(subscription),
                    LetGo::Remove => {
                        assert!(client.remove_subscription(subscription).is_ok());
                        // The retirement ended the last grant, so the driver
                        // may have reclaimed the registration first: the
                        // Remove then answers UnknownRegistration.
                        let mut removed = false;
                        let start = Instant::now();
                        while !removed {
                            assert!(start.elapsed() < Duration::from_secs(10), "no removal");
                            let _ =
                                client.poll(usize::MAX, |completion| match completion.outcome {
                                    Outcome::Succeeded
                                    | Outcome::Refused {
                                        code: ErrorCode::UnknownRegistration,
                                        ..
                                    } => removed = true,
                                    other => panic!("unexpected removal {other:?}"),
                                });
                        }
                    }
                }
                done_out.send(seen).unwrap();
            }
            // Still connected at the end of every round.
            client
        });
        for round in 0..rounds {
            let session_id = 3 + round;
            let publication = a
                .add_network_publication(aggregate(10, session_id, 1), &channel(address))
                .unwrap();
            let mut image = None;
            pump(&mut a, &mut b, |b| {
                image = b.exposed_network_image(10, session_id);
                image.is_some()
            });
            opened.extend(image_descriptors(&b, &image.unwrap()));
            to_client.send(Some(session_id)).unwrap();
            let start = Instant::now();
            while taken_in.try_recv().is_err() {
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "round {round}: never attached"
                );
                let _ = a.do_work().unwrap();
                let _ = b.do_work().unwrap();
                std::thread::sleep(Duration::from_micros(200));
            }
            offer(&mut a, &mut b, &publication, 0, 8);
            a.remove_aggregate(&publication).unwrap();
            let start = Instant::now();
            let seen = loop {
                assert!(start.elapsed() < Duration::from_secs(30), "round {round}");
                if let Ok(seen) = from_client.try_recv() {
                    break seen;
                }
                let _ = a.do_work().unwrap();
                let _ = b.do_work().unwrap();
                std::thread::sleep(Duration::from_micros(200));
            };
            assert_eq!(seen, 8, "round {round}");
            // The round's image frees with the client still attached.
            pump(&mut a, &mut b, |b| {
                b.net.as_ref().unwrap().image_count() == 0
                    && b.exposed_network_image(10, session_id).is_none()
            });
        }
        to_client.send(None).unwrap();
        let client = reader.join().unwrap();
        for _ in 0..50 {
            let _ = b.do_work().unwrap();
        }
        assert_eq!(b.net.as_ref().unwrap().image_count(), 0);
        assert!(
            b.streams.iter().all(|stream| stream.source.is_none()),
            "no image stream left"
        );
        // Removed (Remove) or reclaimed once detached (Drop): no
        // registration is left either way.
        assert!(b.registrations.is_empty(), "registrations left");
        assert_eq!(opened.len(), usize::try_from(rounds).unwrap());
        let left: Vec<_> = opened
            .iter()
            .copied()
            .filter(|&fd| still_open(fd))
            .collect();
        assert!(left.is_empty(), "image regions still open: {left:?}");

        drop(client);
    });
    assert!(b.unsubscribe_network(subscription).unwrap());
    let _ = (a.close_network(), b.close_network());
}

/// The leak of case 7: each image a connected remote subscriber took
/// stayed Retiring, with its regions, until the client left. With the
/// handle only dropped (its export detached), every round frees.
#[test]
fn a_connected_remote_subscriber_leaves_no_retired_image_behind() {
    images_free_while_a_remote_subscriber_stays(LetGo::Drop);
}

/// The same with the handle removed (`RemoteClient::remove_subscription`),
/// which also lets the driver forget the registration.
#[test]
fn a_removed_remote_subscription_leaves_no_retired_image_behind() {
    images_free_while_a_remote_subscriber_stays(LetGo::Remove);
}

/// karyos#1456, the close of a reader by key of a real image's lane, by
/// a client in another process's place (a `RemoteClient` attached over
/// the driver's socket): who gives up what the close left, and when. The
/// client subscribes to the image's stream key, so its grant and its
/// link are a stream's, not an image's (the image's own grant is the
/// next test's). It fetches lane 0 of an IPC driver's image as an
/// optional reader under `RejoinPolicy::Close`, reads one message, and
/// does not poll while the publisher sends more than the image's terms.
/// The poll that
/// closes the reader sends nothing: the driver still counts the client's
/// grant after its duty cycles. The client's next service sends the
/// `Detach`, and the driver ends the grant, with the application still
/// holding the closed handle and the image still exposed. The driver
/// runs on this thread throughout.
#[test]
fn a_remote_reader_by_key_of_an_images_lane_closed_by_its_rejoin_policy_is_detached_at_its_clients_next_service()
 {
    use karyos_client::RejoinPolicy;

    /// The head of the image's lane: the end of what the receiver has.
    fn head(driver: &mut IpcDriver, lane: crate::embedded::StreamHandle) -> u64 {
        driver.stream(lane).unwrap().conductor.head().unwrap()
    }

    let long = Duration::from_secs(20);
    let dir = dir("remote-close");
    let (mut a, mut b) = (driver(ThreadingMode::Shared), ipc_driver(&dir));
    let (publication, image, _subscription) = exposed(&mut a, &mut b, 1);
    let mut client = attach_running(&mut a, &mut b, &dir).unwrap();
    let remote = b
        .clients
        .iter()
        .find(|slot| slot.ledger.is_some())
        .map(|slot| slot.id())
        .unwrap();
    let grants = |b: &IpcDriver| b.ledger(remote).map_or(0, |ledger| ledger.grants().len());
    let key = StreamKey {
        stream_id: 10,
        session_id: 3,
    };
    let _ = client
        .add_subscription(key, SubscriberRole::Optional)
        .unwrap();
    let mut fetchable = None;
    let start = Instant::now();
    while fetchable.is_none() {
        assert!(start.elapsed() < long, "no completion");
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = client.poll(usize::MAX, |completion| match completion.outcome {
            Outcome::Fetchable(grant) => fetchable = Some(grant),
            other => panic!("expected a fetchable grant, got {other:?}"),
        });
    }
    let fetchable = fetchable.unwrap();
    // The fetch waits for the driver, which runs on this thread.
    let mut subscription = std::thread::scope(|scope| {
        let taking = scope.spawn(|| client.take_subscription(&fetchable));
        while !taking.is_finished() {
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::yield_now();
        }
        taking.join().unwrap().unwrap()
    })
    .with_rejoin(RejoinPolicy::Close);
    let mut writer = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    // One message through: the reader is placed.
    let (mut first, mut seen, start) = (false, 0u32, Instant::now());
    while seen == 0 {
        assert!(start.elapsed() < long, "no first message");
        first = first
            || matches!(
                writer.offer(b"first").unwrap(),
                OfferOutcome::Accepted { .. }
            );
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = subscription
            .poll(|_, _| seen += 1, MessageLimit::new(8))
            .unwrap();
    }
    let lane = image.streams().next().unwrap();
    let placed = head(&mut b, lane);
    // Six terms of the image while the reader is not polled: the
    // receiver's window moves on without an optional reader (ADR-0100).
    let payload = [7u8; 1000];
    let lap = 6 * usize::try_from(MIN_TERM_LENGTH).unwrap();
    let (mut sent, start) = (0usize, Instant::now());
    while sent < lap {
        assert!(start.elapsed() < long, "sent {sent}");
        if matches!(
            writer.offer(&payload).unwrap(),
            OfferOutcome::Accepted { .. }
        ) {
            sent += payload.len();
        }
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    // Until the receiver has it all: the image's head is six terms past
    // the reader, which is lapped whatever the host's pace. The client
    // is served: nothing of the reader is the service's to take yet.
    let (lapped, start) = (placed + u64::try_from(lap).unwrap(), Instant::now());
    while head(&mut b, lane) < lapped {
        assert!(
            start.elapsed() < long,
            "received up to {} of {lapped}",
            head(&mut b, lane)
        );
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    let _ = client.poll(usize::MAX, |_| {});
    for _ in 0..8 {
        let _ = b.do_work().unwrap();
    }
    let held = grants(&b);
    assert!(held >= 1, "{held}");
    let closed = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
    assert!(closed.closed_by_overrun.is_some(), "{closed:?}");
    // The poll that closed sent nothing: the grant is still counted
    // after the driver's duty cycles.
    for _ in 0..8 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(grants(&b), held);
    // The client's next service sends the Detach; the driver ends the
    // grant, with the closed handle still held and the image exposed.
    let _ = client.poll(usize::MAX, |_| {});
    let start = Instant::now();
    while grants(&b) == held {
        assert!(start.elapsed() < long, "no Detach at the driver");
        let _ = b.do_work().unwrap();
    }
    assert_eq!(grants(&b), held - 1);
    assert_eq!(b.exposed_network_image(10, 3).as_ref(), Some(&image));
    // The handle still says it is closed, and no second Detach follows.
    let again = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
    assert!(again.closed_by_overrun.is_some(), "{again:?}");
    let _ = client.poll(usize::MAX, |_| {});
    for _ in 0..8 {
        let _ = b.do_work().unwrap();
    }
    assert_eq!(grants(&b), held - 1);
    drop(subscription);
    drop(writer);
    drop(client);
    let _ = (a.close_network(), b.close_network());
}

/// karyos#1456, the close of a real network image read on one lane by a
/// remote network subscription: the facade over a `RemoteClient`, whose
/// `karyos:udp` subscription hears of the image and takes the image's
/// own grant, so the reader's link in the client's session is marked as
/// an image's. Optional under `RejoinPolicy::Close`, it reads one message
/// and is then neither polled nor served while the publisher sends more
/// than the image's terms. The poll that closes the image's reader sends
/// nothing: the driver still counts the client's grant after its duty
/// cycles. The client's next service sends the `Detach` and the driver
/// ends the grant, with the application still holding the subscription
/// and its image, and the image still exposed. The client runs on a
/// thread of its own, since its calls wait for the driver, and does each
/// step when this thread says so.
#[test]
fn a_remote_network_subscriptions_image_closed_by_its_rejoin_policy_is_detached_at_its_clients_next_service()
 {
    use std::sync::mpsc::{Receiver, TryRecvError, channel as signal};

    use karyos_client::{Client, Context, RejoinPolicy, SubscriptionOptions};
    use karyos_protocol::cnc::StreamId;

    const LONG: Duration = Duration::from_secs(20);

    /// The head of the image's lane: the end of what the receiver has.
    fn head(driver: &mut IpcDriver, lane: crate::embedded::StreamHandle) -> u64 {
        driver.stream(lane).unwrap().conductor.head().unwrap()
    }

    /// Runs both drivers until the client's thread says `what`.
    fn awaited<T>(a: &mut EmbeddedDriver, b: &mut IpcDriver, from: &Receiver<T>, what: &str) -> T {
        let start = Instant::now();
        loop {
            match from.try_recv() {
                Ok(said) => return said,
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    panic!("the client's thread ended before {what}")
                }
            }
            assert!(start.elapsed() < LONG, "no {what}");
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    let dir = dir("remote-image-close");
    let (mut a, mut b) = (driver(ThreadingMode::Shared), ipc_driver(&dir));
    let port = super::free_port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let path = dir.to_path_buf();
    let (placed_out, placed) = signal::<()>();
    let (lapped, lapped_in) = signal::<()>();
    let (closed_out, closed) = signal::<bool>();
    let (serve, serve_in) = signal::<()>();
    let (served_out, served) = signal::<()>();
    let (end, end_in) = signal::<()>();
    std::thread::scope(|scope| {
        // Owned here, so a failed assertion drops them and ends the
        // client's thread.
        let (lapped, serve, end) = (lapped, serve, end);
        let reader = scope.spawn(move || {
            let mut client =
                Client::connect(Context::builder().dir(path).timeout(LONG).build().unwrap())
                    .unwrap();
            let options = SubscriptionOptions::new(SubscriberRole::Optional, RejoinPolicy::Close);
            let mut reading = client
                .add_subscription_with(&uri, StreamId::new(10), options)
                .unwrap();
            // One message through: the image is the subscription's, and
            // its reader is placed.
            let (mut seen, start) = (0u32, Instant::now());
            while seen == 0 {
                assert!(start.elapsed() < LONG, "no first message");
                let _ = client.poll();
                let _ = reading
                    .poll(|_, _| seen += 1, MessageLimit::new(8))
                    .unwrap();
                std::thread::sleep(Duration::from_micros(100));
            }
            placed_out.send(()).unwrap();
            // Neither polled nor served while the image is lapped.
            lapped_in.recv().unwrap();
            let polled = reading.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
            closed_out
                .send(
                    polled
                        .stopped
                        .is_some_and(|stop| stop.summary.closed_by_overrun.is_some()),
                )
                .unwrap();
            // The client's next service, when asked.
            serve_in.recv().unwrap();
            let _ = client.poll();
            served_out.send(()).unwrap();
            end_in.recv().unwrap();
            let images = reading.image_count();
            drop(reading);
            drop(client);
            images
        });
        // The subscription is the driver's: the publication is added,
        // and one message goes through.
        let start = Instant::now();
        while b.network_subscription_address(10).is_none() {
            assert!(!reader.is_finished(), "the client's thread ended");
            assert!(start.elapsed() < LONG, "no subscription");
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        let publication = a
            .add_network_publication(
                aggregate(10, 3, 1),
                &channel(std::net::SocketAddr::new(super::LOOPBACK, port)),
            )
            .unwrap();
        let mut writer = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        let (mut first, start) = (false, Instant::now());
        loop {
            match placed.try_recv() {
                Ok(()) => break,
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => panic!("the client's thread ended"),
            }
            assert!(start.elapsed() < LONG, "no first message");
            first = first
                || matches!(
                    writer.offer(b"first").unwrap(),
                    OfferOutcome::Accepted { .. }
                );
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        let image = b.exposed_network_image(10, 3).unwrap();
        let lane = image.streams().next().unwrap();
        let remote = b
            .clients
            .iter()
            .find(|slot| slot.ledger.is_some())
            .map(|slot| slot.id())
            .unwrap();
        let grants = |b: &IpcDriver| b.ledger(remote).map_or(0, |ledger| ledger.grants().len());
        let placed_at = head(&mut b, lane);
        // Six terms of the image while the subscription is not polled:
        // the receiver's window moves on without an optional reader
        // (ADR-0100).
        let payload = [7u8; 1000];
        let lap = 6 * usize::try_from(MIN_TERM_LENGTH).unwrap();
        let (mut sent, start) = (0usize, Instant::now());
        while sent < lap {
            assert!(start.elapsed() < LONG, "sent {sent}");
            if matches!(
                writer.offer(&payload).unwrap(),
                OfferOutcome::Accepted { .. }
            ) {
                sent += payload.len();
            }
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
        }
        // Until the receiver has it all: the image's head is six terms
        // past the reader, which is lapped whatever the host's pace.
        let (past, start) = (placed_at + u64::try_from(lap).unwrap(), Instant::now());
        while head(&mut b, lane) < past {
            assert!(
                start.elapsed() < LONG,
                "received up to {} of {past}",
                head(&mut b, lane)
            );
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        let held = grants(&b);
        assert!(held >= 1, "{held}");
        lapped.send(()).unwrap();
        assert!(
            awaited(&mut a, &mut b, &closed, "closing poll"),
            "the poll did not close the image's reader"
        );
        // The poll that closed sent nothing: the grant is still counted
        // after the driver's duty cycles.
        for _ in 0..8 {
            let _ = b.do_work().unwrap();
        }
        assert_eq!(grants(&b), held);
        // The client's next service sends the Detach; the driver ends
        // the grant, with the subscription still held and the image
        // exposed.
        serve.send(()).unwrap();
        awaited(&mut a, &mut b, &served, "service");
        let start = Instant::now();
        while grants(&b) == held {
            assert!(start.elapsed() < LONG, "no Detach at the driver");
            let _ = b.do_work().unwrap();
        }
        assert_eq!(grants(&b), held - 1);
        assert_eq!(b.exposed_network_image(10, 3).as_ref(), Some(&image));
        for _ in 0..8 {
            let _ = b.do_work().unwrap();
        }
        assert_eq!(grants(&b), held - 1);
        // The subscription still has its image.
        end.send(()).unwrap();
        let start = Instant::now();
        while !reader.is_finished() {
            assert!(start.elapsed() < LONG, "the client's thread did not end");
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        assert_eq!(reader.join().unwrap(), 1);
        drop(writer);
    });
    let _ = (a.close_network(), b.close_network());
}
