// SPDX-License-Identifier: Apache-2.0

//! The C ABI through its exported symbols (F1): the ABI version and the
//! status text.

// Links the library whose symbols `support::abi` declares.
use karyos_ffi as _;

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
}

use support::abi;

/// 0.1.11: `KARYOS_PROTOCOL_VERSION` 9 (karyos#1726, the realtime evidence),
/// `KARYOS_ADMISSION_ENDPOINT_FAILED` (= 4) and
/// `karyos_subscription_network_endpoint_failed` (karyos#1571) on 0.1.10's
/// a subscription's lanes (karyos#1433,
/// `karyos_subscription_options.lanes`) and `KARYOS_PROTOCOL_VERSION` 8
/// (karyos#1497, shared guarded outcome slot synchronization) on 0.1.9's
/// Cluster client (karyos#698) on 0.1.8's `KARYOS_PROTOCOL_VERSION` 6
/// (karyos#738, the close at an epoch) on 0.1.7's `KARYOS_PROTOCOL_VERSION`
/// 5 (karyos#844, ADR-0100's image attach) on 0.1.6's
/// `KARYOS_PROTOCOL_VERSION` 4 (karyos#740, the rate change command),
/// 0.1.5's driver options' stream cap (karyos#818), 0.1.4's embedded
/// network (karyos#735), 0.1.3's readiness calls (karyos#794) and 0.1.2's
/// roles calls (karyos#637).
#[test]
fn the_abi_version_is_0_1_11() {
    assert_eq!(abi::abi_version(), (0, [0, 1, 11]));
}

#[test]
fn a_null_or_misaligned_out_parameter_is_refused_with_nothing_written() {
    // KARYOS_E_INVALID_ARGUMENT.
    assert_eq!(abi::abi_version_null_minor(), (100, [u32::MAX; 2]));
    assert_eq!(abi::abi_version_misaligned_major(), (100, [u32::MAX; 2]));
}

#[test]
fn every_status_has_static_text() {
    assert_eq!(abi::status_message(0), "success");
    assert_eq!(
        abi::status_message(108),
        "the handle is in use by this thread's callback"
    );
    assert_eq!(
        abi::status_message(500),
        "internal error; the handle is poisoned"
    );
    assert_eq!(abi::status_message(-1), "unknown status code");
    assert_eq!(abi::status_message(99), "unknown status code");
    // The same static string every time.
    let first = abi::status_message(1);
    assert_eq!(abi::status_message(1), first);
}

/// The F9c wrappers of the conformance runner's `archive-replay` ops
/// (tests/support/abi.rs) under Miri, with no driver: each passes its
/// pointers and reads what the library wrote for an unknown handle, and
/// the replay options' init fills its defaults.
#[test]
fn the_replay_wrappers_pass_their_pointers() {
    const INVALID_HANDLE: i32 = 101;
    let (status, options) = abi::replay_options();
    assert_eq!((status, options.size, options.rate), (0, 48, 1));
    assert_eq!(options.length, u64::MAX);
    let options = abi::ReplayOptions {
        recording_id: 3,
        target_stream_id: 1041,
        ..options
    };
    assert_eq!(abi::archive_replay(0, &options).0, INVALID_HANDLE);
    assert_eq!(abi::archive_stop_replay(0, 5).0, INVALID_HANDLE);
    assert_eq!(
        abi::client_add_replay_subscription(0, 1041, 9).0,
        INVALID_HANDLE
    );
    let (status, end) = abi::subscription_end_state(0);
    assert_eq!((status, end.reason, end.position), (INVALID_HANDLE, 0, 0));
    // karyos#830: the image change's sized struct and `has` pointer.
    let (status, change) = abi::subscription_next_image_change(0);
    assert_eq!(status, INVALID_HANDLE);
    assert!(change.is_none());
    assert_eq!(abi::subscription_image_changes_lost(0).0, INVALID_HANDLE);
    let polled = abi::subscription_poll_handing(0, 1, &mut |_| panic!("no message"));
    assert_eq!(polled, (INVALID_HANDLE, 0));
    let (status, kept) = abi::archive_recordings(0, 0, 4);
    assert_eq!(status, INVALID_HANDLE);
    assert!(kept.is_empty());
}

/// The Cluster client wrappers of the conformance runner's `cluster` calls
/// (tests/support/abi.rs, karyos#698) under Miri: each passes its pointers,
/// the options of another minor's size, the send and detail sized
/// structs, and the event handler with its context, reentered once.
#[test]
fn the_cluster_wrappers_pass_their_pointers() {
    const OK: i32 = 0;
    let mut options = abi::cluster_client_options();
    assert_eq!(
        (options.size, options.has_leader, options.reserved),
        (96, 0, 0)
    );
    options.has_leader = 1;
    options.leader = 1;
    options.primary = [17; 32];
    assert_eq!(abi::cluster_client_open_sized(&options, 95).0, 100);
    let (status, cluster) = abi::cluster_client_open_sized(&options, 128);
    assert_eq!(status, OK);
    let stamp = abi::ClusterStamp {
        size: 48,
        reserved: 0,
        generation: 1,
        cluster: [17; 32],
    };
    let bounds = abi::ClusterBounds {
        size: 0,
        sessions: 4,
        window: 2,
        response_bytes: 64,
        ttl_ns: 1_000,
    };
    assert_eq!(
        abi::cluster_client_registered_sized(cluster, 7, &bounds, 40, &stamp),
        OK
    );
    let (status, send, detail) = abi::cluster_client_submit_sized(cluster, 96);
    assert_eq!(status, OK);
    assert_eq!(abi::cluster_send_fields(&send), Some((0, 1, 7, 0, 0)));
    assert!(send.tail_intact());
    assert_eq!(abi::detail_fields(&detail), None, "no detail on success");
    let (status, _, detail) = abi::cluster_client_retry(cluster, 9);
    assert_eq!(status, 113, "KARYOS_E_NOT_OUTSTANDING");
    assert_eq!(abi::detail_fields(&detail), Some((0, 9)));
    assert_eq!(abi::cluster_client_timed_out(cluster, (7, 0, 0)), OK);
    assert_eq!(
        abi::cluster_client_leader_changed(cluster, Some(2), &stamp),
        OK
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, (7, 0, 0), &stamp, 9, 3),
        OK
    );
    let (status, delivered, events, reentered) =
        abi::cluster_client_poll(cluster, 1, abi::OnClusterEvent::Reenter);
    assert_eq!((status, delivered, events.len()), (OK, 1, 1));
    assert_eq!(reentered, Some(108), "KARYOS_E_REENTRANT");
    // The event handler that runs a function of the caller's, which polls
    // its own client (karyos#1475).
    let mut handed = Vec::new();
    let polled = abi::cluster_client_poll_handing(cluster, 1, &mut |event| {
        let (inner, ..) = abi::cluster_client_poll(cluster, 1, abi::OnClusterEvent::Keep);
        handed.push((event.kind, inner));
    });
    assert_eq!((polled, handed.len()), ((OK, 1), 1));
    assert_eq!(handed[0].1, 108, "KARYOS_E_REENTRANT");
    assert_eq!(abi::cluster_client_generation(cluster), (OK, 1));
    assert_eq!(abi::cluster_client_close(cluster), OK);
    assert_eq!(abi::cluster_client_close(cluster), 200, "KARYOS_E_CLOSED");
}

/// karyos#1571: `karyos_subscription_network_endpoint_failed` refuses a null
/// `failed` pointer with `KARYOS_E_INVALID_ARGUMENT` and an unknown handle
/// with `KARYOS_E_INVALID_HANDLE`, writing nothing in either case.
#[test]
fn subscription_network_endpoint_failed_refuses_null_and_unknown_handles() {
    const INVALID_ARGUMENT: i32 = 100;
    const INVALID_HANDLE: i32 = 101;
    // Null output pointer.
    let (status, written) = abi::subscription_network_endpoint_failed(0, true);
    assert_eq!((status, written), (INVALID_ARGUMENT, u8::MAX));
    // Unknown handle (0 is never a valid handle).
    let (status, written) = abi::subscription_network_endpoint_failed(0, false);
    assert_eq!((status, written), (INVALID_HANDLE, u8::MAX));
}

/// karyos#1571: `karyos_subscription_network_endpoint_failed` on a connected
/// client's healthy network subscription writes `failed = 0`.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered by net::client tests")]
fn subscription_network_endpoint_failed_reads_false_for_a_healthy_subscription() {
    let (status, driver) = abi::driver_create_networked();
    assert_eq!(status, 0);
    // Give the driver its own thread so karyos_client_add_subscription_with
    // (which blocks synchronously) can be satisfied without a manual pump.
    let status = abi::driver_start(driver, 2, 100_000);
    assert_eq!(status, 0);
    let (status, client) = abi::driver_connect(driver);
    assert_eq!(status, 0);
    // Port 0: the driver binds any available port.
    let uri = std::ffi::CString::new("karyos:udp?endpoint=127.0.0.1:0").unwrap();
    let (_, options) = abi::subscription_options();
    let (status, subscription) =
        abi::client_add_subscription_with(client, &uri, 10, &options, options.size);
    assert_eq!(status, 0);
    let (status, failed) = abi::subscription_network_endpoint_failed(subscription, false);
    assert_eq!((status, failed), (0, 0));
    abi::client_close(client);
    abi::driver_close(driver);
}
