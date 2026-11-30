// SPDX-License-Identifier: Apache-2.0

//! The Cluster client over the C ABI (F10, karyos#698), driverless, so
//! every test runs under Miri: the options' sized structs of two minor
//! versions, the typed outcome of every row of the deduplicated retry, an
//! unknown outcome never sent again on its own, leader and generation
//! changes reported, and the ABI's rules on the new handle (single close,
//! stale and wrong-kind handles, reentrancy, a bounded poll, panic
//! poisoning). With the feature `test-hooks`, the same flow runs against
//! the test kit's harness cluster.

use core::ffi::c_void;

use super::*;

const LIVE: [u8; 32] = [0x11; 32];
const STANDBY: [u8; 32] = [0x22; 32];
const FOREIGN: [u8; 32] = [0x33; 32];
const CLIENT: u64 = 9;

/// 8-aligned bytes, for a caller's struct of another minor version.
#[repr(C, align(8))]
struct Caller([u8; 160]);

fn options(leader: Option<u64>) -> ClusterClientOptions {
    let mut options = core::mem::MaybeUninit::<ClusterClientOptions>::zeroed();
    // SAFETY: a live, aligned, writable `ClusterClientOptions`.
    let status = unsafe {
        karyos_cluster_client_options_init_sized(
            options.as_mut_ptr(),
            size_of::<ClusterClientOptions>(),
        )
    };
    assert_eq!(status, Status::Ok.code());
    // SAFETY: the init wrote every field.
    let mut options = unsafe { options.assume_init() };
    options.client_id = CLIENT;
    options.has_leader = u32::from(leader.is_some());
    options.leader = leader.unwrap_or(0);
    options.primary = LIVE;
    options.has_standby = 1;
    options.standby = STANDBY;
    options
}

fn open(leader: Option<u64>) -> u64 {
    let options = options(leader);
    let mut cluster = 0;
    // SAFETY: live, aligned pointers.
    let status = unsafe { karyos_cluster_client_open(&options, &mut cluster) };
    assert_eq!(status, Status::Ok.code());
    cluster
}

fn stamp(cluster: [u8; 32], generation: u64) -> ClusterStamp {
    ClusterStamp {
        size: size_of_u32::<ClusterStamp>(),
        reserved: 0,
        generation,
        cluster,
    }
}

fn bounds(window: u32) -> ClusterBounds {
    ClusterBounds {
        size: size_of_u32::<ClusterBounds>(),
        sessions: 4,
        window,
        response_bytes: 64,
        ttl_ns: 1_000_000,
    }
}

fn register(cluster: u64, epoch: u64, window: u32, generation: u64) -> i32 {
    let (bounds, from) = (bounds(window), stamp(LIVE, generation));
    // SAFETY: live, aligned structs with their sizes.
    unsafe { karyos_cluster_client_registered(cluster, epoch, &bounds, &from) }
}

fn empty_send() -> ClusterSend {
    ClusterSend {
        size: size_of_u32::<ClusterSend>(),
        attempt: u32::MAX,
        to: 0,
        client: 0,
        epoch: 0,
        sequence: 0,
        lowest_unanswered: 0,
        cluster: [0; 32],
    }
}

fn detail() -> Detail {
    Detail {
        size: size_of_u32::<Detail>(),
        reserved: 0,
        code: u64::MAX,
        value: u64::MAX,
    }
}

/// Submits: the status, the send and the detail.
fn submit(cluster: u64) -> (i32, ClusterSend, Detail) {
    let (mut send, mut detail) = (empty_send(), detail());
    // SAFETY: live, aligned structs with their sizes.
    let status = unsafe { karyos_cluster_client_submit(cluster, &mut send, &mut detail) };
    (status, send, detail)
}

fn retry(cluster: u64, sequence: u64) -> (i32, ClusterSend, Detail) {
    let (mut send, mut detail) = (empty_send(), detail());
    // SAFETY: live, aligned structs with their sizes.
    let status = unsafe { karyos_cluster_client_retry(cluster, sequence, &mut send, &mut detail) };
    (status, send, detail)
}

fn replied(cluster: u64, send: &ClusterSend, from: ClusterStamp, reply: u32, value: u64) -> i32 {
    // SAFETY: a live, aligned stamp with its size.
    unsafe {
        karyos_cluster_client_replied(
            cluster,
            send.epoch,
            send.sequence,
            send.attempt,
            &from,
            reply,
            value,
        )
    }
}

fn leader_changed(cluster: u64, leader: Option<u64>, from: ClusterStamp) -> i32 {
    // SAFETY: a live, aligned stamp with its size.
    unsafe {
        karyos_cluster_client_leader_changed(
            cluster,
            u32::from(leader.is_some()),
            leader.unwrap_or(0),
            &from,
        )
    }
}

/// Keeps each event it is handed.
unsafe extern "C" fn keep(context: *mut c_void, event: *const ClusterEvent) {
    // SAFETY: the library passes a live event, valid for the call.
    let event = unsafe { *event };
    // SAFETY: the tests pass a live `Vec<ClusterEvent>` as the context.
    let events = unsafe { &mut *context.cast::<Vec<ClusterEvent>>() };
    events.push(event);
}

/// Polls at most `limit` events: the status, the count written and the
/// events.
fn poll_limit(cluster: u64, limit: u32) -> (i32, u32, Vec<ClusterEvent>) {
    let mut events: Vec<ClusterEvent> = Vec::new();
    let mut delivered = u32::MAX;
    // SAFETY: `keep` returns normally; the context is the live vector it
    // expects; `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_cluster_client_poll(
            cluster,
            Some(keep),
            (&raw mut events).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered, events)
}

fn poll(cluster: u64) -> Vec<ClusterEvent> {
    let (status, delivered, events) = poll_limit(cluster, u32::MAX);
    assert_eq!(status, Status::Ok.code());
    assert_eq!(usize::try_from(delivered).unwrap(), events.len());
    events
}

fn generation(cluster: u64) -> u64 {
    let mut generation = u64::MAX;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_cluster_client_generation(cluster, &mut generation) };
    assert_eq!(status, Status::Ok.code());
    generation
}

fn kinds(events: &[ClusterEvent]) -> Vec<(u32, i32)> {
    events
        .iter()
        .map(|event| (event.kind, event.status))
        .collect()
}

/// A registered client sending to server 1, generation 1, its window
/// `window`, with the registration's events polled.
fn registered(window: u32) -> u64 {
    let cluster = open(Some(1));
    assert_eq!(register(cluster, 7, window, 1), Status::Ok.code());
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![(CLUSTER_EVENT_GENERATION_CHANGED, Status::Ok.code())]
    );
    assert_eq!((events[0].generation, events[0].value), (1, 0));
    cluster
}

/// item 48: each new struct's init fills the first size and records it; a
/// newer header's larger struct is filled up to this version's size and
/// its tail left alone; a struct one byte short is refused with nothing
/// written; the legacy symbol writes only the first size.
#[test]
fn the_options_structs_take_an_older_and_a_newer_minors_size() {
    type Init = unsafe fn(*mut u8, usize) -> i32;
    type Legacy = unsafe fn(*mut u8) -> i32;
    let entries: [(&str, usize, Init, Legacy); 3] = [
        (
            "options",
            96,
            |p, size| {
                // SAFETY: `size` writable, 8-aligned bytes (the callers below).
                unsafe { karyos_cluster_client_options_init_sized(p.cast(), size) }
            },
            |p| {
                // SAFETY: the first size's writable, 8-aligned bytes.
                unsafe { karyos_cluster_client_options_init(p.cast()) }
            },
        ),
        (
            "bounds",
            24,
            |p, size| {
                // SAFETY: as above.
                unsafe { karyos_cluster_bounds_init_sized(p.cast(), size) }
            },
            |p| {
                // SAFETY: as above.
                unsafe { karyos_cluster_bounds_init(p.cast()) }
            },
        ),
        (
            "stamp",
            48,
            |p, size| {
                // SAFETY: as above.
                unsafe { karyos_cluster_stamp_init_sized(p.cast(), size) }
            },
            |p| {
                // SAFETY: as above.
                unsafe { karyos_cluster_stamp_init(p.cast()) }
            },
        ),
    ];
    for (name, first, init, legacy) in entries {
        // A newer header's struct, 32 bytes larger: filled to ours, its
        // tail untouched, the size recorded as ours.
        let mut newer = Caller([0xa5; 160]);
        // SAFETY: a live, 8-aligned local of 160 bytes.
        let status = unsafe { init((&raw mut newer).cast(), first + 32) };
        assert_eq!(status, Status::Ok.code(), "{name}");
        let size = u32::from_ne_bytes(newer.0[..4].try_into().unwrap());
        assert_eq!(usize::try_from(size).unwrap(), first, "{name}");
        assert!(newer.0[first..].iter().all(|&b| b == 0xa5), "{name}: tail");
        // The legacy symbol: the first size only.
        let mut older = Caller([0xa5; 160]);
        // SAFETY: as above.
        let status = unsafe { legacy((&raw mut older).cast()) };
        assert_eq!(status, Status::Ok.code(), "{name}");
        assert_eq!(older.0[..first], newer.0[..first], "{name}: same fill");
        assert!(older.0[first..].iter().all(|&b| b == 0xa5), "{name}: tail");
        // One byte short: refused, nothing written.
        let mut short = Caller([0xa5; 160]);
        // SAFETY: as above.
        let status = unsafe { init((&raw mut short).cast(), first - 1) };
        assert_eq!(status, Status::InvalidArgument.code(), "{name}");
        assert!(
            short.0.iter().all(|&b| b == 0xa5),
            "{name}: nothing written"
        );
    }
}

/// A newer header's options, bounds and stamp are read by their prefix:
/// the fields past this version's are ignored; a size below the first is
/// refused before the handle, and the sized outputs (send, bounds) are
/// written by the caller's size, a newer one's tail untouched.
#[test]
fn a_newer_struct_is_read_and_written_by_its_prefix() {
    #[repr(C, align(8))]
    struct Newer<T> {
        known: T,
        tail: [u8; 16],
    }
    let mut newer = Newer {
        known: options(Some(1)),
        tail: [0xa5; 16],
    };
    newer.known.size = size_of_u32::<Newer<ClusterClientOptions>>();
    let mut cluster = 0;
    // SAFETY: a live, aligned struct of the size it states.
    let status = unsafe { karyos_cluster_client_open(&raw const newer.known, &mut cluster) };
    assert_eq!(status, Status::Ok.code());
    let mut bounds_in = Newer {
        known: bounds(2),
        tail: [0xa5; 16],
    };
    bounds_in.known.size = size_of_u32::<Newer<ClusterBounds>>();
    let mut from = Newer {
        known: stamp(LIVE, 1),
        tail: [0xa5; 16],
    };
    from.known.size = size_of_u32::<Newer<ClusterStamp>>();
    // SAFETY: live, aligned structs of the sizes they state.
    let status =
        unsafe { karyos_cluster_client_registered(cluster, 7, &bounds_in.known, &from.known) };
    assert_eq!(status, Status::Ok.code());
    // The send, written by a newer caller's size: its tail untouched.
    let mut send = Newer {
        known: empty_send(),
        tail: [0xa5; 16],
    };
    send.known.size = size_of_u32::<Newer<ClusterSend>>();
    // SAFETY: a live, aligned struct of the size it states; no detail.
    let status =
        unsafe { karyos_cluster_client_submit(cluster, &mut send.known, core::ptr::null_mut()) };
    assert_eq!(status, Status::Ok.code());
    assert_eq!(
        (send.known.to, send.known.sequence, send.known.attempt),
        (1, 0, 0)
    );
    assert_eq!(send.known.size, size_of_u32::<Newer<ClusterSend>>());
    assert_eq!(send.tail, [0xa5; 16]);
    // The held bounds, by a newer caller's size.
    let mut held = Newer {
        known: bounds(0),
        tail: [0xa5; 16],
    };
    held.known.size = size_of_u32::<Newer<ClusterBounds>>();
    // SAFETY: a live, aligned struct of the size it states.
    let status = unsafe { karyos_cluster_client_bounds(cluster, &mut held.known) };
    assert_eq!(status, Status::Ok.code());
    assert_eq!((held.known.window, held.known.response_bytes), (2, 64));
    assert_eq!(held.tail, [0xa5; 16]);
    // Below the first size: refused, nothing written, no sequence taken.
    let mut small = empty_send();
    small.size = 79;
    // SAFETY: a live, aligned struct; no detail.
    let status =
        unsafe { karyos_cluster_client_submit(cluster, &mut small, core::ptr::null_mut()) };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(small.attempt, u32::MAX, "nothing written");
    let (status, next, _) = submit(cluster);
    assert_eq!(status, Status::Ok.code());
    assert_eq!(next.sequence, 1, "the refused submit took no sequence");
    let mut small = bounds(0);
    small.size = 23;
    // SAFETY: a live, aligned struct.
    let status = unsafe { karyos_cluster_client_bounds(cluster, &mut small) };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(small.window, 0);
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Bad arguments are refused before anything opens or changes, with
/// nothing written.
#[test]
fn the_calls_refuse_bad_arguments_and_write_nothing() {
    let mut cluster = u64::MAX;
    // SAFETY: a null options pointer, which the call refuses.
    let status = unsafe { karyos_cluster_client_open(core::ptr::null(), &mut cluster) };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(cluster, u64::MAX);
    let good = options(Some(1));
    // SAFETY: live options; a null out-parameter, which the call refuses.
    let status = unsafe { karyos_cluster_client_open(&good, core::ptr::null_mut()) };
    assert_eq!(status, Status::InvalidArgument.code());
    for broken in [
        ClusterClientOptions { size: 95, ..good },
        ClusterClientOptions {
            reserved: 1,
            ..good
        },
        ClusterClientOptions {
            has_leader: 2,
            ..good
        },
        ClusterClientOptions {
            has_standby: 2,
            ..good
        },
    ] {
        // SAFETY: live, aligned pointers.
        let status = unsafe { karyos_cluster_client_open(&broken, &mut cluster) };
        assert_eq!(status, Status::InvalidArgument.code());
        assert_eq!(cluster, u64::MAX);
    }
    let cluster = open(Some(1));
    // A zero bound, a window past the largest, a nonzero reserved stamp,
    // an unknown reply code, a has_leader past 1, a null handler or stamp.
    assert_eq!(register(cluster, 1, 0, 1), Status::InvalidArgument.code());
    assert_eq!(
        register(cluster, 1, api::cluster::MAX_WINDOW + 1, 1),
        Status::InvalidArgument.code()
    );
    let mut reserved = stamp(LIVE, 1);
    reserved.reserved = 1;
    let window = bounds(1);
    // SAFETY: live, aligned structs.
    let status = unsafe { karyos_cluster_client_registered(cluster, 1, &window, &reserved) };
    assert_eq!(status, Status::InvalidArgument.code());
    // SAFETY: a null stamp, which the call refuses.
    let status =
        unsafe { karyos_cluster_client_registered(cluster, 1, &window, core::ptr::null()) };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(
        replied(cluster, &empty_send(), stamp(LIVE, 1), 0, 0),
        Status::InvalidArgument.code()
    );
    assert_eq!(
        replied(cluster, &empty_send(), stamp(LIVE, 1), 12, 0),
        Status::InvalidArgument.code()
    );
    let from = stamp(LIVE, 1);
    // SAFETY: a live stamp.
    let status = unsafe { karyos_cluster_client_leader_changed(cluster, 2, 1, &from) };
    assert_eq!(status, Status::InvalidArgument.code());
    let mut delivered = u32::MAX;
    // SAFETY: a null handler, which the call refuses.
    let status = unsafe {
        karyos_cluster_client_poll(cluster, None, core::ptr::null_mut(), 1, &mut delivered)
    };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(delivered, u32::MAX);
    let (mut has, mut leader) = (u32::MAX, u64::MAX);
    // SAFETY: a null out-parameter, which the call refuses.
    let status =
        unsafe { karyos_cluster_client_leader(cluster, core::ptr::null_mut(), &mut leader) };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(leader, u64::MAX);
    // SAFETY: live, aligned out-parameters.
    let status = unsafe { karyos_cluster_client_leader(cluster, &mut has, &mut leader) };
    assert_eq!(status, Status::Ok.code());
    assert_eq!((has, leader), (1, 1));
    // SAFETY: a null out-parameter, which the call refuses.
    let status = unsafe { karyos_cluster_client_generation(cluster, core::ptr::null_mut()) };
    assert_eq!(status, Status::InvalidArgument.code());
    // Nothing above changed the client: no session, no event.
    assert!(poll(cluster).is_empty());
    let mut held = bounds(0);
    // SAFETY: a live, aligned struct.
    let status = unsafe { karyos_cluster_client_bounds(cluster, &mut held) };
    assert_eq!(status, Status::NotRegistered.code());
    assert_eq!(held.window, 0, "nothing written");
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Every typed outcome of the deduplicated retry row reaches the caller
/// with its own status, and the advertised bound it hit.
#[test]
fn every_outcome_of_the_deduplicated_retry_is_typed() {
    // A submit refused for the advertised window, with the window in the
    // detail; a retry of a sequence never sent; no session.
    let cluster = open(Some(1));
    let (status, _, _) = submit(cluster);
    assert_eq!(status, Status::NotRegistered.code());
    assert_eq!(register(cluster, 7, 2, 1), Status::Ok.code());
    let _ = poll(cluster);
    let (_, first, _) = submit(cluster);
    let (_, second, _) = submit(cluster);
    let (status, _, detail) = submit(cluster);
    assert_eq!(status, Status::WindowFull.code());
    assert_eq!(detail.value, 2, "the advertised window");
    let (status, _, detail) = retry(cluster, 99);
    assert_eq!(status, Status::NotOutstanding.code());
    assert_eq!(detail.value, 99);
    // Each answer of the deduplication, one event each.
    let from = stamp(LIVE, 1);
    assert_eq!(
        replied(cluster, &first, from, CLUSTER_REPLY_WINDOW_FULL, 0),
        Status::Ok.code()
    );
    assert_eq!(
        replied(cluster, &first, from, CLUSTER_REPLY_OUT_OF_ORDER, 0),
        Status::Ok.code()
    );
    let busy = poll(cluster);
    assert_eq!(
        kinds(&busy),
        vec![
            (CLUSTER_EVENT_BUSY, Status::WindowFull.code()),
            (CLUSTER_EVENT_OUT_OF_ORDER, Status::OutOfOrder.code())
        ]
    );
    assert_eq!(busy[0].value, 2, "the advertised window");
    assert_eq!(
        (busy[1].sequence, busy[1].value),
        (0, 0),
        "the expected one"
    );
    assert_eq!(
        replied(cluster, &first, from, CLUSTER_REPLY_TOO_LARGE, 0),
        Status::Ok.code()
    );
    assert_eq!(
        replied(cluster, &second, from, CLUSTER_REPLY_PAYLOAD_MISMATCH, 0),
        Status::Ok.code()
    );
    let done = poll(cluster);
    assert_eq!(
        kinds(&done),
        vec![
            (CLUSTER_EVENT_COMPLETED, Status::ReplyTooLarge.code()),
            (CLUSTER_EVENT_COMPLETED, Status::PayloadMismatch.code())
        ]
    );
    assert_eq!(
        (done[0].reply, done[0].value),
        (CLUSTER_REPLY_TOO_LARGE, 64)
    );
    assert_eq!(done[1].reply, CLUSTER_REPLY_PAYLOAD_MISMATCH);
    let (_, third, _) = submit(cluster);
    let (_, fourth, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &third, from, CLUSTER_REPLY_DUPLICATE, 0),
        Status::Ok.code()
    );
    assert_eq!(
        replied(cluster, &fourth, from, CLUSTER_REPLY_RETAINED, 0),
        Status::Ok.code()
    );
    let done = poll(cluster);
    assert_eq!(
        kinds(&done),
        vec![
            (CLUSTER_EVENT_COMPLETED, Status::Duplicate.code()),
            (CLUSTER_EVENT_COMPLETED, Status::Ok.code())
        ]
    );
    assert_eq!(done[1].reply, CLUSTER_REPLY_RETAINED);
    // A session the cluster no longer holds: every outstanding request is
    // unknown, then the expiry with the advertised TTL, never a retry.
    let (_, fifth, _) = submit(cluster);
    let (_, sixth, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &fifth, from, CLUSTER_REPLY_SESSION_EXPIRED, 0),
        Status::Ok.code()
    );
    let expired = poll(cluster);
    assert_eq!(
        kinds(&expired),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_EXPIRED, Status::SessionExpired.code())
        ]
    );
    assert_eq!(
        (expired[0].sequence, expired[1].sequence),
        (fifth.sequence, sixth.sequence)
    );
    assert_eq!((expired[2].epoch, expired[2].value), (7, 1_000_000));
    let (status, _, _) = submit(cluster);
    assert_eq!(status, Status::NotRegistered.code());
    // A stale generation, a foreign cluster and an older session, refused.
    assert_eq!(register(cluster, 8, 2, 3), Status::Ok.code());
    let _ = poll(cluster);
    assert_eq!(register(cluster, 9, 2, 2), Status::StaleGeneration.code());
    assert_eq!(register(cluster, 6, 2, 3), Status::StaleSession.code());
    let (window, foreign) = (bounds(2), stamp(FOREIGN, 9));
    // SAFETY: live, aligned structs.
    let status = unsafe { karyos_cluster_client_registered(cluster, 10, &window, &foreign) };
    assert_eq!(status, Status::ForeignCluster.code());
    let refused = poll(cluster);
    assert_eq!(
        kinds(&refused),
        vec![
            (
                CLUSTER_EVENT_STALE_GENERATION,
                Status::StaleGeneration.code()
            ),
            (CLUSTER_EVENT_FOREIGN_CLUSTER, Status::ForeignCluster.code())
        ]
    );
    assert_eq!((refused[0].generation, refused[0].value), (2, 3));
    assert_eq!(refused[1].cluster, FOREIGN);
    // No leader: a submit refused, a redirect naming none.
    let (_, seventh, _) = submit(cluster);
    assert_eq!(
        replied(
            cluster,
            &seventh,
            stamp(LIVE, 3),
            CLUSTER_REPLY_REDIRECT_NO_LEADER,
            0
        ),
        Status::Ok.code()
    );
    let none = poll(cluster);
    assert_eq!(
        kinds(&none),
        vec![
            (CLUSTER_EVENT_NO_LEADER, Status::NoLeader.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::NoLeader.code())
        ]
    );
    assert_eq!(none[1].has_to, 0);
    let (status, _, _) = submit(cluster);
    assert_eq!(status, Status::NoLeader.code());
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// item 44: a request whose outcome is unknown is reported unknown and is
/// never sent again on its own: not after a leader change, not after a
/// timeout, not on a late redirect of its old attempt. Only the caller's
/// retry sends it, the same request under a new attempt.
#[test]
fn an_unknown_outcome_is_reported_and_never_resubmitted_on_its_own() {
    let cluster = registered(4);
    let (_, first, _) = submit(cluster);
    let (_, second, _) = submit(cluster);
    // The leader changes: both requests may have been applied.
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::Ok.code())
        ]
    );
    assert_eq!((events[0].client, events[0].sequence), (CLIENT, 0));
    assert_eq!((events[2].has_to, events[2].to), (1, 2));
    // A late redirect of the old attempt, a timeout of it, a second leader
    // change: nothing is sent again, and nothing new is reported for them.
    assert_eq!(
        replied(cluster, &first, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, second.epoch, second.sequence, second.attempt),
        Status::Ok.code()
    );
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert!(
        events
            .iter()
            .all(|event| event.kind != CLUSTER_EVENT_RESEND),
        "{:?}",
        kinds(&events)
    );
    assert!(events.is_empty(), "{:?}", kinds(&events));
    // A server's answer of unknown outcome is no resend either.
    assert_eq!(
        replied(cluster, &second, stamp(LIVE, 1), CLUSTER_REPLY_UNKNOWN, 0),
        Status::Ok.code()
    );
    assert!(poll(cluster).is_empty());
    // The caller's retry: the same request, a new attempt, to the leader.
    let (status, again, _) = retry(cluster, 0);
    assert_eq!(status, Status::Ok.code());
    assert_eq!(
        (
            again.to,
            again.client,
            again.epoch,
            again.sequence,
            again.attempt
        ),
        (2, CLIENT, 7, 0, 1)
    );
    assert_eq!(again.lowest_unanswered, 0, "the unknown keeps its place");
    // A timeout of the current attempt makes it unknown again, once.
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, again.epoch, again.sequence, again.attempt),
        Status::Ok.code()
    );
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, again.epoch, again.sequence, again.attempt),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![(CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code())]
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// A redirect is followed behind the handle: the same request, resent to
/// the leader named; a higher generation from an answer or a promoted
/// standby's announcement is reported, and a lower one refused after it.
#[test]
fn leader_and_generation_changes_are_followed_and_reported() {
    let cluster = registered(4);
    let (_, first, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &first, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![
            (CLUSTER_EVENT_RESEND, Status::Ok.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::Ok.code())
        ]
    );
    let resend = events[0];
    assert_eq!(
        (
            resend.has_to,
            resend.to,
            resend.sequence,
            resend.attempt,
            resend.epoch
        ),
        (1, 3, 0, 1, 7)
    );
    assert_eq!(resend.cluster, LIVE);
    // The standby is promoted: generation 2, under its own identity.
    assert_eq!(
        leader_changed(cluster, Some(4), stamp(STANDBY, 2)),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_GENERATION_CHANGED, Status::Ok.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::Ok.code())
        ]
    );
    assert_eq!((events[1].generation, events[1].value), (2, 1));
    assert_eq!(generation(cluster), 2);
    // Requests now name the standby's identity; the old primary's late
    // answer in generation 1 is stale.
    let (_, again, _) = retry(cluster, 0);
    assert_eq!((again.to, again.cluster), (4, STANDBY));
    assert_eq!(
        replied(cluster, &again, stamp(LIVE, 1), CLUSTER_REPLY_APPLIED, 0),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![(
            CLUSTER_EVENT_STALE_GENERATION,
            Status::StaleGeneration.code()
        )]
    );
    assert_eq!(
        replied(cluster, &again, stamp(STANDBY, 2), CLUSTER_REPLY_APPLIED, 0),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![(CLUSTER_EVENT_COMPLETED, Status::Ok.code())]
    );
    assert_eq!(
        (events[0].reply, events[0].sequence, events[0].size),
        (CLUSTER_REPLY_APPLIED, 0, size_of_u32::<ClusterEvent>())
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// The ABI's rules on the new handle: a bounded poll leaves the rest
/// queued; a second close and a stale handle answer CLOSED; a handle of
/// another kind INVALID_HANDLE.
#[test]
fn a_poll_is_bounded_and_a_handle_is_closed_once() {
    let cluster = registered(4);
    let _ = submit(cluster);
    let _ = submit(cluster);
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let (status, delivered, events) = poll_limit(cluster, 1);
    assert_eq!((status, delivered, events.len()), (Status::Ok.code(), 1, 1));
    let (status, delivered, _) = poll_limit(cluster, 0);
    assert_eq!((status, delivered), (Status::Ok.code(), 0));
    assert_eq!(poll(cluster).len(), 2, "the rest stayed queued");
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
    assert_eq!(karyos_cluster_client_close(cluster), Status::Closed.code());
    let (status, delivered, _) = poll_limit(cluster, 1);
    assert_eq!((status, delivered), (Status::Closed.code(), 0));
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, 7, 0, 0),
        Status::Closed.code()
    );
    assert_eq!(karyos_cluster_client_close(0), Status::InvalidHandle.code());
    // A handle of another kind (a claim's kind byte) is refused.
    let other = (cluster & !(0xff << 24)) | (5 << 24);
    assert_eq!(
        karyos_cluster_client_close(other),
        Status::InvalidHandle.code()
    );
}

/// What the reentering handler saw: each call's status.
struct Reentry {
    cluster: u64,
    statuses: Vec<i32>,
}

/// Calls its own client from inside the poll: every call is refused.
unsafe extern "C" fn reenter(context: *mut c_void, _event: *const ClusterEvent) {
    // SAFETY: the test passes a live `Reentry` as the context.
    let reentry = unsafe { &mut *context.cast::<Reentry>() };
    let cluster = reentry.cluster;
    let (status, _, _) = poll_limit(cluster, 1);
    reentry.statuses.push(status);
    reentry.statuses.push(karyos_cluster_client_close(cluster));
    let mut generation = 0;
    // SAFETY: a live, aligned `u64`.
    reentry
        .statuses
        .push(unsafe { karyos_cluster_client_generation(cluster, &mut generation) });
    // Another thread meets the held handle as BUSY.
    let other = std::thread::spawn(move || karyos_cluster_client_timed_out(cluster, 7, 0, 0));
    reentry.statuses.push(other.join().unwrap());
}

#[test]
fn a_handler_cannot_reenter_its_client_and_another_thread_meets_it_busy() {
    let cluster = registered(4);
    let _ = submit(cluster);
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let mut reentry = Reentry {
        cluster,
        statuses: Vec::new(),
    };
    let mut delivered = 0;
    // SAFETY: `reenter` returns normally; the context is the live `Reentry`
    // it expects.
    let status = unsafe {
        karyos_cluster_client_poll(
            cluster,
            Some(reenter),
            (&raw mut reentry).cast(),
            1,
            &mut delivered,
        )
    };
    assert_eq!((status, delivered), (Status::Ok.code(), 1));
    assert_eq!(
        reentry.statuses,
        vec![
            Status::Reentrant.code(),
            Status::Reentrant.code(),
            Status::Reentrant.code(),
            Status::Busy.code()
        ]
    );
    // The client is intact, and still open.
    assert_eq!(poll(cluster).len(), 1);
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// A panic inside the poll returns INTERNAL, never unwinds across the ABI,
/// and poisons the handle until its close.
#[test]
fn a_panic_in_the_poll_poisons_the_client() {
    let cluster = registered(4);
    let _ = submit(cluster);
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    api::cluster::PANIC_IN_POLL.with(|panics| panics.set(true));
    let (status, delivered, events) = poll_limit(cluster, 1);
    api::cluster::PANIC_IN_POLL.with(|panics| panics.set(false));
    assert_eq!(status, Status::Internal.code());
    assert!(events.is_empty());
    assert_eq!(delivered, u32::MAX, "nothing written on a panic");
    let (status, _, _) = poll_limit(cluster, 1);
    assert_eq!(status, Status::Internal.code(), "poisoned");
    let (status, _, _) = submit(cluster);
    assert_eq!(status, Status::Internal.code(), "poisoned");
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
    assert_eq!(karyos_cluster_client_close(cluster), Status::Closed.code());
}

/// A feed that could report more events than the queue has room for is
/// refused, changing nothing; a poll makes room.
#[test]
fn a_feed_past_the_events_room_is_refused_until_a_poll() {
    let cluster = registered(1);
    let _ = submit(cluster);
    let mut leader = 2;
    let refused = loop {
        let status = leader_changed(cluster, Some(leader), stamp(LIVE, 1));
        if status != Status::Ok.code() {
            break status;
        }
        leader += 1;
        assert!(leader < 64, "never refused");
    };
    assert_eq!(refused, Status::TooManyPending.code());
    let (mut has, mut held) = (0, 0);
    // SAFETY: live, aligned out-parameters.
    let status = unsafe { karyos_cluster_client_leader(cluster, &mut has, &mut held) };
    assert_eq!(status, Status::Ok.code());
    assert_eq!(held, leader - 1, "the refused feed changed nothing");
    assert!(!poll(cluster).is_empty());
    assert_eq!(
        leader_changed(cluster, Some(leader), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// The flow of the C program (`tests/c/cluster_client.c`) against the test
/// kit's harness cluster of real nodes: a request applied with its reply;
/// the leader stopped, its cluster electing another, the request whose
/// answer was lost reported unknown, retried by the caller and answered
/// from the reply every replica kept; then a fenced promotion of the
/// standby, its generation reported, its first answer an expiry, and a
/// request applied after the client registers again.
#[cfg(feature = "test-hooks")]
#[test]
#[cfg_attr(
    miri,
    ignore = "real nodes on the disk, which Miri's isolation refuses"
)]
fn a_client_follows_the_harness_cluster_through_a_leader_and_a_generation_change() {
    use super::super::test_hooks::{
        karyos_test_cluster_close, karyos_test_cluster_deliver, karyos_test_cluster_leader,
        karyos_test_cluster_open, karyos_test_cluster_promote, karyos_test_cluster_register,
        karyos_test_cluster_stop,
    };

    type Answered = (ClusterStamp, u32, u64, Vec<u8>);

    /// Delivers `send` with `command`: the stamp, the reply and its bytes.
    fn deliver(harness: u64, send: &ClusterSend, command: &[u8]) -> Answered {
        let mut from = stamp([0; 32], 0);
        let (mut reply, mut value, mut written) = (0u32, 0u64, 0usize);
        let mut buffer = [0u8; 64];
        // SAFETY: live, aligned pointers; the command and buffer slices
        // with their lengths.
        let status = unsafe {
            karyos_test_cluster_deliver(
                harness,
                send,
                command.as_ptr(),
                command.len(),
                &mut from,
                &mut reply,
                &mut value,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut written,
            )
        };
        assert_eq!(status, Status::Ok.code());
        (from, reply, value, buffer[..written].to_vec())
    }

    /// An announcement: the leader and its stamp.
    fn announced(
        call: impl FnOnce(*mut u32, *mut u64, *mut ClusterStamp) -> i32,
    ) -> (u64, ClusterStamp) {
        let (mut has, mut leader, mut from) = (0u32, 0u64, stamp([0; 32], 0));
        assert_eq!(call(&mut has, &mut leader, &mut from), Status::Ok.code());
        assert_eq!(has, 1);
        (leader, from)
    }

    fn register_with(harness: u64, cluster: u64) {
        let (mut epoch, mut held, mut from) = (0u64, bounds(0), stamp([0; 32], 0));
        // SAFETY: live, aligned out-parameters with their sizes.
        let status = unsafe {
            karyos_test_cluster_register(harness, CLIENT, &mut epoch, &mut held, &mut from)
        };
        assert_eq!(status, Status::Ok.code());
        // SAFETY: live, aligned structs.
        let status = unsafe { karyos_cluster_client_registered(cluster, epoch, &held, &from) };
        assert_eq!(status, Status::Ok.code());
    }

    let mut harness = 0;
    let config = bounds(4);
    // SAFETY: live, aligned pointers; 32 identity bytes each.
    let status =
        unsafe { karyos_test_cluster_open(&config, LIVE.as_ptr(), STANDBY.as_ptr(), &mut harness) };
    assert_eq!(status, Status::Ok.code());
    let (first_leader, _) = announced(|has, leader, from| {
        // SAFETY: live, aligned out-parameters.
        unsafe { karyos_test_cluster_leader(harness, has, leader, from) }
    });
    assert!((1..=3).contains(&first_leader));
    let cluster = open(Some(first_leader));
    register_with(harness, cluster);
    let _ = poll(cluster);
    // A request applied: its reply is the command, echoed.
    let (_, first, _) = submit(cluster);
    let (from, reply, value, bytes) = deliver(harness, &first, b"hello");
    assert_eq!(
        (reply, bytes.as_slice()),
        (CLUSTER_REPLY_APPLIED, &b"hello"[..])
    );
    assert_eq!(
        replied(cluster, &first, from, reply, value),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(CLUSTER_EVENT_COMPLETED, Status::Ok.code())]
    );
    // The leader applies a request whose answer is lost, then it stops and
    // its cluster elects another: unknown, retried, answered from the
    // reply the replicas kept, applied once.
    let (_, second, _) = submit(cluster);
    let _ = deliver(harness, &second, b"again");
    let (next_leader, announcement) = announced(|has, leader, from| {
        // SAFETY: live, aligned out-parameters.
        unsafe { karyos_test_cluster_stop(harness, first_leader, has, leader, from) }
    });
    assert_ne!(next_leader, first_leader);
    assert_eq!(
        leader_changed(cluster, Some(next_leader), announcement),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::Ok.code())
        ]
    );
    let (_, again, _) = retry(cluster, second.sequence);
    assert_eq!(again.to, next_leader);
    let (from, reply, value, bytes) = deliver(harness, &again, b"again");
    // The new leader answers from the replicated log: Retained when it had
    // applied the old leader's entry before the retry's, Applied when that
    // entry applies on it only now, as the first of the identity's two
    // entries (the second is a duplicate the session table never runs).
    // Either way the reply is the one the command gave once.
    assert!(
        [CLUSTER_REPLY_RETAINED, CLUSTER_REPLY_APPLIED].contains(&reply),
        "{reply}"
    );
    assert_eq!(bytes.as_slice(), &b"again"[..]);
    assert_eq!(
        replied(cluster, &again, from, reply, value),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(CLUSTER_EVENT_COMPLETED, Status::Ok.code())]
    );
    // The standby's fenced promotion: generation 2 under its identity.
    let (promoted, announcement) = announced(|has, leader, from| {
        // SAFETY: live, aligned out-parameters.
        unsafe { karyos_test_cluster_promote(harness, has, leader, from) }
    });
    assert!((4..=6).contains(&promoted));
    assert_eq!(
        (announcement.generation, announcement.cluster),
        (2, STANDBY)
    );
    assert_eq!(
        leader_changed(cluster, Some(promoted), announcement),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert_eq!(
        kinds(&events),
        vec![
            (CLUSTER_EVENT_GENERATION_CHANGED, Status::Ok.code()),
            (CLUSTER_EVENT_LEADER_CHANGED, Status::Ok.code())
        ]
    );
    assert_eq!(generation(cluster), 2);
    // The promoted cluster holds no session of the primary: the first
    // answer is an expiry, and the client registers again.
    let (_, third, _) = submit(cluster);
    assert_eq!((third.to, third.cluster), (promoted, STANDBY));
    let (from, reply, value, _) = deliver(harness, &third, b"third");
    assert_eq!(reply, CLUSTER_REPLY_SESSION_EXPIRED);
    assert_eq!(
        replied(cluster, &third, from, reply, value),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_EXPIRED, Status::SessionExpired.code())
        ]
    );
    register_with(harness, cluster);
    let _ = poll(cluster);
    let (_, fourth, _) = submit(cluster);
    let (from, reply, value, bytes) = deliver(harness, &fourth, b"fourth");
    assert_eq!(
        (reply, bytes.as_slice()),
        (CLUSTER_REPLY_APPLIED, &b"fourth"[..])
    );
    assert_eq!(
        replied(cluster, &fourth, from, reply, value),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(CLUSTER_EVENT_COMPLETED, Status::Ok.code())]
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
    assert_eq!(karyos_test_cluster_close(harness), Status::Ok.code());
}

/// The harness's exports refuse bad arguments before anything opens or
/// runs, with no node: the boundary's pointer checks under Miri.
#[cfg(feature = "test-hooks")]
#[test]
fn the_harness_refuses_bad_arguments_before_any_node() {
    use super::super::test_hooks::{
        karyos_test_cluster_deliver, karyos_test_cluster_leader, karyos_test_cluster_open,
        karyos_test_cluster_promote, karyos_test_cluster_register, karyos_test_cluster_stop,
    };
    let (config, mut harness) = (bounds(4), u64::MAX);
    // SAFETY: a null identity, which the call refuses.
    let status = unsafe {
        karyos_test_cluster_open(&config, LIVE.as_ptr(), core::ptr::null(), &mut harness)
    };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(harness, u64::MAX);
    let mut small = bounds(4);
    small.size = 23;
    // SAFETY: live pointers; a struct below its first size.
    let status =
        unsafe { karyos_test_cluster_open(&small, LIVE.as_ptr(), STANDBY.as_ptr(), &mut harness) };
    assert_eq!(status, Status::InvalidArgument.code());
    let (mut has, mut leader, mut from) = (u32::MAX, u64::MAX, stamp([0; 32], 0));
    // SAFETY: a null out-parameter, which the call refuses.
    let status =
        unsafe { karyos_test_cluster_leader(0, core::ptr::null_mut(), &mut leader, &mut from) };
    assert_eq!(status, Status::InvalidArgument.code());
    // SAFETY: live, aligned out-parameters; no harness.
    let status = unsafe { karyos_test_cluster_stop(0, 1, &mut has, &mut leader, &mut from) };
    assert_eq!(status, Status::InvalidHandle.code());
    // SAFETY: as above.
    let status = unsafe { karyos_test_cluster_promote(0, &mut has, &mut leader, &mut from) };
    assert_eq!(status, Status::InvalidHandle.code());
    assert_eq!(
        (has, leader, from.generation),
        (u32::MAX, u64::MAX, 0),
        "nothing written"
    );
    let (mut epoch, mut held) = (u64::MAX, bounds(0));
    // SAFETY: live out-parameters; a client identity that names a server.
    let status = unsafe { karyos_test_cluster_register(0, 3, &mut epoch, &mut held, &mut from) };
    assert_eq!(status, Status::InvalidArgument.code());
    let send = empty_send();
    let (mut reply, mut value, mut written) = (0u32, 0u64, 0usize);
    // SAFETY: a null command with a nonzero length, which the call refuses.
    let status = unsafe {
        karyos_test_cluster_deliver(
            0,
            &send,
            core::ptr::null(),
            3,
            &mut from,
            &mut reply,
            &mut value,
            core::ptr::null_mut(),
            0,
            &mut written,
        )
    };
    assert_eq!(status, Status::InvalidArgument.code());
}

/// Codex review of #1308, P1: an answer of unknown outcome is checked as
/// every answer is. A foreign cluster's marks nothing unknown; a newer
/// generation's raises the watermark, so a later answer of the old
/// generation is refused as stale rather than completing the request.
#[test]
fn an_unknown_answer_is_checked_and_raises_the_generation() {
    let cluster = registered(4);
    let (_, first, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &first, stamp(FOREIGN, 9), CLUSTER_REPLY_UNKNOWN, 0),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(CLUSTER_EVENT_FOREIGN_CLUSTER, Status::ForeignCluster.code())]
    );
    // Still outstanding and not unknown: a timeout of it reports it.
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, first.epoch, first.sequence, first.attempt),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code())]
    );
    let (_, again, _) = retry(cluster, first.sequence);
    // An accepted unknown answer of generation 3.
    assert_eq!(
        replied(cluster, &again, stamp(LIVE, 3), CLUSTER_REPLY_UNKNOWN, 0),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![
            (CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code()),
            (CLUSTER_EVENT_GENERATION_CHANGED, Status::Ok.code())
        ]
    );
    assert_eq!(generation(cluster), 3);
    let (_, last, _) = retry(cluster, first.sequence);
    assert_eq!(
        replied(cluster, &last, stamp(LIVE, 1), CLUSTER_REPLY_APPLIED, 0),
        Status::Ok.code()
    );
    assert_eq!(
        kinds(&poll(cluster)),
        vec![(
            CLUSTER_EVENT_STALE_GENERATION,
            Status::StaleGeneration.code()
        )]
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1308, P2: a resend queued by a redirect is dropped,
/// never handed over, once a leader announcement made its request unknown, or an
/// expiry ended its session: only the caller's retry sends it then.
#[test]
fn a_queued_resend_is_dropped_once_its_request_is_unknown_or_gone() {
    let cluster = registered(4);
    let (_, first, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &first, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert!(
        events
            .iter()
            .all(|event| event.kind != CLUSTER_EVENT_RESEND),
        "{:?}",
        kinds(&events)
    );
    assert!(
        events
            .iter()
            .any(|event| event.kind == CLUSTER_EVENT_UNKNOWN)
    );
    // The same after an expiry: the session is gone.
    let (_, again, _) = retry(cluster, first.sequence);
    let (_, second, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &again, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    assert_eq!(
        replied(
            cluster,
            &second,
            stamp(LIVE, 1),
            CLUSTER_REPLY_SESSION_EXPIRED,
            0
        ),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert!(
        events
            .iter()
            .all(|event| event.kind != CLUSTER_EVENT_RESEND),
        "{:?}",
        kinds(&events)
    );
    assert!(
        events
            .iter()
            .any(|event| event.kind == CLUSTER_EVENT_EXPIRED)
    );
    // A resend still current is handed over.
    assert_eq!(register(cluster, 8, 4, 1), Status::Ok.code());
    let _ = poll(cluster);
    let (_, third, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &third, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 2),
        Status::Ok.code()
    );
    assert_eq!(poll(cluster)[0].kind, CLUSTER_EVENT_RESEND);
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1308 (follow-up), High: a resend queued for epoch 7,
/// sequence 0, then a promoted standby, an expiry, and a new session at
/// the standby that reuses epoch 7, whose sequence 0 is submitted and
/// retried before the poll: the old instruction names the same epoch,
/// sequence and attempt as the live retry, and is still never handed
/// over, so nothing goes to the old primary.
#[test]
fn a_resend_of_an_earlier_session_is_dropped_even_when_the_epoch_is_reused() {
    let cluster = registered(4);
    let (_, first, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &first, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    // The standby is promoted (generation 2, its leader 5).
    assert_eq!(
        leader_changed(cluster, Some(5), stamp(STANDBY, 2)),
        Status::Ok.code()
    );
    let (status, again, _) = retry(cluster, first.sequence);
    assert_eq!(status, Status::Ok.code());
    assert_eq!(
        replied(
            cluster,
            &again,
            stamp(STANDBY, 2),
            CLUSTER_REPLY_SESSION_EXPIRED,
            0
        ),
        Status::Ok.code()
    );
    let (bounds, from) = (bounds(4), stamp(STANDBY, 2));
    // SAFETY: live, aligned structs with their sizes.
    let status = unsafe { karyos_cluster_client_registered(cluster, 7, &bounds, &from) };
    assert_eq!(status, Status::Ok.code());
    let (status, fresh, _) = submit(cluster);
    assert_eq!(
        (status, fresh.epoch, fresh.sequence),
        (Status::Ok.code(), 7, 0)
    );
    let (status, live, _) = retry(cluster, 0);
    assert_eq!(status, Status::Ok.code());
    assert_eq!((live.epoch, live.sequence, live.attempt), (7, 0, 1));
    let events = poll(cluster);
    let resends: Vec<_> = events
        .iter()
        .filter(|event| event.kind == CLUSTER_EVENT_RESEND)
        .collect();
    assert!(resends.is_empty(), "{resends:?}");
    assert!(
        events
            .iter()
            .any(|event| event.kind == CLUSTER_EVENT_EXPIRED)
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1308 (follow-up), Medium: after a full window of
/// redirects, a leader announcement leaves every queued resend stale; a
/// poll with a limit of 1 then visits one queue entry, not the window,
/// and the polls after it drain the rest, one entry each.
#[test]
fn a_poll_after_a_leader_change_visits_only_what_it_hands_over() {
    const WINDOW: u32 = 64;
    let cluster = registered(WINDOW);
    for _ in 0..WINDOW {
        let (status, sent, _) = submit(cluster);
        assert_eq!(status, Status::Ok.code());
        assert_eq!(
            replied(cluster, &sent, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
            Status::Ok.code()
        );
    }
    assert_eq!(
        leader_changed(cluster, Some(2), stamp(LIVE, 1)),
        Status::Ok.code()
    );
    let mut seen = Vec::new();
    loop {
        api::cluster::POLL_VISITS.with(|visits| visits.set(0));
        let (status, delivered, events) = poll_limit(cluster, 1);
        assert_eq!(status, Status::Ok.code());
        let visits = api::cluster::POLL_VISITS.with(core::cell::Cell::get);
        if delivered == 0 {
            assert_eq!(visits, 0);
            break;
        }
        assert_eq!((delivered, visits), (1, 1));
        seen.extend(events);
    }
    // The first redirect's leader change (1 to 3), every request's
    // unknown outcome, the announced change (3 to 2), and no resend.
    let window = usize::try_from(WINDOW).unwrap();
    assert_eq!(seen.len(), window + 2, "{:?}", kinds(&seen));
    assert_eq!(
        (seen[0].kind, seen[0].to),
        (CLUSTER_EVENT_LEADER_CHANGED, 3)
    );
    assert!(
        seen[1..=window]
            .iter()
            .zip(0u64..)
            .all(|(event, sequence)| event.kind == CLUSTER_EVENT_UNKNOWN
                && event.sequence == sequence)
    );
    assert_eq!(
        (seen[window + 1].kind, seen[window + 1].to),
        (CLUSTER_EVENT_LEADER_CHANGED, 2)
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1309, finding 6, and its re-review (4734343729): the
/// incarnation check isolated from the eager removal. The resend queued
/// before a promotion, an expiry and a new session reusing epoch 7 is put
/// back on the queue past every check, five times, after the live retry
/// of sequence 0 (same epoch, sequence and attempt). The poll discards
/// them, reports nothing for them (no outcome of the live request) and
/// delivers the live event queued behind them. That request is then still
/// handled as never reported unknown, and once a timeout does make it
/// unknown a redirect of it resends nothing until the caller retries.
#[test]
fn a_stale_resend_past_every_check_is_discarded_unreported() {
    let cluster = registered(4);
    let handle = Handle::from_raw(cluster);
    let (_, first, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &first, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    let stale = api::cluster::queued(handle)
        .unwrap()
        .into_iter()
        .find(|record| record.kind == api::cluster::Kind::Resend)
        .unwrap();
    assert_eq!(
        leader_changed(cluster, Some(5), stamp(STANDBY, 2)),
        Status::Ok.code()
    );
    let (_, again, _) = retry(cluster, first.sequence);
    assert_eq!(
        replied(
            cluster,
            &again,
            stamp(STANDBY, 2),
            CLUSTER_REPLY_SESSION_EXPIRED,
            0
        ),
        Status::Ok.code()
    );
    let (bounds, from) = (bounds(4), stamp(STANDBY, 2));
    // SAFETY: live, aligned structs with their sizes.
    let status = unsafe { karyos_cluster_client_registered(cluster, 7, &bounds, &from) };
    assert_eq!(status, Status::Ok.code());
    let _ = submit(cluster);
    let (_, live, _) = retry(cluster, 0);
    assert_eq!(
        (live.epoch, live.sequence, live.attempt),
        (stale.epoch, stale.sequence, stale.attempt)
    );
    let _ = poll(cluster);
    for _ in 0..5 {
        api::cluster::inject(handle, stale).unwrap();
    }
    // A live event behind the stale prefix: the live attempt times out,
    // now, and only now, it is unknown.
    let key = (live.epoch, live.sequence, live.attempt);
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, key.0, key.1, key.2),
        Status::Ok.code()
    );
    // A poll with a limit of 1 discards the prefix, unreported, and
    // delivers the live event behind it (Codex review of #1309, round 3:
    // a poll that delivers nothing found nothing deliverable).
    api::cluster::POLL_VISITS.with(|visits| visits.set(0));
    let (status, delivered, events) = poll_limit(cluster, 1);
    assert_eq!((status, delivered), (Status::Ok.code(), 1));
    assert_eq!(
        kinds(&events),
        vec![(CLUSTER_EVENT_UNKNOWN, Status::OutcomeUnknown.code())]
    );
    assert_eq!(api::cluster::POLL_VISITS.with(core::cell::Cell::get), 6);
    assert!(api::cluster::queued(handle).unwrap().is_empty());
    let (status, delivered, _) = poll_limit(cluster, 1);
    assert_eq!((status, delivered), (Status::Ok.code(), 0));
    // A redirect of that attempt resends nothing without a retry.
    assert_eq!(
        replied(cluster, &live, stamp(STANDBY, 2), CLUSTER_REPLY_REDIRECT, 6),
        Status::Ok.code()
    );
    let events = poll(cluster);
    assert!(
        events
            .iter()
            .all(|event| event.kind != CLUSTER_EVENT_RESEND),
        "{:?}",
        kinds(&events)
    );
    // After the caller's retry a redirect resends, as it should.
    let (_, retried, _) = retry(cluster, 0);
    assert_eq!(
        replied(
            cluster,
            &retried,
            stamp(STANDBY, 2),
            CLUSTER_REPLY_REDIRECT,
            6
        ),
        Status::Ok.code()
    );
    assert!(
        poll(cluster)
            .iter()
            .any(|event| event.kind == CLUSTER_EVENT_RESEND && event.sequence == 0)
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1309, Medium: A's resend is queued for server 3, then
/// B's redirect names server 5 before the poll. A's attempt is still live
/// and is handed over to 5, the leader followed now, never to 3.
#[test]
fn a_queued_resend_is_routed_to_the_leader_followed_at_the_poll() {
    let cluster = registered(4);
    let (_, a, _) = submit(cluster);
    let (_, b, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &a, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    assert_eq!(
        replied(cluster, &b, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 5),
        Status::Ok.code()
    );
    let resends: Vec<_> = poll(cluster)
        .into_iter()
        .filter(|event| event.kind == CLUSTER_EVENT_RESEND)
        .map(|event| (event.sequence, event.attempt, event.to, event.cluster))
        .collect();
    assert_eq!(
        resends,
        vec![(a.sequence, 1, 5, LIVE), (b.sequence, 1, 5, LIVE)]
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// The cluster variant: B's redirect comes from the accepted standby at
/// generation 2, which moves the identity requests name; A's queued
/// resend is handed over for the standby and its leader.
#[test]
fn a_queued_resend_is_routed_to_the_cluster_followed_at_the_poll() {
    let cluster = registered(4);
    let (_, a, _) = submit(cluster);
    let (_, b, _) = submit(cluster);
    assert_eq!(
        replied(cluster, &a, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
        Status::Ok.code()
    );
    assert_eq!(
        replied(cluster, &b, stamp(STANDBY, 2), CLUSTER_REPLY_REDIRECT, 5),
        Status::Ok.code()
    );
    let resends: Vec<_> = poll(cluster)
        .into_iter()
        .filter(|event| event.kind == CLUSTER_EVENT_RESEND)
        .map(|event| (event.sequence, event.to, event.cluster))
        .collect();
    assert_eq!(
        resends,
        vec![(a.sequence, 5, STANDBY), (b.sequence, 5, STANDBY)]
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1309, Medium: K requests submitted and redirected to
/// one server without a poll touch the queue a bounded number of times
/// per feed, not once per resend already queued, and the polls after it
/// visit only what they hand over.
#[test]
fn feeds_with_resends_queued_do_bounded_work() {
    const WINDOW: u32 = 1_024;
    /// A feed's queue steps at most: the request's old resend forgotten,
    /// the new one queued and indexed, and a leader change.
    const STEPS_PER_FEED: usize = 4;
    let cluster = registered(WINDOW);
    api::cluster::QUEUE_STEPS.with(|steps| steps.set(0));
    for _ in 0..WINDOW {
        let (status, sent, _) = submit(cluster);
        assert_eq!(status, Status::Ok.code());
        assert_eq!(
            replied(cluster, &sent, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
            Status::Ok.code()
        );
    }
    let steps = api::cluster::QUEUE_STEPS.with(core::cell::Cell::get);
    let window = usize::try_from(WINDOW).unwrap();
    assert!(steps <= STEPS_PER_FEED * window, "{steps} steps");
    api::cluster::POLL_VISITS.with(|visits| visits.set(0));
    let events = poll(cluster);
    assert_eq!(events.len(), window + 1);
    assert_eq!(
        api::cluster::POLL_VISITS.with(core::cell::Cell::get),
        window + 1
    );
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1309 re-review (4734343733): a full window under
/// sustained churn (a request submitted, redirected, its resend answered
/// and polled, a thousand times over, with the rest of the window
/// outstanding) costs every feed a bounded number of queue steps. The
/// queue has no hash table, so a step is the whole work: a node linked or
/// unlinked, or a request's tag read or written.
#[test]
fn a_full_window_under_churn_does_bounded_work_per_feed() {
    const WINDOW: u32 = 256;
    const CYCLES: u32 = 4 * WINDOW;
    /// A redirect: the tag read, the resend queued, the tag written, a
    /// leader change; an answer: the tag read, the completion queued, the
    /// resend read, unlinked and its tag cleared.
    const STEPS_PER_CYCLE: usize = 10;
    let cluster = registered(WINDOW);
    for _ in 1..WINDOW {
        let (status, sent, _) = submit(cluster);
        assert_eq!(status, Status::Ok.code());
        assert_eq!(
            replied(cluster, &sent, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
            Status::Ok.code()
        );
        let _ = poll(cluster);
    }
    let mut steps = 0usize;
    for _ in 0..CYCLES {
        let (status, sent, _) = submit(cluster);
        assert_eq!(status, Status::Ok.code());
        api::cluster::QUEUE_STEPS.with(|steps| steps.set(0));
        assert_eq!(
            replied(cluster, &sent, stamp(LIVE, 1), CLUSTER_REPLY_REDIRECT, 3),
            Status::Ok.code()
        );
        let resent = ClusterSend {
            attempt: sent.attempt + 1,
            ..sent
        };
        assert_eq!(
            replied(cluster, &resent, stamp(LIVE, 1), CLUSTER_REPLY_APPLIED, 0),
            Status::Ok.code()
        );
        let cycle = api::cluster::QUEUE_STEPS.with(core::cell::Cell::get);
        assert!(cycle <= STEPS_PER_CYCLE, "{cycle} steps in one cycle");
        steps += cycle;
        let events = poll(cluster);
        assert_eq!(
            kinds(&events),
            vec![(CLUSTER_EVENT_COMPLETED, Status::Ok.code())]
        );
    }
    let cycles = usize::try_from(CYCLES).unwrap();
    assert!(steps <= STEPS_PER_CYCLE * cycles, "{steps} steps");
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1309, round 3: a failed accounting step is reported
/// by the call that hits it, and every call after it is refused, as
/// `KARYOS_E_INTERNAL`.
#[test]
fn a_broken_queue_is_reported_by_the_call_that_hits_it_and_every_later_one() {
    let cluster = registered(4);
    let handle = Handle::from_raw(cluster);
    let (_, sent, _) = submit(cluster);
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, sent.epoch, sent.sequence, sent.attempt),
        Status::Ok.code()
    );
    api::cluster::break_accounting(handle).unwrap();
    let (status, delivered, events) = poll_limit(cluster, 1);
    assert_eq!(
        (status, delivered),
        (Status::Internal.code(), 0),
        "{:?}",
        kinds(&events)
    );
    let internal = Status::Internal.code();
    assert_eq!(submit(cluster).0, internal);
    assert_eq!(retry(cluster, sent.sequence).0, internal);
    assert_eq!(
        replied(cluster, &sent, stamp(LIVE, 1), CLUSTER_REPLY_APPLIED, 0),
        internal
    );
    assert_eq!(leader_changed(cluster, Some(2), stamp(LIVE, 1)), internal);
    assert_eq!(
        karyos_cluster_client_timed_out(cluster, sent.epoch, sent.sequence, sent.attempt),
        internal
    );
    assert_eq!(register(cluster, 8, 4, 1), internal);
    assert_eq!(poll_limit(cluster, 1).0, internal);
    // The getters too (impl-b3 review of 81f114aa).
    let mut generation = u64::MAX;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_cluster_client_generation(cluster, &mut generation) };
    assert_eq!(status, internal);
    let (mut has_leader, mut leader) = (u32::MAX, u64::MAX);
    // SAFETY: a live, aligned `u32` and `u64`.
    let status = unsafe { karyos_cluster_client_leader(cluster, &mut has_leader, &mut leader) };
    assert_eq!(status, internal);
    let mut held = bounds(4);
    // SAFETY: a live, aligned struct whose size is set.
    let status = unsafe { karyos_cluster_client_bounds(cluster, &mut held) };
    assert_eq!(status, internal);
    assert_eq!(karyos_cluster_client_close(cluster), Status::Ok.code());
}

/// Codex review of #1308, P2: each thread's harness table has a base of
/// its own, so two threads' first harnesses get different handles and a
/// handle used on the other thread answers CLOSED, never the other
/// thread's harness.
#[cfg(feature = "test-hooks")]
#[test]
#[cfg_attr(
    miri,
    ignore = "real nodes on the disk, which Miri's isolation refuses"
)]
fn a_harness_handle_names_nothing_on_another_thread() {
    use super::super::test_hooks::{
        karyos_test_cluster_close, karyos_test_cluster_leader, karyos_test_cluster_open,
    };
    fn open_harness() -> u64 {
        let (config, mut harness) = (bounds(4), 0);
        // SAFETY: live, aligned pointers; 32 identity bytes each.
        let status = unsafe {
            karyos_test_cluster_open(&config, LIVE.as_ptr(), STANDBY.as_ptr(), &mut harness)
        };
        assert_eq!(status, Status::Ok.code());
        harness
    }
    fn leader_status(harness: u64) -> i32 {
        let (mut has, mut leader, mut from) = (0u32, 0u64, stamp([0; 32], 0));
        // SAFETY: live, aligned out-parameters.
        unsafe { karyos_test_cluster_leader(harness, &mut has, &mut leader, &mut from) }
    }
    let ours = open_harness();
    let (theirs, ours_there) = std::thread::spawn(move || {
        let theirs = open_harness();
        let ours_there = leader_status(ours);
        assert_eq!(karyos_test_cluster_close(theirs), Status::Ok.code());
        (theirs, ours_there)
    })
    .join()
    .unwrap();
    assert_ne!(ours, theirs);
    assert_eq!(ours_there, Status::Closed.code());
    assert_eq!(leader_status(ours), Status::Ok.code());
    assert_eq!(karyos_test_cluster_close(ours), Status::Ok.code());
}
