// SPDX-License-Identifier: Apache-2.0

//! The conformance test kit's fault hook (feature `test-hooks`, declared in
//! `include/karyos_test_hooks.h`, never in `karyos.h`): a call that makes
//! libkaryos panic, so a binding's runner proves the panic row of SPEC.md
//! §13 ("panic poisons the handle and does not unwind") through its own
//! API. It also holds the harness cluster a Cluster client runs against
//! (karyos#698). No product build has this module; `make
//! test-hooks-absent-check` proves the release library exports none of it.

use crate::api::driver;
use crate::boundary::guard;
use crate::handles::Handle;
use crate::status::Status;

/// Makes `driver`'s next duty cycle panic while it holds the driver: its
/// caller's next `karyos_driver_do_work`, or its thread's next cycle,
/// which this call waits for (`driver::panic_next_duty_cycle`). The
/// driver and every client it connected then answer `KARYOS_E_INTERNAL`
/// until closed.
///
/// Each driver's fault is its own: arming another never cancels it.
///
/// Returns `KARYOS_OK`, the handle's error for one that names no open
/// driver, `KARYOS_E_RESOURCES_UNAVAILABLE` while 16 other drivers are
/// armed, or `KARYOS_E_TIMEOUT` when a driver's thread took no cycle in
/// time.
#[unsafe(no_mangle)]
pub extern "C" fn karyos_test_panic_next_duty_cycle(driver: u64) -> i32 {
    guard(
        || match driver::panic_next_duty_cycle(Handle::from_raw(driver)) {
            Ok(()) => Status::Ok,
            Err(status) => status,
        },
    )
}

// The harness cluster (karyos#698): a cluster in the process for a Cluster
// client to run against (`api::cluster_harness`), declared in
// `include/karyos_test_hooks.h`.

use super::{
    CLUSTER_BOUNDS_SIZE_0_1, CLUSTER_SEND_SIZE_0_1, CLUSTER_STAMP_SIZE_0_1, ClusterBounds,
    ClusterSend, ClusterStamp, cluster_reply_code, default_cluster_bounds, read_sized,
    sized_struct, writable, write_sized,
};
use crate::api::cluster::{Bounds, Sent};
use crate::api::cluster_harness;

/// Writes `stamp` through `out` by the caller's size.
///
/// # Safety
///
/// As `write_sized`.
unsafe fn write_stamp(out: *mut ClusterStamp, (cluster, generation): ([u8; 32], u64)) {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        write_sized(out, CLUSTER_STAMP_SIZE_0_1, |size| ClusterStamp {
            size,
            reserved: 0,
            generation,
            cluster,
        });
    };
}

/// Whether `out` is a caller's sized struct of at least `min` bytes.
///
/// # Safety
///
/// `out` is null or points to the caller's struct whose first field is
/// the `uint32_t` size.
unsafe fn sized_output<T>(out: *mut T, min: u32) -> bool {
    if !sized_struct(out) {
        return false;
    }
    // SAFETY: `out` is non-null and aligned for its `uint32_t` size, and
    // points to the caller's struct (its contract).
    unsafe { out.cast::<u32>().read() >= min }
}

/// Opens a harness cluster: a primary of three real Cluster nodes of the
/// 32-byte identity `primary` and its standby of three of `standby`, their
/// sessions held to `bounds`, run until each has a leader; writes its
/// handle.
///
/// # Safety
///
/// `bounds` points to a readable `karyos_cluster_bounds` whose `size` is
/// set, `primary` and `standby` to 32 readable bytes each, and `cluster` to
/// a writable `uint64_t`; a null or misaligned one returns
/// `KARYOS_E_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_open(
    bounds: *const ClusterBounds,
    primary: *const u8,
    standby: *const u8,
    cluster: *mut u64,
) -> i32 {
    guard(|| {
        if !writable(cluster) || primary.is_null() || standby.is_null() {
            return Status::InvalidArgument;
        }
        // SAFETY: the caller's contract on `bounds`.
        let raw = match unsafe {
            read_sized(bounds, CLUSTER_BOUNDS_SIZE_0_1, default_cluster_bounds())
        } {
            Ok(raw) => raw,
            Err(status) => return status,
        };
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        // SAFETY: `primary` is non-null and points to 32 readable bytes
        // (the caller's contract), which `first`, a local, does not overlap.
        unsafe { core::ptr::copy_nonoverlapping(primary, first.as_mut_ptr(), first.len()) };
        // SAFETY: as above, for `standby` and `second`.
        unsafe { core::ptr::copy_nonoverlapping(standby, second.as_mut_ptr(), second.len()) };
        let bounds = Bounds {
            sessions: raw.sessions,
            window: raw.window,
            response_bytes: raw.response_bytes,
            ttl_ns: raw.ttl_ns,
        };
        match cluster_harness::open(bounds, first, second) {
            Ok(handle) => {
                // SAFETY: `cluster` is non-null and aligned, and the
                // caller's contract makes it a writable `uint64_t`.
                unsafe { cluster.write(handle.raw()) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}

/// Closes a harness cluster.
#[unsafe(no_mangle)]
pub extern "C" fn karyos_test_cluster_close(cluster: u64) -> i32 {
    guard(|| match cluster_harness::close(Handle::from_raw(cluster)) {
        Ok(()) => Status::Ok,
        Err(status) => status,
    })
}

/// Registers `client_id` with the harness cluster's leader, and writes the
/// session's epoch, its bounds and the leader's stamp: what a Cluster
/// client is fed by `karyos_cluster_client_registered`.
///
/// # Safety
///
/// `epoch` points to a writable `uint64_t`; `bounds` and `from` to
/// writable structs whose `size` is set. A null or misaligned one, or a
/// `size` below its first version's, returns `KARYOS_E_INVALID_ARGUMENT`
/// with nothing registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_register(
    cluster: u64,
    client_id: u64,
    epoch: *mut u64,
    bounds: *mut ClusterBounds,
    from: *mut ClusterStamp,
) -> i32 {
    guard(|| {
        // SAFETY: the caller's contract on `bounds` and `from`.
        let outputs = unsafe { sized_output(bounds, CLUSTER_BOUNDS_SIZE_0_1) }
            && unsafe { sized_output(from, CLUSTER_STAMP_SIZE_0_1) };
        if !writable(epoch) || !outputs {
            return Status::InvalidArgument;
        }
        match cluster_harness::register(Handle::from_raw(cluster), client_id) {
            Ok((opened, held, stamp)) => {
                // SAFETY: `epoch` is non-null and aligned, and the caller's
                // contract makes it a writable `uint64_t`.
                unsafe { epoch.write(opened) };
                // SAFETY: the caller's contract on `bounds`, checked above.
                unsafe {
                    write_sized(bounds, CLUSTER_BOUNDS_SIZE_0_1, |size| ClusterBounds {
                        size,
                        sessions: held.sessions,
                        window: held.window,
                        response_bytes: held.response_bytes,
                        ttl_ns: held.ttl_ns,
                    });
                };
                // SAFETY: the caller's contract on `from`, checked above.
                unsafe { write_stamp(from, stamp) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}

/// Delivers `send`, carrying the `length` bytes of `command`, to its
/// server, and writes the answering server's stamp, its
/// `KARYOS_CLUSTER_REPLY_*` answer and value (what a Cluster client is fed
/// by `karyos_cluster_client_replied`), and the reply's bytes: at most
/// `capacity` into `buffer`, their full length through `written`. The
/// nodes run until the server answers: `KARYOS_E_TIMEOUT` when none does
/// (a stopped server). A request of another cluster identity than its
/// server's is `KARYOS_E_FOREIGN_CLUSTER`, refused unjournalled.
///
/// # Safety
///
/// `send` points to a readable `karyos_cluster_send` and `from` to a
/// writable `karyos_cluster_stamp`, each with its `size` set; `command` is
/// null with `length` 0 or points to `length` readable bytes; `reply`,
/// `value` and `written` point to a writable `uint32_t`, `uint64_t` and
/// `size_t`; `buffer` is null with `capacity` 0 or points to `capacity`
/// writable bytes. A null or misaligned pointer returns
/// `KARYOS_E_INVALID_ARGUMENT` with nothing delivered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_deliver(
    cluster: u64,
    send: *const ClusterSend,
    command: *const u8,
    length: usize,
    from: *mut ClusterStamp,
    reply: *mut u32,
    value: *mut u64,
    buffer: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    guard(|| {
        // SAFETY: the caller's contract on `from`.
        let stamp_ok = unsafe { sized_output(from, CLUSTER_STAMP_SIZE_0_1) };
        if !stamp_ok
            || !writable(reply)
            || !writable(value)
            || !writable(written)
            || (command.is_null() && length != 0)
            || (buffer.is_null() && capacity != 0)
        {
            return Status::InvalidArgument;
        }
        let defaults = ClusterSend {
            size: 0,
            attempt: 0,
            to: 0,
            client: 0,
            epoch: 0,
            sequence: 0,
            lowest_unanswered: 0,
            cluster: [0; 32],
        };
        // SAFETY: the caller's contract on `send`.
        let raw = match unsafe { read_sized(send, CLUSTER_SEND_SIZE_0_1, defaults) } {
            Ok(raw) => raw,
            Err(status) => return status,
        };
        let command = if length == 0 {
            &[][..]
        } else {
            // SAFETY: `command` is non-null and points to `length` readable
            // bytes (the caller's contract), read during the call only.
            unsafe { core::slice::from_raw_parts(command, length) }
        };
        let sent = Sent {
            to: raw.to,
            client: raw.client,
            epoch: raw.epoch,
            sequence: raw.sequence,
            lowest_unanswered: raw.lowest_unanswered,
            attempt: raw.attempt,
            cluster: raw.cluster,
        };
        match cluster_harness::deliver(Handle::from_raw(cluster), sent, command) {
            Ok((stamp, delivered)) => {
                let copied = delivered.bytes.len().min(capacity);
                if copied > 0 {
                    // SAFETY: `buffer` is non-null (capacity > 0) and points
                    // to `capacity` writable bytes (the caller's contract);
                    // `copied` is at most both lengths, and the reply, a
                    // local vector, does not overlap it.
                    unsafe {
                        core::ptr::copy_nonoverlapping(delivered.bytes.as_ptr(), buffer, copied);
                    };
                }
                // SAFETY: `from` was checked above (the caller's contract).
                unsafe { write_stamp(from, stamp) };
                // SAFETY: `reply` is non-null and aligned, and the caller's
                // contract makes it a writable `uint32_t`.
                unsafe { reply.write(cluster_reply_code(delivered.reply)) };
                // SAFETY: as above, a writable `uint64_t`.
                unsafe { value.write(delivered.value) };
                // SAFETY: as above, a writable `size_t`.
                unsafe { written.write(delivered.bytes.len()) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}

/// Writes an announcement: whether a leader is known, the leader, and
/// the stamp it is announced under.
///
/// # Safety
///
/// `has_leader`, `leader` and `from` are checked by the caller of this
/// function: non-null and aligned, and `from`'s size at least the first.
unsafe fn write_announced(
    (known, stamp): cluster_harness::Announced,
    has_leader: *mut u32,
    leader: *mut u64,
    from: *mut ClusterStamp,
) {
    // SAFETY: `has_leader` is non-null and aligned, a writable `uint32_t`
    // (the caller's contract).
    unsafe { has_leader.write(u32::from(known.is_some())) };
    // SAFETY: as above, a writable `uint64_t`.
    unsafe { leader.write(known.unwrap_or(0)) };
    // SAFETY: `from` was checked (the caller's contract).
    unsafe { write_stamp(from, stamp) };
}

/// Whether the out-parameters of an announcement can be written.
///
/// # Safety
///
/// `from` is null or points to the caller's struct whose first field is
/// the `uint32_t` size.
unsafe fn announcement_writable(
    has_leader: *mut u32,
    leader: *mut u64,
    from: *mut ClusterStamp,
) -> bool {
    // SAFETY: the caller's contract on `from`.
    writable(has_leader)
        && writable(leader)
        && unsafe { sized_output(from, CLUSTER_STAMP_SIZE_0_1) }
}

/// The serving cluster's leader as an announcement: has_leader 1 and
/// leader, or 0, and its stamp. What a Cluster client is fed by
/// `karyos_cluster_client_leader_changed`.
///
/// # Safety
///
/// `has_leader` points to a writable `uint32_t`, `leader` to a writable
/// `uint64_t`, `from` to a writable `karyos_cluster_stamp` whose `size` is
/// set; a null or misaligned one returns `KARYOS_E_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_leader(
    cluster: u64,
    has_leader: *mut u32,
    leader: *mut u64,
    from: *mut ClusterStamp,
) -> i32 {
    guard(|| {
        // SAFETY: the caller's contract on the three.
        if !unsafe { announcement_writable(has_leader, leader, from) } {
            return Status::InvalidArgument;
        }
        match cluster_harness::leader(Handle::from_raw(cluster)) {
            Ok(announced) => {
                // SAFETY: checked above (the caller's contract).
                unsafe { write_announced(announced, has_leader, leader, from) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}

/// Stops `server` as a crash does, runs the nodes until its cluster
/// elects a leader again, and writes that leader's announcement.
///
/// # Safety
///
/// As `karyos_test_cluster_leader`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_stop(
    cluster: u64,
    server: u64,
    has_leader: *mut u32,
    leader: *mut u64,
    from: *mut ClusterStamp,
) -> i32 {
    guard(|| {
        // SAFETY: the caller's contract on the three.
        if !unsafe { announcement_writable(has_leader, leader, from) } {
            return Status::InvalidArgument;
        }
        match cluster_harness::stop(Handle::from_raw(cluster), server) {
            Ok(announced) => {
                // SAFETY: checked above (the caller's contract).
                unsafe { write_announced(announced, has_leader, leader, from) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}

/// Promotes the standby by a manual fenced promotion (every primary
/// member stopped and confirmed): the generation rises, and the standby's
/// leader's announcement is written under its identity.
///
/// # Safety
///
/// As `karyos_test_cluster_leader`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn karyos_test_cluster_promote(
    cluster: u64,
    has_leader: *mut u32,
    leader: *mut u64,
    from: *mut ClusterStamp,
) -> i32 {
    guard(|| {
        // SAFETY: the caller's contract on the three.
        if !unsafe { announcement_writable(has_leader, leader, from) } {
            return Status::InvalidArgument;
        }
        match cluster_harness::promote(Handle::from_raw(cluster)) {
            Ok(announced) => {
                // SAFETY: checked above (the caller's contract).
                unsafe { write_announced(announced, has_leader, leader, from) };
                Status::Ok
            }
            Err(status) => status,
        }
    })
}
