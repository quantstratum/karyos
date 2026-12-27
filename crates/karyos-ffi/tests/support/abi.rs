// SPDX-License-Identifier: Apache-2.0

//! The exported symbols, declared as C declares them, and safe wrappers the
//! tests call. This module is the only `unsafe` of the tests (SPEC.md
//! §10.2, §14): `make lint-sync` checks that it and `src/abi.rs` are the
//! only modules that expect `unsafe_code`.

#![expect(
    unsafe_code,
    reason = "calls the C ABI through its exported symbols, as C does (ADR-0053)"
)]

use core::ffi::{CStr, c_char};

/// `karyos_client_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ClientOptions {
    pub size: u32,
    pub idle_strategy: u32,
    pub dir: *const c_char,
    pub idle_sleep_ns: u64,
    pub timeout_ns: u64,
    pub max_pending: u32,
    pub max_images: u32,
}

/// `karyos_driver_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DriverOptions {
    pub size: u32,
    pub max_clients: u32,
    pub max_streams: u32,
    pub max_pending_per_client: u32,
    pub ring_capacity: u32,
    pub broadcast_capacity: u32,
    pub counters_capacity: u32,
    pub reserved: u32,
    pub heartbeat_interval_ns: u64,
    pub client_liveness_timeout_ns: u64,
    pub cutover_deadline_ns: u64,
    pub startup_timeout_ns: u64,
    pub network: u32,
    pub reserved0: u32,
    pub max_stream_bytes: u64,
}

/// `karyos_readiness` (ABI 0.1.3).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Readiness {
    pub size: u32,
    pub state: u32,
    pub reason: u32,
    pub reserved: u32,
    pub uptime_ns: u64,
}

/// `karyos_stream_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct StreamOptions {
    pub size: u32,
    pub stream_id: i32,
    pub term_length: u32,
    pub mtu: u32,
    pub max_reserved: u32,
    pub spare_slots: u32,
    pub max_subscribers: u32,
    pub session_id: i32,
    pub initial_term_id: u32,
    pub lane: u32,
    pub publication_mode: u32,
    pub allow_unconnected: u32,
    pub schedule_capacity: u32,
    pub on_required_loss: u32,
    pub claim_deadline_ns: u64,
    pub conflation_keys: u32,
    pub conflation_value_capacity: u32,
    pub conflation_journal_capacity: u64,
    pub publishers: u32,
    pub reserved: u32,
}

/// `karyos_detail`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Detail {
    pub size: u32,
    pub reserved: u32,
    pub code: u64,
    pub value: u64,
}

/// `karyos_outcome`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    pub size: u32,
    pub kind: u32,
    pub lane: u32,
    pub receiver: u32,
    pub sequence: u64,
    pub incarnation: u64,
    pub start: u64,
    pub end: u64,
    pub epoch: u64,
    pub reason: u64,
    pub lost: u64,
}

/// `karyos_outcome_handler`.
type OutcomeHandler = unsafe extern "C" fn(*mut core::ffi::c_void, *const Outcome);

/// `karyos_message_handler`; the info is not read here.
type MessageHandler =
    unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, usize, *const core::ffi::c_void);

/// `karyos_accepted`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Accepted {
    pub size: u32,
    pub lane: u32,
    pub position: u64,
}

/// `karyos_subscription_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubscriptionOptions {
    pub size: u32,
    pub role: u32,
    pub rejoin: u32,
    pub reserved: u32,
    pub archive: u64,
    pub archive_client_id: u64,
    pub replay_stream_id: i32,
    pub secondary: u32,
    pub lanes: u32,
    pub reserved1: u32,
}

/// `karyos_offer_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OfferOptions {
    pub size: u32,
    pub reserved: u32,
    pub reserved_value: i64,
}

/// `karyos_archive_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub size: u32,
    pub reserved: u32,
    pub requests: i32,
    pub responses: i32,
    pub client_id: u64,
    pub deadline_ns: u64,
}

/// `karyos_recording`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Recording {
    pub size: u32,
    pub state: u32,
    pub stop_reason: u32,
    pub incomplete: u32,
    pub stream_id: i32,
    pub session_id: i32,
    pub id: u64,
    pub start: u64,
    pub start_time_ns: u64,
    pub position: u64,
    pub channel: *const c_char,
    pub channel_length: usize,
}

/// `karyos_replay_options` (F9c).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ReplayOptions {
    pub size: u32,
    pub rate: u32,
    pub scale_ppm: u32,
    pub target_stream_id: i32,
    pub recording_id: u64,
    pub position: u64,
    pub length: u64,
    pub target_channel: *const c_char,
}

/// `karyos_subscription_end` (F9c).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SubscriptionEnd {
    pub size: u32,
    pub reason: u32,
    pub position: u64,
    pub seal_code: u64,
}

/// `karyos_poll_report` (ABI 0.1.10, karyos#1455).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PollReport {
    pub size: u32,
    pub kind: u32,
    pub lane: u32,
    pub session_id: i32,
    pub image_id: u64,
    pub from: u64,
    pub to: u64,
    pub resume: u64,
    pub detail: u32,
    pub reserved: u32,
}

/// `karyos_image_change` (ABI 0.1.1, with its end fields).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ImageChange {
    pub size: u32,
    pub session_id: i32,
    pub image_id: u64,
    pub lane: u32,
    pub available: u32,
    pub end_reason: u32,
    pub reserved: u32,
    pub end_position: u64,
    pub seal_code: u64,
}

// From a released package's libkaryos under `--cfg karyos_package`
// (scripts/conformance-package.sh); from the crate's rlib otherwise.
#[cfg_attr(karyos_package, link(name = "karyos"))]
unsafe extern "C" {
    fn karyos_subscription_next_image_change(
        subscription: u64,
        change: *mut ImageChange,
        has: *mut u32,
    ) -> i32;
    fn karyos_subscription_image_changes_lost(subscription: u64, lost: *mut u64) -> i32;
    fn karyos_abi_version(major: *mut u32, minor: *mut u32, patch: *mut u32) -> i32;
    safe fn karyos_status_message(status: i32) -> *const c_char;
    fn karyos_client_options_init_sized(options: *mut ClientOptions, size: usize) -> i32;
    fn karyos_client_connect(
        options: *const ClientOptions,
        client: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_client_poll(client: u64, served: *mut u32) -> i32;
    safe fn karyos_client_close(client: u64) -> i32;
    fn karyos_driver_options_init_sized(options: *mut DriverOptions, size: usize) -> i32;
    fn karyos_driver_create(
        options: *const DriverOptions,
        driver: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_driver_do_work(driver: u64, work: *mut u32) -> i32;
    safe fn karyos_driver_start(driver: u64, idle_strategy: u32, idle_sleep_ns: u64) -> i32;
    safe fn karyos_driver_stop(driver: u64) -> i32;
    fn karyos_driver_startup_complete(driver: u64, complete: *mut u32) -> i32;
    fn karyos_driver_readiness(driver: u64, out: *mut Readiness) -> i32;
    fn karyos_driver_connect(driver: u64, client: *mut u64, detail: *mut Detail) -> i32;
    safe fn karyos_driver_close(driver: u64) -> i32;
    fn karyos_stream_options_init_sized(options: *mut StreamOptions, size: usize) -> i32;
    fn karyos_driver_add_stream(
        driver: u64,
        options: *const StreamOptions,
        detail: *mut Detail,
    ) -> i32;
    safe fn karyos_driver_remove_stream(driver: u64, stream_id: i32) -> i32;
    fn karyos_driver_subscribe_conflated(driver: u64, stream_id: i32, conflated: *mut u64) -> i32;
    fn karyos_conflated_poll(
        conflated: u64,
        handler: Option<
            unsafe extern "C" fn(*mut core::ffi::c_void, u32, *const u8, usize, u64, u64),
        >,
        context: *mut core::ffi::c_void,
        key_budget: u32,
        delivered: *mut u32,
    ) -> i32;
    safe fn karyos_conflated_close(conflated: u64) -> i32;
    fn karyos_archive_connect(
        client: u64,
        options: *const ArchiveOptions,
        archive: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_archive_list(
        archive: u64,
        after_id: u64,
        limit: u32,
        handler: Option<unsafe extern "C" fn(*mut core::ffi::c_void, *const Recording)>,
        context: *mut core::ffi::c_void,
        delivered: *mut u32,
        detail: *mut Detail,
    ) -> i32;
    safe fn karyos_archive_close(archive: u64) -> i32;
    fn karyos_replay_options_init_sized(options: *mut ReplayOptions, size: usize) -> i32;
    fn karyos_archive_replay(
        archive: u64,
        options: *const ReplayOptions,
        replay_id: *mut u64,
        session_id: *mut i32,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_archive_stop_replay(archive: u64, replay_id: u64, detail: *mut Detail) -> i32;
    fn karyos_client_add_replay_subscription(
        client: u64,
        stream_id: i32,
        session_id: i32,
        options: *const core::ffi::c_void,
        subscription: *mut u64,
    ) -> i32;
    fn karyos_subscription_end_state(subscription: u64, end: *mut SubscriptionEnd) -> i32;
    fn karyos_client_add_conflated_subscription(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        conflated: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_client_add_publication(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        publication: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_client_add_concurrent_publication(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        publication: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_publication_offer(
        publication: u64,
        lane: u32,
        data: *const u8,
        length: usize,
        accepted: *mut core::ffi::c_void,
    ) -> i32;
    fn karyos_subscription_poll(
        subscription: u64,
        handler: Option<MessageHandler>,
        context: *mut core::ffi::c_void,
        limit: u32,
        delivered: *mut u32,
    ) -> i32;
    fn karyos_subscription_poll_with(
        subscription: u64,
        handler: Option<MessageHandler>,
        context: *mut core::ffi::c_void,
        limit: u32,
        delivered: *mut u32,
        report: *mut PollReport,
    ) -> i32;
    fn karyos_publication_poll_outcomes(
        publication: u64,
        lane: u32,
        handler: Option<OutcomeHandler>,
        context: *mut core::ffi::c_void,
        limit: u32,
        delivered: *mut u32,
    ) -> i32;
    fn karyos_publication_offer_at(
        publication: u64,
        lane: u32,
        data: *const u8,
        length: usize,
        tx_time: u64,
        accepted: *mut core::ffi::c_void,
    ) -> i32;
    fn karyos_clock_now(domain: u32, now: *mut u64) -> i32;
    fn karyos_publication_claim(
        publication: u64,
        lane: u32,
        length: u32,
        claim: *mut u64,
        buffer: *mut *mut u8,
    ) -> i32;
    fn karyos_claim_commit(claim: u64, accepted: *mut core::ffi::c_void) -> i32;
    safe fn karyos_claim_abort(claim: u64) -> i32;
    safe fn karyos_publication_close(publication: u64) -> i32;
    fn karyos_subscription_options_init_sized(
        options: *mut SubscriptionOptions,
        size: usize,
    ) -> i32;
    fn karyos_client_add_subscription_with(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        options: *const SubscriptionOptions,
        subscription: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_client_add_publication_with_roles(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        strategy: u32,
        tagged_group: u64,
        required: *const u64,
        required_count: usize,
        tags: *const u64,
        tag_count: usize,
        publication: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_publication_network_admission(publication: u64, admission: *mut u32) -> i32;
    fn karyos_subscription_network_endpoint_failed(
        subscription: u64,
        failed: *mut u8,
    ) -> i32;
    fn karyos_client_add_subscription_as(
        client: u64,
        uri: *const c_char,
        stream_id: i32,
        options: *const SubscriptionOptions,
        receiver_id: u64,
        group_tag: u64,
        subscription: *mut u64,
        detail: *mut Detail,
    ) -> i32;
    safe fn karyos_subscription_close(subscription: u64) -> i32;
    fn karyos_offer_options_init_sized(options: *mut OfferOptions, size: usize) -> i32;
    fn karyos_publication_offer_with(
        publication: u64,
        lane: u32,
        data: *const u8,
        length: usize,
        options: *const OfferOptions,
        accepted: *mut core::ffi::c_void,
    ) -> i32;
}

/// The byte every part of a [`SizedStruct`] the caller did not set holds:
/// its tail past this header's struct, and for an output struct every field
/// but its size.
pub const SENTINEL: u8 = 0xA5;

/// A caller's `T` as a header of another minor version lays it out: its
/// size field says `size`, which may be below or above `size_of::<T>()`,
/// and it lies in `size_of::<T>()` plus at least sixteen bytes of
/// 8-aligned memory. The first `size_of::<T>()` bytes hold `value` (or the
/// sentinel, for an output), and every byte past them holds the sentinel,
/// so a library that reads or writes past its own prefix is seen.
#[derive(Debug)]
pub struct SizedStruct<T> {
    words: Vec<u64>,
    _of: core::marker::PhantomData<T>,
}

impl<T: Copy> SizedStruct<T> {
    /// `value`, or the sentinel for an output, with size field `size`.
    /// `T` must have no padding bytes, as every struct of this module.
    pub fn new(value: Option<&T>, size: u32) -> Self {
        // A `u32` size plus sixteen fits a `usize` on every target the
        // library supports.
        let bytes =
            usize::try_from(size).map_or(size_of::<T>(), |size| size.max(size_of::<T>())) + 16;
        let mut words = vec![u64::from_ne_bytes([SENTINEL; 8]); bytes.div_ceil(8)];
        let base = words.as_mut_ptr().cast::<u8>();
        if let Some(value) = value {
            // SAFETY: `words` holds at least `size_of::<T>()` bytes and is
            // 8-aligned, which covers `T`'s alignment (a C struct of
            // integers and pointers); `value` does not overlap it. `T` has
            // no padding bytes, so every byte read is initialized: on the
            // 64-bit targets the suite runs on, each struct of this module
            // lays its fields out in size order with no gap (callers pass
            // only those). On a 32-bit target `ClientOptions`'s pointer
            // would leave a gap before its first `u64`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    core::ptr::from_ref(value).cast::<u8>(),
                    base,
                    size_of::<T>(),
                );
            }
        }
        // SAFETY: the size is the struct's first field, a `u32` at offset
        // 0 of the aligned words.
        unsafe { base.cast::<u32>().write(size) };
        Self {
            words,
            _of: core::marker::PhantomData,
        }
    }

    /// The struct, for an input.
    pub fn as_ptr(&self) -> *const T {
        self.words.as_ptr().cast()
    }

    /// The struct, for an output.
    pub fn as_mut_ptr(&mut self) -> *mut T {
        self.words.as_mut_ptr().cast()
    }

    /// Every byte.
    fn bytes(&self) -> Vec<u8> {
        self.words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect()
    }

    /// Sets byte `offset` to `byte`, as a library's write would: for the
    /// runner's self-test.
    pub fn poke(&mut self, offset: usize, byte: u8) {
        if let Some(word) = self.words.get_mut(offset / 8) {
            let mut bytes = word.to_ne_bytes();
            if let Some(slot) = bytes.get_mut(offset % 8) {
                *slot = byte;
            }
            *word = u64::from_ne_bytes(bytes);
        }
    }

    /// Whether every byte past this header's struct still holds the
    /// sentinel.
    pub fn tail_intact(&self) -> bool {
        self.bytes()
            .get(size_of::<T>()..)
            .is_some_and(|tail| tail.iter().all(|byte| *byte == SENTINEL))
    }

    /// The `N` bytes at `offset` within this header's struct, unless they
    /// still hold the sentinel: the field was not written.
    pub fn written<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let field: [u8; N] = self
            .bytes()
            .get(offset..offset.checked_add(N)?)?
            .try_into()
            .ok()?;
        (field != [SENTINEL; N]).then_some(field)
    }
}

/// A `karyos_accepted` of size `size` filled with the sentinel.
pub fn accepted(size: u32) -> SizedStruct<Accepted> {
    SizedStruct::new(None, size)
}

/// `karyos_accepted`'s lane and position, when the library wrote them.
pub fn accepted_fields(accepted: &SizedStruct<Accepted>) -> Option<(u32, u64)> {
    let lane = accepted.written::<4>(4)?;
    let position = accepted.written::<8>(8)?;
    Some((u32::from_ne_bytes(lane), u64::from_ne_bytes(position)))
}

/// `karyos_detail`'s code and value, when the library wrote them.
pub fn detail_fields(detail: &SizedStruct<Detail>) -> Option<(u64, u64)> {
    let code = detail.written::<8>(8)?;
    let value = detail.written::<8>(16)?;
    Some((u64::from_ne_bytes(code), u64::from_ne_bytes(value)))
}

/// `karyos_driver_create` with `options` sized as `size`: the status and
/// the handle.
pub fn driver_create_sized(options: &DriverOptions, size: u32) -> (i32, u64) {
    let options = SizedStruct::new(Some(options), size);
    let mut driver = 0;
    // SAFETY: a struct of at least `size` readable bytes and a live,
    // aligned `u64`; a null detail is allowed.
    let status =
        unsafe { karyos_driver_create(options.as_ptr(), &mut driver, core::ptr::null_mut()) };
    (status, driver)
}

/// `karyos_driver_add_stream` with `options` sized as `size`.
pub fn driver_add_stream_sized(driver: u64, options: &StreamOptions, size: u32) -> i32 {
    let options = SizedStruct::new(Some(options), size);
    // SAFETY: a struct of at least `size` readable bytes; a null detail is
    // allowed.
    unsafe { karyos_driver_add_stream(driver, options.as_ptr(), core::ptr::null_mut()) }
}

/// `karyos_client_connect` with the default options sized as `size` and no
/// directory: the status.
pub fn client_connect_sized(size: u32) -> i32 {
    client_connect_sized_init(size, size_of::<ClientOptions>())
}

/// [`client_connect_sized`] with the options initialised at `init` bytes,
/// at most this header's size (as [`driver_options_init`]).
pub fn client_connect_sized_init(size: u32, init: usize) -> i32 {
    assert!(init <= size_of::<ClientOptions>());
    let mut options = core::mem::MaybeUninit::<ClientOptions>::zeroed();
    // SAFETY: a live, aligned, writable `ClientOptions` of at least `init`
    // bytes.
    let status = unsafe { karyos_client_options_init_sized(options.as_mut_ptr(), init) };
    assert_eq!(status, 0);
    // SAFETY: `karyos_client_options_init` wrote every field.
    let options = SizedStruct::new(Some(&unsafe { options.assume_init() }), size);
    let mut client = 0;
    // SAFETY: a struct of at least `size` readable bytes whose `dir` is
    // null, and a live, aligned `u64`; a null detail is allowed.
    unsafe { karyos_client_connect(options.as_ptr(), &mut client, core::ptr::null_mut()) }
}

/// `karyos_client_add_publication` of `stream_id` on `uri`, with a detail
/// sized as `detail_size`: the status, the handle and the detail.
pub fn client_add_publication(
    client: u64,
    uri: &CStr,
    stream_id: i32,
    detail_size: u32,
) -> (i32, u64, SizedStruct<Detail>) {
    client_add_publication_of(client, uri, stream_id, detail_size, false)
}

/// `karyos_client_add_publication`, or with `concurrent`
/// `karyos_client_add_concurrent_publication`, of `stream_id` on `uri`.
pub fn client_add_publication_of(
    client: u64,
    uri: &CStr,
    stream_id: i32,
    detail_size: u32,
    concurrent: bool,
) -> (i32, u64, SizedStruct<Detail>) {
    let add = if concurrent {
        karyos_client_add_concurrent_publication
    } else {
        karyos_client_add_publication
    };
    let mut publication = 0;
    let mut detail = SizedStruct::<Detail>::new(None, detail_size);
    // SAFETY: a live C string, a live, aligned `u64` and a detail of at
    // least `detail_size` writable bytes.
    let status = unsafe {
        add(
            client,
            uri.as_ptr(),
            stream_id,
            &mut publication,
            detail.as_mut_ptr(),
        )
    };
    (status, publication, detail)
}

/// `karyos_subscription_options_init`: the status and the options.
pub fn subscription_options() -> (i32, SubscriptionOptions) {
    subscription_options_init(size_of::<SubscriptionOptions>())
}

/// [`subscription_options`] initialised at `init` bytes, at most this
/// header's size (as [`driver_options_init`]).
pub fn subscription_options_init(init: usize) -> (i32, SubscriptionOptions) {
    assert!(init <= size_of::<SubscriptionOptions>());
    let mut options = SubscriptionOptions::default();
    // SAFETY: a live, aligned, writable `SubscriptionOptions` of at least
    // `init` bytes.
    let status = unsafe { karyos_subscription_options_init_sized(&mut options, init) };
    (status, options)
}

/// `karyos_client_add_subscription_with` of `stream_id` on `uri`, with
/// `options` sized as `size`: the status and the handle.
pub fn client_add_subscription_with(
    client: u64,
    uri: &CStr,
    stream_id: i32,
    options: &SubscriptionOptions,
    size: u32,
) -> (i32, u64) {
    let options = SizedStruct::new(Some(options), size);
    let mut subscription = 0;
    // SAFETY: a live C string, options of at least `size` readable bytes,
    // a live, aligned `u64`; a null detail is allowed.
    let status = unsafe {
        karyos_client_add_subscription_with(
            client,
            uri.as_ptr(),
            stream_id,
            options.as_ptr(),
            &mut subscription,
            core::ptr::null_mut(),
        )
    };
    (status, subscription)
}

/// A list a roles call passes: its words, or null, and the count it
/// names (karyos#637).
pub struct RolesList {
    /// The words; `None` passes null.
    pub words: Option<Vec<u64>>,
    /// The count passed with them.
    pub count: usize,
}

/// `karyos_client_add_publication_with_roles` of `stream_id` on `uri`:
/// the status, the handle and the detail (karyos#637). `tags` holds the
/// pairs' words, two per counted pair.
#[allow(clippy::too_many_arguments, reason = "the C function's own parameters")]
pub fn client_add_publication_with_roles(
    client: u64,
    uri: &CStr,
    stream_id: i32,
    strategy: u32,
    tagged_group: u64,
    required: &RolesList,
    tags: &RolesList,
    detail_size: u32,
) -> (i32, u64, SizedStruct<Detail>) {
    let pointer = |list: &RolesList| {
        list.words
            .as_ref()
            .map_or(core::ptr::null(), |words| words.as_ptr())
    };
    let mut publication = 0;
    let mut detail = SizedStruct::<Detail>::new(None, detail_size);
    // SAFETY: a live C string; each list null or live with at least the
    // words its count names (the runner builds them so); a live, aligned
    // `u64`; a detail of at least `detail_size` writable bytes.
    let status = unsafe {
        karyos_client_add_publication_with_roles(
            client,
            uri.as_ptr(),
            stream_id,
            strategy,
            tagged_group,
            pointer(required),
            required.count,
            pointer(tags),
            tags.count,
            &mut publication,
            detail.as_mut_ptr(),
        )
    };
    (status, publication, detail)
}

/// `karyos_client_add_subscription_as` of `stream_id` on `uri` with
/// `options` sized as `size`: the status and the handle (karyos#637).
pub fn client_add_subscription_as(
    client: u64,
    uri: &CStr,
    stream_id: i32,
    options: &SubscriptionOptions,
    size: u32,
    (receiver_id, group_tag): (u64, u64),
) -> (i32, u64) {
    let options = SizedStruct::new(Some(options), size);
    let mut subscription = 0;
    // SAFETY: a live C string, options of at least `size` readable bytes,
    // a live, aligned `u64`; a null detail is allowed.
    let status = unsafe {
        karyos_client_add_subscription_as(
            client,
            uri.as_ptr(),
            stream_id,
            options.as_ptr(),
            receiver_id,
            group_tag,
            &mut subscription,
            core::ptr::null_mut(),
        )
    };
    (status, subscription)
}

/// `karyos_subscription_close`.
pub fn subscription_close(subscription: u64) -> i32 {
    karyos_subscription_close(subscription)
}

/// `karyos_publication_offer` of `data` on `lane`, with an accepted sized
/// as `accepted_size`: the status and the accepted.
pub fn publication_offer_on(
    publication: u64,
    lane: u32,
    data: &[u8],
    accepted_size: u32,
) -> (i32, SizedStruct<Accepted>) {
    let mut accepted = accepted(accepted_size);
    // SAFETY: `data` is live for the call; `accepted` holds at least
    // `accepted_size` writable bytes.
    let status = unsafe {
        karyos_publication_offer(
            publication,
            lane,
            data.as_ptr(),
            data.len(),
            accepted.as_mut_ptr().cast(),
        )
    };
    (status, accepted)
}

/// `karyos_offer_options_init`: the status and the options.
pub fn offer_options() -> (i32, OfferOptions) {
    offer_options_init(size_of::<OfferOptions>())
}

/// [`offer_options`] initialised at `init` bytes, at most this header's
/// size (as [`driver_options_init`]).
pub fn offer_options_init(init: usize) -> (i32, OfferOptions) {
    assert!(init <= size_of::<OfferOptions>());
    let mut options = OfferOptions::default();
    // SAFETY: a live, aligned, writable `OfferOptions` of at least `init`
    // bytes.
    let status = unsafe { karyos_offer_options_init_sized(&mut options, init) };
    (status, options)
}

/// `karyos_publication_offer_with` of `data` on `lane`, with `options`
/// sized as `size` and an accepted sized as `accepted_size`: the status
/// and the accepted.
pub fn publication_offer_with(
    publication: u64,
    lane: u32,
    data: &[u8],
    options: &OfferOptions,
    size: u32,
    accepted_size: u32,
) -> (i32, SizedStruct<Accepted>) {
    let options = SizedStruct::new(Some(options), size);
    let mut accepted = accepted(accepted_size);
    // SAFETY: `data` is live for the call; options of at least `size`
    // readable bytes; `accepted` holds at least `accepted_size` writable
    // bytes.
    let status = unsafe {
        karyos_publication_offer_with(
            publication,
            lane,
            data.as_ptr(),
            data.len(),
            options.as_ptr(),
            accepted.as_mut_ptr().cast(),
        )
    };
    (status, accepted)
}

/// `karyos_publication_offer_at` of `data` on `lane` at `tx_time`, with an
/// accepted sized as `accepted_size`: the status and the accepted.
pub fn publication_offer_at(
    publication: u64,
    lane: u32,
    data: &[u8],
    tx_time: u64,
    accepted_size: u32,
) -> (i32, SizedStruct<Accepted>) {
    let mut accepted = accepted(accepted_size);
    // SAFETY: `data` is live for the call; `accepted` holds at least
    // `accepted_size` writable bytes.
    let status = unsafe {
        karyos_publication_offer_at(
            publication,
            lane,
            data.as_ptr(),
            data.len(),
            tx_time,
            accepted.as_mut_ptr().cast(),
        )
    };
    (status, accepted)
}

/// `karyos_clock_now` of `domain`: the status and the time, `None` when
/// nothing was written.
pub fn clock_now(domain: u32) -> (i32, Option<u64>) {
    const UNWRITTEN: u64 = 0xA5A5_A5A5_A5A5_A5A5;
    let mut now = UNWRITTEN;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_clock_now(domain, &mut now) };
    (status, (now != UNWRITTEN).then_some(now))
}

/// `karyos_publication_claim` of `length` bytes on `lane`: the status and
/// the claim's handle.
pub fn publication_claim(publication: u64, lane: u32, length: u32) -> (i32, u64) {
    let mut claim = 0;
    let mut buffer = core::ptr::null_mut();
    // SAFETY: a live, aligned `u64` and pointer.
    let status =
        unsafe { karyos_publication_claim(publication, lane, length, &mut claim, &mut buffer) };
    (status, claim)
}

/// `karyos_publication_claim` of `length` bytes on `lane`, with `message`
/// written into the staged buffer on success when it is `length` bytes
/// long (otherwise the buffer is left as staged): the status and the
/// claim's handle.
pub fn publication_claim_filled(
    publication: u64,
    lane: u32,
    length: u32,
    message: &[u8],
) -> (i32, u64) {
    let mut claim = 0;
    let mut buffer = core::ptr::null_mut();
    // SAFETY: a live, aligned `u64` and pointer.
    let status =
        unsafe { karyos_publication_claim(publication, lane, length, &mut claim, &mut buffer) };
    let fits = usize::try_from(length).is_ok_and(|length| length == message.len());
    if status == 0 && fits && !message.is_empty() {
        // SAFETY: on success `buffer` points at `length` writable bytes,
        // valid until the claim's commit or abort, and `message` is a
        // separate allocation of that many bytes.
        unsafe { core::ptr::copy_nonoverlapping(message.as_ptr(), buffer, message.len()) };
    }
    (status, claim)
}

/// `karyos_claim_commit`, with an accepted sized as `accepted_size`: the
/// status and the accepted.
pub fn claim_commit(claim: u64, accepted_size: u32) -> (i32, SizedStruct<Accepted>) {
    let mut accepted = accepted(accepted_size);
    // SAFETY: `accepted` holds at least `accepted_size` writable bytes.
    let status = unsafe { karyos_claim_commit(claim, accepted.as_mut_ptr().cast()) };
    (status, accepted)
}

/// `karyos_claim_abort`.
pub fn claim_abort(claim: u64) -> i32 {
    karyos_claim_abort(claim)
}

/// `karyos_publication_close`.
pub fn publication_close(publication: u64) -> i32 {
    karyos_publication_close(publication)
}

/// `karyos_publication_network_admission`: the status and the code
/// written, or `u32::MAX` where nothing was; with `null`, a null pointer
/// (karyos#637).
pub fn publication_network_admission(publication: u64, null: bool) -> (i32, u32) {
    let mut admission = u32::MAX;
    let out = if null {
        core::ptr::null_mut()
    } else {
        &raw mut admission
    };
    // SAFETY: null or a live, aligned, writable `u32`.
    let status = unsafe { karyos_publication_network_admission(publication, out) };
    (status, admission)
}

/// `karyos_subscription_network_endpoint_failed`: the status and the value
/// written, or `u8::MAX` where nothing was; with `null`, a null pointer
/// (karyos#1571).
pub fn subscription_network_endpoint_failed(subscription: u64, null: bool) -> (i32, u8) {
    let mut failed = u8::MAX;
    let out = if null {
        core::ptr::null_mut()
    } else {
        &raw mut failed
    };
    // SAFETY: null or a live, aligned, writable `u8`.
    let status =
        unsafe { karyos_subscription_network_endpoint_failed(subscription, out) };
    (status, failed)
}

/// `karyos_stream_options_init` with `stream_id` set: the status and the
/// options.
pub fn stream_options(stream_id: i32) -> (i32, StreamOptions) {
    stream_options_init(stream_id, size_of::<StreamOptions>())
}

/// [`stream_options`] initialised at `init` bytes, at most this header's
/// size (as [`driver_options_init`]).
pub fn stream_options_init(stream_id: i32, init: usize) -> (i32, StreamOptions) {
    assert!(init <= size_of::<StreamOptions>());
    let mut options = core::mem::MaybeUninit::<StreamOptions>::zeroed();
    // SAFETY: a live, aligned, writable `StreamOptions` of at least `init`
    // bytes.
    let status = unsafe { karyos_stream_options_init_sized(options.as_mut_ptr(), init) };
    // SAFETY: zeroed, then written up to `init` on success; every field is
    // an integer, so the zeroes are a value too.
    let mut options = unsafe { options.assume_init() };
    options.stream_id = stream_id;
    (status, options)
}

/// `karyos_driver_add_stream`: the status and the detail.
pub fn driver_add_stream(driver: u64, options: &StreamOptions) -> (i32, Detail) {
    let mut detail = Detail {
        size: u32::try_from(size_of::<Detail>()).unwrap_or(u32::MAX),
        ..Detail::default()
    };
    // SAFETY: live, aligned pointers.
    let status = unsafe { karyos_driver_add_stream(driver, options, &mut detail) };
    (status, detail)
}

/// `karyos_driver_subscribe_conflated` of `stream_id`: the status and the
/// handle.
pub fn driver_subscribe_conflated(driver: u64, stream_id: i32) -> (i32, u64) {
    let mut conflated = 0;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_driver_subscribe_conflated(driver, stream_id, &mut conflated) };
    (status, conflated)
}

/// Counts the values a conflated poll delivers into its `u32` context.
unsafe extern "C" fn count_value(
    context: *mut core::ffi::c_void,
    _key: u32,
    _data: *const u8,
    _length: usize,
    _version: u64,
    _freshness: u64,
) {
    // SAFETY: the context is the live `u32` of `conflated_poll`.
    let counted = unsafe { &mut *context.cast::<u32>() };
    *counted = counted.saturating_add(1);
}

/// `karyos_conflated_poll` of at most `key_budget` keys: the status, the
/// count it wrote and the count of handler calls.
pub fn conflated_poll(conflated: u64, key_budget: u32) -> (i32, u32, u32) {
    let (mut delivered, mut counted) = (0u32, 0u32);
    // SAFETY: a handler of the signature that returns normally, its live
    // `u32` context, and a live, aligned `u32`.
    let status = unsafe {
        karyos_conflated_poll(
            conflated,
            Some(count_value),
            (&raw mut counted).cast(),
            key_budget,
            &mut delivered,
        )
    };
    (status, delivered, counted)
}

/// `karyos_client_add_conflated_subscription` of `stream_id` on `uri`:
/// the status and the handle.
pub fn client_add_conflated_subscription(client: u64, uri: &CStr, stream_id: i32) -> (i32, u64) {
    let mut conflated = 0;
    // SAFETY: a live C string and a live, aligned `u64`; no detail.
    let status = unsafe {
        karyos_client_add_conflated_subscription(
            client,
            uri.as_ptr(),
            stream_id,
            &mut conflated,
            core::ptr::null_mut(),
        )
    };
    (status, conflated)
}

/// `karyos_conflated_close`.
pub fn conflated_close(conflated: u64) -> i32 {
    karyos_conflated_close(conflated)
}

/// `karyos_archive_connect` of `options`: the status and the handle.
pub fn archive_connect(client: u64, options: &ArchiveOptions) -> (i32, u64) {
    let mut archive = 0;
    // SAFETY: a live, aligned struct of its stated size and a live,
    // aligned `u64`; no detail.
    let status =
        unsafe { karyos_archive_connect(client, options, &mut archive, core::ptr::null_mut()) };
    (status, archive)
}

/// A recording handler that counts its calls in its `u32` context.
unsafe extern "C" fn count_recording(
    context: *mut core::ffi::c_void,
    _recording: *const Recording,
) {
    // SAFETY: the context is the live `u32` of `archive_list`.
    let counted = unsafe { &mut *context.cast::<u32>() };
    *counted = counted.checked_add(1).unwrap_or(u32::MAX);
}

/// `T`'s size as a struct's `uint32_t` size field: 0, which the library
/// refuses, if it did not fit.
fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or_default()
}

/// What [`archive_recordings`] keeps of each recording: its id and
/// position.
unsafe extern "C" fn keep_recording(context: *mut core::ffi::c_void, recording: *const Recording) {
    // SAFETY: the context is the live `Vec` of `archive_recordings`.
    let kept = unsafe { &mut *context.cast::<Vec<(u64, u64)>>() };
    // SAFETY: the library passes a live recording for the call.
    let recording = unsafe { &*recording };
    kept.push((recording.id, recording.position));
}

/// `karyos_archive_list` of `limit` recordings after `after_id`: the
/// status, and each recording's id and position (F9c's conformance
/// provisioning).
pub fn archive_recordings(archive: u64, after_id: u64, limit: u32) -> (i32, Vec<(u64, u64)>) {
    let mut kept: Vec<(u64, u64)> = Vec::new();
    // SAFETY: a handler of the signature that returns normally and its live
    // `Vec` context; no count, no detail.
    let status = unsafe {
        karyos_archive_list(
            archive,
            after_id,
            limit,
            Some(keep_recording),
            (&raw mut kept).cast(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    (status, kept)
}

/// `karyos_replay_options_init`: the status and the defaults (F9c).
pub fn replay_options() -> (i32, ReplayOptions) {
    let mut options = core::mem::MaybeUninit::<ReplayOptions>::zeroed();
    // SAFETY: a live, aligned, writable `ReplayOptions`.
    let status = unsafe {
        karyos_replay_options_init_sized(options.as_mut_ptr(), size_of::<ReplayOptions>())
    };
    // SAFETY: zeroed, then written in full on success; a zeroed struct is a
    // value too (a null channel).
    (status, unsafe { options.assume_init() })
}

/// `karyos_archive_replay`: the status, the replay id, its target's
/// session and the detail's code.
pub fn archive_replay(archive: u64, options: &ReplayOptions) -> (i32, u64, i32, u64) {
    let (mut replay_id, mut session_id) = (0u64, 0i32);
    let mut detail = Detail {
        size: struct_size::<Detail>(),
        ..Detail::default()
    };
    // SAFETY: live, aligned pointers of their stated sizes; the options'
    // channel is null or a live C string (the caller's).
    let status = unsafe {
        karyos_archive_replay(
            archive,
            options,
            &mut replay_id,
            &mut session_id,
            &mut detail,
        )
    };
    (status, replay_id, session_id, detail.code)
}

/// `karyos_archive_stop_replay`: the status and the detail's code.
pub fn archive_stop_replay(archive: u64, replay_id: u64) -> (i32, u64) {
    let mut detail = Detail {
        size: struct_size::<Detail>(),
        ..Detail::default()
    };
    // SAFETY: a live detail of its stated size.
    let status = unsafe { karyos_archive_stop_replay(archive, replay_id, &mut detail) };
    (status, detail.code)
}

/// `karyos_client_add_replay_subscription` with the default options: the
/// status and the subscription's handle.
pub fn client_add_replay_subscription(client: u64, stream_id: i32, session_id: i32) -> (i32, u64) {
    let mut subscription = 0;
    // SAFETY: null options (the defaults) and a live, aligned `u64`.
    let status = unsafe {
        karyos_client_add_replay_subscription(
            client,
            stream_id,
            session_id,
            core::ptr::null(),
            &mut subscription,
        )
    };
    (status, subscription)
}

/// `karyos_subscription_next_image_change`: the status and the oldest
/// queued image change, if one is queued.
pub fn subscription_next_image_change(subscription: u64) -> (i32, Option<ImageChange>) {
    let mut change = ImageChange {
        size: struct_size::<ImageChange>(),
        ..ImageChange::default()
    };
    let mut has = 0u32;
    // SAFETY: a live, aligned struct of its stated size and a live `u32`.
    let status =
        unsafe { karyos_subscription_next_image_change(subscription, &mut change, &mut has) };
    (status, (has == 1).then_some(change))
}

/// `karyos_subscription_image_changes_lost`: the status and the count.
pub fn subscription_image_changes_lost(subscription: u64) -> (i32, u64) {
    let mut lost = u64::MAX;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_subscription_image_changes_lost(subscription, &mut lost) };
    (status, lost)
}

/// `karyos_subscription_end_state`: the status and the end written.
pub fn subscription_end_state(subscription: u64) -> (i32, SubscriptionEnd) {
    let mut end = SubscriptionEnd {
        size: struct_size::<SubscriptionEnd>(),
        ..SubscriptionEnd::default()
    };
    // SAFETY: a live, aligned struct of its stated size.
    let status = unsafe { karyos_subscription_end_state(subscription, &mut end) };
    (status, end)
}

/// `karyos_archive_list` of `limit` recordings after `after_id`: the
/// status, the count written and the handler's calls.
pub fn archive_list(archive: u64, after_id: u64, limit: u32) -> (i32, u32, u32) {
    let (mut delivered, mut counted) = (0u32, 0u32);
    // SAFETY: a handler of the signature that returns normally, its live
    // `u32` context, and a live, aligned `u32`; no detail.
    let status = unsafe {
        karyos_archive_list(
            archive,
            after_id,
            limit,
            Some(count_recording),
            (&raw mut counted).cast(),
            &mut delivered,
            core::ptr::null_mut(),
        )
    };
    (status, delivered, counted)
}

/// `karyos_archive_close`.
pub fn archive_close(archive: u64) -> i32 {
    karyos_archive_close(archive)
}

/// `karyos_driver_remove_stream`.
pub fn driver_remove_stream(driver: u64, stream_id: i32) -> i32 {
    karyos_driver_remove_stream(driver, stream_id)
}

/// `karyos_client_add_publication` of `stream_id` on `karyos:ipc`: the
/// status and the handle.
pub fn client_add_ipc_publication(client: u64, stream_id: i32) -> (i32, u64) {
    let mut publication = 0;
    // SAFETY: a static C string and a live, aligned `u64`; a null detail
    // is allowed.
    let status = unsafe {
        karyos_client_add_publication(
            client,
            c"karyos:ipc".as_ptr(),
            stream_id,
            &mut publication,
            core::ptr::null_mut(),
        )
    };
    (status, publication)
}

/// `karyos_client_add_concurrent_publication` on `karyos:ipc`: the status
/// and the publication handle.
pub fn client_add_ipc_concurrent_publication(client: u64, stream_id: i32) -> (i32, u64) {
    let mut publication = 0;
    // SAFETY: a static C string and a live, aligned `u64`; a null detail
    // is allowed.
    let status = unsafe {
        karyos_client_add_concurrent_publication(
            client,
            c"karyos:ipc".as_ptr(),
            stream_id,
            &mut publication,
            core::ptr::null_mut(),
        )
    };
    (status, publication)
}

/// `karyos_publication_offer` of `data` on lane 0, without the accepted
/// position.
pub fn publication_offer(publication: u64, data: &[u8]) -> i32 {
    // SAFETY: `data` is live for the call; a null `accepted` is allowed.
    unsafe {
        karyos_publication_offer(
            publication,
            0,
            data.as_ptr(),
            data.len(),
            core::ptr::null_mut(),
        )
    }
}

/// `karyos_driver_options_init`: the status and the options.
pub fn driver_options() -> (i32, DriverOptions) {
    driver_options_init(size_of::<DriverOptions>())
}

/// `karyos_driver_options_init_sized` at `init` bytes, at most this
/// header's size, as a client of a header whose struct has that size
/// initialises it: the status and the options, zero past `init`.
pub fn driver_options_init(init: usize) -> (i32, DriverOptions) {
    assert!(init <= size_of::<DriverOptions>());
    let mut options = core::mem::MaybeUninit::<DriverOptions>::zeroed();
    // SAFETY: a live, aligned, writable `DriverOptions` of at least `init`
    // bytes.
    let status = unsafe { karyos_driver_options_init_sized(options.as_mut_ptr(), init) };
    // SAFETY: zeroed, then written up to `init` on success; every field is
    // an integer, so the zeroes are a value too.
    (status, unsafe { options.assume_init() })
}

/// `karyos_driver_create` of `options`: the status, the handle and the
/// detail.
pub fn driver_create_with(options: &DriverOptions) -> (i32, u64, Detail) {
    let mut driver = 0;
    let mut detail = Detail {
        size: u32::try_from(size_of::<Detail>()).unwrap_or(u32::MAX),
        ..Detail::default()
    };
    // SAFETY: live, aligned pointers.
    let status = unsafe { karyos_driver_create(options, &mut driver, &mut detail) };
    (status, driver, detail)
}

/// `karyos_driver_create` with the defaults: the status and the handle.
pub fn driver_create() -> (i32, u64) {
    let (status, options) = driver_options();
    assert_eq!(status, 0);
    let (status, driver, _) = driver_create_with(&options);
    (status, driver)
}

/// `karyos_driver_create` with the defaults and `KARYOS_NETWORK_ON`: the
/// status and the handle.
pub fn driver_create_networked() -> (i32, u64) {
    let (status, mut options) = driver_options();
    assert_eq!(status, 0);
    options.network = 1;
    let (status, driver, _) = driver_create_with(&options);
    (status, driver)
}

/// `karyos_driver_create` with the options of `karyos_driver_options_init`
/// and `max_stream_bytes` set (ABI 0.1.5, karyos#818): the status and
/// the driver.
pub fn driver_create_capped(max_stream_bytes: u64) -> (i32, u64) {
    let (status, mut options) = driver_options();
    assert_eq!(status, 0);
    options.max_stream_bytes = max_stream_bytes;
    let (status, driver, _) = driver_create_with(&options);
    (status, driver)
}

/// `karyos_driver_do_work`: the status and the work count.
pub fn driver_do_work(driver: u64) -> (i32, u32) {
    let mut work = u32::MAX;
    // SAFETY: a live, aligned `u32`.
    let status = unsafe { karyos_driver_do_work(driver, &mut work) };
    (status, work)
}

// The test kit's fault hook (`include/karyos_test_hooks.h`): only in a
// library built with the feature `test-hooks`, never in a package.
#[cfg(all(feature = "test-hooks", not(karyos_package)))]
unsafe extern "C" {
    safe fn karyos_test_panic_next_duty_cycle(driver: u64) -> i32;
}

/// `karyos_test_panic_next_duty_cycle`: the status.
#[cfg(all(feature = "test-hooks", not(karyos_package)))]
pub fn test_panic_next_duty_cycle(driver: u64) -> i32 {
    karyos_test_panic_next_duty_cycle(driver)
}

/// `karyos_driver_startup_complete`: the status and what it wrote.
pub fn driver_startup_complete(driver: u64) -> (i32, u32) {
    let mut complete = u32::MAX;
    // SAFETY: a live, aligned `u32`.
    let status = unsafe { karyos_driver_startup_complete(driver, &mut complete) };
    (status, complete)
}

/// `karyos_driver_readiness` into a `karyos_readiness` sized as `size`:
/// the status and the struct, whose unwritten bytes hold the sentinel.
pub fn driver_readiness_sized(driver: u64, size: u32) -> (i32, SizedStruct<Readiness>) {
    let mut out = SizedStruct::new(None, size);
    // SAFETY: a struct of at least `size` writable bytes, aligned.
    let status = unsafe { karyos_driver_readiness(driver, out.as_mut_ptr()) };
    (status, out)
}

/// `karyos_readiness`'s state, reason and reserved word, when the library
/// wrote them.
pub fn readiness_fields(out: &SizedStruct<Readiness>) -> Option<(u32, u32, u32)> {
    let state = out.written::<4>(4)?;
    let reason = out.written::<4>(8)?;
    let reserved = out.written::<4>(12)?;
    Some((
        u32::from_ne_bytes(state),
        u32::from_ne_bytes(reason),
        u32::from_ne_bytes(reserved),
    ))
}

/// `karyos_driver_start`.
pub fn driver_start(driver: u64, idle_strategy: u32, idle_sleep_ns: u64) -> i32 {
    karyos_driver_start(driver, idle_strategy, idle_sleep_ns)
}

/// `karyos_driver_stop`.
pub fn driver_stop(driver: u64) -> i32 {
    karyos_driver_stop(driver)
}

/// `karyos_driver_connect`: the status and the client handle.
pub fn driver_connect(driver: u64) -> (i32, u64) {
    let mut client = 0;
    // SAFETY: a live, aligned `u64`; a null detail is allowed.
    let status = unsafe { karyos_driver_connect(driver, &mut client, core::ptr::null_mut()) };
    (status, client)
}

/// `karyos_driver_close`.
pub fn driver_close(driver: u64) -> i32 {
    karyos_driver_close(driver)
}

/// `karyos_client_connect` to the driver in `dir`, with the defaults
/// otherwise: the status, the handle and the detail.
pub fn client_connect(dir: &CStr) -> (i32, u64, Detail) {
    let mut options = core::mem::MaybeUninit::<ClientOptions>::zeroed();
    // SAFETY: a live, aligned, writable `ClientOptions`.
    let status = unsafe {
        karyos_client_options_init_sized(options.as_mut_ptr(), size_of::<ClientOptions>())
    };
    assert_eq!(status, 0);
    // SAFETY: `karyos_client_options_init` wrote every field.
    let mut options = unsafe { options.assume_init() };
    options.dir = dir.as_ptr();
    options.timeout_ns = 5_000_000_000;
    let mut client = 0;
    let mut detail = Detail {
        size: u32::try_from(size_of::<Detail>()).unwrap_or(u32::MAX),
        ..Detail::default()
    };
    // SAFETY: live, aligned pointers; `dir` outlives the call.
    let status = unsafe { karyos_client_connect(&options, &mut client, &mut detail) };
    (status, client, detail)
}

/// `karyos_client_poll`: the status and `served`.
pub fn client_poll(client: u64) -> (i32, u32) {
    let mut served = u32::MAX;
    // SAFETY: a live, aligned `u32`.
    let status = unsafe { karyos_client_poll(client, &mut served) };
    (status, served)
}

/// `karyos_client_close`.
pub fn client_close(client: u64) -> i32 {
    karyos_client_close(client)
}

/// `karyos_abi_version` with valid out-parameters: the status and the
/// version.
pub fn abi_version() -> (i32, [u32; 3]) {
    let mut version = [u32::MAX; 3];
    let [major, minor, patch] = &mut version;
    // SAFETY: each pointer is a live, aligned, writable `u32`.
    let status = unsafe { karyos_abi_version(major, minor, patch) };
    (status, version)
}

/// `karyos_abi_version` with a null `minor`: the status and what was
/// written.
pub fn abi_version_null_minor() -> (i32, [u32; 2]) {
    let mut written = [u32::MAX; 2];
    let [major, patch] = &mut written;
    // SAFETY: a null pointer is allowed; the others are live, aligned and
    // writable.
    let status = unsafe { karyos_abi_version(major, core::ptr::null_mut(), patch) };
    (status, written)
}

/// `karyos_abi_version` with a misaligned `major`: the status and what was
/// written.
pub fn abi_version_misaligned_major() -> (i32, [u32; 2]) {
    let mut bytes = [0_u8; 8];
    let mut written = [u32::MAX; 2];
    let [minor, patch] = &mut written;
    // An address one byte past an aligned `u32` slot is misaligned, and
    // the function checks alignment before writing.
    let base = bytes.as_mut_ptr();
    let misaligned = base.wrapping_add(base.align_offset(4) + 1).cast::<u32>();
    // SAFETY: the function refuses the misaligned pointer before any use;
    // the others are live, aligned and writable.
    let status = unsafe { karyos_abi_version(misaligned, minor, patch) };
    (status, written)
}

/// `karyos_abi_version` with the out-parameters marked in `null` passed as
/// null: the status, and each value written (`None` for a null or
/// untouched one).
pub fn abi_version_with(null: [bool; 3]) -> (i32, [Option<u32>; 3]) {
    let mut values = [u32::MAX; 3];
    let [major, minor, patch] = &mut values;
    let pointer = |value: &mut u32, null: bool| {
        if null {
            core::ptr::null_mut()
        } else {
            core::ptr::from_mut(value)
        }
    };
    let [major_null, minor_null, patch_null] = null;
    let (major, minor, patch) = (
        pointer(major, major_null),
        pointer(minor, minor_null),
        pointer(patch, patch_null),
    );
    // SAFETY: each pointer is null or a live, aligned, writable `u32`.
    let status = unsafe { karyos_abi_version(major, minor, patch) };
    let written = |value: u32, null: bool| (!null && value != u32::MAX).then_some(value);
    let [major, minor, patch] = values;
    (
        status,
        [
            written(major, major_null),
            written(minor, minor_null),
            written(patch, patch_null),
        ],
    )
}

/// `karyos_status_message` as a string.
pub fn status_message(status: i32) -> String {
    let text = karyos_status_message(status);
    assert!(!text.is_null());
    // SAFETY: the function returns a NUL-terminated static string.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_string_lossy().into_owned()
}

/// Appends each record to the `Vec<Outcome>` at `context`.
unsafe extern "C" fn collect(context: *mut core::ffi::c_void, outcome: *const Outcome) {
    // SAFETY: the library hands a live `Outcome` for the call.
    let outcome = unsafe { *outcome };
    // SAFETY: `publication_poll_outcomes` passes a live `Vec<Outcome>`.
    unsafe { (*context.cast::<Vec<Outcome>>()).push(outcome) };
}

/// `karyos_publication_poll_outcomes` of `lane`: the status, the count
/// written and the records handed to the handler.
pub fn publication_poll_outcomes(
    publication: u64,
    lane: u32,
    limit: u32,
) -> (i32, u32, Vec<Outcome>) {
    let mut records = Vec::new();
    let mut delivered = u32::MAX;
    // SAFETY: `collect` returns normally and reads the live `records`;
    // `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_publication_poll_outcomes(
            publication,
            lane,
            Some(collect),
            core::ptr::from_mut(&mut records).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered, records)
}

/// What a `subscription_poll` handler does with each message, besides
/// keeping its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnMessage {
    /// Nothing more.
    Keep,
    /// Polls its own subscription again from the handler, once, and keeps
    /// that call's status.
    Reenter,
}

/// A `subscription_poll`'s context.
struct Polled {
    subscription: u64,
    on_message: OnMessage,
    messages: Vec<Vec<u8>>,
    /// Each message's lane, from its `karyos_message_info`.
    lanes: Vec<u32>,
    /// Each message's session id, from the same struct, when its size
    /// covers the field.
    sessions: Vec<i32>,
    reentered: Option<i32>,
}

/// A handler that never runs: what a reentering poll passes.
unsafe extern "C" fn ignore(
    _context: *mut core::ffi::c_void,
    _data: *const u8,
    _length: usize,
    _info: *const core::ffi::c_void,
) {
}

unsafe extern "C" fn keep_message(
    context: *mut core::ffi::c_void,
    data: *const u8,
    length: usize,
    info: *const core::ffi::c_void,
) {
    // SAFETY: the context is the live `Polled` of `subscription_poll`.
    let polled = unsafe { &mut *context.cast::<Polled>() };
    // The library hands a valid `karyos_message_info` for the call, whose
    // first two fields are its size and the message's lane; the lane is
    // read only when that size covers it.
    let words = info.cast::<u32>();
    // SAFETY: the info's first field, its size, is readable and aligned.
    let size = unsafe { words.read() };
    assert!(size >= 8, "a karyos_message_info without its lane");
    // SAFETY: the second `u32` of the same struct, which the size covers.
    let lane_word = unsafe { words.add(1) };
    // SAFETY: as above, readable and aligned for the call.
    let lane = unsafe { lane_word.read() };
    polled.lanes.push(lane);
    // The session id is the eighth 32-bit word of the struct (offset 28:
    // size, lane, position, reserved_value, extent, session_id).
    if size >= 32 {
        // SAFETY: the eighth `u32` of the same struct, which the size
        // covers.
        let session_word = unsafe { words.add(7) };
        // SAFETY: as above, readable and aligned for the call; an `i32`
        // has the layout of a `u32`.
        let session = unsafe { session_word.cast::<i32>().read() };
        polled.sessions.push(session);
    }
    let bytes = if length == 0 {
        Vec::new()
    } else {
        // SAFETY: `length` is nonzero here (an empty message never reaches
        // `from_raw_parts`, whose pointer must be non-null even for 0
        // bytes), and the library hands `length` readable bytes at `data`,
        // its private copy, for the call.
        unsafe { core::slice::from_raw_parts(data, length) }.to_vec()
    };
    polled.messages.push(bytes);
    if polled.on_message == OnMessage::Reenter && polled.reentered.is_none() {
        let mut delivered = 0u32;
        // SAFETY: a handler that returns normally and reads nothing, and a
        // live, aligned `u32`.
        polled.reentered = Some(unsafe {
            karyos_subscription_poll(
                polled.subscription,
                Some(ignore),
                core::ptr::null_mut(),
                1,
                &mut delivered,
            )
        });
    }
}

/// `karyos_subscription_poll` of at most `limit` messages: the status,
/// the count it wrote, the messages the handler saw, and, for
/// [`OnMessage::Reenter`], the status of the handler's own poll.
pub fn subscription_poll(
    subscription: u64,
    limit: u32,
    on_message: OnMessage,
) -> (i32, u32, Vec<Vec<u8>>, Option<i32>) {
    let (status, delivered, messages, _, reentered) =
        subscription_poll_lanes(subscription, limit, on_message);
    (status, delivered, messages, reentered)
}

/// [`subscription_poll`], with each message's lane besides its bytes.
pub fn subscription_poll_lanes(
    subscription: u64,
    limit: u32,
    on_message: OnMessage,
) -> (i32, u32, Vec<Vec<u8>>, Vec<u32>, Option<i32>) {
    let mut polled = Polled {
        subscription,
        on_message,
        messages: Vec::new(),
        lanes: Vec::new(),
        sessions: Vec::new(),
        reentered: None,
    };
    let mut delivered = u32::MAX;
    // SAFETY: `keep_message` returns normally and reads the live `polled`;
    // `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_subscription_poll(
            subscription,
            Some(keep_message),
            (&raw mut polled).cast(),
            limit,
            &mut delivered,
        )
    };
    (
        status,
        delivered,
        polled.messages,
        polled.lanes,
        polled.reentered,
    )
}

/// Hands each message to the function [`subscription_poll_handing`] was
/// given.
unsafe extern "C" fn hand_message(
    context: *mut core::ffi::c_void,
    data: *const u8,
    length: usize,
    _info: *const core::ffi::c_void,
) {
    // SAFETY: the context is the live reference to a function of
    // `subscription_poll_handing`, which nothing else uses during the call.
    let hand = unsafe { &mut *context.cast::<&mut dyn FnMut(&[u8])>() };
    let bytes: &[u8] = if length == 0 {
        &[]
    } else {
        // SAFETY: `length` is nonzero, and the library hands that many
        // readable bytes at `data`, its private copy, for the call.
        unsafe { core::slice::from_raw_parts(data, length) }
    };
    hand(bytes);
}

/// `karyos_subscription_poll` of at most `limit` messages, each handed to
/// `hand` from inside the library's handler: the status and the count it
/// wrote. `hand` must not panic: it runs under a C frame.
pub fn subscription_poll_handing(
    subscription: u64,
    limit: u32,
    mut hand: &mut dyn FnMut(&[u8]),
) -> (i32, u32) {
    let mut delivered = 0;
    // SAFETY: `hand_message` returns normally and reads the live `hand`;
    // `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_subscription_poll(
            subscription,
            Some(hand_message),
            (&raw mut hand).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered)
}

/// A `karyos_poll_report` as a caller passes it: its size, and the
/// sentinel in every field the library fills.
fn unwritten_report() -> PollReport {
    let word = u32::from_ne_bytes([SENTINEL; 4]);
    let long = u64::from_ne_bytes([SENTINEL; 8]);
    PollReport {
        size: u32::try_from(size_of::<PollReport>()).unwrap_or(u32::MAX),
        kind: word,
        lane: word,
        session_id: i32::from_ne_bytes([SENTINEL; 4]),
        image_id: long,
        from: long,
        to: long,
        resume: long,
        detail: word,
        reserved: word,
    }
}

/// What [`subscription_poll_report`] answers.
#[derive(Debug)]
pub struct ReportedPoll {
    /// The call's status.
    pub status: i32,
    /// The count it wrote.
    pub delivered: u32,
    /// The messages the handler saw.
    pub messages: Vec<Vec<u8>>,
    /// Their lanes, from each `karyos_message_info`.
    pub lanes: Vec<u32>,
    /// Their session ids, from the same struct.
    pub sessions: Vec<i32>,
    /// The report the call wrote.
    pub report: PollReport,
}

/// `karyos_subscription_poll_with` of at most `limit` messages (ABI
/// 0.1.10, karyos#1455): the status, the count it wrote, the messages
/// the handler saw with their lanes and session ids, and the report it
/// wrote.
pub fn subscription_poll_report(subscription: u64, limit: u32) -> ReportedPoll {
    let mut polled = Polled {
        subscription,
        on_message: OnMessage::Keep,
        messages: Vec::new(),
        lanes: Vec::new(),
        sessions: Vec::new(),
        reentered: None,
    };
    let mut delivered = u32::MAX;
    let mut report = unwritten_report();
    // SAFETY: `keep_message` returns normally and reads the live `polled`;
    // `delivered` is a live, aligned `u32` and `report` a live
    // `karyos_poll_report` with its size.
    let status = unsafe {
        karyos_subscription_poll_with(
            subscription,
            Some(keep_message),
            (&raw mut polled).cast(),
            limit,
            &mut delivered,
            &mut report,
        )
    };
    ReportedPoll {
        status,
        delivered,
        messages: polled.messages,
        lanes: polled.lanes,
        sessions: polled.sessions,
        report,
    }
}

/// What [`tally_message`] keeps of a poll's messages: it allocates
/// nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// The messages handed to the handler.
    pub messages: u32,
    /// Their lengths, added.
    pub bytes: u64,
}

unsafe extern "C" fn tally_message(
    context: *mut core::ffi::c_void,
    _data: *const u8,
    length: usize,
    _info: *const core::ffi::c_void,
) {
    // SAFETY: the context is the live `Tally` of the poll that passed it.
    let tally = unsafe { &mut *context.cast::<Tally>() };
    tally.messages = tally.messages.saturating_add(1);
    tally.bytes = tally
        .bytes
        .saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
}

/// `karyos_subscription_poll` with a handler that allocates nothing: the
/// status and the count it wrote; `tally` takes the messages.
pub fn subscription_poll_tally(subscription: u64, limit: u32, tally: &mut Tally) -> (i32, u32) {
    let mut delivered = u32::MAX;
    // SAFETY: `tally_message` returns normally and writes the live
    // `tally`; `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_subscription_poll(
            subscription,
            Some(tally_message),
            core::ptr::from_mut(tally).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered)
}

/// `karyos_subscription_poll_with`, as [`subscription_poll_tally`]: the
/// status, the count and the report it wrote.
pub fn subscription_poll_with_tally(
    subscription: u64,
    limit: u32,
    tally: &mut Tally,
) -> (i32, u32, PollReport) {
    let mut delivered = u32::MAX;
    let mut report = unwritten_report();
    // SAFETY: as `subscription_poll_tally`, and `report` is a live
    // `karyos_poll_report` with its size.
    let status = unsafe {
        karyos_subscription_poll_with(
            subscription,
            Some(tally_message),
            core::ptr::from_mut(tally).cast(),
            limit,
            &mut delivered,
            &mut report,
        )
    };
    (status, delivered, report)
}

// The Cluster client (F10, karyos#698): the conformance runner's `cluster`
// calls (FORMAT.md, Calls).

/// `karyos_cluster_client_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ClusterClientOptions {
    pub size: u32,
    pub has_leader: u32,
    pub client_id: u64,
    pub leader: u64,
    pub has_standby: u32,
    pub reserved: u32,
    pub primary: [u8; 32],
    pub standby: [u8; 32],
}

/// `karyos_cluster_bounds`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ClusterBounds {
    pub size: u32,
    pub sessions: u32,
    pub window: u32,
    pub response_bytes: u32,
    pub ttl_ns: u64,
}

/// `karyos_cluster_stamp`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ClusterStamp {
    pub size: u32,
    pub reserved: u32,
    pub generation: u64,
    pub cluster: [u8; 32],
}

/// `karyos_cluster_send`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ClusterSend {
    pub size: u32,
    pub attempt: u32,
    pub to: u64,
    pub client: u64,
    pub epoch: u64,
    pub sequence: u64,
    pub lowest_unanswered: u64,
    pub cluster: [u8; 32],
}

/// `karyos_cluster_event`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterEvent {
    pub size: u32,
    pub kind: u32,
    pub status: i32,
    pub reply: u32,
    pub attempt: u32,
    pub has_to: u32,
    pub client: u64,
    pub epoch: u64,
    pub sequence: u64,
    pub value: u64,
    pub generation: u64,
    pub to: u64,
    pub lowest_unanswered: u64,
    pub cluster: [u8; 32],
}

/// `karyos_cluster_event_handler`.
type ClusterEventHandler =
    Option<unsafe extern "C" fn(context: *mut core::ffi::c_void, event: *const ClusterEvent)>;

unsafe extern "C" {
    fn karyos_cluster_client_options_init_sized(
        options: *mut ClusterClientOptions,
        size: usize,
    ) -> i32;
    fn karyos_cluster_client_open(options: *const ClusterClientOptions, cluster: *mut u64) -> i32;
    safe fn karyos_cluster_client_close(cluster: u64) -> i32;
    fn karyos_cluster_client_registered(
        cluster: u64,
        epoch: u64,
        bounds: *const ClusterBounds,
        from: *const ClusterStamp,
    ) -> i32;
    fn karyos_cluster_client_submit(
        cluster: u64,
        send: *mut ClusterSend,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_cluster_client_retry(
        cluster: u64,
        sequence: u64,
        send: *mut ClusterSend,
        detail: *mut Detail,
    ) -> i32;
    fn karyos_cluster_client_replied(
        cluster: u64,
        epoch: u64,
        sequence: u64,
        attempt: u32,
        from: *const ClusterStamp,
        reply: u32,
        value: u64,
    ) -> i32;
    fn karyos_cluster_client_leader_changed(
        cluster: u64,
        has_leader: u32,
        leader: u64,
        from: *const ClusterStamp,
    ) -> i32;
    safe fn karyos_cluster_client_timed_out(
        cluster: u64,
        epoch: u64,
        sequence: u64,
        attempt: u32,
    ) -> i32;
    fn karyos_cluster_client_poll(
        cluster: u64,
        handler: ClusterEventHandler,
        context: *mut core::ffi::c_void,
        limit: u32,
        delivered: *mut u32,
    ) -> i32;
    fn karyos_cluster_client_generation(cluster: u64, generation: *mut u64) -> i32;
}

/// `karyos_cluster_client_options` with the library's defaults.
pub fn cluster_client_options() -> ClusterClientOptions {
    let mut options = core::mem::MaybeUninit::<ClusterClientOptions>::zeroed();
    // SAFETY: a live, aligned, writable `ClusterClientOptions`.
    let status = unsafe {
        karyos_cluster_client_options_init_sized(
            options.as_mut_ptr(),
            size_of::<ClusterClientOptions>(),
        )
    };
    assert_eq!(status, 0);
    // SAFETY: the init wrote every field.
    unsafe { options.assume_init() }
}

/// `karyos_cluster_client_open` with `options` sized as `size`: the status
/// and the handle.
pub fn cluster_client_open_sized(options: &ClusterClientOptions, size: u32) -> (i32, u64) {
    let options = SizedStruct::new(Some(options), size);
    let mut cluster = 0;
    // SAFETY: a struct of at least `size` readable bytes and a live,
    // aligned `u64`.
    let status = unsafe { karyos_cluster_client_open(options.as_ptr(), &mut cluster) };
    (status, cluster)
}

/// `karyos_cluster_client_close`.
pub fn cluster_client_close(cluster: u64) -> i32 {
    karyos_cluster_client_close(cluster)
}

/// `karyos_cluster_client_registered` with `bounds` sized as `size`.
pub fn cluster_client_registered_sized(
    cluster: u64,
    epoch: u64,
    bounds: &ClusterBounds,
    size: u32,
    from: &ClusterStamp,
) -> i32 {
    let bounds = SizedStruct::new(Some(bounds), size);
    // SAFETY: a struct of at least `size` readable bytes and a live,
    // aligned stamp of its stated size.
    unsafe { karyos_cluster_client_registered(cluster, epoch, bounds.as_ptr(), from) }
}

/// A submit or a retry: the status, the send sized as asked and the
/// detail.
pub type ClusterSent = (i32, SizedStruct<ClusterSend>, SizedStruct<Detail>);

/// `karyos_cluster_client_submit` into a send of size `size`.
pub fn cluster_client_submit_sized(cluster: u64, size: u32) -> ClusterSent {
    let mut send = SizedStruct::new(None, size);
    let mut detail = SizedStruct::new(None, u32::try_from(size_of::<Detail>()).unwrap_or(0));
    // SAFETY: structs of at least their stated sizes, writable.
    let status =
        unsafe { karyos_cluster_client_submit(cluster, send.as_mut_ptr(), detail.as_mut_ptr()) };
    (status, send, detail)
}

/// `karyos_cluster_client_retry` of `sequence`.
pub fn cluster_client_retry(cluster: u64, sequence: u64) -> ClusterSent {
    let size = u32::try_from(size_of::<ClusterSend>()).unwrap_or(0);
    let mut send = SizedStruct::new(None, size);
    let mut detail = SizedStruct::new(None, u32::try_from(size_of::<Detail>()).unwrap_or(0));
    // SAFETY: structs of at least their stated sizes, writable.
    let status = unsafe {
        karyos_cluster_client_retry(cluster, sequence, send.as_mut_ptr(), detail.as_mut_ptr())
    };
    (status, send, detail)
}

/// A send's attempt, server, epoch, sequence and lowest unanswered
/// sequence, when the library wrote them.
pub fn cluster_send_fields(send: &SizedStruct<ClusterSend>) -> Option<(u32, u64, u64, u64, u64)> {
    let attempt = u32::from_ne_bytes(send.written::<4>(4)?);
    let to = u64::from_ne_bytes(send.written::<8>(8)?);
    let epoch = u64::from_ne_bytes(send.written::<8>(24)?);
    let sequence = u64::from_ne_bytes(send.written::<8>(32)?);
    let lowest = u64::from_ne_bytes(send.written::<8>(40)?);
    Some((attempt, to, epoch, sequence, lowest))
}

/// `karyos_cluster_client_replied`.
pub fn cluster_client_replied(
    cluster: u64,
    key: (u64, u64, u32),
    from: &ClusterStamp,
    reply: u32,
    value: u64,
) -> i32 {
    // SAFETY: a live, aligned stamp of its stated size.
    unsafe { karyos_cluster_client_replied(cluster, key.0, key.1, key.2, from, reply, value) }
}

/// `karyos_cluster_client_leader_changed`.
pub fn cluster_client_leader_changed(
    cluster: u64,
    leader: Option<u64>,
    from: &ClusterStamp,
) -> i32 {
    let has_leader = u32::from(leader.is_some());
    // SAFETY: a live, aligned stamp of its stated size.
    unsafe { karyos_cluster_client_leader_changed(cluster, has_leader, leader.unwrap_or(0), from) }
}

/// `karyos_cluster_client_timed_out`.
pub fn cluster_client_timed_out(cluster: u64, key: (u64, u64, u32)) -> i32 {
    karyos_cluster_client_timed_out(cluster, key.0, key.1, key.2)
}

/// What a `cluster_client_poll` handler does besides keeping each event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnClusterEvent {
    /// Nothing more.
    Keep,
    /// Polls its own client again from the handler, once, and keeps that
    /// call's status.
    Reenter,
}

/// A `cluster_client_poll`'s context.
struct ClusterPolled {
    cluster: u64,
    on: OnClusterEvent,
    events: Vec<ClusterEvent>,
    reentered: Option<i32>,
}

/// Keeps each event, and reenters its client once when asked.
unsafe extern "C" fn keep_cluster_event(
    context: *mut core::ffi::c_void,
    event: *const ClusterEvent,
) {
    // SAFETY: the library passes a live event, valid for the call.
    let event = unsafe { *event };
    // SAFETY: the context is the live `ClusterPolled` of
    // `cluster_client_poll`.
    let polled = unsafe { &mut *context.cast::<ClusterPolled>() };
    polled.events.push(event);
    if polled.on == OnClusterEvent::Reenter && polled.reentered.is_none() {
        let mut delivered = 0;
        // SAFETY: a handler that returns normally, a context it ignores
        // (the reentered call is refused before any handler runs) and a
        // live, aligned `u32`.
        let status = unsafe {
            karyos_cluster_client_poll(
                polled.cluster,
                Some(keep_cluster_event),
                core::ptr::null_mut(),
                1,
                &mut delivered,
            )
        };
        polled.reentered = Some(status);
    }
}

/// `karyos_cluster_client_poll` of at most `limit` events: the status, the
/// count written, the events and the reentered call's status.
pub fn cluster_client_poll(
    cluster: u64,
    limit: u32,
    on: OnClusterEvent,
) -> (i32, u32, Vec<ClusterEvent>, Option<i32>) {
    let mut polled = ClusterPolled {
        cluster,
        on,
        events: Vec::new(),
        reentered: None,
    };
    let mut delivered = 0;
    // SAFETY: a handler that returns normally, its live context and a
    // live, aligned `u32`.
    let status = unsafe {
        karyos_cluster_client_poll(
            cluster,
            Some(keep_cluster_event),
            (&raw mut polled).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered, polled.events, polled.reentered)
}

/// Hands each event to the function [`cluster_client_poll_handing`] was
/// given.
unsafe extern "C" fn hand_cluster_event(
    context: *mut core::ffi::c_void,
    event: *const ClusterEvent,
) {
    // SAFETY: the library passes a live event, valid for the call.
    let event = unsafe { *event };
    // SAFETY: the context is the live reference to a function of
    // `cluster_client_poll_handing`, which nothing else uses during the
    // call.
    let hand = unsafe { &mut *context.cast::<&mut dyn FnMut(ClusterEvent)>() };
    hand(event);
}

/// `karyos_cluster_client_poll` of at most `limit` events, each handed to
/// `hand` from inside the library's handler: the status and the count it
/// wrote. `hand` must not panic: it runs under a C frame.
pub fn cluster_client_poll_handing(
    cluster: u64,
    limit: u32,
    mut hand: &mut dyn FnMut(ClusterEvent),
) -> (i32, u32) {
    let mut delivered = 0;
    // SAFETY: `hand_cluster_event` returns normally and reads the live
    // `hand`; `delivered` is a live, aligned `u32`.
    let status = unsafe {
        karyos_cluster_client_poll(
            cluster,
            Some(hand_cluster_event),
            (&raw mut hand).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered)
}

/// `karyos_cluster_client_generation`: the status and the generation.
pub fn cluster_client_generation(cluster: u64) -> (i32, u64) {
    let mut generation = 0;
    // SAFETY: a live, aligned `u64`.
    let status = unsafe { karyos_cluster_client_generation(cluster, &mut generation) };
    (status, generation)
}

/// `karyos_cluster_client_registered` with this version's structs, which
/// allocates nothing in the test.
pub fn cluster_client_registered(
    cluster: u64,
    epoch: u64,
    bounds: &ClusterBounds,
    from: &ClusterStamp,
) -> i32 {
    // SAFETY: live, aligned structs of their stated sizes.
    unsafe { karyos_cluster_client_registered(cluster, epoch, bounds, from) }
}

/// `karyos_cluster_client_submit` into the caller's `send` and `detail`,
/// which allocates nothing in the test.
pub fn cluster_client_submit_into(
    cluster: u64,
    send: &mut ClusterSend,
    detail: &mut Detail,
) -> i32 {
    // SAFETY: live, aligned, writable structs of their stated sizes.
    unsafe { karyos_cluster_client_submit(cluster, send, detail) }
}

/// `karyos_cluster_client_retry` of `sequence` into the caller's `send`
/// and `detail`, which allocates nothing in the test.
pub fn cluster_client_retry_into(
    cluster: u64,
    sequence: u64,
    send: &mut ClusterSend,
    detail: &mut Detail,
) -> i32 {
    // SAFETY: live, aligned, writable structs of their stated sizes.
    unsafe { karyos_cluster_client_retry(cluster, sequence, send, detail) }
}

/// The slots of `cluster_client_poll_counting`'s counts: every
/// `KARYOS_CLUSTER_EVENT_*` (1 to 11) indexes one.
pub const CLUSTER_EVENT_KINDS: usize = 16;

/// Counts each event it is handed, by kind, into the
/// `[u32; CLUSTER_EVENT_KINDS]` context.
unsafe extern "C" fn count_cluster_event(
    context: *mut core::ffi::c_void,
    event: *const ClusterEvent,
) {
    // SAFETY: the library passes a live event, valid for the call.
    let kind = unsafe { (*event).kind };
    // SAFETY: the context is the live `[u32; CLUSTER_EVENT_KINDS]` of
    // `cluster_client_poll_counting`.
    let counts = unsafe { &mut *context.cast::<[u32; CLUSTER_EVENT_KINDS]>() };
    if let Some(count) = usize::try_from(kind).ok().and_then(|at| counts.get_mut(at)) {
        *count = count.saturating_add(1);
    }
}

/// `karyos_cluster_client_poll` of at most `limit` events with a handler
/// that allocates nothing: the status, the count written and how many
/// events of each kind (indexed by `KARYOS_CLUSTER_EVENT_*`) it saw.
pub fn cluster_client_poll_counting(
    cluster: u64,
    limit: u32,
) -> (i32, u32, [u32; CLUSTER_EVENT_KINDS]) {
    let mut counts = [0u32; CLUSTER_EVENT_KINDS];
    let mut delivered = 0;
    // SAFETY: a handler that returns normally, its live context and a
    // live, aligned `u32`.
    let status = unsafe {
        karyos_cluster_client_poll(
            cluster,
            Some(count_cluster_event),
            (&raw mut counts).cast(),
            limit,
            &mut delivered,
        )
    };
    (status, delivered, counts)
}
