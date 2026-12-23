// SPDX-License-Identifier: Apache-2.0

//! The reference runner's semantic adapter (`conformance/FORMAT.md`,
//! format 2, The semantic layer; ADR-0073): each `op` run as a minimal
//! binding over the C ABI runs it, with the binding rules the suite pins
//! rather than the raw C answers. An object keeps its closed state, so a
//! second close after a successful one is `ok` and any other op on it, or
//! on a child of a closed parent, answers `closed`; a claim keeps its
//! staged state across the retryable statuses.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};

use super::{abi, handler};
use crate::{CLUSTER_REPLIES, Value};

/// What an object is, for the ops that take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Driver,
    Client,
    Publication,
    Subscription,
    Conflated,
    Claim,
    /// An Archive connection (`archive-replay`).
    Archive,
    /// A Cluster client (`cluster`), with no parent: it is transport
    /// neutral.
    Cluster,
}

/// The Archive's control streams a runner's karyosd serves
/// (FORMAT.md, Archive replays).
const ARCHIVE_REQUESTS: i32 = 1030;
const ARCHIVE_RESPONSES: i32 = 1031;
/// How long an Archive connection, and a replay subscription's grant,
/// waits: the suite's constant (FORMAT.md, Archive replays).
const ARCHIVE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
/// The next Archive connection's requester id: 100, 200 and up, so no
/// connection's id, nor its replayer's (one more), meets another's.
static NEXT_ARCHIVE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100);
/// How long `subscription.poll_to_end` polls for the end: past a replay
/// target's linger (FORMAT.md, Ops).
const END_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a poll with `until` waits for its count (FORMAT.md, Ops).
const UNTIL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// An object a scenario holds: its C handle, its parent and whether its
/// own close succeeded.
#[derive(Debug)]
struct Object {
    kind: Kind,
    handle: u64,
    parent: Option<usize>,
    closed: bool,
    /// The runner's, not the scenario's: its close only ends its use in
    /// the scenario.
    provided: bool,
    /// An embedded driver created with its network on
    /// (`driver.create_networked`).
    networked: bool,
    /// A publication or a subscription on a `karyos:udp` channel: the
    /// first connects asynchronously, the second reads images the driver
    /// announces.
    network: bool,
    /// A subscription's images reported so far (`subscription.await_image`).
    images: u32,
    /// An embedded driver its scenario started (`driver.start`).
    started: bool,
}

/// The answer of an op: `ok` with its results, or a status name.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Ok(BTreeMap<String, Value>),
    Status(String),
    /// A status with results: an Archive's refusal and its response code.
    StatusWith(String, BTreeMap<String, Value>),
}

/// What one round of `subscription.await_image` answers (FORMAT.md,
/// `subscription.await_image`; karyos#830).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    /// A failing image change call's status.
    Status(i32),
    Ok,
    EventsLost,
    Timeout,
    /// Nothing holds yet: serve and read again.
    Wait,
}

/// One round of `subscription.await_image`, in FORMAT.md's order: a
/// failing `karyos_subscription_next_image_change` (`changes`) answers its
/// status; `count` reached answers `ok`, even when changes were dropped;
/// only then is `karyos_subscription_image_changes_lost` called (`lost`):
/// its failing status, then a cumulative lost count above 0
/// (`events_lost`); last, the deadline (`timeout`). The runner and its
/// precedence test share this one function.
pub fn await_image_round(
    changes: Result<(), i32>,
    reached: bool,
    lost: impl FnOnce() -> (i32, u64),
    deadline_passed: bool,
) -> Round {
    if let Err(status) = changes {
        return Round::Status(status);
    }
    if reached {
        return Round::Ok;
    }
    match lost() {
        (0, 0) => {}
        (0, _) => return Round::EventsLost,
        (status, _) => return Round::Status(status),
    }
    if deadline_passed {
        Round::Timeout
    } else {
        Round::Wait
    }
}

/// The statuses a commit answers while its claim stays staged
/// (`karyos_claim_commit`; BIND-S3).
const RETRYABLE: [&str; 5] = [
    "back_pressured",
    "not_connected",
    "admin_action",
    "rate_limited",
    "gated",
];

/// The objects of one scenario run.
pub struct Adapter {
    objects: Vec<Object>,
    names: BTreeMap<i32, String>,
    /// The replays the scenario started and did not see stop: its
    /// Archive connection's object, and the replay id.
    replays: Vec<(usize, u64)>,
    /// What its polls with a handler break, in a negative control.
    pub fault: Option<handler::Fault>,
    /// The item [`handler::Fault::FailedItemIsRepeated`] hands over again.
    repeated_message: Option<Vec<u8>>,
    repeated_event: Option<abi::ClusterEvent>,
}

/// A scenario that fails, a negative control's on purpose, panics before
/// `close_all`: its objects are closed here, or each such scenario would
/// keep its drivers open for the rest of the process and fill the driver
/// table, `KARYOS_MAX_DRIVERS` (karyos#1429). `close_all` closes each
/// object once, so after it this closes nothing.
impl Drop for Adapter {
    fn drop(&mut self) {
        self.close_all();
    }
}

impl Adapter {
    /// An adapter whose status names come from the header's `statuses`.
    pub fn new(statuses: &BTreeMap<String, i32>) -> Self {
        let names = statuses
            .iter()
            .filter_map(|(name, code)| {
                let name = name.strip_prefix("KARYOS_E_")?.to_ascii_lowercase();
                Some((*code, name))
            })
            .collect();
        Self {
            objects: Vec::new(),
            names,
            replays: Vec::new(),
            fault: None,
            repeated_message: None,
            repeated_event: None,
        }
    }

    /// The client of an Archive-hosting driver a runner offering
    /// `archive-replay` provides (FORMAT.md, Archive replays): the
    /// runner's, which the scenario uses but does not close.
    pub fn provided_client(&mut self, client: u64) -> Value {
        let value = self.insert(Kind::Client, client, None);
        if let Some(object) = self.objects.last_mut() {
            object.provided = true;
        }
        value
    }

    /// The driver a runner without `embedded-driver` provides: started,
    /// serving streams 1 to 15 with the default stream options
    /// (FORMAT.md, The provided driver). The reference runner provides it
    /// from its own embedded driver.
    pub fn provided_driver(&mut self) -> Value {
        let (status, handle) = abi::driver_create();
        assert_eq!(status, 0, "the provided driver: karyos_driver_create");
        // Held by the adapter at once, so a failing step below leaves it to
        // the adapter's drop to close (karyos#1429).
        let driver = self.insert(Kind::Driver, handle, None);
        for stream_id in 1..=15 {
            let (status, options) = abi::stream_options(stream_id);
            assert_eq!(status, 0, "the provided driver: karyos_stream_options_init");
            let (status, _) = abi::driver_add_stream(handle, &options);
            assert_eq!(status, 0, "the provided driver: stream {stream_id}");
        }
        // The ABI's declared default idle strategy, yield then sleep.
        assert_eq!(abi::driver_start(handle, 3, 0), 0, "the provided driver");
        if let Value::Object(index) = driver {
            self.objects[index].started = true;
        }
        driver
    }

    /// The C handle of an object a step answered, for a runner test that
    /// acts on it behind the adapter's back.
    pub fn handle_of(&self, value: &Value) -> Option<u64> {
        match value {
            Value::Object(index) => self.objects.get(*index).map(|object| object.handle),
            _ => None,
        }
    }

    /// Closes the objects a scenario left open, children first, so the
    /// next scenario starts from nothing.
    pub fn close_all(&mut self) {
        // The replays it started and did not see stop are stopped first:
        // closing an Archive connection leaves its replays running.
        for (archive, replay_id) in std::mem::take(&mut self.replays) {
            if !self.is_closed(archive) {
                let _ = abi::archive_stop_replay(self.objects[archive].handle, replay_id);
            }
        }
        for index in (0..self.objects.len()).rev() {
            if self.is_closed(index) || self.objects[index].provided {
                continue;
            }
            let handle = self.objects[index].handle;
            let _ = match self.objects[index].kind {
                Kind::Driver => abi::driver_close(handle),
                Kind::Client => abi::client_close(handle),
                Kind::Publication => abi::publication_close(handle),
                Kind::Subscription => abi::subscription_close(handle),
                Kind::Conflated => abi::conflated_close(handle),
                Kind::Claim => abi::claim_abort(handle),
                Kind::Archive => abi::archive_close(handle),
                Kind::Cluster => abi::cluster_client_close(handle),
            };
            self.objects[index].closed = true;
        }
    }

    fn insert(&mut self, kind: Kind, handle: u64, parent: Option<usize>) -> Value {
        self.objects.push(Object {
            kind,
            handle,
            parent,
            closed: false,
            provided: false,
            networked: false,
            network: false,
            images: 0,
            started: false,
        });
        Value::Object(self.objects.len() - 1)
    }

    /// Whether the object or one of its parents is closed.
    fn is_closed(&self, mut index: usize) -> bool {
        loop {
            let object = &self.objects[index];
            if object.closed {
                return true;
            }
            match object.parent {
                Some(parent) => index = parent,
                None => return false,
            }
        }
    }

    fn name(&self, code: i32, at: &str) -> String {
        self.names
            .get(&code)
            .cloned()
            .unwrap_or_else(|| panic!("{at}: status {code} is not in the header"))
    }

    /// `driver.fault_panic` through the test kit's fault hook, which only
    /// a library built with the feature `test-hooks` has; the reference
    /// runner declares `fault-hook` absent without it, so no scenario gets
    /// here then.
    fn fault_panic(&self, driver: u64, at: &str) -> Answer {
        #[cfg(all(feature = "test-hooks", not(karyos_package)))]
        return self.plain(abi::test_panic_next_duty_cycle(driver), at);
        #[cfg(not(all(feature = "test-hooks", not(karyos_package))))]
        panic!("{at}: driver {driver:#x}: this library has no fault hook");
    }

    /// The answer to a C status with no results.
    fn plain(&self, code: i32, at: &str) -> Answer {
        if code == 0 {
            Answer::Ok(BTreeMap::new())
        } else {
            Answer::Status(self.name(code, at))
        }
    }

    /// One `poll`, or with `until` given, polls (serving `object`'s client)
    /// until the delivered total reaches it or [`UNTIL_DEADLINE`] passes:
    /// the first failing status, else the total.
    fn poll_until(
        &self,
        args: &Args<'_>,
        object: usize,
        mut poll: impl FnMut() -> (i32, u32),
        at: &str,
    ) -> (i32, u32) {
        let Some(until) = args
            .arguments
            .contains_key("until")
            .then(|| args.narrow::<u32>("until", None))
        else {
            return poll();
        };
        let client = self.objects[object]
            .parent
            .map(|parent| self.objects[parent].handle);
        let mut total = 0u32;
        let start = std::time::Instant::now();
        loop {
            if let Some(client) = client {
                let _ = abi::client_poll(client);
            }
            let (status, delivered) = poll();
            if status != 0 {
                return (status, total);
            }
            total = total.checked_add(delivered).unwrap();
            if total >= until {
                return (0, total);
            }
            assert!(
                start.elapsed() < UNTIL_DEADLINE,
                "{at}: {total} of {until} after the deadline"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Records whether `object` is on a `karyos:udp` channel.
    fn channel(&mut self, object: usize, uri: &CStr) {
        self.objects[object].network = uri.to_bytes().starts_with(b"karyos:udp");
    }

    /// Whether `publication` connects asynchronously: a provided client's,
    /// or a `karyos:udp` one of a client of an embedded driver with its
    /// network on (FORMAT.md, Remote driver).
    fn connects_async(&self, publication: usize) -> Option<usize> {
        let object = &self.objects[publication];
        object.parent.filter(|&client| {
            let client = &self.objects[client];
            client.provided
                || (object.network
                    && client
                        .parent
                        .is_some_and(|driver| self.objects[driver].networked))
        })
    }

    /// Takes the queued image changes of `subscription` into its count,
    /// returning the failing status of
    /// `karyos_subscription_next_image_change`, if any, for the op to
    /// answer.
    fn take_image_changes(&mut self, subscription: usize) -> Result<(), i32> {
        loop {
            match abi::subscription_next_image_change(self.objects[subscription].handle) {
                (0, Some(change)) => {
                    if change.available == 1 {
                        self.objects[subscription].images += 1;
                    }
                }
                (0, None) => return Ok(()),
                (status, _) => return Err(status),
            }
        }
    }

    /// Serves every open client, and runs every open embedded driver its
    /// scenario did not start: what a wait needs from the publisher's side
    /// as much as the subscriber's (`subscription.await_image`).
    fn serve_everything(&self) {
        for object in &self.objects {
            if object.closed {
                continue;
            }
            match object.kind {
                Kind::Driver if !object.started => {
                    let _ = abi::driver_do_work(object.handle);
                }
                Kind::Client => {
                    let _ = abi::client_poll(object.handle);
                }
                _ => {}
            }
        }
    }

    /// Runs `offer` on `publication`. On a remote publication (its client is
    /// a provided one, `$remote_client` or `$archive_client`; FORMAT.md,
    /// Remote driver), or a `karyos:udp` one of a client of an embedded driver with its
    /// network on (FORMAT.md, Features, `embedded-network`), a
    /// `back_pressured`, `admin_action` or `not_connected` answer is
    /// retried, serving the client, until the offer answers anything else
    /// or 10 s pass: such a publication connects asynchronously, so its
    /// first offers may wait. On any other publication only
    /// `back_pressured` is retried so: the embedded driver moves the limit
    /// once a cycle, and on a busy host an offer may come before its next
    /// one (karyos#1551).
    fn offer_waiting<T>(
        &self,
        publication: usize,
        mut offer: impl FnMut() -> (i32, T),
        at: &str,
    ) -> (i32, T) {
        let connects = self.connects_async(publication).is_some();
        let client = self.objects[publication]
            .parent
            .map(|client| self.objects[client].handle);
        let start = std::time::Instant::now();
        loop {
            let (status, value) = offer();
            let Some(client) = client else {
                return (status, value);
            };
            let waits = status != 0
                && match self.name(status, at).as_str() {
                    "back_pressured" => true,
                    "admin_action" | "not_connected" => connects,
                    _ => false,
                };
            if !waits || start.elapsed() >= UNTIL_DEADLINE {
                return (status, value);
            }
            let _ = abi::client_poll(client);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Runs `op` with `arguments` (variables already bound).
    pub fn op(&mut self, op: &str, arguments: &BTreeMap<String, Value>, at: &str) -> Answer {
        let args = Args { arguments, at };
        match op {
            "library.version" => {
                let (status, [major, minor, patch]) = abi::abi_version();
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                Answer::Ok(results([
                    ("major", Value::Integer(i128::from(major))),
                    ("minor", Value::Integer(i128::from(minor))),
                    ("patch", Value::Integer(i128::from(patch))),
                ]))
            }
            "clock.now" => {
                let domain = match args.text("domain").as_deref() {
                    Some("monotonic") => 0,
                    Some("tai") => 1,
                    other => panic!("{at}: `domain` is \"monotonic\" or \"tai\", not {other:?}"),
                };
                match abi::clock_now(domain) {
                    (0, Some(now)) => {
                        Answer::Ok(results([("now", Value::Integer(i128::from(now)))]))
                    }
                    (status, _) => Answer::Status(self.name(status, at)),
                }
            }
            "driver.create" | "driver.create_networked" | "driver.create_capped" => {
                let (status, driver) = match op {
                    "driver.create" => abi::driver_create(),
                    "driver.create_networked" => abi::driver_create_networked(),
                    "driver.create_capped" => {
                        abi::driver_create_capped(args.narrow("max_stream_bytes", None))
                    }
                    other => unreachable!("{at}: {other} is no driver.create op"),
                };
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let created = self.insert(Kind::Driver, driver, None);
                if let Value::Object(index) = created {
                    self.objects[index].networked = op == "driver.create_networked";
                }
                Answer::Ok(results([("driver", created)]))
            }
            "client.connect" => {
                // A client of the driver behind `dir`'s admission socket
                // (FORMAT.md, Incompatible driver), or of a provided driver.
                if let Some(dir) = args.text("dir") {
                    let dir =
                        CString::new(dir).unwrap_or_else(|_| panic!("{at}: `dir` holds a NUL"));
                    let (status, client, _) = abi::client_connect(&dir);
                    if status != 0 {
                        return Answer::Status(self.name(status, at));
                    }
                    let client = self.insert(Kind::Client, client, None);
                    return Answer::Ok(results([("client", client)]));
                }
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                let (status, client) = abi::driver_connect(self.objects[driver].handle);
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let client = self.insert(Kind::Client, client, Some(driver));
                Answer::Ok(results([("client", client)]))
            }
            "driver.add_stream" => {
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                let (status, mut options) = abi::stream_options(args.narrow("stream_id", None));
                assert_eq!(status, 0, "{at}: karyos_stream_options_init");
                options.allow_unconnected =
                    args.narrow("allow_unconnected", Some(options.allow_unconnected));
                options.publication_mode =
                    args.narrow("publication_mode", Some(options.publication_mode));
                options.publishers = args.narrow("publishers", Some(options.publishers));
                options.spare_slots = args.narrow("spare_slots", Some(options.spare_slots));
                options.term_length = args.narrow("term_length", Some(options.term_length));
                options.conflation_keys =
                    args.narrow("conflation_keys", Some(options.conflation_keys));
                options.conflation_value_capacity = args.narrow(
                    "conflation_value_capacity",
                    Some(options.conflation_value_capacity),
                );
                options.conflation_journal_capacity = args.narrow(
                    "conflation_journal_capacity",
                    Some(options.conflation_journal_capacity),
                );
                let (status, detail) =
                    abi::driver_add_stream(self.objects[driver].handle, &options);
                if status == 0 {
                    return self.plain(status, at);
                }
                // A refusal carries its detail (FORMAT.md, Ops; karyos#818).
                Answer::StatusWith(
                    self.name(status, at),
                    results([
                        ("code", Value::Integer(i128::from(detail.code))),
                        ("value", Value::Integer(i128::from(detail.value))),
                    ]),
                )
            }
            "driver.start" => {
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                // Left out, the ABI's declared default (FORMAT.md, Ops).
                let idle = match args.text("idle_strategy").as_deref() {
                    Some("busy_spin") => 0,
                    Some("yield") => 1,
                    Some("sleep") => 2,
                    Some("yield_then_sleep") | None => 3,
                    other => panic!("{at}: `idle_strategy` {other:?} is no idle strategy"),
                };
                let sleep = args.narrow("idle_sleep_ns", Some(0));
                let status = abi::driver_start(self.objects[driver].handle, idle, sleep);
                if status == 0 {
                    self.objects[driver].started = true;
                }
                self.plain(status, at)
            }
            "driver.do_work" => {
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                let (status, work) = abi::driver_do_work(self.objects[driver].handle);
                self.counted(status, "work", work, at)
            }
            "driver.fault_panic" => {
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                self.fault_panic(self.objects[driver].handle, at)
            }
            "driver.subscribe_conflated" => {
                let driver = args.object("driver");
                if let Some(answer) = self.open(driver, Kind::Driver, at) {
                    return answer;
                }
                let (status, conflated) = abi::driver_subscribe_conflated(
                    self.objects[driver].handle,
                    args.narrow("stream_id", None),
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let conflated = self.insert(Kind::Conflated, conflated, Some(driver));
                Answer::Ok(results([("conflated", conflated)]))
            }
            "client.poll" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let (status, served) = abi::client_poll(self.objects[client].handle);
                self.counted(status, "served", served, at)
            }
            "publication.add" | "publication.add_concurrent" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let uri = args.uri();
                let stream_id = args.narrow("stream_id", None);
                let (status, publication, _) = abi::client_add_publication_of(
                    self.objects[client].handle,
                    &uri,
                    stream_id,
                    u32::try_from(size_of::<abi::Detail>()).unwrap(),
                    op == "publication.add_concurrent",
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let publication = self.insert(Kind::Publication, publication, Some(client));
                if let Value::Object(index) = publication {
                    self.channel(index, &uri);
                }
                Answer::Ok(results([("publication", publication)]))
            }
            "publication.offer" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let handle = self.objects[publication].handle;
                let lane = args.narrow("lane", Some(0));
                let accepted_size = u32::try_from(size_of::<abi::Accepted>()).unwrap();
                let offer = || {
                    // A reserved value goes through the offer options: a
                    // conflated stream's key (FORMAT.md, Ops).
                    if args.arguments.contains_key("reserved_value") {
                        let (_, mut options) = abi::offer_options();
                        options.reserved_value = args.narrow("reserved_value", None);
                        abi::publication_offer_with(
                            handle,
                            lane,
                            &args.message(),
                            &options,
                            options.size,
                            accepted_size,
                        )
                    } else {
                        abi::publication_offer_on(handle, lane, &args.message(), accepted_size)
                    }
                };
                let (status, accepted) = self.offer_waiting(publication, offer, at);
                self.accepted(status, &accepted, at)
            }
            "publication.offer_at" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let handle = self.objects[publication].handle;
                let lane = args.narrow("lane", Some(0));
                let accepted_size = u32::try_from(size_of::<abi::Accepted>()).unwrap();
                let fixed = args
                    .arguments
                    .contains_key("tx_time")
                    .then(|| args.narrow::<u64>("tx_time", None));
                let delay = args.narrow::<u64>("delay_ns", Some(0));
                assert!(
                    fixed.is_none() || !args.arguments.contains_key("delay_ns"),
                    "{at}: `tx_time` or `delay_ns`, not both"
                );
                // A delay reads the monotonic clock at each attempt; the
                // last attempt's time is the answer's `tx_time`.
                let mut sent_at = 0;
                let offer = || {
                    let tx_time = fixed.unwrap_or_else(|| {
                        let (status, now) = abi::clock_now(0);
                        assert_eq!(status, 0, "{at}: karyos_clock_now");
                        now.unwrap().checked_add(delay).unwrap()
                    });
                    sent_at = tx_time;
                    abi::publication_offer_at(handle, lane, &args.message(), tx_time, accepted_size)
                };
                let (status, accepted) = self.offer_waiting(publication, offer, at);
                let mut answer = self.accepted(status, &accepted, at);
                if let Answer::Ok(results) = &mut answer {
                    results.insert("tx_time".to_owned(), Value::Integer(i128::from(sent_at)));
                }
                answer
            }
            "publication.publish_claimed" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let message = args.message();
                let (status, claim) = abi::publication_claim_filled(
                    self.objects[publication].handle,
                    args.narrow("lane", Some(0)),
                    u32::try_from(message.len()).unwrap(),
                    &message,
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let (status, accepted) =
                    abi::claim_commit(claim, u32::try_from(size_of::<abi::Accepted>()).unwrap());
                let answer = self.accepted(status, &accepted, at);
                // One attempt: a claim a retryable status kept staged is
                // aborted before the status returns (BIND-S3).
                if let Answer::Status(name) = &answer
                    && RETRYABLE.contains(&name.as_str())
                {
                    assert_eq!(
                        abi::claim_abort(claim),
                        0,
                        "{at}: the abort of a kept claim"
                    );
                }
                answer
            }
            "publication.claim" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let (status, claim) = abi::publication_claim(
                    self.objects[publication].handle,
                    args.narrow("lane", Some(0)),
                    args.narrow("length", None),
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let claim = self.insert(Kind::Claim, claim, Some(publication));
                Answer::Ok(results([("claim", claim)]))
            }
            "claim.commit" => {
                let claim = args.object("claim");
                if let Some(answer) = self.open(claim, Kind::Claim, at) {
                    return answer;
                }
                let (status, accepted) = abi::claim_commit(
                    self.objects[claim].handle,
                    u32::try_from(size_of::<abi::Accepted>()).unwrap(),
                );
                let answer = self.accepted(status, &accepted, at);
                // Only a retryable status keeps the claim staged.
                let kept =
                    matches!(&answer, Answer::Status(name) if RETRYABLE.contains(&name.as_str()));
                if !kept {
                    self.objects[claim].closed = true;
                }
                answer
            }
            "publication.poll_outcomes" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let handle = self.objects[publication].handle;
                let (lane, limit) = (args.narrow("lane", Some(0)), args.narrow("limit", Some(1)));
                // The last record delivered, by the last poll that delivered
                // one (karyos#1429).
                let mut last: Option<abi::Outcome> = None;
                let poll = || {
                    let (status, delivered, records) =
                        abi::publication_poll_outcomes(handle, lane, limit);
                    assert_eq!(usize::try_from(delivered).unwrap(), records.len(), "{at}");
                    if let Some(record) = records.last() {
                        last = Some(*record);
                    }
                    (status, delivered)
                };
                let (status, delivered) = self.poll_until(&args, publication, poll, at);
                let mut answer = self.counted(status, "delivered", delivered, at);
                if let (Answer::Ok(results), Some(record)) = (&mut answer, last) {
                    results.insert(
                        "last_kind".to_owned(),
                        Value::Text(outcome_kind(record.kind).to_owned()),
                    );
                    results.insert(
                        "last_start".to_owned(),
                        Value::Integer(i128::from(record.start)),
                    );
                }
                answer
            }
            "subscription.add" | "subscription.add_every_lane" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let (status, mut options) = abi::subscription_options();
                assert_eq!(status, 0, "{at}: karyos_subscription_options_init");
                options.role = args.narrow("role", Some(options.role));
                options.rejoin = args.narrow("rejoin", Some(options.rejoin));
                if op == "subscription.add_every_lane" {
                    // KARYOS_LANES_EVERY (karyos#1433; ABI 0.1.10).
                    options.lanes = 1;
                }
                let uri = args.uri();
                let stream_id = args.narrow("stream_id", None);
                let (status, subscription) = abi::client_add_subscription_with(
                    self.objects[client].handle,
                    &uri,
                    stream_id,
                    &options,
                    u32::try_from(size_of::<abi::SubscriptionOptions>()).unwrap(),
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let subscription = self.insert(Kind::Subscription, subscription, Some(client));
                if let Value::Object(index) = subscription {
                    self.channel(index, &uri);
                }
                Answer::Ok(results([("subscription", subscription)]))
            }
            // Waits, serving the subscription's client, until it has reported
            // `count` images since it was added (FORMAT.md, Ops; karyos#830).
            "subscription.await_image" => {
                let subscription = args.object("subscription");
                if let Some(answer) = self.open(subscription, Kind::Subscription, at) {
                    return answer;
                }
                let count: u32 = args.narrow("count", Some(1));
                let start = std::time::Instant::now();
                loop {
                    let changes = self.take_image_changes(subscription);
                    let images = self.objects[subscription].images;
                    let handle = self.objects[subscription].handle;
                    let round = await_image_round(
                        changes,
                        images >= count,
                        || abi::subscription_image_changes_lost(handle),
                        start.elapsed() >= UNTIL_DEADLINE,
                    );
                    match round {
                        Round::Status(status) => return Answer::Status(self.name(status, at)),
                        Round::Ok => return Answer::Ok(BTreeMap::new()),
                        Round::EventsLost => return Answer::Status("events_lost".to_owned()),
                        Round::Timeout => return Answer::Status("timeout".to_owned()),
                        Round::Wait => {}
                    }
                    self.serve_everything();
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            "subscription.poll" => {
                let subscription = args.object("subscription");
                if let Some(answer) = self.open(subscription, Kind::Subscription, at) {
                    return answer;
                }
                let handle = self.objects[subscription].handle;
                let limit = args.narrow("limit", Some(1));
                // With `until`, polled until that many arrived (FORMAT.md,
                // Remote driver); the last message, and its lane, are the
                // last poll's.
                let mut last: Option<(Vec<u8>, u32)> = None;
                let (status, delivered) = self.poll_until(
                    &args,
                    subscription,
                    || {
                        let (status, delivered, messages, lanes, _) =
                            abi::subscription_poll_lanes(handle, limit, abi::OnMessage::Keep);
                        assert_eq!(usize::try_from(delivered).unwrap(), messages.len(), "{at}");
                        if let (Some(message), Some(lane)) = (messages.last(), lanes.last()) {
                            last = Some((message.clone(), *lane));
                        }
                        (status, delivered)
                    },
                    at,
                );
                // `not_before`: a delivery read before that monotonic time
                // fails the scenario (FORMAT.md, Remote driver).
                if delivered > 0 && args.arguments.contains_key("not_before") {
                    let not_before = args.narrow::<u64>("not_before", None);
                    let (status, now) = abi::clock_now(0);
                    assert_eq!(status, 0, "{at}: karyos_clock_now");
                    assert!(
                        now.unwrap() >= not_before,
                        "{at}: delivered at {now:?}, before its time {not_before}"
                    );
                }
                let mut answer = self.counted(status, "delivered", delivered, at);
                if let (Answer::Ok(results), Some((last, lane))) = (&mut answer, last.as_ref()) {
                    let text = String::from_utf8(last.clone())
                        .unwrap_or_else(|_| panic!("{at}: a message that is not UTF-8"));
                    results.insert("last".to_owned(), Value::Text(text));
                    results.insert("last_lane".to_owned(), Value::Integer(i128::from(*lane)));
                    results.insert(
                        "last_length".to_owned(),
                        Value::Integer(i128::try_from(last.len()).unwrap()),
                    );
                }
                answer
            }
            // One poll of a binding with the handler named (FORMAT.md, Poll
            // handlers; karyos#1475).
            "subscription.poll_handler" => {
                let subscription = args.object("subscription");
                if let Some(answer) = self.open(subscription, Kind::Subscription, at) {
                    return answer;
                }
                let handle = self.objects[subscription].handle;
                let polled = handler::poll(
                    handler::Action::of(&args),
                    args.narrow("limit", Some(1)),
                    self.fault,
                    &mut self.repeated_message,
                    &mut |limit, hand| {
                        let polled =
                            abi::subscription_poll_handing(handle, limit, &mut |message| {
                                hand(message.to_vec());
                            });
                        succeeded(polled)
                    },
                    &|| abi::subscription_poll(handle, 1, abi::OnMessage::Keep).0,
                );
                match polled {
                    Err(status) => Answer::Status(self.name(status, at)),
                    Ok(handled) => Answer::Ok(handler::message_results(&handled, at, |status| {
                        self.name_or_ok(status, at)
                            .unwrap_or_else(|| "ok".to_owned())
                    })),
                }
            }
            // One `karyos_subscription_poll_with` (FORMAT.md, Ops;
            // karyos#1455; ABI 0.1.10): the poll's answer and its report.
            // The report is written whatever the status, so the poll that
            // closes the reader by its rejoin policy carries it too.
            "subscription.poll_report" => {
                let subscription = args.object("subscription");
                if let Some(answer) = self.open(subscription, Kind::Subscription, at) {
                    return answer;
                }
                let handle = self.objects[subscription].handle;
                let limit = args.narrow("limit", Some(1));
                let polled = abi::subscription_poll_report(handle, limit);
                let mut answer = report_results(&polled.report);
                if polled.status != 0 {
                    return Answer::StatusWith(self.name(polled.status, at), answer);
                }
                assert_eq!(
                    usize::try_from(polled.delivered).unwrap(),
                    polled.messages.len(),
                    "{at}"
                );
                answer.insert(
                    "delivered".to_owned(),
                    Value::Integer(i128::from(polled.delivered)),
                );
                // The last message's session id, from its
                // `karyos_message_info`: what a report's `session_id` is
                // compared with.
                if let Some(session) = polled.sessions.last() {
                    answer.insert(
                        "last_session".to_owned(),
                        Value::Integer(i128::from(*session)),
                    );
                }
                if let (Some(last), Some(lane)) = (polled.messages.last(), polled.lanes.last()) {
                    let text = String::from_utf8(last.clone())
                        .unwrap_or_else(|_| panic!("{at}: a message that is not UTF-8"));
                    answer.insert("last".to_owned(), Value::Text(text));
                    answer.insert("last_lane".to_owned(), Value::Integer(i128::from(*lane)));
                    answer.insert(
                        "last_length".to_owned(),
                        Value::Integer(i128::try_from(last.len()).unwrap()),
                    );
                }
                Answer::Ok(answer)
            }
            // `count` offers of one message (FORMAT.md, Ops; karyos#1455):
            // an offer that meets a term's end (`admin_action`) or its
            // stream's limit (`back_pressured`) is tried again.
            "publication.offer_repeated" => {
                let publication = args.object("publication");
                if let Some(answer) = self.open(publication, Kind::Publication, at) {
                    return answer;
                }
                let handle = self.objects[publication].handle;
                let client = self.objects[publication]
                    .parent
                    .map(|parent| self.objects[parent].handle);
                let lane = args.narrow("lane", Some(0));
                let count: u32 = args.narrow("count", None);
                assert!(count > 0, "{at}: `count` is at least 1");
                let accepted_size = u32::try_from(size_of::<abi::Accepted>()).unwrap();
                let message = args.message();
                let (mut first, mut last) = (None, 0u64);
                for _ in 0..count {
                    let start = std::time::Instant::now();
                    let position = loop {
                        let (status, accepted) =
                            abi::publication_offer_on(handle, lane, &message, accepted_size);
                        if status == 0 {
                            let (_, position) =
                                abi::accepted_fields(&accepted).unwrap_or_else(|| {
                                    panic!("{at}: an accepted offer wrote no position")
                                });
                            break position;
                        }
                        let name = self.name(status, at);
                        let waits = matches!(name.as_str(), "back_pressured" | "admin_action");
                        if !waits || start.elapsed() >= UNTIL_DEADLINE {
                            return Answer::Status(name);
                        }
                        if let Some(client) = client {
                            let _ = abi::client_poll(client);
                        }
                        std::thread::yield_now();
                    };
                    first.get_or_insert(position);
                    last = position;
                }
                Answer::Ok(results([
                    ("first", Value::Integer(i128::from(first.unwrap_or(last)))),
                    ("position", Value::Integer(i128::from(last))),
                ]))
            }
            "conflated.add" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let (status, conflated) = abi::client_add_conflated_subscription(
                    self.objects[client].handle,
                    &args.uri(),
                    args.narrow("stream_id", None),
                );
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let conflated = self.insert(Kind::Conflated, conflated, Some(client));
                Answer::Ok(results([("conflated", conflated)]))
            }
            "conflated.poll" => {
                let conflated = args.object("conflated");
                if let Some(answer) = self.open(conflated, Kind::Conflated, at) {
                    return answer;
                }
                let handle = self.objects[conflated].handle;
                let key_budget = args.narrow("key_budget", Some(1));
                let poll = || {
                    let (status, delivered, counted) = abi::conflated_poll(handle, key_budget);
                    assert_eq!(delivered, counted, "{at}: the count is the handler's calls");
                    (status, delivered)
                };
                let (status, delivered) = self.poll_until(&args, conflated, poll, at);
                self.counted(status, "delivered", delivered, at)
            }
            "archive.connect" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let client_id =
                    NEXT_ARCHIVE_ID.fetch_add(100, std::sync::atomic::Ordering::Relaxed);
                let options = abi::ArchiveOptions {
                    size: u32::try_from(size_of::<abi::ArchiveOptions>()).unwrap(),
                    reserved: 0,
                    requests: ARCHIVE_REQUESTS,
                    responses: ARCHIVE_RESPONSES,
                    client_id,
                    deadline_ns: u64::try_from(ARCHIVE_DEADLINE.as_nanos()).unwrap(),
                };
                let (status, archive) = abi::archive_connect(self.objects[client].handle, &options);
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let archive = self.insert(Kind::Archive, archive, Some(client));
                Answer::Ok(results([("archive", archive)]))
            }
            "archive.replay" => {
                let archive = args.object("archive");
                if let Some(answer) = self.open(archive, Kind::Archive, at) {
                    return answer;
                }
                let (status, mut options) = abi::replay_options();
                assert_eq!(status, 0, "{at}: karyos_replay_options_init");
                options.recording_id = args.narrow("recording", None);
                options.target_stream_id = args.narrow("target_stream_id", None);
                options.position = args.narrow("position", Some(options.position));
                options.length = args.narrow("length", Some(options.length));
                options.rate = match args.text("rate").as_deref() {
                    None | Some("full") => 1,
                    Some("as_recorded") => 2,
                    Some("scaled") => 3,
                    other => panic!("{at}: `rate` {other:?} is no replay rate"),
                };
                options.scale_ppm = args.narrow("scale_ppm", Some(0));
                let (status, replay_id, session_id, code) =
                    abi::archive_replay(self.objects[archive].handle, &options);
                if status != 0 {
                    return self.archive_failure(status, code, at);
                }
                self.replays.push((archive, replay_id));
                Answer::Ok(results([
                    ("replay", Value::Integer(i128::from(replay_id))),
                    ("session", Value::Integer(i128::from(session_id))),
                ]))
            }
            "archive.stop_replay" => {
                let archive = args.object("archive");
                if let Some(answer) = self.open(archive, Kind::Archive, at) {
                    return answer;
                }
                let replay_id: u64 = args.narrow("replay", None);
                let (status, code) =
                    abi::archive_stop_replay(self.objects[archive].handle, replay_id);
                if status != 0 {
                    return self.archive_failure(status, code, at);
                }
                self.replays
                    .retain(|started| *started != (archive, replay_id));
                Answer::Ok(BTreeMap::new())
            }
            "replay.subscribe" => {
                let client = args.object("client");
                if let Some(answer) = self.open(client, Kind::Client, at) {
                    return answer;
                }
                let handle = self.objects[client].handle;
                let (stream_id, session_id) =
                    (args.narrow("stream_id", None), args.narrow("session", None));
                // Serves the client until the target's grant, up to the
                // suite's deadline (FORMAT.md, Archive replays).
                let start = std::time::Instant::now();
                loop {
                    let _ = abi::client_poll(handle);
                    let (status, subscription) =
                        abi::client_add_replay_subscription(handle, stream_id, session_id);
                    match status {
                        0 => {
                            let subscription =
                                self.insert(Kind::Subscription, subscription, Some(client));
                            return Answer::Ok(results([("subscription", subscription)]));
                        }
                        status if self.name(status, at) == "not_connected" => {
                            if start.elapsed() >= ARCHIVE_DEADLINE {
                                return Answer::Status("timeout".to_owned());
                            }
                            std::thread::yield_now();
                        }
                        status => return Answer::Status(self.name(status, at)),
                    }
                }
            }
            "subscription.poll_to_end" => {
                let subscription = args.object("subscription");
                if let Some(answer) = self.open(subscription, Kind::Subscription, at) {
                    return answer;
                }
                let handle = self.objects[subscription].handle;
                let client = self.objects[subscription]
                    .parent
                    .map(|parent| self.objects[parent].handle);
                let limit = args.narrow("limit", Some(16));
                // Polls, serving its client, until the subscription ends.
                let (mut delivered, mut last) = (0u32, None);
                let start = std::time::Instant::now();
                loop {
                    if let Some(client) = client {
                        let _ = abi::client_poll(client);
                    }
                    let (status, count, messages, _) =
                        abi::subscription_poll(handle, limit, abi::OnMessage::Keep);
                    delivered = delivered.checked_add(count).unwrap();
                    if let Some(message) = messages.last() {
                        last = Some(
                            String::from_utf8(message.clone())
                                .unwrap_or_else(|_| panic!("{at}: a message that is not UTF-8")),
                        );
                    }
                    match self.name_or_ok(status, at).as_deref() {
                        None => {}
                        Some("closed" | "closed_by_overrun") => break,
                        Some(other) => return Answer::Status(other.to_owned()),
                    }
                    if start.elapsed() >= END_DEADLINE {
                        return Answer::Status("timeout".to_owned());
                    }
                    std::thread::yield_now();
                }
                let mut answer = results([("delivered", Value::Integer(i128::from(delivered)))]);
                if let Some(last) = last {
                    answer.insert("last".to_owned(), Value::Text(last));
                }
                Answer::Ok(answer)
            }
            "subscription.end" => {
                let subscription = args.object("subscription");
                assert_eq!(self.objects[subscription].kind, Kind::Subscription, "{at}");
                if self.is_closed(subscription) {
                    return Answer::Status("closed".to_owned());
                }
                let (status, end) = abi::subscription_end_state(self.objects[subscription].handle);
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let reason = match end.reason {
                    0 => "none",
                    1 => "end_of_stream",
                    2 => "image_retired",
                    3 => "stream_removed",
                    4 => "revoked",
                    5 => "closed_by_overrun",
                    _ => "other",
                };
                Answer::Ok(results([
                    ("reason", Value::Text(reason.to_owned())),
                    ("position", Value::Integer(i128::from(end.position))),
                    ("seal_code", Value::Integer(i128::from(end.seal_code))),
                ]))
            }
            "driver.close" | "client.close" | "publication.close" | "subscription.close"
            | "conflated.close" | "claim.abort" | "archive.close" | "cluster.close" => {
                let (name, kind) = match op {
                    "driver.close" => ("driver", Kind::Driver),
                    "client.close" => ("client", Kind::Client),
                    "publication.close" => ("publication", Kind::Publication),
                    "subscription.close" => ("subscription", Kind::Subscription),
                    "conflated.close" => ("conflated", Kind::Conflated),
                    "archive.close" => ("archive", Kind::Archive),
                    "cluster.close" => ("cluster", Kind::Cluster),
                    _ => ("claim", Kind::Claim),
                };
                let index = args.object(name);
                self.close(index, kind, op == "claim.abort", at)
            }
            "cluster.open" => {
                let mut options = abi::cluster_client_options();
                options.client_id = args.narrow("client_id", Some(9));
                if let Some(leader) = args.given("leader") {
                    options.has_leader = 1;
                    options.leader = leader;
                }
                options.primary = args.identity("primary");
                if args.arguments.contains_key("standby") {
                    options.has_standby = 1;
                    options.standby = args.identity("standby");
                }
                let size = u32::try_from(size_of::<abi::ClusterClientOptions>()).unwrap();
                let (status, handle) = abi::cluster_client_open_sized(&options, size);
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                Answer::Ok(results([(
                    "cluster",
                    self.insert(Kind::Cluster, handle, None),
                )]))
            }
            other if other.starts_with("cluster.") => self.cluster_op(other, &args, at),
            other => panic!("{at}: this runner does not know op `{other}`"),
        }
    }

    /// An op on an open Cluster client (FORMAT.md, Cluster client), through
    /// the C ABI's public calls: a scenario feeds the client what a cluster
    /// would answer, as an application's transport does.
    fn cluster_op(&mut self, op: &str, args: &Args<'_>, at: &str) -> Answer {
        let index = args.object("cluster");
        if let Some(closed) = self.open(index, Kind::Cluster, at) {
            return closed;
        }
        let handle = self.objects[index].handle;
        let key = || {
            (
                args.narrow("epoch", None),
                args.narrow("sequence", None),
                args.narrow("attempt", None),
            )
        };
        match op {
            "cluster.registered" => {
                let bounds = abi::ClusterBounds {
                    size: u32::try_from(size_of::<abi::ClusterBounds>()).unwrap(),
                    sessions: args.narrow("sessions", Some(4)),
                    window: args.narrow("window", Some(4)),
                    response_bytes: args.narrow("response_bytes", Some(64)),
                    ttl_ns: args.narrow("ttl_ns", Some(1_000_000)),
                };
                let epoch = args.narrow("epoch", None);
                self.plain(
                    abi::cluster_client_registered(handle, epoch, &bounds, &args.stamp()),
                    at,
                )
            }
            "cluster.submit" | "cluster.retry" => {
                let (status, send, _) = if op == "cluster.submit" {
                    let size = u32::try_from(size_of::<abi::ClusterSend>()).unwrap();
                    abi::cluster_client_submit_sized(handle, size)
                } else {
                    abi::cluster_client_retry(handle, args.narrow("sequence", None))
                };
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                let (attempt, to, epoch, sequence, lowest) = abi::cluster_send_fields(&send)
                    .unwrap_or_else(|| panic!("{at}: an accepted request wrote no send"));
                Answer::Ok(results([
                    ("to", Value::Integer(i128::from(to))),
                    ("epoch", Value::Integer(i128::from(epoch))),
                    ("sequence", Value::Integer(i128::from(sequence))),
                    ("attempt", Value::Integer(i128::from(attempt))),
                    ("lowest_unanswered", Value::Integer(i128::from(lowest))),
                ]))
            }
            "cluster.replied" => {
                let reply = args.text("reply").unwrap_or_default();
                let code = CLUSTER_REPLIES
                    .iter()
                    .position(|name| *name == reply)
                    .unwrap_or_else(|| panic!("{at}: no reply `{reply}`"));
                self.plain(
                    abi::cluster_client_replied(
                        handle,
                        key(),
                        &args.stamp(),
                        u32::try_from(code + 1).unwrap(),
                        args.narrow("value", Some(0)),
                    ),
                    at,
                )
            }
            "cluster.leader_changed" => self.plain(
                abi::cluster_client_leader_changed(handle, args.given("leader"), &args.stamp()),
                at,
            ),
            "cluster.timed_out" => self.plain(abi::cluster_client_timed_out(handle, key()), at),
            "cluster.generation" => match abi::cluster_client_generation(handle) {
                (0, generation) => Answer::Ok(results([(
                    "generation",
                    Value::Integer(i128::from(generation)),
                )])),
                (status, _) => Answer::Status(self.name(status, at)),
            },
            "cluster.poll" => {
                let limit = args.narrow("limit", Some(16));
                let (status, delivered, events, _) =
                    abi::cluster_client_poll(handle, limit, abi::OnClusterEvent::Keep);
                if status != 0 {
                    return Answer::Status(self.name(status, at));
                }
                assert_eq!(
                    usize::try_from(delivered).unwrap(),
                    events.len(),
                    "{at}: the count is the handler's calls"
                );
                Answer::Ok(cluster_events(&self.typed_events(&events, at)))
            }
            "cluster.poll_handler" => {
                let polled = handler::poll(
                    handler::Action::of(args),
                    args.narrow("limit", Some(16)),
                    self.fault,
                    &mut self.repeated_event,
                    &mut |limit, hand| {
                        succeeded(abi::cluster_client_poll_handing(handle, limit, hand))
                    },
                    &|| abi::cluster_client_poll(handle, 1, abi::OnClusterEvent::Keep).0,
                );
                let handled = match polled {
                    Err(status) => return Answer::Status(self.name(status, at)),
                    Ok(handled) => handled,
                };
                let mut answer = cluster_events(&self.typed_events(&handled.items, at));
                handled.describe(&mut answer, |status| {
                    self.name_or_ok(status, at)
                        .unwrap_or_else(|| "ok".to_owned())
                });
                Answer::Ok(answer)
            }
            other => panic!("{at}: this runner does not know op `{other}`"),
        }
    }

    /// Events of the C ABI, by the names a scenario checks.
    fn typed_events(&self, events: &[abi::ClusterEvent], at: &str) -> Vec<ClusterEvent> {
        events
            .iter()
            .map(|event| ClusterEvent {
                kind: crate::cluster_event_name(event.kind),
                status: self
                    .name_or_ok(event.status, at)
                    .unwrap_or_else(|| "ok".to_owned()),
                sequence: event.sequence,
                value: event.value,
                generation: event.generation,
                to: (event.has_to == 1).then_some(event.to),
                attempt: event.attempt,
                reply: usize::try_from(event.reply)
                    .ok()
                    .and_then(|code| code.checked_sub(1))
                    .and_then(|at| CLUSTER_REPLIES.get(at).copied()),
                identity: event.cluster[0],
            })
            .collect()
    }

    /// `None` when the object of `kind` is open; `closed` when it or a
    /// parent is closed.
    fn open(&self, index: usize, kind: Kind, at: &str) -> Option<Answer> {
        assert_eq!(self.objects[index].kind, kind, "{at}: not a {kind:?}");
        self.is_closed(index)
            .then(|| Answer::Status("closed".to_owned()))
    }

    /// A close: `ok` once closed, by its own close or a parent's; a
    /// refused close (`busy`, `reentrant`) closes nothing. An abort is a
    /// claim's close, but a claim already ended answers `closed`, as a
    /// commit after it does.
    fn close(&mut self, index: usize, kind: Kind, abort: bool, at: &str) -> Answer {
        assert_eq!(self.objects[index].kind, kind, "{at}: not a {kind:?}");
        if self.is_closed(index) {
            return if abort {
                Answer::Status("closed".to_owned())
            } else {
                Answer::Ok(BTreeMap::new())
            };
        }
        // A provided object stays open for the runner: its close ends its
        // use in this scenario only.
        if self.objects[index].provided {
            self.objects[index].closed = true;
            return Answer::Ok(BTreeMap::new());
        }
        let handle = self.objects[index].handle;
        let status = match kind {
            Kind::Driver => abi::driver_close(handle),
            Kind::Client => abi::client_close(handle),
            Kind::Publication => abi::publication_close(handle),
            Kind::Subscription => abi::subscription_close(handle),
            Kind::Conflated => abi::conflated_close(handle),
            Kind::Claim => abi::claim_abort(handle),
            Kind::Archive => {
                // Its replays are stopped first: a close leaves them
                // running (FORMAT.md, Archive replays).
                self.stop_replays_of(index);
                abi::archive_close(handle)
            }
            Kind::Cluster => abi::cluster_client_close(handle),
        };
        if status == 0 {
            self.objects[index].closed = true;
        }
        self.plain(status, at)
    }

    /// `None` for `KARYOS_OK`, else the status's name.
    fn name_or_ok(&self, code: i32, at: &str) -> Option<String> {
        (code != 0).then(|| self.name(code, at))
    }

    /// Stops the replays the scenario started on Archive connection
    /// `archive` and did not see stop.
    fn stop_replays_of(&mut self, archive: usize) {
        let handle = self.objects[archive].handle;
        self.replays.retain(|(started, replay_id)| {
            if *started == archive {
                let _ = abi::archive_stop_replay(handle, *replay_id);
                false
            } else {
                true
            }
        });
    }

    /// An Archive call's failure: a refusal carries the Archive's response
    /// code (FORMAT.md, Outcomes).
    fn archive_failure(&self, status: i32, code: u64, at: &str) -> Answer {
        let name = self.name(status, at);
        if name == "refused" {
            Answer::StatusWith(name, results([("code", Value::Integer(i128::from(code)))]))
        } else {
            Answer::Status(name)
        }
    }

    fn counted(&self, status: i32, name: &str, count: u32, at: &str) -> Answer {
        if status != 0 {
            return Answer::Status(self.name(status, at));
        }
        Answer::Ok(results([(name, Value::Integer(i128::from(count)))]))
    }

    fn accepted(
        &self,
        status: i32,
        accepted: &abi::SizedStruct<abi::Accepted>,
        at: &str,
    ) -> Answer {
        if status != 0 {
            return Answer::Status(self.name(status, at));
        }
        let (lane, position) = abi::accepted_fields(accepted)
            .unwrap_or_else(|| panic!("{at}: an accepted offer wrote no position"));
        Answer::Ok(results([
            ("lane", Value::Integer(i128::from(lane))),
            ("position", Value::Integer(i128::from(position))),
        ]))
    }
}

/// A Cluster client's event, as a binding's public API gives it.
#[derive(Debug, Clone)]
pub struct ClusterEvent {
    pub kind: &'static str,
    /// `ok`, or the status name of its typed outcome.
    pub status: String,
    pub sequence: u64,
    pub value: u64,
    pub generation: u64,
    pub to: Option<u64>,
    pub attempt: u32,
    pub reply: Option<&'static str>,
    /// The first byte of its cluster identity.
    pub identity: u8,
}

/// The results of `cluster.poll` (FORMAT.md, Cluster client): the count,
/// every event's kind and status, and of the last event only the fields its
/// kind carries, so a field that means nothing is never expected.
pub fn cluster_events(events: &[ClusterEvent]) -> BTreeMap<String, Value> {
    let list = |names: Vec<&str>| Value::Text(names.join(","));
    let mut answer = results([
        (
            "delivered",
            Value::Integer(i128::try_from(events.len()).unwrap()),
        ),
        (
            "kinds",
            list(events.iter().map(|event| event.kind).collect()),
        ),
        (
            "statuses",
            list(events.iter().map(|event| event.status.as_str()).collect()),
        ),
    ]);
    let Some(last) = events.last() else {
        return answer;
    };
    let fields: &[&str] = match last.kind {
        "completed" if last.reply == Some("reply_too_large") => &["sequence", "reply", "value"],
        "completed" => &["sequence", "reply"],
        "resend" => &["sequence", "attempt", "to", "identity"],
        "unknown" | "no_leader" => &["sequence"],
        "expired" => &["value"],
        "stale_generation" | "generation_changed" => &["generation", "value"],
        "foreign_cluster" => &["identity"],
        "busy" | "out_of_order" => &["sequence", "value"],
        "leader_changed" => &["to"],
        other => panic!("no Cluster event `{other}`"),
    };
    for field in fields {
        let value = match *field {
            "sequence" => Some(Value::Integer(i128::from(last.sequence))),
            "value" => Some(Value::Integer(i128::from(last.value))),
            "generation" => Some(Value::Integer(i128::from(last.generation))),
            "to" => last.to.map(|to| Value::Integer(i128::from(to))),
            "attempt" => Some(Value::Integer(i128::from(last.attempt))),
            "reply" => last.reply.map(|reply| Value::Text(reply.to_owned())),
            _ => Some(Value::Integer(i128::from(last.identity))),
        };
        if let Some(value) = value {
            answer.insert((*field).to_owned(), value);
        }
    }
    answer
}

/// An outcome record's kind as `poll_outcomes` answers it: the header's
/// `KARYOS_OUTCOME_*` name in lower case without its prefix, or `"other"`
/// for a kind a newer library added (FORMAT.md, Ops).
fn outcome_kind(kind: u32) -> &'static str {
    match kind {
        1 => "submitted",
        2 => "confirmed_cancelled",
        3 => "unknown",
        4 => "rejected",
        5 => "aborted",
        16 => "range",
        17 => "interrupted",
        18 => "ended",
        19 => "outcomes_lost",
        _ => "other",
    }
}

/// A `karyos_poll_report` as the results of `subscription.poll_report`
/// (FORMAT.md, Ops; karyos#1455): its kind, and for a report of something
/// its lane, its image, its range and, for an overrun or a skipped range,
/// its detail by name.
fn report_results(report: &abi::PollReport) -> BTreeMap<String, Value> {
    let kind = match report.kind {
        0 => "none",
        1 => "overrun",
        2 => "skipped",
        3 => "aborted",
        _ => "other",
    };
    let mut answer = results([("kind", Value::Text(kind.to_owned()))]);
    if report.kind == 0 {
        return answer;
    }
    let detail = match (report.kind, report.detail) {
        (1, 1) => Some("resumed"),
        (1, 2) => Some("closed"),
        (1, 3) => Some("recovering"),
        (2, 1) => Some("message_too_large"),
        (2, 2) => Some("missing_end"),
        (2, 3) => Some("interrupted"),
        (2, 4) => Some("orphan"),
        (2, 5) => Some("joined_mid_message"),
        (2, 6) => Some("after_loss"),
        (2, 7) => Some("local_gap"),
        (1 | 2, _) => Some("other"),
        _ => None,
    };
    if let Some(detail) = detail {
        answer.insert("detail".to_owned(), Value::Text(detail.to_owned()));
    }
    for (name, value) in [
        ("lane", i128::from(report.lane)),
        ("session_id", i128::from(report.session_id)),
        ("image_id", i128::from(report.image_id)),
        ("from", i128::from(report.from)),
        ("to", i128::from(report.to)),
        ("resume", i128::from(report.resume)),
    ] {
        answer.insert(name.to_owned(), Value::Integer(value));
    }
    answer
}

/// A C poll's count, or its status when that is a failure.
fn succeeded((status, delivered): (i32, u32)) -> Result<u32, i32> {
    if status == 0 {
        Ok(delivered)
    } else {
        Err(status)
    }
}

fn results<const N: usize>(pairs: [(&str, Value); N]) -> BTreeMap<String, Value> {
    pairs
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// An op's bound arguments; the parser has checked their names.
pub struct Args<'a> {
    pub arguments: &'a BTreeMap<String, Value>,
    pub at: &'a str,
}

impl Args<'_> {
    /// An optional integer, `None` when it is left out.
    pub fn given(&self, name: &str) -> Option<u64> {
        self.arguments
            .contains_key(name)
            .then(|| self.narrow(name, None))
    }

    /// The 32-byte cluster identity of one repeated byte, 17 by default.
    pub fn identity(&self, name: &str) -> [u8; 32] {
        [self.narrow(name, Some(17)); 32]
    }

    fn stamp(&self) -> abi::ClusterStamp {
        abi::ClusterStamp {
            size: u32::try_from(size_of::<abi::ClusterStamp>()).unwrap(),
            reserved: 0,
            generation: self.narrow("generation", Some(1)),
            cluster: self.identity("identity"),
        }
    }

    pub fn object(&self, name: &str) -> usize {
        match self.arguments.get(name) {
            Some(Value::Object(index)) => *index,
            other => panic!("{}: `{name}` must be an object, got {other:?}", self.at),
        }
    }

    /// An integer argument that fits `T`, or `default` (`None`: required).
    pub fn narrow<T: TryFrom<i128>>(&self, name: &str, default: Option<T>) -> T {
        match self.arguments.get(name) {
            None => default.unwrap_or_else(|| panic!("{}: `{name}` is required", self.at)),
            Some(Value::Integer(value)) => T::try_from(*value)
                .unwrap_or_else(|_| panic!("{}: `{name}` does not fit its type", self.at)),
            Some(other) => panic!("{}: `{name}` must be an integer, got {other:?}", self.at),
        }
    }

    pub fn text(&self, name: &str) -> Option<String> {
        match self.arguments.get(name) {
            None => None,
            Some(Value::Text(text)) => Some(text.clone()),
            Some(other) => panic!("{}: `{name}` must be a string, got {other:?}", self.at),
        }
    }

    fn uri(&self) -> CString {
        CString::new(self.text("uri").unwrap_or_else(|| "karyos:ipc".to_owned()))
            .unwrap_or_else(|_| panic!("{}: `uri` holds a NUL", self.at))
    }

    /// `payload`'s bytes, or `length` zero bytes; one of them.
    fn message(&self) -> Vec<u8> {
        match (self.text("payload"), self.arguments.contains_key("length")) {
            (Some(payload), false) => payload.into_bytes(),
            (None, true) => vec![0; self.narrow::<usize>("length", None)],
            _ => panic!("{}: `payload` or `length`, one of them", self.at),
        }
    }
}
