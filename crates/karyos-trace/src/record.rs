// SPDX-License-Identifier: Apache-2.0

//! The trace observation record (SPEC.md §7.3; layout in
//! `quantstratum-docs: karyos/design/trace-records.md`): one observation of one frame, encoded as
//! [`OBSERVATION_WORDS`] little-endian words, followed in the journal by the
//! writer's collection stamp ([`RECORD_WORDS`] in all). Encoding and decoding
//! apply the same checks, so a writer cannot produce a record a collector
//! would reject.

use core::num::NonZeroU32;

use karyos_protocol::journal::Stamp;

use crate::error::TraceError;
use crate::sampling::Sampling;

/// Words of an encoded observation (words 0 to 21 of a record).
pub const OBSERVATION_WORDS: usize = 22;
/// Words of a journal record: the observation and the collection stamp
/// (time, clock, epoch) in words 22 to 24.
pub const RECORD_WORDS: usize = OBSERVATION_WORDS + 3;
// The width the driver sizes network journals with.
const _: () = assert!(RECORD_WORDS == karyos_protocol::trace_hook::TRACE_RECORD_WORDS);
/// Layout version written in word 0: version 3 carries `path` and
/// `attempt` in word 21 on `SenderPickup` and `path` on `ReceiverCommit`
/// (`quantstratum-docs: karyos/design/trace-network.md`, NT-2), in the
/// same width; every other rule is version 2's.
pub const RECORD_VERSION: u8 = 3;
/// Layout version 2, still decoded: it adds the `root` flag (bit 56) to
/// version 1 (`quantstratum-docs: karyos/design/trace-records.md`, "Root
/// flag", ACS 13936). Its network points carry no path.
pub const RECORD_VERSION_2: u8 = 2;
/// Layout version 4, written only on an application point (code 9,
/// `quantstratum-docs: karyos/design/trace-records.md`, "Layout version 4",
/// karyos#722): words 16 to 21 carry the point id and its metadata. Driver
/// points keep version 3, so a reader of layout 3 still decodes them.
pub const RECORD_VERSION_4: u8 = 4;
/// Layout version 5, written only on `Publish` (code 1) by an opted-in
/// writer: word 16 carries the publisher-declared sampling policy and
/// decision class, and words 17 to 21 stay zero. Default writers continue to
/// emit version 3 on driver points and version 4 on application points.
pub const RECORD_VERSION_5: u8 = 5;
/// The oldest layout version still decoded: version 1, whose bit 56 was
/// reserved, decodes with `root` false.
pub const RECORD_VERSION_1: u8 = 1;
/// Word 0 bit of the `root` flag (layout version 2).
const ROOT_BIT: u64 = 1 << 56;
/// Word 0 bits that are reserved in every version: the `destination` token
/// (bits 24..56, zero until enabled) and bits 57..64.
const RESERVED_BITS: u64 = !0xFF_FFFF & !ROOT_BIT;
/// Highest lane (SPEC.md §7.4: four lanes).
pub const MAX_LANE: u8 = 3;
/// Wire code of an application point.
const APPLICATION_CODE: u8 = 9;
/// Most metadata values an application observation carries.
pub const MAX_METADATA: usize = 4;
/// Word 16 bits an application point leaves reserved: 19..32 and 48..64.
const POINT_RESERVED_BITS: u64 = !(0x7_FFFF | (0xFFFF << 32));
/// Word 16 policy code for [`Sampling::Sampled`] in layout version 5.
const POLICY_SAMPLED: u8 = 1;
/// Word 16 policy code for [`Sampling::All`] in layout version 5.
const POLICY_ALL: u8 = 2;
/// Word 16 bits left reserved in layout version 5: bits 16..32.
const POLICY_RESERVED_BITS: u64 = 0xFFFF << 16;

/// One typed metadata value of an application observation, one word on the
/// wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Value {
    /// An unsigned integer.
    U64(u64),
    /// A signed integer (two's complement on the wire).
    I64(i64),
    /// The IEEE 754 bits of an `f64`, kept as bits so the record stays
    /// `Eq`; [`Value::from_f64`] and [`Value::as_f64`] convert.
    F64(u64),
    /// Up to 8 graphic ASCII bytes, zero-padded on the right.
    Tag([u8; 8]),
}

impl Value {
    /// An `f64` value.
    #[must_use]
    pub const fn from_f64(value: f64) -> Self {
        Self::F64(value.to_bits())
    }

    /// The `f64` of an [`Value::F64`].
    #[must_use]
    pub const fn as_f64(self) -> Option<f64> {
        match self {
            Self::F64(bits) => Some(f64::from_bits(bits)),
            _ => None,
        }
    }

    /// The wire type (1..=4) and word.
    const fn wire(self) -> (u64, u64) {
        match self {
            Self::U64(value) => (1, value),
            Self::I64(value) => (2, value as u64),
            Self::F64(bits) => (3, bits),
            Self::Tag(bytes) => (4, u64::from_le_bytes(bytes)),
        }
    }

    /// The value of a wire type and word, if both are valid.
    fn from_wire(kind: u64, word: u64) -> Option<Self> {
        let value = match kind {
            1 => Self::U64(word),
            2 => Self::I64(word as i64),
            3 => Self::F64(word),
            4 => Self::Tag(word.to_le_bytes()),
            _ => return None,
        };
        value.is_valid().then_some(value)
    }

    /// A tag holds graphic ASCII bytes, then zero padding only.
    fn is_valid(self) -> bool {
        match self {
            Self::Tag(bytes) => {
                let used = bytes.iter().take_while(|byte| **byte != 0).count();
                bytes.iter().enumerate().all(|(at, byte)| {
                    if at < used {
                        byte.is_ascii_graphic()
                    } else {
                        *byte == 0
                    }
                })
            }
            _ => true,
        }
    }
}

/// The metadata of an application observation: at most [`MAX_METADATA`]
/// typed values, a bound of the layout, so the record never grows. Fixed
/// size: building it allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Metadata {
    values: [Option<Value>; MAX_METADATA],
}

impl Metadata {
    /// No values.
    pub const NONE: Self = Self {
        values: [None; MAX_METADATA],
    };

    /// The metadata of `values`, in order.
    ///
    /// # Errors
    ///
    /// [`TraceError::Metadata`] for more than [`MAX_METADATA`] values or a
    /// tag that is not graphic ASCII, zero-padded.
    pub fn new(values: &[Value]) -> Result<Self, TraceError> {
        if values.len() > MAX_METADATA || values.iter().any(|value| !value.is_valid()) {
            return Err(TraceError::Metadata);
        }
        let mut metadata = Self::NONE;
        for (slot, value) in metadata.values.iter_mut().zip(values) {
            *slot = Some(*value);
        }
        Ok(metadata)
    }

    /// The values, in order.
    pub fn values(&self) -> impl Iterator<Item = Value> + '_ {
        self.values.iter().map_while(|value| *value)
    }

    /// Whether every value is valid and the values come first, as `new`
    /// builds them.
    fn is_valid(&self) -> bool {
        let count = self.values().count();
        self.values.iter().enumerate().all(|(at, value)| {
            value.is_some() == (at < count) && value.is_none_or(|v| v.is_valid())
        })
    }
}

/// Where an observation was taken. Each point names what it measures: none
/// stands for ring submission time on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Point {
    /// The publication committed the frame.
    Publish,
    /// The sender picked the frame up for transmission.
    SenderPickup,
    /// The receiver committed the frame to its image.
    ReceiverCommit,
    /// A subscriber polled the frame.
    SubscriberPoll,
    /// Kernel software transmit stamp (`SO_TIMESTAMPING`).
    KernelTx,
    /// Kernel software receive stamp (`SO_TIMESTAMPING`).
    KernelRx,
    /// NIC hardware transmit stamp.
    HardwareTx,
    /// NIC hardware receive stamp.
    HardwareRx,
    /// An application's own named point (layout version 4): `id` is the
    /// nonzero id the driver assigned at registration, `metadata` the
    /// observation's typed values.
    Application {
        /// The registered point id, nonzero.
        id: u16,
        /// The observation's metadata.
        metadata: Metadata,
    },
}

impl Point {
    /// Wire code (1..=9).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Publish => 1,
            Self::SenderPickup => 2,
            Self::ReceiverCommit => 3,
            Self::SubscriberPoll => 4,
            Self::KernelTx => 5,
            Self::KernelRx => 6,
            Self::HardwareTx => 7,
            Self::HardwareRx => 8,
            Self::Application { .. } => APPLICATION_CODE,
        }
    }

    /// The driver point of a wire code (1..=8). An application point
    /// (code 9) carries its id and metadata in the record, so it is decoded
    /// with the record, not from its code.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::UnknownPoint`] for any other code.
    pub const fn from_code(code: u8) -> Result<Self, TraceError> {
        Ok(match code {
            1 => Self::Publish,
            2 => Self::SenderPickup,
            3 => Self::ReceiverCommit,
            4 => Self::SubscriberPoll,
            5 => Self::KernelTx,
            6 => Self::KernelRx,
            7 => Self::HardwareTx,
            8 => Self::HardwareRx,
            _ => return Err(TraceError::UnknownPoint { code }),
        })
    }

    /// Whether the observation is taken per packet by the kernel or the
    /// NIC, so its record must carry packet context (and only such records
    /// may).
    #[must_use]
    pub const fn is_packet_level(self) -> bool {
        matches!(
            self,
            Self::KernelTx | Self::KernelRx | Self::HardwareTx | Self::HardwareRx
        )
    }

    /// Whether an application recorded the observation (layout version 4).
    #[must_use]
    pub const fn is_application(self) -> bool {
        matches!(self, Self::Application { .. })
    }

    /// The layout version a record of this point is written in: version 4
    /// for an application point, version 3 for a driver point.
    #[must_use]
    pub const fn version(self) -> u8 {
        if self.is_application() {
            RECORD_VERSION_4
        } else {
            RECORD_VERSION
        }
    }

    /// Whether a driver agent records the observation per frame and path,
    /// so a layout version 3 record must carry its path (and only such
    /// records may).
    #[must_use]
    pub const fn is_network_level(self) -> bool {
        matches!(self, Self::SenderPickup | Self::ReceiverCommit)
    }
}

/// The publication an observation belongs to. Position alone is not
/// globally unique, so every record carries the whole identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PublicationId {
    /// Driver instance: the random 128-bit `driver_id` of SPEC.md §4,
    /// as two words.
    pub driver: [u64; 2],
    /// Publication registration.
    pub registration: u64,
    /// Wire stream id.
    pub stream_id: i32,
    /// Wire session id.
    pub session_id: i32,
    /// Publication incarnation.
    pub incarnation: u64,
}

/// The `EXT` identity of the traced message (SPEC.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TraceIds {
    /// Trace id, the two words of the extension.
    pub trace_id: [u64; 2],
    /// Span id; zero when unused.
    pub span_id: u64,
    /// Parent span id within the trace; zero when absent.
    pub parent_span_id: u64,
    /// Logical message id.
    pub message_id: u64,
}

/// An observation time with its clock domain, calibration epoch and
/// uncertainty (the half-width of the interval around `time`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ObservedTime {
    /// Time in the clock's unit.
    pub time: u64,
    /// Clock domain.
    pub clock: u64,
    /// Calibration epoch.
    pub epoch: u64,
    /// Half-width of the uncertainty interval, same unit as `time`.
    pub uncertainty: u64,
}

/// The subscriber of a [`Point::SubscriberPoll`] observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriberId {
    /// The subscriber's driver instance (`driver_id`, two words), so a
    /// remote subscriber is not confused with a local one.
    pub driver: [u64; 2],
    /// Subscriber registration (nonzero), scoped by `driver`.
    pub registration: u64,
    /// Subscriber incarnation.
    pub incarnation: u64,
}

/// The packet of a packet-level observation; one record is written per
/// frame the packet carried. This context is local to the journal's
/// observer: a receive-side token and attempt are the observer's own and do
/// not identify the sender's transmission across hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketId {
    /// Packet token (nonzero), never reassigned to a different packet or
    /// submission within the observer's driver instance; the frames of one
    /// packet share it.
    pub packet: u64,
    /// Send path, a reusable identity.
    pub path: u32,
    /// Submission attempt within this packet, telling retransmissions of a
    /// frame apart.
    pub attempt: u32,
}

/// The path of a network observation (layout version 3): one record per
/// path and attempt on `SenderPickup`, and the winning path on
/// `ReceiverCommit`, whose attempt is zero (DATA carries none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkPath {
    /// Send path, a reusable identity; 0 is a valid path.
    pub path: u32,
    /// 0 for the first send; the repair count for a retransmission.
    pub attempt: u32,
}

/// How the publisher's sampler selected a traced `Publish` observation
/// (layout version 5, word 16 bits 8..16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum SamplingClass {
    /// A root message (no incoming trace context) selected by the policy
    /// cadence.
    RootSelected = 1,
    /// A child message (with incoming trace context) forced traced under a
    /// non-`Off` policy.
    ChildForced = 2,
}

impl SamplingClass {
    /// Wire code (1 or 2).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The decision class of a wire code (1 or 2).
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::SamplingPolicy`] for any other code.
    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, TraceError> {
        Ok(match code {
            1 => Self::RootSelected,
            2 => Self::ChildForced,
            _ => return Err(TraceError::SamplingPolicy),
        })
    }
}

/// Publisher-declared sampling evidence carried in word 16 of a layout
/// version 5 `Publish` observation.
///
/// `Sampling::Sampled(1)` is stored as declared and is never normalised to
/// `Sampling::All`. `Sampling::Off` is refused because an `Off` policy never
/// emits a `Publish` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublishSampling {
    policy: Sampling,
    class: SamplingClass,
}

impl PublishSampling {
    /// Constructs a validated `Publish` sampling declaration.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::SamplingPolicy`] when `policy` is
    /// [`Sampling::Off`].
    #[inline]
    pub fn new(policy: Sampling, class: SamplingClass) -> Result<Self, TraceError> {
        if policy == Sampling::Off {
            return Err(TraceError::SamplingPolicy);
        }
        Ok(Self { policy, class })
    }

    /// The publisher-declared sampling policy in force at the decision.
    #[inline]
    #[must_use]
    pub const fn policy(self) -> Sampling {
        self.policy
    }

    /// Whether the message was a selected root or a forced child.
    #[inline]
    #[must_use]
    pub const fn class(self) -> SamplingClass {
        self.class
    }

    /// Whether `self.class` agrees with the `Publish` record's `root` flag
    /// and `parent_span_id`: `RootSelected` requires `root == true` and
    /// `parent_span_id == 0`, and `ChildForced` requires `root == false` (a
    /// zero `parent_span_id` is allowed for a parentless join).
    #[inline]
    pub(crate) const fn matches_publish_context(self, root: bool, parent_span_id: u64) -> bool {
        match self.class {
            SamplingClass::RootSelected => root && parent_span_id == 0,
            SamplingClass::ChildForced => !root,
        }
    }

    /// Checks that `self.class` agrees with the `Publish` record's `root`
    /// flag and `parent_span_id`.
    fn validate_context(self, root: bool, parent_span_id: u64) -> Result<(), TraceError> {
        if !self.matches_publish_context(root, parent_span_id) {
            return Err(TraceError::SamplingPolicy);
        }
        Ok(())
    }

    /// Encodes word 16 of a layout version 5 `Publish` observation.
    fn to_wire(self) -> Result<u64, TraceError> {
        let (policy_code, n) = match self.policy {
            Sampling::Off => return Err(TraceError::SamplingPolicy),
            Sampling::Sampled(n) => (POLICY_SAMPLED, n.get()),
            Sampling::All => (POLICY_ALL, 0),
        };
        Ok(u64::from(policy_code) | (u64::from(self.class.code()) << 8) | (u64::from(n) << 32))
    }

    /// Decodes and validates words 16 to 21 of a layout version 5 `Publish`
    /// observation.
    fn from_wire(words: [u64; 6]) -> Result<Self, TraceError> {
        let [head, rest @ ..] = words;
        if head & POLICY_RESERVED_BITS != 0 || rest.iter().any(|word| *word != 0) {
            return Err(TraceError::SamplingPolicy);
        }
        let policy_code = head as u8;
        let class = SamplingClass::from_code((head >> 8) as u8)?;
        let n = (head >> 32) as u32;
        let policy = match policy_code {
            POLICY_SAMPLED => {
                Sampling::Sampled(NonZeroU32::new(n).ok_or(TraceError::SamplingPolicy)?)
            }
            POLICY_ALL => {
                if n != 0 {
                    return Err(TraceError::SamplingPolicy);
                }
                Sampling::All
            }
            _ => return Err(TraceError::SamplingPolicy),
        };
        Ok(Self { policy, class })
    }
}

/// One observation of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceRecord {
    /// Observation point.
    pub point: Point,
    /// The publication.
    pub publication: PublicationId,
    /// Lane, 0..=[`MAX_LANE`].
    pub lane: u8,
    /// Frame position in its lane.
    pub position: u64,
    /// Trace identity of the message.
    pub ids: TraceIds,
    /// When it was observed.
    pub observed: ObservedTime,
    /// Present exactly for [`Point::SubscriberPoll`].
    pub subscriber: Option<SubscriberId>,
    /// Present exactly for packet-level points.
    pub packet: Option<PacketId>,
    /// Present exactly for network-level points in layout version 3; a
    /// version 1 or 2 record decodes with none.
    pub network: Option<NetworkPath>,
    /// The `Publish` of a message that started a fresh trace (no incoming
    /// context); never set on a parentless join or on another point. A
    /// version 1 record decodes with `root` false.
    pub root: bool,
}

/// Splits a word into its two little-endian 32-bit halves.
const fn halves(word: u64) -> (u32, u32) {
    (word as u32, (word >> 32) as u32)
}

/// Joins two 32-bit halves into a word.
const fn join(low: u32, high: u32) -> u64 {
    (low as u64) | ((high as u64) << 32)
}

impl TraceRecord {
    /// Checks the rules shared by encoding and decoding, for the layout
    /// version the encoder writes.
    ///
    /// # Errors
    ///
    /// [`TraceError::Lane`], [`TraceError::Subscriber`],
    /// [`TraceError::Packet`], [`TraceError::NetworkPath`],
    /// [`TraceError::Root`], and on an application point
    /// [`TraceError::PointId`] and [`TraceError::Metadata`].
    pub fn validate(&self) -> Result<(), TraceError> {
        self.validate_as(self.point.version())
    }

    /// As [`TraceRecord::validate`], for a record of layout `version`.
    fn validate_as(&self, version: u8) -> Result<(), TraceError> {
        if self.lane > MAX_LANE {
            return Err(TraceError::Lane { lane: self.lane });
        }
        if self.root && self.point != Point::Publish {
            return Err(TraceError::Root);
        }
        // Version 4 is written only on application points, and an
        // application point only in version 4.
        if (version == RECORD_VERSION_4) != self.point.is_application() {
            return Err(TraceError::Version { version });
        }
        // Version 5 is written only on Publish.
        if version == RECORD_VERSION_5 && self.point != Point::Publish {
            return Err(TraceError::Version { version });
        }
        if let Point::Application { id, metadata } = self.point {
            if id == 0 {
                return Err(TraceError::PointId);
            }
            if !metadata.is_valid() {
                return Err(TraceError::Metadata);
            }
        }
        let polls = self.point == Point::SubscriberPoll;
        let subscriber_valid = match self.subscriber {
            Some(subscriber) => polls && subscriber.registration != 0,
            None => !polls,
        };
        if !subscriber_valid {
            return Err(TraceError::Subscriber);
        }
        let packet_valid = match self.packet {
            Some(packet) => self.point.is_packet_level() && packet.packet != 0,
            None => !self.point.is_packet_level(),
        };
        if !packet_valid {
            return Err(TraceError::Packet);
        }
        let carries_path = version == RECORD_VERSION && self.point.is_network_level();
        let network_valid = match self.network {
            Some(network) => {
                carries_path && (self.point == Point::SenderPickup || network.attempt == 0)
            }
            None => !carries_path,
        };
        if !network_valid {
            return Err(TraceError::NetworkPath);
        }
        Ok(())
    }

    /// Packs words 0 to 15 with `version` and zeroes words 16 to 21.
    fn pack_header_and_core(&self, version: u8) -> [u64; OBSERVATION_WORDS] {
        [
            u64::from(version)
                | (u64::from(self.point.code()) << 8)
                | (u64::from(self.lane) << 16)
                | if self.root { ROOT_BIT } else { 0 },
            self.publication.driver[0],
            self.publication.driver[1],
            self.publication.registration,
            join(
                self.publication.stream_id as u32,
                self.publication.session_id as u32,
            ),
            self.publication.incarnation,
            self.position,
            self.ids.trace_id[0],
            self.ids.trace_id[1],
            self.ids.span_id,
            self.ids.parent_span_id,
            self.ids.message_id,
            self.observed.time,
            self.observed.clock,
            self.observed.epoch,
            self.observed.uncertainty,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    /// Encodes the record in its default layout version (version 3 for
    /// driver points, version 4 for application points).
    ///
    /// # Errors
    ///
    /// As [`TraceRecord::validate`].
    pub fn encode(&self) -> Result<[u64; OBSERVATION_WORDS], TraceError> {
        self.validate()?;
        let mut words = self.pack_header_and_core(self.point.version());
        // An application point has no subscriber, packet or path, so words
        // 16 to 21 carry its id and metadata instead (word 21 stays zero).
        if let Point::Application { id, metadata } = self.point {
            let mut head = u64::from(id);
            let mut count = 0u64;
            if let Some(values) = words.get_mut(17..21) {
                for (slot, value) in values.iter_mut().zip(metadata.values()) {
                    let (kind, word) = value.wire();
                    head |= kind << (32 + 4 * count);
                    *slot = word;
                    count += 1;
                }
            }
            if let Some(word) = words.get_mut(16) {
                *word = head | (count << 16);
            }
        } else {
            let subscriber = self.subscriber.map_or(([0, 0], 0, 0), |s| {
                (s.driver, s.registration, s.incarnation)
            });
            // Validation keeps the two apart: packet context only on packet
            // points, a network path only on network points.
            let packet = match (self.packet, self.network) {
                (Some(p), _) => (p.packet, join(p.path, p.attempt)),
                (None, Some(n)) => (0, join(n.path, n.attempt)),
                (None, None) => (0, 0),
            };
            if let Some(tail) = words.get_mut(16..) {
                for (slot, value) in tail.iter_mut().zip([
                    subscriber.0[0],
                    subscriber.0[1],
                    subscriber.1,
                    subscriber.2,
                    packet.0,
                    packet.1,
                ]) {
                    *slot = value;
                }
            }
        }
        Ok(words)
    }

    /// Encodes a [`Point::Publish`] observation in opt-in layout version 5
    /// with its publisher-declared sampling evidence in word 16.
    ///
    /// Default writers continue to call [`TraceRecord::encode`] (layout
    /// version 3). Layout version 5 is opt-in, unstable instrumentation: the
    /// preconditions of
    /// [`TraceAgent::new_with_sampling_evidence`](crate::TraceAgent::new_with_sampling_evidence)
    /// apply.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::Version`] when `self.point` is not
    /// [`Point::Publish`], [`TraceError::SamplingPolicy`] when `sampling`
    /// contradicts `self.root` or `self.ids.parent_span_id` or carries an
    /// invalid policy, and the field errors of [`TraceRecord::validate`]
    /// (`Lane`, `Subscriber`, `Packet`, `NetworkPath`).
    pub fn encode_publish_with_sampling(
        &self,
        sampling: PublishSampling,
    ) -> Result<[u64; OBSERVATION_WORDS], TraceError> {
        self.validate_as(RECORD_VERSION_5)?;
        sampling.validate_context(self.root, self.ids.parent_span_id)?;
        let word16 = sampling.to_wire()?;
        let mut words = self.pack_header_and_core(RECORD_VERSION_5);
        if let Some(slot) = words.get_mut(16) {
            *slot = word16;
        }
        Ok(words)
    }

    /// The application point of a version 4 record's words 16 to 21.
    fn application(words: [u64; 6]) -> Result<Point, TraceError> {
        let [head, values @ .., last] = words;
        if head & POINT_RESERVED_BITS != 0 || last != 0 {
            return Err(TraceError::Metadata);
        }
        let count = ((head >> 16) & 0x7) as usize;
        if count > MAX_METADATA {
            return Err(TraceError::Metadata);
        }
        let mut metadata = Metadata::NONE;
        for (at, (slot, word)) in metadata.values.iter_mut().zip(values).enumerate() {
            let kind = (head >> (32 + 4 * at)) & 0xF;
            if at < count {
                *slot = Some(Value::from_wire(kind, word).ok_or(TraceError::Metadata)?);
            } else if kind != 0 || word != 0 {
                return Err(TraceError::Metadata);
            }
        }
        Ok(Point::Application {
            id: head as u16,
            metadata,
        })
    }

    /// Decodes and checks a record of layout version 5, 4, 3, 2 (whose
    /// network points carry no path) or 1 (whose `root` is also false), each
    /// under its own rule.
    ///
    /// A valid layout version 5 `Publish` record is validated in full and
    /// projected to an ordinary [`Point::Publish`] record; call
    /// [`TraceRecord::decode_with_sampling`] to retain its
    /// [`PublishSampling`] declaration. Any re-export must copy the original
    /// words unchanged rather than re-encoding the projected record.
    ///
    /// # Errors
    ///
    /// [`TraceError::Version`], [`TraceError::UnknownPoint`],
    /// [`TraceError::ReservedBits`] (bit 56 included in a version 1
    /// record), [`TraceError::SamplingPolicy`] (on an invalid version 5
    /// `Publish` declaration), and the errors of [`TraceRecord::validate`].
    pub fn decode(words: &[u64; OBSERVATION_WORDS]) -> Result<Self, TraceError> {
        Self::decode_with_sampling(words).map(|(record, _)| record)
    }

    /// Decodes and checks a record of layout version 1 to 5 without losing
    /// layout version 5 sampling evidence.
    ///
    /// Returns `Some(declaration)` only for a validated layout version 5
    /// `Publish` record, and `None` for layout versions 1 to 4 (never
    /// inferred).
    ///
    /// # Errors
    ///
    /// As [`TraceRecord::decode`].
    pub fn decode_with_sampling(
        words: &[u64; OBSERVATION_WORDS],
    ) -> Result<(Self, Option<PublishSampling>), TraceError> {
        let [
            head,
            driver_low,
            driver_high,
            registration,
            stream_session,
            incarnation,
            position,
            trace_low,
            trace_high,
            span_id,
            parent_span_id,
            message_id,
            time,
            clock,
            epoch,
            uncertainty,
            subscriber_driver_low,
            subscriber_driver_high,
            subscriber,
            subscriber_incarnation,
            packet,
            path_attempt,
        ] = *words;
        let version = head as u8;
        if !(RECORD_VERSION_1..=RECORD_VERSION_5).contains(&version) {
            return Err(TraceError::Version { version });
        }
        let root = head & ROOT_BIT != 0;
        // Bit 56 was reserved in version 1.
        if head & RESERVED_BITS != 0 || (root && version == RECORD_VERSION_1) {
            return Err(TraceError::ReservedBits);
        }
        let code = (head >> 8) as u8;
        let transport = [
            subscriber_driver_low,
            subscriber_driver_high,
            subscriber,
            subscriber_incarnation,
            packet,
            path_attempt,
        ];
        let (point, subscriber, packet, network, sampling) = if code == APPLICATION_CODE
            && version == RECORD_VERSION_4
        {
            // Words 16 to 21 carry the point and its metadata.
            (Self::application(transport)?, None, None, None, None)
        } else if version == RECORD_VERSION_5 {
            let point = Point::from_code(code)?;
            if point != Point::Publish {
                return Err(TraceError::Version { version });
            }
            let sampling = PublishSampling::from_wire(transport)?;
            sampling.validate_context(root, parent_span_id)?;
            (Point::Publish, None, None, None, Some(sampling))
        } else {
            let point = Point::from_code(code)?;
            let subscriber = transport[..4]
                .iter()
                .any(|word| *word != 0)
                .then_some(SubscriberId {
                    driver: [subscriber_driver_low, subscriber_driver_high],
                    registration: subscriber,
                    incarnation: subscriber_incarnation,
                });
            let (packet, network) = if version == RECORD_VERSION && point.is_network_level() {
                // Version 3: word 21 is the path, and the packet word is zero.
                if packet != 0 {
                    return Err(TraceError::NetworkPath);
                }
                let (path, attempt) = halves(path_attempt);
                (None, Some(NetworkPath { path, attempt }))
            } else {
                let packet = (packet != 0 || path_attempt != 0).then(|| {
                    let (path, attempt) = halves(path_attempt);
                    PacketId {
                        packet,
                        path,
                        attempt,
                    }
                });
                (packet, None)
            };
            (point, subscriber, packet, network, None)
        };
        let (stream_id, session_id) = halves(stream_session);
        let record = Self {
            point,
            publication: PublicationId {
                driver: [driver_low, driver_high],
                registration,
                stream_id: stream_id as i32,
                session_id: session_id as i32,
                incarnation,
            },
            lane: (head >> 16) as u8,
            position,
            ids: TraceIds {
                trace_id: [trace_low, trace_high],
                span_id,
                parent_span_id,
                message_id,
            },
            observed: ObservedTime {
                time,
                clock,
                epoch,
                uncertainty,
            },
            subscriber,
            packet,
            network,
            root,
        };
        record.validate_as(version)?;
        Ok((record, sampling))
    }
}

/// Appends the collection stamp in words 22 to 24 to an encoded observation.
fn append_stamp(observation: [u64; OBSERVATION_WORDS], collected: Stamp) -> [u64; RECORD_WORDS] {
    let mut words = [0u64; RECORD_WORDS];
    for (word, value) in words.iter_mut().zip(observation) {
        *word = value;
    }
    let [time, clock, epoch] = [collected.time, collected.clock, collected.epoch];
    if let Some(tail) = words.get_mut(OBSERVATION_WORDS..) {
        for (word, value) in tail.iter_mut().zip([time, clock, epoch]) {
            *word = value;
        }
    }
    words
}

/// Encodes a journal record: the observation and, in words 22 to 24, the
/// collection stamp the writer passes to the journal with it.
///
/// # Errors
///
/// As [`TraceRecord::validate`].
pub fn encode_record(
    record: &TraceRecord,
    collected: Stamp,
) -> Result<[u64; RECORD_WORDS], TraceError> {
    let observation = record.encode()?;
    Ok(append_stamp(observation, collected))
}

/// Encodes a layout version 5 `Publish` journal record with its
/// publisher-declared sampling evidence and collection stamp.
///
/// Unstable instrumentation: the preconditions of
/// [`TraceAgent::new_with_sampling_evidence`](crate::TraceAgent::new_with_sampling_evidence)
/// apply.
///
/// # Errors
///
/// As [`TraceRecord::encode_publish_with_sampling`].
pub fn encode_publish_record_with_sampling(
    record: &TraceRecord,
    sampling: PublishSampling,
    collected: Stamp,
) -> Result<[u64; RECORD_WORDS], TraceError> {
    let observation = record.encode_publish_with_sampling(sampling)?;
    Ok(append_stamp(observation, collected))
}

/// Decodes a journal record into its observation and collection stamp.
///
/// A valid layout version 5 `Publish` record is validated in full and
/// projected to an ordinary [`Point::Publish`] record; call
/// [`decode_record_with_sampling`] to retain its [`PublishSampling`]
/// declaration. Any re-export must copy the original words unchanged.
///
/// # Errors
///
/// As [`TraceRecord::decode`].
pub fn decode_record(words: &[u64; RECORD_WORDS]) -> Result<(TraceRecord, Stamp), TraceError> {
    decode_record_with_sampling(words).map(|(record, _, stamp)| (record, stamp))
}

/// Decodes a journal record into its observation, optional layout version 5
/// sampling declaration, and collection stamp.
///
/// # Errors
///
/// As [`TraceRecord::decode_with_sampling`].
pub fn decode_record_with_sampling(
    words: &[u64; RECORD_WORDS],
) -> Result<(TraceRecord, Option<PublishSampling>, Stamp), TraceError> {
    let mut observation = [0u64; OBSERVATION_WORDS];
    for (word, value) in observation.iter_mut().zip(words) {
        *word = *value;
    }
    let (record, sampling) = TraceRecord::decode_with_sampling(&observation)?;
    let [.., time, clock, epoch] = *words;
    Ok((record, sampling, Stamp { time, clock, epoch }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POINTS: [Point; 8] = [
        Point::Publish,
        Point::SenderPickup,
        Point::ReceiverCommit,
        Point::SubscriberPoll,
        Point::KernelTx,
        Point::KernelRx,
        Point::HardwareTx,
        Point::HardwareRx,
    ];

    pub(crate) fn sample(point: Point) -> TraceRecord {
        TraceRecord {
            point,
            publication: PublicationId {
                driver: [u64::MAX, 1],
                registration: 7,
                stream_id: i32::MIN,
                session_id: i32::MAX,
                incarnation: 3,
            },
            lane: MAX_LANE,
            position: u64::MAX - 31,
            ids: TraceIds {
                trace_id: [1, u64::MAX],
                span_id: 9,
                parent_span_id: 10,
                message_id: 11,
            },
            observed: ObservedTime {
                time: 1_000,
                clock: 2,
                epoch: 4,
                uncertainty: 50,
            },
            subscriber: (point == Point::SubscriberPoll).then_some(SubscriberId {
                driver: [8, u64::MAX],
                registration: 5,
                incarnation: 6,
            }),
            packet: point.is_packet_level().then_some(PacketId {
                packet: 99,
                path: u32::MAX,
                attempt: 2,
            }),
            network: point.is_network_level().then_some(NetworkPath {
                path: u32::MAX,
                attempt: if point == Point::SenderPickup { 7 } else { 0 },
            }),
            root: point == Point::Publish,
        }
    }

    #[test]
    fn every_point_round_trips() {
        for point in POINTS {
            assert_eq!(Point::from_code(point.code()), Ok(point));
            let record = sample(point);
            let words = record.encode().unwrap();
            assert_eq!(TraceRecord::decode(&words), Ok(record), "{point:?}");
        }
        assert_eq!(
            Point::from_code(0),
            Err(TraceError::UnknownPoint { code: 0 })
        );
        assert_eq!(
            Point::from_code(9),
            Err(TraceError::UnknownPoint { code: 9 })
        );
    }

    #[test]
    fn encoding_refuses_what_decoding_refuses() {
        let mut lane = sample(Point::Publish);
        lane.lane = 4;
        assert_eq!(lane.encode(), Err(TraceError::Lane { lane: 4 }));

        let mut missing = sample(Point::SubscriberPoll);
        missing.subscriber = None;
        assert_eq!(missing.encode(), Err(TraceError::Subscriber));

        let mut zero = sample(Point::SubscriberPoll);
        zero.subscriber = Some(SubscriberId {
            driver: [1, 1],
            registration: 0,
            incarnation: 1,
        });
        assert_eq!(zero.encode(), Err(TraceError::Subscriber));

        let mut stray = sample(Point::Publish);
        stray.subscriber = Some(SubscriberId {
            driver: [1, 1],
            registration: 1,
            incarnation: 0,
        });
        assert_eq!(stray.encode(), Err(TraceError::Subscriber));

        let mut packet = sample(Point::Publish);
        packet.packet = Some(PacketId {
            packet: 1,
            path: 0,
            attempt: 0,
        });
        assert_eq!(packet.encode(), Err(TraceError::Packet));

        let mut required = sample(Point::HardwareTx);
        required.packet = None;
        assert_eq!(required.encode(), Err(TraceError::Packet));

        // Path 0 and attempt 0 are valid with a packet token.
        let mut zero_path = sample(Point::KernelTx);
        zero_path.packet = Some(PacketId {
            packet: 4,
            path: 0,
            attempt: 0,
        });
        assert_eq!(
            TraceRecord::decode(&zero_path.encode().unwrap()),
            Ok(zero_path)
        );
    }

    #[test]
    fn decoding_checks_every_word_rule() {
        let good = sample(Point::KernelRx).encode().unwrap();
        let mut version = good;
        version[0] = (version[0] & !0xFF) | 4;
        assert_eq!(
            TraceRecord::decode(&version),
            Err(TraceError::Version { version: 4 })
        );
        let mut reserved = good;
        reserved[0] |= 1 << 40;
        assert_eq!(
            TraceRecord::decode(&reserved),
            Err(TraceError::ReservedBits)
        );
        let mut point = good;
        point[0] = (point[0] & !0xFF00) | (0x20 << 8);
        assert_eq!(
            TraceRecord::decode(&point),
            Err(TraceError::UnknownPoint { code: 0x20 })
        );
        let mut lane = good;
        lane[0] = (lane[0] & !0xFF_0000) | (7 << 16);
        assert_eq!(
            TraceRecord::decode(&lane),
            Err(TraceError::Lane { lane: 7 })
        );
        // A subscriber word on a kernel point.
        let mut stray = good;
        stray[18] = 1;
        assert_eq!(TraceRecord::decode(&stray), Err(TraceError::Subscriber));
        // A packet path without a packet identity.
        let mut path = good;
        path[20] = 0;
        assert_eq!(TraceRecord::decode(&path), Err(TraceError::Packet));
        assert_eq!(
            TraceRecord::decode(&[0; OBSERVATION_WORDS]),
            Err(TraceError::Version { version: 0 })
        );
        // Stray transport fields on a point that is not packet level.
        let mut transport = sample(Point::Publish).encode().unwrap();
        transport[21] = 9 | (7 << 32);
        assert_eq!(TraceRecord::decode(&transport), Err(TraceError::Packet));
        // A packet-level point with no packet context.
        let mut absent = good;
        absent[20] = 0;
        absent[21] = 0;
        assert_eq!(TraceRecord::decode(&absent), Err(TraceError::Packet));
    }

    /// Golden layout: explicit word positions and point codes, so the
    /// encoder and decoder cannot agree on a wrong offset.
    #[test]
    fn golden_layout() {
        let record = TraceRecord {
            point: Point::SubscriberPoll,
            publication: PublicationId {
                driver: [0x0101, 0x0202],
                registration: 0x03,
                stream_id: -2,
                session_id: 5,
                incarnation: 0x06,
            },
            lane: 2,
            position: 0x07,
            ids: TraceIds {
                trace_id: [0x08, 0x09],
                span_id: 0x0A,
                parent_span_id: 0x0B,
                message_id: 0x0C,
            },
            observed: ObservedTime {
                time: 0x0D,
                clock: 0x0E,
                epoch: 0x0F,
                uncertainty: 0x10,
            },
            subscriber: Some(SubscriberId {
                driver: [0x11, 0x12],
                registration: 0x13,
                incarnation: 0x14,
            }),
            packet: None,
            network: None,
            root: false,
        };
        let golden: [u64; OBSERVATION_WORDS] = [
            0x0002_0403, // version 3, point 4 (SubscriberPoll), lane 2
            0x0101,
            0x0202,
            0x03,
            0x0000_0005_FFFF_FFFE, // stream -2 low, session 5 high
            0x06,
            0x07,
            0x08,
            0x09,
            0x0A,
            0x0B,
            0x0C,
            0x0D,
            0x0E,
            0x0F,
            0x10,
            0x11,
            0x12,
            0x13,
            0x14,
            0,
            0,
        ];
        assert_eq!(record.encode(), Ok(golden));
        assert_eq!(TraceRecord::decode(&golden), Ok(record));
        let codes: Vec<u8> = POINTS.iter().map(|point| point.code()).collect();
        assert_eq!(codes, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let collected = Stamp {
            time: 0x15,
            clock: 0x16,
            epoch: 0x17,
        };
        let full = encode_record(&record, collected).unwrap();
        assert_eq!(full[..OBSERVATION_WORDS], golden);
        assert_eq!(full[OBSERVATION_WORDS..], [0x15, 0x16, 0x17]);
        assert_eq!(decode_record(&full), Ok((record, collected)));
        // Versions 1 and 2 of the same layout decode to the same record.
        for version in [RECORD_VERSION_1, RECORD_VERSION_2] {
            let mut old = golden;
            old[0] = 0x0002_0400 | u64::from(version);
            assert_eq!(TraceRecord::decode(&old), Ok(record));
        }
    }

    /// Layout version 2's root flag: bit 56 of word 0 on a `Publish`.
    #[test]
    fn the_root_flag_round_trips_in_version_2() {
        let root = sample(Point::Publish);
        assert!(root.root);
        let words = root.encode().unwrap();
        assert_eq!(words[0] & 0xFF, 3, "the encoder writes version 3");
        assert_eq!(words[0] >> 56, 1);
        assert_eq!(TraceRecord::decode(&words), Ok(root));
        let plain = TraceRecord {
            root: false,
            ..root
        };
        let words = plain.encode().unwrap();
        assert_eq!(words[0] >> 24, 0);
        assert_eq!(TraceRecord::decode(&words), Ok(plain));
    }

    /// A version 1 record decodes with `root` false; a version 1 record
    /// with bit 56 set, and `root` on a point other than `Publish`, are
    /// refused on both sides.
    #[test]
    fn version_1_records_are_never_roots_and_root_is_validated() {
        let plain = TraceRecord {
            root: false,
            ..sample(Point::Publish)
        };
        let mut v1 = plain.encode().unwrap();
        v1[0] = (v1[0] & !0xFF) | 1;
        assert_eq!(TraceRecord::decode(&v1), Ok(plain));
        let mut flagged = v1;
        flagged[0] |= 1 << 56;
        assert_eq!(TraceRecord::decode(&flagged), Err(TraceError::ReservedBits));
        for point in POINTS.iter().copied().filter(|p| *p != Point::Publish) {
            let wrong = TraceRecord {
                root: true,
                ..sample(point)
            };
            assert_eq!(wrong.encode(), Err(TraceError::Root), "{point:?}");
            let mut words = sample(point).encode().unwrap();
            words[0] |= 1 << 56;
            assert_eq!(TraceRecord::decode(&words), Err(TraceError::Root));
        }
        // Bit 57 stays reserved in version 2.
        let mut reserved = plain.encode().unwrap();
        reserved[0] |= 1 << 57;
        assert_eq!(
            TraceRecord::decode(&reserved),
            Err(TraceError::ReservedBits)
        );
    }

    /// Layout version 3 (NT-2): path and attempt in word 21 on
    /// `SenderPickup`, the path on `ReceiverCommit`, packet word zero.
    #[test]
    fn version_3_records_carry_the_network_path() {
        let pickup = sample(Point::SenderPickup);
        let words = pickup.encode().unwrap();
        assert_eq!(words[20], 0);
        assert_eq!(words[21], u64::from(u32::MAX) | (7 << 32));
        // Two pickups of one frame on two paths, or two attempts, differ.
        let other_path = TraceRecord {
            network: Some(NetworkPath {
                path: 0,
                attempt: 7,
            }),
            ..pickup
        };
        let other_attempt = TraceRecord {
            network: Some(NetworkPath {
                path: u32::MAX,
                attempt: 0,
            }),
            ..pickup
        };
        let encoded = [
            words,
            other_path.encode().unwrap(),
            other_attempt.encode().unwrap(),
        ];
        assert!(encoded[0] != encoded[1] && encoded[0] != encoded[2]);
        assert!(encoded[1] != encoded[2]);
        for (record, words) in [pickup, other_path, other_attempt].iter().zip(encoded) {
            assert_eq!(TraceRecord::decode(&words), Ok(*record));
        }
        // Path 0, attempt 0 is a valid path, not an absent one.
        let commit = TraceRecord {
            network: Some(NetworkPath {
                path: 0,
                attempt: 0,
            }),
            ..sample(Point::ReceiverCommit)
        };
        let words = commit.encode().unwrap();
        assert_eq!((words[20], words[21]), (0, 0));
        assert_eq!(TraceRecord::decode(&words), Ok(commit));
    }

    /// The network path rules, refused alike on both sides.
    #[test]
    fn the_network_path_is_validated_on_both_sides() {
        for point in [Point::SenderPickup, Point::ReceiverCommit] {
            let missing = TraceRecord {
                network: None,
                ..sample(point)
            };
            assert_eq!(missing.encode(), Err(TraceError::NetworkPath), "{point:?}");
            // A packet token beside the path.
            let mut token = sample(point).encode().unwrap();
            token[20] = 1;
            assert_eq!(TraceRecord::decode(&token), Err(TraceError::NetworkPath));
        }
        let attempt = TraceRecord {
            network: Some(NetworkPath {
                path: 1,
                attempt: 1,
            }),
            ..sample(Point::ReceiverCommit)
        };
        assert_eq!(attempt.encode(), Err(TraceError::NetworkPath));
        let mut words = sample(Point::ReceiverCommit).encode().unwrap();
        words[21] |= 1 << 32;
        assert_eq!(TraceRecord::decode(&words), Err(TraceError::NetworkPath));
        for point in POINTS.iter().copied().filter(|p| !p.is_network_level()) {
            let stray = TraceRecord {
                network: Some(NetworkPath {
                    path: 1,
                    attempt: 0,
                }),
                ..sample(point)
            };
            assert_eq!(stray.encode(), Err(TraceError::NetworkPath), "{point:?}");
        }
    }

    /// Versions 1 and 2 keep their rule on the network points: no path,
    /// and words 20 and 21 zero.
    #[test]
    fn older_network_records_keep_their_rule() {
        for version in [RECORD_VERSION_1, RECORD_VERSION_2] {
            for point in [Point::SenderPickup, Point::ReceiverCommit] {
                let mut words = sample(point).encode().unwrap();
                words[0] = (words[0] & !0xFF) | u64::from(version);
                // The version 3 path word is a stray packet word here.
                assert_eq!(TraceRecord::decode(&words), Err(TraceError::Packet));
                words[21] = 0;
                let decoded = TraceRecord::decode(&words).unwrap();
                assert_eq!(decoded.network, None);
                assert_eq!(
                    decoded,
                    TraceRecord {
                        network: None,
                        ..sample(point)
                    }
                );
            }
        }
    }

    /// An application point of `values`, on the sample's frame.
    fn application(id: u16, values: &[Value]) -> TraceRecord {
        TraceRecord {
            point: Point::Application {
                id,
                metadata: Metadata::new(values).unwrap(),
            },
            subscriber: None,
            packet: None,
            network: None,
            root: false,
            ..sample(Point::Publish)
        }
    }

    /// Layout version 4: zero to four values of every type round trip, and
    /// driver points keep version 3.
    #[test]
    fn application_points_round_trip_in_version_4() {
        let values = [
            Value::U64(u64::MAX),
            Value::I64(-5),
            Value::from_f64(-0.25),
            Value::Tag(*b"venue-01"),
        ];
        for count in 0..=MAX_METADATA {
            let record = application(u16::MAX, &values[..count]);
            let words = record.encode().unwrap();
            assert_eq!(words[0] & 0xFF, 4, "{count} values");
            assert_eq!(TraceRecord::decode(&words), Ok(record), "{count} values");
        }
        let empty_tag = application(1, &[Value::Tag([0; 8])]);
        assert_eq!(
            TraceRecord::decode(&empty_tag.encode().unwrap()),
            Ok(empty_tag)
        );
        assert_eq!(Value::from_f64(1.5).as_f64(), Some(1.5));
        assert_eq!(Value::U64(1).as_f64(), None);
        for point in POINTS {
            assert_eq!(sample(point).encode().unwrap()[0] & 0xFF, 3, "{point:?}");
        }
    }

    /// Golden layout of words 16 to 21 on an application point.
    #[test]
    fn golden_application_layout() {
        let record = application(
            0x0102,
            &[
                Value::U64(0x11),
                Value::I64(-1),
                Value::Tag(*b"ab\0\0\0\0\0\0"),
            ],
        );
        let words = record.encode().unwrap();
        assert_eq!(words[0], 0x0003_0904, "version 4, point 9, lane 3");
        // Id 0x0102, count 3, types 1, 2 and 4 in bits 32..44.
        assert_eq!(words[16], 0x0000_0421_0003_0102);
        assert_eq!(words[17..22], [0x11, u64::MAX, 0x6261, 0, 0]);
        assert_eq!(TraceRecord::decode(&words), Ok(record));
        assert_eq!(
            Point::Application {
                id: 1,
                metadata: Metadata::NONE
            }
            .code(),
            9
        );
    }

    /// Bounded metadata: refused when built, on encode and on decode.
    #[test]
    fn application_metadata_is_bounded_on_both_sides() {
        let five = [Value::U64(0); 5];
        assert_eq!(Metadata::new(&five), Err(TraceError::Metadata));
        for tag in [*b"a b\0\0\0\0\0", *b"a\0b\0\0\0\0\0", *b"\xffabc\0\0\0\0"] {
            assert_eq!(Metadata::new(&[Value::Tag(tag)]), Err(TraceError::Metadata));
        }
        let zero = TraceRecord {
            point: Point::Application {
                id: 0,
                metadata: Metadata::NONE,
            },
            ..application(1, &[])
        };
        assert_eq!(zero.encode(), Err(TraceError::PointId));
        // A bad tag smuggled past `new` is refused on encode too.
        let mut smuggled = Metadata::NONE;
        smuggled.values[0] = Some(Value::Tag(*b"\x01\0\0\0\0\0\0\0"));
        let bad = TraceRecord {
            point: Point::Application {
                id: 1,
                metadata: smuggled,
            },
            ..application(1, &[])
        };
        assert_eq!(bad.encode(), Err(TraceError::Metadata));
        let mut gap = Metadata::NONE;
        gap.values[1] = Some(Value::U64(1));
        let gapped = TraceRecord {
            point: Point::Application {
                id: 1,
                metadata: gap,
            },
            ..application(1, &[])
        };
        assert_eq!(gapped.encode(), Err(TraceError::Metadata));

        let good = application(9, &[Value::U64(1), Value::U64(2)])
            .encode()
            .unwrap();
        let refused = |change: &dyn Fn(&mut [u64; OBSERVATION_WORDS])| {
            let mut words = good;
            change(&mut words);
            TraceRecord::decode(&words)
        };
        // Count 5; an unknown type; a value past the count; its type past
        // the count; a reserved bit of word 16; word 21; a zero id.
        assert_eq!(
            refused(&|w| w[16] = (w[16] & !(0x7 << 16)) | (5 << 16)),
            Err(TraceError::Metadata)
        );
        assert_eq!(
            refused(&|w| w[16] = (w[16] & !(0xF << 32)) | (5 << 32)),
            Err(TraceError::Metadata)
        );
        assert_eq!(refused(&|w| w[19] = 1), Err(TraceError::Metadata));
        assert_eq!(refused(&|w| w[16] |= 1 << 40), Err(TraceError::Metadata));
        assert_eq!(refused(&|w| w[16] |= 1 << 20), Err(TraceError::Metadata));
        assert_eq!(refused(&|w| w[16] |= 1 << 63), Err(TraceError::Metadata));
        assert_eq!(refused(&|w| w[21] = 1), Err(TraceError::Metadata));
        assert_eq!(refused(&|w| w[16] &= !0xFFFF), Err(TraceError::PointId));
        // A tag word that is not graphic ASCII.
        let tag = application(9, &[Value::Tag(*b"ok\0\0\0\0\0\0")])
            .encode()
            .unwrap();
        let mut bad_tag = tag;
        bad_tag[17] = 0x7F;
        assert_eq!(TraceRecord::decode(&bad_tag), Err(TraceError::Metadata));
    }

    /// Version 4 only on code 9, and code 9 only in version 4: a layout 3
    /// reader refuses the application records and keeps the driver ones.
    #[test]
    fn version_4_and_code_9_go_together() {
        let words = application(2, &[Value::U64(1)]).encode().unwrap();
        for version in [RECORD_VERSION_1, RECORD_VERSION_2, RECORD_VERSION] {
            let mut old = words;
            old[0] = (old[0] & !0xFF) | u64::from(version);
            assert_eq!(
                TraceRecord::decode(&old),
                Err(TraceError::UnknownPoint { code: 9 }),
                "version {version}"
            );
        }
        for point in POINTS {
            let mut v4 = sample(point).encode().unwrap();
            v4[0] = (v4[0] & !0xFF) | u64::from(RECORD_VERSION_4);
            assert_eq!(
                TraceRecord::decode(&v4),
                Err(TraceError::Version { version: 4 }),
                "{point:?}"
            );
        }
        // An application point has no subscriber, packet, path or root.
        let base = application(2, &[]);
        let subscriber = TraceRecord {
            subscriber: sample(Point::SubscriberPoll).subscriber,
            ..base
        };
        assert_eq!(subscriber.encode(), Err(TraceError::Subscriber));
        let packet = TraceRecord {
            packet: sample(Point::KernelTx).packet,
            ..base
        };
        assert_eq!(packet.encode(), Err(TraceError::Packet));
        let network = TraceRecord {
            network: sample(Point::SenderPickup).network,
            ..base
        };
        assert_eq!(network.encode(), Err(TraceError::NetworkPath));
        let root = TraceRecord { root: true, ..base };
        assert_eq!(root.encode(), Err(TraceError::Root));
    }

    /// Golden layout of a version 5 `Publish` observation and journal record:
    /// pins word 0, words 1..15 (full `TraceIds` including `parent_span_id`),
    /// word 16 bit positions, zeroed words 17..21, and lossless vs projected
    /// decoding.
    #[test]
    fn golden_version_5_publish_layout_pins_exact_words_and_bits() {
        let root_record = TraceRecord {
            point: Point::Publish,
            publication: PublicationId {
                driver: [0x0101, 0x0202],
                registration: 0x03,
                stream_id: -2,
                session_id: 5,
                incarnation: 0x06,
            },
            lane: 2,
            position: 0x07,
            ids: TraceIds {
                trace_id: [0x08, 0x09],
                span_id: 0x0A,
                parent_span_id: 0,
                message_id: 0x0C,
            },
            observed: ObservedTime {
                time: 0x0D,
                clock: 0x0E,
                epoch: 0x0F,
                uncertainty: 0x10,
            },
            subscriber: None,
            packet: None,
            network: None,
            root: true,
        };
        let sampled_10 = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(10).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let golden_sampled: [u64; OBSERVATION_WORDS] = [
            0x0100_0000_0002_0105, // root=1 (bit 56), lane 2, point 1 (Publish), version 5
            0x0101,
            0x0202,
            0x03,
            0x0000_0005_FFFF_FFFE,
            0x06,
            0x07,
            0x08,
            0x09,
            0x0A,
            0, // parent_span_id=0 required for RootSelected
            0x0C,
            0x0D,
            0x0E,
            0x0F,
            0x10,
            0x0000_000A_0000_0101, // n=10 (bits 32..64), class=1 (bits 8..16), policy=1 (bits 0..8)
            0,
            0,
            0,
            0,
            0,
        ];
        let encoded = root_record
            .encode_publish_with_sampling(sampled_10)
            .unwrap();
        assert_eq!(encoded, golden_sampled);
        assert_eq!(
            TraceRecord::decode_with_sampling(&golden_sampled),
            Ok((root_record, Some(sampled_10)))
        );
        // Existing decoder validates v5 and projects an ordinary Publish.
        assert_eq!(TraceRecord::decode(&golden_sampled), Ok(root_record));

        let collected = Stamp {
            time: 0x15,
            clock: 0x16,
            epoch: 0x17,
        };
        let full =
            encode_publish_record_with_sampling(&root_record, sampled_10, collected).unwrap();
        assert_eq!(full[..OBSERVATION_WORDS], golden_sampled);
        assert_eq!(full[OBSERVATION_WORDS..], [0x15, 0x16, 0x17]);
        assert_eq!(
            decode_record_with_sampling(&full),
            Ok((root_record, Some(sampled_10), collected))
        );
        assert_eq!(decode_record(&full), Ok((root_record, collected)));

        // `Sampled(1)` is stored as declared, never normalised to `All`.
        let sampled_one = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::MIN),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let one_words = root_record
            .encode_publish_with_sampling(sampled_one)
            .unwrap();
        assert_eq!(one_words[16], 0x0000_0001_0000_0101);
        assert_eq!(
            TraceRecord::decode_with_sampling(&one_words),
            Ok((root_record, Some(sampled_one)))
        );

        // `All` with `ChildForced` (`root: false`, nonzero `parent_span_id`) and `n == 0`.
        let child_record = TraceRecord {
            ids: TraceIds {
                parent_span_id: 0x0B,
                ..root_record.ids
            },
            root: false,
            ..root_record
        };
        let child_all = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();
        let child_words = child_record
            .encode_publish_with_sampling(child_all)
            .unwrap();
        assert_eq!(child_words[0], 0x0000_0000_0002_0105);
        assert_eq!(child_words[10], 0x0B);
        assert_eq!(child_words[16], 0x0000_0000_0000_0202);
        assert_eq!(child_words[17..22], [0; 5]);
        assert_eq!(
            TraceRecord::decode_with_sampling(&child_words),
            Ok((child_record, Some(child_all)))
        );
        assert_eq!(TraceRecord::decode(&child_words), Ok(child_record));

        // `ChildForced` also allows `parent_span_id == 0` (parentless join)
        // when `root: false`.
        let parentless_join = TraceRecord {
            root: false,
            ..root_record
        };
        assert_eq!(parentless_join.ids.parent_span_id, 0);
        let join_words = parentless_join
            .encode_publish_with_sampling(child_all)
            .unwrap();
        assert_eq!(join_words[0], 0x0000_0000_0002_0105);
        assert_eq!(join_words[10], 0);
        assert_eq!(join_words[16], 0x0000_0000_0000_0202);
        assert_eq!(
            TraceRecord::decode_with_sampling(&join_words),
            Ok((parentless_join, Some(child_all)))
        );
        assert_eq!(TraceRecord::decode(&join_words), Ok(parentless_join));

        // `All` with `RootSelected` and `Sampled(u32::MAX)` with `ChildForced`.
        let root_all = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let root_all_words = root_record.encode_publish_with_sampling(root_all).unwrap();
        assert_eq!(root_all_words[16], 0x0000_0000_0000_0102);
        assert_eq!(
            TraceRecord::decode_with_sampling(&root_all_words),
            Ok((root_record, Some(root_all)))
        );

        let child_max = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::MAX),
            SamplingClass::ChildForced,
        )
        .unwrap();
        let child_max_words = child_record
            .encode_publish_with_sampling(child_max)
            .unwrap();
        assert_eq!(child_max_words[16], 0xFFFF_FFFF_0000_0201);
        assert_eq!(
            TraceRecord::decode_with_sampling(&child_max_words),
            Ok((child_record, Some(child_max)))
        );
    }

    /// Default `Publish` encoding stays layout version 3 with zero words
    /// 16..21; legacy v1..4 records decode with `None` sampling declaration
    /// (never inferred), and v3 `Publish` still refuses nonzero word 16.
    #[test]
    fn default_publish_stays_version_3_and_legacy_records_yield_no_sampling() {
        let mut publish = sample(Point::Publish);
        publish.ids.parent_span_id = 0;
        let default_words = publish.encode().unwrap();
        assert_eq!(default_words[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(default_words[16..22], [0; 6]);
        assert_eq!(
            TraceRecord::decode_with_sampling(&default_words),
            Ok((publish, None))
        );

        // A valid v5 word 16 placed into a v3 Publish is still refused.
        let mut v3_with_word16 = default_words;
        v3_with_word16[16] = 0x0000_0001_0000_0101;
        assert_eq!(
            TraceRecord::decode_with_sampling(&v3_with_word16),
            Err(TraceError::Subscriber)
        );
        assert_eq!(
            TraceRecord::decode(&v3_with_word16),
            Err(TraceError::Subscriber)
        );

        // Legacy v1 and v2 Publish records yield `None`.
        let plain = TraceRecord {
            root: false,
            ..publish
        };
        for version in [RECORD_VERSION_1, RECORD_VERSION_2] {
            let mut old = plain.encode().unwrap();
            old[0] = (old[0] & !0xFF) | u64::from(version);
            assert_eq!(
                TraceRecord::decode_with_sampling(&old),
                Ok((plain, None)),
                "version {version}"
            );
        }

        // Version 4 application records yield `None`.
        let app = application(7, &[Value::U64(42)]);
        let app_words = app.encode().unwrap();
        assert_eq!(app_words[0] & 0xFF, u64::from(RECORD_VERSION_4));
        assert_eq!(
            TraceRecord::decode_with_sampling(&app_words),
            Ok((app, None))
        );
    }

    /// Layout version 5 refuses `Off`, unknown policy or class codes, zero
    /// `n` on `Sampled`, nonzero `n` on `All`, inconsistent `class` and
    /// `root`, reserved bits in words 0 and 16, and any nonzero word 17..21.
    #[test]
    fn version_5_refuses_invalid_policy_class_root_and_reserved_bits() {
        assert_eq!(
            PublishSampling::new(Sampling::Off, SamplingClass::RootSelected),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            PublishSampling::new(Sampling::Off, SamplingClass::ChildForced),
            Err(TraceError::SamplingPolicy)
        );
        for bad_class in [0u8, 3, 0xFF] {
            assert_eq!(
                SamplingClass::from_code(bad_class),
                Err(TraceError::SamplingPolicy)
            );
        }

        // Canonical V5: `RootSelected` requires `root == true` and
        // `parent_span_id == 0`; `ChildForced` requires `root == false` (zero
        // `parent_span_id` allowed for parentless join). Every contradiction
        // is refused symmetrically on encode and decode.
        let mut root_publish = sample(Point::Publish);
        root_publish.ids.parent_span_id = 0;
        let root_with_parent = TraceRecord {
            ids: TraceIds {
                parent_span_id: 10,
                ..root_publish.ids
            },
            ..root_publish
        };
        let child_publish = TraceRecord {
            root: false,
            ..root_with_parent
        };
        let parentless_child_publish = TraceRecord {
            root: false,
            ..root_publish
        };
        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(4).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let child_decl = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();

        // Contradictions on encode.
        assert_eq!(
            root_publish.encode_publish_with_sampling(child_decl),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            root_with_parent.encode_publish_with_sampling(child_decl),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            root_with_parent.encode_publish_with_sampling(root_decl),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            child_publish.encode_publish_with_sampling(root_decl),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            parentless_child_publish.encode_publish_with_sampling(root_decl),
            Err(TraceError::SamplingPolicy)
        );

        let good_root = root_publish
            .encode_publish_with_sampling(root_decl)
            .unwrap();
        // RootSelected with root=false, parent_span_id=0.
        let mut flipped_root_clear = good_root;
        flipped_root_clear[0] &= !ROOT_BIT;
        assert_eq!(
            TraceRecord::decode_with_sampling(&flipped_root_clear),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            TraceRecord::decode(&flipped_root_clear),
            Err(TraceError::SamplingPolicy)
        );
        // RootSelected with root=true, parent_span_id!=0.
        let mut root_nonzero_parent = good_root;
        root_nonzero_parent[10] = 10;
        assert_eq!(
            TraceRecord::decode_with_sampling(&root_nonzero_parent),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            TraceRecord::decode(&root_nonzero_parent),
            Err(TraceError::SamplingPolicy)
        );
        // RootSelected with root=false, parent_span_id!=0.
        let mut root_clear_nonzero_parent = root_nonzero_parent;
        root_clear_nonzero_parent[0] &= !ROOT_BIT;
        assert_eq!(
            TraceRecord::decode_with_sampling(&root_clear_nonzero_parent),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            TraceRecord::decode(&root_clear_nonzero_parent),
            Err(TraceError::SamplingPolicy)
        );

        let good_child = child_publish
            .encode_publish_with_sampling(child_decl)
            .unwrap();
        // ChildForced with root=true, parent_span_id!=0.
        let mut flipped_root_set = good_child;
        flipped_root_set[0] |= ROOT_BIT;
        assert_eq!(
            TraceRecord::decode_with_sampling(&flipped_root_set),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            TraceRecord::decode(&flipped_root_set),
            Err(TraceError::SamplingPolicy)
        );
        // ChildForced with root=true, parent_span_id=0.
        let good_parentless = parentless_child_publish
            .encode_publish_with_sampling(child_decl)
            .unwrap();
        let mut parentless_root_set = good_parentless;
        parentless_root_set[0] |= ROOT_BIT;
        assert_eq!(
            TraceRecord::decode_with_sampling(&parentless_root_set),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            TraceRecord::decode(&parentless_root_set),
            Err(TraceError::SamplingPolicy)
        );

        let check_refused = |base: [u64; OBSERVATION_WORDS],
                             mutate: &dyn Fn(&mut [u64; OBSERVATION_WORDS]),
                             expected: TraceError| {
            let mut words = base;
            mutate(&mut words);
            assert_eq!(TraceRecord::decode_with_sampling(&words), Err(expected));
            assert_eq!(TraceRecord::decode(&words), Err(expected));
        };

        // Policy 0 (Off/unset) and unknown policy codes.
        for bad_policy in [0u64, 3, 0xFF] {
            check_refused(
                good_root,
                &|w| w[16] = (w[16] & !0xFF) | bad_policy,
                TraceError::SamplingPolicy,
            );
        }
        // Unknown class codes in bits 8..16.
        for bad_class in [0u64, 3, 0xFF] {
            check_refused(
                good_root,
                &|w| w[16] = (w[16] & !(0xFF << 8)) | (bad_class << 8),
                TraceError::SamplingPolicy,
            );
        }
        // `Sampled` with n == 0.
        check_refused(
            good_root,
            &|w| w[16] &= 0xFFFF_FFFF,
            TraceError::SamplingPolicy,
        );
        // `All` with n != 0.
        check_refused(
            good_child,
            &|w| w[16] |= 1 << 32,
            TraceError::SamplingPolicy,
        );
        check_refused(
            good_child,
            &|w| w[16] |= u64::from(u32::MAX) << 32,
            TraceError::SamplingPolicy,
        );
        // Reserved bits 16..32 of word 16.
        check_refused(good_root, &|w| w[16] |= 1 << 16, TraceError::SamplingPolicy);
        check_refused(good_root, &|w| w[16] |= 1 << 31, TraceError::SamplingPolicy);
        // Reserved words 17 to 21.
        for index in 17..OBSERVATION_WORDS {
            check_refused(good_root, &|w| w[index] = 1, TraceError::SamplingPolicy);
        }
        // Reserved bits in word 0.
        check_refused(good_root, &|w| w[0] |= 1 << 24, TraceError::ReservedBits);
        check_refused(good_root, &|w| w[0] |= 1 << 57, TraceError::ReservedBits);
        // Invalid lane on both encode and decode.
        let mut bad_lane = root_publish;
        bad_lane.lane = 4;
        assert_eq!(
            bad_lane.encode_publish_with_sampling(root_decl),
            Err(TraceError::Lane { lane: 4 })
        );
        check_refused(
            good_root,
            &|w| w[0] = (w[0] & !0xFF_0000) | (4 << 16),
            TraceError::Lane { lane: 4 },
        );
    }

    /// Layout version 5 is accepted only on `Publish` with no subscriber,
    /// packet or network path fields; newer versions (6) are refused.
    #[test]
    fn version_5_is_limited_to_publish_without_transport_fields() {
        let child_decl = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();
        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(2).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();

        for point in POINTS.iter().copied().filter(|p| *p != Point::Publish) {
            let record = sample(point);
            assert_eq!(
                record.encode_publish_with_sampling(child_decl),
                Err(TraceError::Version { version: 5 }),
                "{point:?}"
            );
            let mut v5 = record.encode().unwrap();
            v5[0] = (v5[0] & !0xFF) | u64::from(RECORD_VERSION_5);
            assert_eq!(
                TraceRecord::decode_with_sampling(&v5),
                Err(TraceError::Version { version: 5 }),
                "{point:?}"
            );
        }

        // Application point (code 9) is refused in version 5 on both sides.
        let app = application(3, &[Value::U64(1)]);
        assert_eq!(
            app.encode_publish_with_sampling(child_decl),
            Err(TraceError::Version { version: 5 })
        );
        let mut app_v5 = app.encode().unwrap();
        app_v5[0] = (app_v5[0] & !0xFF) | u64::from(RECORD_VERSION_5);
        assert_eq!(
            TraceRecord::decode_with_sampling(&app_v5),
            Err(TraceError::UnknownPoint { code: 9 })
        );

        // Stray subscriber, packet or network path on Publish is refused on encode.
        let mut base = sample(Point::Publish);
        base.ids.parent_span_id = 0;
        let with_subscriber = TraceRecord {
            subscriber: sample(Point::SubscriberPoll).subscriber,
            ..base
        };
        assert_eq!(
            with_subscriber.encode_publish_with_sampling(root_decl),
            Err(TraceError::Subscriber)
        );
        let with_packet = TraceRecord {
            packet: sample(Point::KernelTx).packet,
            ..base
        };
        assert_eq!(
            with_packet.encode_publish_with_sampling(root_decl),
            Err(TraceError::Packet)
        );
        let with_network = TraceRecord {
            network: sample(Point::SenderPickup).network,
            ..base
        };
        assert_eq!(
            with_network.encode_publish_with_sampling(root_decl),
            Err(TraceError::NetworkPath)
        );

        // Unknown future layout version 6 is refused with a typed Version error.
        let mut v6 = base.encode_publish_with_sampling(root_decl).unwrap();
        v6[0] = (v6[0] & !0xFF) | 6;
        assert_eq!(
            TraceRecord::decode_with_sampling(&v6),
            Err(TraceError::Version { version: 6 })
        );
        assert_eq!(
            TraceRecord::decode(&v6),
            Err(TraceError::Version { version: 6 })
        );
    }

    /// Local test-only model of a pre-version-5 (v1..=4) decoder's version
    /// gate (not a released pre-v5 reader binary or crate). Checks that
    /// opted-in version 5 records fail loudly with `TraceError::Version { 5 }`,
    /// while copying raw words preserves the declaration on re-export.
    #[test]
    fn a_pre_version_5_decoder_rejects_version_5_with_typed_version_error() {
        // Local model only, representing the v1..=4 version check prior to
        // layout version 5, not a released reader.
        fn pre_v5_version_gate(words: &[u64; OBSERVATION_WORDS]) -> Result<(), TraceError> {
            let version = words[0] as u8;
            if !(RECORD_VERSION_1..=RECORD_VERSION_4).contains(&version) {
                return Err(TraceError::Version { version });
            }
            Ok(())
        }

        let mut publish = sample(Point::Publish);
        publish.ids.parent_span_id = 0;
        let sampling = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(8).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let v3_words = publish.encode().unwrap();
        let v5_words = publish.encode_publish_with_sampling(sampling).unwrap();

        assert_eq!(pre_v5_version_gate(&v3_words), Ok(()));
        assert_eq!(
            pre_v5_version_gate(&v5_words),
            Err(TraceError::Version { version: 5 })
        );

        // Copying the original words unchanged preserves the v5 declaration,
        // whereas re-encoding the projected `TraceRecord` writes v3.
        let copied = v5_words;
        assert_eq!(
            TraceRecord::decode_with_sampling(&copied),
            Ok((publish, Some(sampling)))
        );
        let projected = TraceRecord::decode(&v5_words).unwrap();
        assert_eq!(projected.encode().unwrap(), v3_words);
    }
}
