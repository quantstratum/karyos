// SPDX-License-Identifier: Apache-2.0

//! The wire authentication of an image's receive side, unicast
//! (`quantstratum-docs:
//! karyos/adr/0086-wire-authentication-profile-v1.md` sections 2, 4, 6
//! and 7a; part of quantstratum/karyos#648).
//!
//! An authenticated image opens every datagram of its binding with its
//! domain 1 [`Verifier`] before any inner frame is read, and seals every
//! control it sends (SM, NAK, RTTM REQUEST) with its domain 4 [`Sealer`].
//! A refused datagram changes nothing but a counter; a bare frame for an
//! authenticated binding is refused, and an envelope for no authenticated
//! binding is refused. Nothing makes an image authenticated yet: whether a
//! channel is authenticated comes from its configuration bound at
//! establishment, and `authenticated` channels are still refused.

use karyos_protocol::network::Alias;
use karyos_protocol::protection::hmac_sha256::{Domain, FRAME_TYPE};

use karyos_protocol::protection::Rejection;
use karyos_protocol::protection::hmac_sha256::Opened;
use karyos_protocol::protection::replay::Replay;

use super::super::control::{ControlSeal, SharedSealer};
use crate::wire_auth::{
    Checked, FloorDrop, KeyError, KeySet, Party, Refusal, Sealer, SeqFloor, Verifier,
};
use crate::wire_keys::KeyFile;

/// Why a received datagram was refused, one counter each (ADR-0086
/// section 2: per key and source, by reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum AuthReason {
    /// Shorter than the envelope.
    Short = 0,
    /// `datagram_length` is not the datagram's length.
    Length,
    /// Another envelope version.
    Version,
    /// Nonzero flags.
    Flags,
    /// Another frame type.
    FrameType,
    /// Another profile.
    Profile,
    /// Another tag length.
    TagLength,
    /// Another domain.
    Domain,
    /// No key of its party epoch.
    Epoch,
    /// Another session or stream.
    Binding,
    /// An unknown `key_id`.
    Key,
    /// A tag that does not verify.
    Tag,
    /// A sequence already accepted.
    Duplicate,
    /// A sequence older than the window.
    TooOld,
    /// It opened, but its inner frames are not a datagram of its own
    /// binding and domain: its sequence is not consumed.
    Inner,
    /// An RSP_SETUP of a boot id already bound under another nonce: it
    /// would move the session key (ADR-0086 section 7, publisher rule).
    Rebind,
    /// An RSP_SETUP of a retired boot id.
    Retired,
    /// An RSP_SETUP that verified only under the previous file epoch.
    PreviousEpoch,
    /// An RSP_SETUP of a new boot id with no room left to retire the old.
    Full,
    /// An RSP_SETUP of another receiver than the publication's single one.
    OtherReceiver,
    /// An envelope for no authenticated binding.
    Unbound,
}

/// Reasons a datagram is refused for.
pub const AUTH_REASONS: usize = AuthReason::Unbound as usize + 1;

impl AuthReason {
    /// The reason of `refusal`.
    #[must_use]
    pub fn of(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Envelope(rejection) => match rejection {
                Rejection::Short => Self::Short,
                Rejection::Length => Self::Length,
                Rejection::Version => Self::Version,
                Rejection::Flags => Self::Flags,
                Rejection::FrameType => Self::FrameType,
                Rejection::Profile => Self::Profile,
                Rejection::TagLength => Self::TagLength,
                Rejection::Domain => Self::Domain,
                Rejection::Epoch => Self::Epoch,
                Rejection::Binding => Self::Binding,
                Rejection::Key => Self::Key,
                Rejection::Tag => Self::Tag,
            },
            Refusal::Replay(Replay::Duplicate) => Self::Duplicate,
            Refusal::Replay(Replay::TooOld) => Self::TooOld,
        }
    }
}

/// Refusals by reason: fixed, saturating, allocation free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuthRejections {
    counts: [u64; AUTH_REASONS],
}

impl AuthRejections {
    /// Counts one refusal for `reason`.
    pub fn bump(&mut self, reason: AuthReason) {
        if let Some(count) = self.counts.get_mut(reason as usize) {
            *count = count.saturating_add(1);
        }
    }

    /// The refusals for `reason`.
    #[cfg(test)]
    #[must_use]
    pub fn get(&self, reason: AuthReason) -> u64 {
        self.counts.get(reason as usize).copied().unwrap_or(0)
    }

    /// Every reason's count, by [`AuthReason`] value.
    #[cfg(test)]
    #[must_use]
    pub fn counts(&self) -> [u64; AUTH_REASONS] {
        self.counts
    }
}

/// An authenticated image's keys: the sender's datagrams are opened in
/// domain 1, its own controls sealed in domain 4.
#[derive(Debug)]
pub(crate) struct ImageAuth {
    verifier: Verifier,
    sealer: SharedSealer,
    /// The `key_id` and file epoch of its sealer's pairwise key.
    sealer_key: (u32, u32),
    /// Its sealer was withdrawn by a key reload: it sends nothing until
    /// the image is established again.
    withdrawn: bool,
    /// Its binding's refusals: one key and one source, by reason.
    pub(crate) rejections: AuthRejections,
    /// The monotonic clock in nanoseconds, for the in-band epoch overlap
    /// (H8 finding 7: never the wall clock).
    clock: fn() -> u64,
    /// On authenticated multicast, the sender key and sequence floor of
    /// the AUTH MC ANSWER that established the image (ADR-0129 decision
    /// 4); `None` elsewhere. The floor protects against replays by anyone
    /// without the sender's `group` key; a receiver holds that key and so
    /// could seal the sender's DATA and ANSWERs, floors included, which
    /// ADR-0129's trust model accepts (owner decision Q-3: group key
    /// holders do not forge), so it is no protection against a dishonest
    /// receiver.
    floor: Option<SeqFloor>,
}

/// An authenticated subscription's keys (ADR-0086 sections 4 and 7a):
/// the channel's SETUP proof verifies its publishers' SETUP ANNOUNCE and
/// ANSWER (domain 5), its pairwise key's RSP_SETUP proof seals its
/// CHALLENGEs and SOLICITs (domain 6), and each image it installs derives
/// its domain 1 verifier and domain 4 sealer from the prototypes here.
#[derive(Debug)]
pub(crate) struct SubscriptionAuth {
    pub(crate) endpoint: crate::agents::EndpointId,
    pub(crate) stream_id: i32,
    /// Verify only, rebound to each SETUP's alias.
    setup: crate::wire_auth::Proof,
    /// Signing, rebound to each RSP_SETUP's alias.
    rsp: crate::wire_auth::Proof,
    /// The channel key's domain 1 verifier for no establishment yet.
    sender: Verifier,
    /// The pairwise key's domain 4 sealer for no boot id yet; withdrawn
    /// while a key reload leaves no pairwise signing key: no image
    /// installs until a later reload names one again.
    receiver: Sealer,
    /// Its refusals by reason: the SETUPs of its stream.
    pub(crate) rejections: AuthRejections,
    /// Signing, domain 7: the REGISTERs of a registering subscription
    /// (ADR-0130 decision 2).
    register: crate::wire_auth::Proof,
    /// The receiver id its pairwise key names.
    receiver_id: u64,
    /// On authenticated multicast, the one sender's `group` key these keys
    /// serve (ADR-0129 decisions 2 and 3): a subscription to several
    /// senders holds one of these per sender. `None` elsewhere.
    group_key: Option<u32>,
    /// The publisher that `group` key names: the sender of every image
    /// these keys establish.
    group_publisher: Option<u64>,
}

impl SubscriptionAuth {
    /// The keys of the subscription to `stream_id` on `endpoint` as
    /// `receiver_id`: `channel` the channel key files (verify), `pairwise`
    /// the pairwise signing key. `alias` is any alias of the stream: the
    /// SETUP and RSP_SETUP proofs take only its stream, and an image
    /// derives its own keys for its session.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when a file does not fit its purpose.
    pub(crate) fn new(
        endpoint: crate::agents::EndpointId,
        alias: Alias,
        channel: &KeyFile,
        pairwise: &KeyFile,
        receiver_id: u64,
    ) -> Result<Self, KeyError> {
        use crate::wire_auth::{Proof, ProofKind};

        let none = [0u64; 2];
        let identity = karyos_protocol::network::Identity {
            driver_id: none,
            registration_id: 0,
            incarnation: 0,
        };
        // On authenticated multicast `channel` is one sender's `group` key
        // (ADR-0129 decision 3): its SETUP proof and unsalted domain 1 key.
        let group = channel.purpose == crate::wire_keys::Purpose::Group;
        let setup = Proof::new(
            if group {
                ProofKind::GroupSetup
            } else {
                ProofKind::Setup
            },
            alias,
            None,
            [channel],
            channel.file_epoch,
        )?;
        let rsp = Proof::new(
            ProofKind::RspSetup { receiver_id },
            alias,
            Some(pairwise),
            [pairwise],
            pairwise.file_epoch,
        )?;
        let party = if group {
            Party::GroupSender {
                identity,
                lane_count: 1,
            }
        } else {
            Party::Sender {
                identity,
                lane_count: 1,
                receiver_boot_id: none,
                nonce: none,
            }
        };
        let sender = Verifier::new([channel], party, alias)?;
        let receiver = Sealer::new(
            pairwise,
            Party::Receiver {
                identity,
                receiver_boot_id: none,
                receiver_id,
            },
            alias,
        )?;
        let register = Proof::new(
            ProofKind::Register { receiver_id },
            Alias {
                session_id: 0,
                stream_id: alias.stream_id,
            },
            Some(pairwise),
            [pairwise],
            pairwise.file_epoch,
        )?;
        Ok(Self {
            endpoint,
            stream_id: alias.stream_id,
            setup,
            rsp,
            sender,
            receiver,
            rejections: AuthRejections::default(),
            register,
            receiver_id,
            group_key: group.then_some(channel.key_id),
            group_publisher: match channel.scope {
                crate::wire_keys::Scope::Group { publisher_id, .. } => Some(publisher_id),
                _ => None,
            },
        })
    }

    /// The receiver id and the `key_id` of its pairwise key.
    pub(crate) fn pairwise(&self) -> (u64, u32) {
        (self.receiver_id, self.receiver.key_ref().0)
    }

    /// The `group` key of the one multicast sender these keys serve
    /// (ADR-0129); `None` on every other channel.
    pub(crate) fn group_key(&self) -> Option<u32> {
        self.group_key
    }

    /// The publisher the one multicast sender's `group` key names.
    pub(crate) fn group_publisher(&self) -> Option<u64> {
        self.group_publisher
    }

    /// Whether these keys open a SETUP or RSP_SETUP envelope under
    /// `key_id`: any on a unicast or multi-destination channel (one key);
    /// on multicast only their own sender's `group` key.
    pub(crate) fn serves_key(&self, key_id: Option<u32>) -> bool {
        match (self.group_key, key_id) {
            (None, _) => true,
            (Some(own), Some(named)) => own == named,
            (Some(_), None) => false,
        }
    }

    /// Applies the store's current key set (H8 finding 4): the SETUP and
    /// RSP_SETUP proofs and the domain 1 prototype take the files that now
    /// sign and verify, and the domain 4 prototype is re-keyed under the
    /// pairwise signing key, or withdrawn while there is none, so no image
    /// installs.
    pub(crate) fn apply_keys(&mut self, keys: &dyn KeySet) {
        self.setup.apply(keys);
        self.rsp.apply(keys);
        self.register.apply(keys);
        self.sender.apply(keys);
        let signing = keys.signing(self.receiver.key_ref().0);
        if self.receiver.signs_under(signing) {
            return;
        }
        match signing.map(|file| self.receiver.rekeyed(file)) {
            Some(Ok(rekeyed)) => self.receiver = rekeyed,
            Some(Err(_)) | None => self.receiver.withdraw(),
        }
    }

    /// Checks a SETUP ANNOUNCE or ANSWER envelope on `alias` under the
    /// channel's SETUP proof (domain 5); changes nothing.
    ///
    /// # Errors
    ///
    /// The [`Rejection`].
    pub(crate) fn verify_setup(
        &self,
        alias: Alias,
        datagram: &[u8],
    ) -> Result<crate::wire_auth::Proved, Rejection> {
        self.setup.for_alias(alias).verify(datagram)
    }

    /// What its domain 7 key derives from beyond the boot: the stream,
    /// the receiver and the pairwise key. The role keeps one REGISTER
    /// sequence per such key and boot, whatever subscription seals under
    /// it (ADR-0130 decision 4; #1338 review M2).
    pub(crate) fn register_key(&self) -> (i32, u64, u32) {
        (self.stream_id, self.receiver_id, self.register.key_id())
    }

    /// Seals `register`, a REGISTER of this subscription's stream, into
    /// `out` in domain 7 under the pairwise key with sequence `*seq`, the
    /// role's next one for [`Self::register_key`] in this boot, and moves
    /// it on; returns the length, `None` when it does not encode or no key
    /// signs (ADR-0130 decision 2).
    pub(crate) fn seal_register(
        &self,
        register: &karyos_protocol::network::Control,
        out: &mut [u8],
        seq: &mut u64,
    ) -> Option<usize> {
        let frames = register.encode(out).ok()?;
        let length = self.register.seal_at(out, frames, *seq).ok()?;
        *seq = seq.checked_add(1)?;
        Some(length)
    }

    /// The sealer of a CHALLENGE or SOLICIT on `alias` (domain 6).
    pub(crate) fn rsp_sealer(&self, alias: Alias) -> SharedSealer {
        SharedSealer::proof(self.rsp.for_alias(alias))
    }

    /// The keys of an image of this subscription on `alias`, for its
    /// domain 1 `sender` and domain 4 `receiver` parties.
    ///
    /// # Errors
    ///
    /// [`KeyError::Scope`] for a receiver id other than the pairwise
    /// key's: the image is then not installed (fail closed).
    pub(crate) fn image(
        &self,
        alias: Alias,
        sender: Party,
        receiver: Party,
    ) -> Result<ImageAuth, KeyError> {
        let sealer = SharedSealer::new(self.image_sealer(alias, receiver)?);
        self.image_sealed_by(alias, sender, sealer)
    }

    /// A new sealer of the controls of the `receiver` party on `alias`.
    ///
    /// # Errors
    ///
    /// As [`SubscriptionAuth::image`].
    pub(crate) fn image_sealer(&self, alias: Alias, receiver: Party) -> Result<Sealer, KeyError> {
        if !self.receiver.can_seal() {
            return Err(KeyError::NoKey);
        }
        self.receiver.with_party(receiver, alias)
    }

    /// [`SubscriptionAuth::image`] with the `sealer` of its controls, of
    /// this subscription's pairwise key.
    ///
    /// # Errors
    ///
    /// As [`SubscriptionAuth::image`].
    pub(crate) fn image_sealed_by(
        &self,
        alias: Alias,
        sender: Party,
        sealer: SharedSealer,
    ) -> Result<ImageAuth, KeyError> {
        if !self.receiver.can_seal() {
            return Err(KeyError::NoKey);
        }
        let verifier = self.sender.with_party(sender, alias)?;
        Ok(ImageAuth {
            verifier,
            sealer_key: self.receiver.key_ref(),
            sealer,
            withdrawn: false,
            rejections: AuthRejections::default(),
            clock: monotonic_ns,
            floor: None,
        })
    }
}

impl ImageAuth {
    /// The keys of an image whose publication is `sender` (a
    /// [`Party::Sender`]) and whose receiver is `receiver` (a
    /// [`Party::Receiver`]) on `alias`: the channel key files `channel`
    /// verify the sender's datagrams, the pairwise signing key `pairwise`
    /// seals the receiver's controls.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when a party is of the wrong kind or a file does not
    /// fit its party.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no authenticated channel opens yet")
    )]
    pub(crate) fn new<'a>(
        channel: impl IntoIterator<Item = &'a KeyFile>,
        pairwise: &KeyFile,
        sender: Party,
        receiver: Party,
        alias: Alias,
    ) -> Result<Self, KeyError> {
        if !matches!(sender, Party::Sender { .. }) || !matches!(receiver, Party::Receiver { .. }) {
            return Err(KeyError::Purpose);
        }
        let verifier = Verifier::new(channel, sender, alias)?;
        let sealer = Sealer::new(pairwise, receiver, alias)?;
        if sealer.domain() != Domain::ReceiverToPublisher {
            return Err(KeyError::Purpose);
        }
        Ok(Self {
            verifier,
            sealer_key: sealer.key_ref(),
            sealer: SharedSealer::new(sealer),
            withdrawn: false,
            rejections: AuthRejections::default(),
            clock: monotonic_ns,
            floor: None,
        })
    }

    /// Installs the sender key and sequence floor of the AUTH MC ANSWER
    /// that established this multicast image (ADR-0129 decision 4).
    pub(crate) fn set_floor(&mut self, floor: SeqFloor) {
        self.floor = Some(floor);
    }

    /// The `group` key of a multicast image's sender.
    pub(crate) fn group_key(&self) -> Option<u32> {
        self.floor.map(|floor| floor.key_id)
    }

    /// The floor of a multicast image, if it has one (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast end-to-end tests")
    )]
    pub(crate) fn floor(&self) -> Option<SeqFloor> {
        self.floor
    }

    /// The floor's verdict on `datagram` before its MAC (ADR-0129 decision
    /// 4): its envelope's `key_id`, `party_epoch` and sequence against the
    /// floor, under any file epoch this image's verifier holds (the header
    /// does not name one). `None` lets it go on to its MAC; an image
    /// without a floor drops nothing here.
    pub(crate) fn floor_before(&self, datagram: &[u8]) -> Option<FloorDrop> {
        let floor = self.floor?;
        let Some((key_id, party_epoch, seq)) = envelope_selectors(datagram) else {
            return Some(FloorDrop::BeforeFloor);
        };
        if key_id != floor.key_id {
            return Some(FloorDrop::WrongSender);
        }
        let admitted = self
            .verifier
            .file_epochs()
            .any(|file_epoch| floor.admits(key_id, file_epoch, party_epoch, seq).is_ok());
        (!admitted).then_some(FloorDrop::BeforeFloor)
    }

    /// The floor's verdict on a datagram whose MAC verified, under the file
    /// epoch that verified it: `None` when it passes.
    pub(crate) fn floor_after(&self, checked: &Checked) -> Option<FloorDrop> {
        let floor = self.floor?;
        floor
            .admits(
                floor.key_id,
                checked.file_epoch(),
                checked.party_epoch(),
                checked.opened().seq,
            )
            .err()
    }

    /// Uses `clock` as the monotonic clock in nanoseconds (tests).
    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = clock;
    }

    /// The monotonic reading one datagram is checked and committed at.
    pub(crate) fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Applies the store's current key set (H8 finding 4): the domain 1
    /// verifier keeps the windows of the channel file epochs that still
    /// verify and erases the rest, and an expired previous in-band epoch
    /// is erased. The domain 4 sealer, shared with the sender agent and
    /// any cached SESSION_ABORT_ACK, follows [`crate::wire_auth::key_move`]
    /// for every holder at once: on a routine rotation it moves to the new
    /// pairwise signing file under the same establishment; once its file
    /// is revoked, expired or no longer verifies (or the store is
    /// disabled) it is withdrawn and stays withdrawn: the image sends
    /// nothing until it is established again (fail closed).
    pub(crate) fn apply_keys(&mut self, keys: &dyn KeySet) {
        use crate::wire_auth::{KeyMove, key_move};

        // A live verifier: a dropped file epoch never returns (H8 N1).
        self.verifier.apply_live(keys);
        self.verifier.tick(self.now());
        if self.withdrawn {
            return;
        }
        match key_move(self.sealer_key, keys) {
            KeyMove::Keep => {}
            KeyMove::Rekey(file) => {
                // Applied once, however many images share the sealer.
                self.sealer.apply_keys(keys);
                self.sealer_key = (file.key_id, file.file_epoch);
            }
            KeyMove::Withdraw => {
                self.sealer.withdraw();
                self.withdrawn = true;
            }
        }
    }

    /// The `key_id` and file epoch its domain 4 sealer is under (tests).
    #[cfg(test)]
    pub(crate) fn sealer_key(&self) -> (u32, u32) {
        self.sealer_key
    }

    /// Whether its sealer was withdrawn by a key reload.
    #[cfg(test)]
    pub(crate) fn withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// Checks `datagram`'s fields, tag and replay window at `now`; changes
    /// nothing. Allocates nothing.
    ///
    /// # Errors
    ///
    /// The [`Refusal`].
    pub(crate) fn check(&self, datagram: &[u8], now: u64) -> Result<Checked, Refusal> {
        self.verifier.check(datagram, now)
    }

    /// Records a checked datagram its caller accepts: its sequence, and any
    /// in-band epoch move.
    ///
    /// # Errors
    ///
    /// The [`Refusal`]; nothing changes.
    pub(crate) fn commit(&mut self, checked: Checked, now: u64) -> Result<Opened, Refusal> {
        self.verifier.commit(checked, now)
    }

    /// The sealer of the image's controls: shared, allocation free.
    pub(crate) fn sealer(&self) -> SharedSealer {
        self.sealer.clone()
    }
}

/// The `key_id` (offset 20), `party_epoch` (offset 11) and
/// `envelope_seq` (offset 24) of an envelope, read before its tag only to
/// apply a multicast image's floor (ADR-0129 decision 4).
pub(crate) fn envelope_selectors(bytes: &[u8]) -> Option<(u32, u8, u64)> {
    let selectors = karyos_protocol::protection::hmac_sha256::selectors(bytes)?;
    Some((selectors.key_id, selectors.party_epoch, selectors.seq))
}

/// The `key_id` an envelope names, read before its tag.
pub(crate) fn envelope_key_id(bytes: &[u8]) -> Option<u32> {
    karyos_protocol::protection::hmac_sha256::selectors(bytes).map(|s| s.key_id)
}

/// On authenticated multicast, which `group` key each publisher source of
/// a stream sends under (ADR-0129 decision 3), and which key the
/// receiver's last CHALLENGE or SOLICIT to that source was sealed for.
///
/// - A verified SETUP **pins** a source to its key: a later SETUP from the
///   same source under another key is refused, so a second authorised
///   sender cannot take over a source another sender already holds. A key
///   pins at most one source per stream (a later verified SETUP of the key
///   from another source moves its pin there), and a pin is released when
///   the image of its source retires: a hostile sender cannot hold more
///   than its own one source, nor hold any beyond its image's life.
/// - An unverified DATA header is only a **hint** for an unpinned source
///   (an unverified selector takes at most one challenge entry): it never
///   replaces or evicts a pin.
/// - An ANSWER is accepted only under the key the receiver **challenged**
///   that source for, so a sender cannot answer a challenge meant for
///   another.
///
/// At most `bound` entries of each kind per stream, in a table reserved
/// when the subscription is bound: nothing is allocated on input.
#[derive(Debug, Default)]
pub(crate) struct GroupSources {
    /// `(stream_id, source, key_id, pinned)`.
    entries: Vec<(i32, std::net::SocketAddr, u32, bool)>,
    /// `(stream_id, source, key_id)`: the key of the last challenge.
    challenged: Vec<(i32, std::net::SocketAddr, u32)>,
}

impl GroupSources {
    /// Reserves room for `senders` more sources of each kind.
    pub(crate) fn reserve(&mut self, senders: usize) {
        self.entries.reserve(senders);
        self.challenged.reserve(senders);
    }

    /// Pins `source` to `key_id` for `stream_id` from a verified SETUP.
    /// `false`, changing nothing, when it is pinned to another key.
    pub(crate) fn pin(
        &mut self,
        stream_id: i32,
        source: std::net::SocketAddr,
        key_id: u32,
        bound: usize,
    ) -> bool {
        self.note(stream_id, source, key_id, true, bound)
    }

    /// Records an unverified hint that `source` sends under `key_id`:
    /// only for a source not pinned.
    pub(crate) fn hint(
        &mut self,
        stream_id: i32,
        source: std::net::SocketAddr,
        key_id: u32,
        bound: usize,
    ) {
        let _ = self.note(stream_id, source, key_id, false, bound);
    }

    fn note(
        &mut self,
        stream_id: i32,
        source: std::net::SocketAddr,
        key_id: u32,
        pinned: bool,
        bound: usize,
    ) -> bool {
        // A key pins one source per stream: its pin elsewhere moves here,
        // unless this source is pinned to another key.
        if pinned {
            let taken = self.entries.iter().any(|(stream, held, key, pin)| {
                (*stream, *held) == (stream_id, source) && *pin && *key != key_id
            });
            if taken {
                return false;
            }
            self.entries.retain(|(stream, held, key, pin)| {
                !(*stream == stream_id && *key == key_id && *pin && *held != source)
            });
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(stream, held, ..)| (*stream, *held) == (stream_id, source))
        {
            return match (entry.3, pinned) {
                // A pin holds: the same key only.
                (true, _) => entry.2 == key_id,
                // A hint yields to a pin or a newer hint.
                (false, _) => {
                    entry.2 = key_id;
                    entry.3 = pinned;
                    true
                }
            };
        }
        let held = self
            .entries
            .iter()
            .filter(|(stream, ..)| *stream == stream_id)
            .count();
        if held >= bound.max(1) {
            // Room comes only from a hint: a pin is never evicted.
            let Some(at) = self
                .entries
                .iter()
                .position(|(stream, .., pin)| *stream == stream_id && !pin)
            else {
                return false;
            };
            self.entries.remove(at);
        }
        if self.entries.len() < self.entries.capacity() {
            self.entries.push((stream_id, source, key_id, pinned));
        }
        true
    }

    /// Releases what `source` holds for `stream_id`, its pin, hint and
    /// challenge, when its image retires.
    pub(crate) fn release(&mut self, stream_id: i32, source: std::net::SocketAddr) {
        self.entries
            .retain(|(stream, held, ..)| (*stream, *held) != (stream_id, source));
        self.challenged
            .retain(|(stream, held, _)| (*stream, *held) != (stream_id, source));
    }

    /// The key `source` sends `stream_id` under: pinned, or hinted.
    pub(crate) fn key_of(&self, stream_id: i32, source: std::net::SocketAddr) -> Option<u32> {
        self.entries
            .iter()
            .find(|(stream, held, ..)| (*stream, *held) == (stream_id, source))
            .map(|(_, _, key_id, _)| *key_id)
    }

    /// Records that this receiver's CHALLENGE or SOLICIT to `source` for
    /// `stream_id` was sealed for the sender of `key_id`.
    pub(crate) fn challenged(
        &mut self,
        stream_id: i32,
        source: std::net::SocketAddr,
        key_id: u32,
        bound: usize,
    ) {
        if let Some(entry) = self
            .challenged
            .iter_mut()
            .find(|(stream, held, _)| (*stream, *held) == (stream_id, source))
        {
            entry.2 = key_id;
            return;
        }
        let held = self
            .challenged
            .iter()
            .filter(|(stream, ..)| *stream == stream_id)
            .count();
        if held >= bound.max(1)
            && let Some(at) = self
                .challenged
                .iter()
                .position(|(stream, ..)| *stream == stream_id)
        {
            self.challenged.remove(at);
        }
        if self.challenged.len() < self.challenged.capacity() {
            self.challenged.push((stream_id, source, key_id));
        }
    }

    /// Whether an ANSWER from `source` for `stream_id` under `key_id`
    /// answers this receiver's challenge: it must be the key that
    /// challenge was sealed for, and not contradict a pin.
    pub(crate) fn answers(
        &self,
        stream_id: i32,
        source: std::net::SocketAddr,
        key_id: u32,
    ) -> bool {
        let challenged = self.challenged.contains(&(stream_id, source, key_id));
        let pinned_elsewhere = self.entries.iter().any(|(stream, held, key, pin)| {
            (*stream, *held) == (stream_id, source) && *pin && *key != key_id
        });
        challenged && !pinned_elsewhere
    }
}

/// Whether `bytes` starts like a wire authentication envelope: its frame
/// type field (bytes 6 to 8, little-endian) names the envelope.
pub(crate) fn is_envelope(bytes: &[u8]) -> bool {
    bytes
        .get(6..8)
        .is_some_and(|field| field == FRAME_TYPE.to_le_bytes())
}

/// The binding alias an envelope names (its `session_id` and `stream_id`
/// at offsets 12 and 16), read only to find the binding whose key opens
/// it; `None` for a datagram too short to hold them.
pub(crate) fn envelope_alias(bytes: &[u8]) -> Option<Alias> {
    let session_id = i32::from_le_bytes(bytes.get(12..16)?.try_into().ok()?);
    let stream_id = i32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?);
    Some(Alias {
        session_id,
        stream_id,
    })
}

/// The inner frame of an envelope that can hold a reply to a receiver, by its
/// length and frame type; `None` for any other datagram.
pub(crate) fn envelope_reply(bytes: &[u8]) -> Option<&[u8]> {
    use karyos_protocol::frame::FrameType;
    use karyos_protocol::protection::hmac_sha256::{HEADER_LEN, TAG_LEN};

    let end = bytes.len().checked_sub(TAG_LEN)?;
    let frame = bytes
        .get(HEADER_LEN..end)
        .filter(|frame| frame.len() <= karyos_protocol::network::MAX_CONTROL_LENGTH)?;
    let frame_type = u16::from_le_bytes(frame.get(6..8)?.try_into().ok()?);
    let reply = [FrameType::Err.code(), FrameType::Rttm.code()].contains(&frame_type);
    reply.then_some(frame)
}

/// The process's monotonic clock in nanoseconds, for the in-band epoch
/// overlap (H8 finding 7): a wall clock correction never moves it back.
/// After about 584 years it reads the last tick, which ends every overlap.
pub(crate) fn monotonic_ns() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// The authorities of the signed domains a key set names (H8 finding 4):
/// for each configured `key_id` in `applied`, the highest file that now
/// verifies, as an [`crate::signed_control::Authority`]. Returns the new
/// list only when it differs from the one `applied` records, which it then
/// updates; a key no longer named, or a file that is no authority key, is
/// left out (fail closed).
pub(crate) fn authorities_for(
    keys: &dyn KeySet,
    applied: &mut [(u32, Option<u32>)],
) -> Option<Vec<crate::signed_control::Authority>> {
    let mut changed = false;
    let mut authorities = Vec::with_capacity(applied.len());
    for (key_id, epoch) in applied.iter_mut() {
        let file = keys
            .verifying(*key_id)
            .into_iter()
            .flatten()
            .max_by_key(|file| file.file_epoch);
        let authority = file.and_then(|file| {
            crate::signed_control::Authority::from_file(file)
                .ok()
                .map(|authority| (file.file_epoch, authority))
        });
        let now = authority.as_ref().map(|(epoch, _)| *epoch);
        if now != *epoch {
            changed = true;
            *epoch = now;
        }
        authorities.extend(authority.map(|(_, authority)| authority));
    }
    changed.then_some(authorities)
}

/// Authenticated multicast with real group keys (ADR-0129).
#[cfg(test)]
mod mc_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use karyos_protocol::network::{Alias, Identity};

    use super::super::super::control::ControlSeal;
    use super::{ImageAuth, authorities_for};
    use crate::wire_auth::{ENVELOPE_LEN, FixedKeys, Party, Sealer};
    use crate::wire_keys::KeyFile;

    const ALIAS: Alias = Alias {
        session_id: 5,
        stream_id: 6,
    };

    const IDENTITY: Identity = Identity {
        driver_id: [1, 2],
        registration_id: 3,
        incarnation: 1,
    };

    fn channel(epoch: u32) -> KeyFile {
        crate::wire_keys::parse(
            &format!("3-{epoch}.key"),
            format!("format=karyos-wire-key-v1\nkey_id=3\nfile_epoch={epoch}\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n").as_bytes(),
        )
        .unwrap()
    }

    fn pairwise(epoch: u32) -> KeyFile {
        crate::wire_keys::parse(
            &format!("9-{epoch}.key"),
            format!("format=karyos-wire-key-v1\nkey_id=9\nfile_epoch={epoch}\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n").as_bytes(),
        )
        .unwrap()
    }

    const SENDER: Party = Party::Sender {
        identity: IDENTITY,
        lane_count: 1,
        receiver_boot_id: [7, 8],
        nonce: [9, 9],
    };

    const RECEIVER: Party = Party::Receiver {
        identity: IDENTITY,
        receiver_boot_id: [7, 8],
        receiver_id: 66,
    };

    fn image() -> ImageAuth {
        let mut auth =
            ImageAuth::new([&channel(1)], &pairwise(1), SENDER, RECEIVER, ALIAS).unwrap();
        auth.set_clock(|| 1_000);
        auth
    }

    fn sealed(sealer: &mut Sealer) -> Vec<u8> {
        let mut bytes = vec![0u8; 8 + ENVELOPE_LEN];
        let length = sealer.seal(&mut bytes, 8).unwrap();
        bytes.truncate(length);
        bytes
    }

    /// H8 finding 4: once its pairwise file no longer signs (a reload that
    /// rotated or revoked it, or a disabled store), an image's sealer is
    /// withdrawn for every holder: a clone kept elsewhere, as a cached
    /// SESSION_ABORT_ACK resend keeps one, seals nothing either, and it
    /// stays withdrawn when the key returns.
    #[test]
    fn a_reload_withdraws_an_images_sealer_for_every_holder() {
        let mut auth = image();
        let mut held = auth.sealer();
        let mut buffer = [0u8; 8 + ENVELOPE_LEN];
        assert!(held.seal_control(&mut buffer, 8).is_some());
        // The same key set: nothing changes.
        auth.apply_keys(&FixedKeys {
            files: vec![channel(1), pairwise(1)],
        });
        assert!(!auth.withdrawn());
        assert!(held.seal_control(&mut buffer, 8).is_some());
        // Epoch 1 revoked while epoch 2 signs: it no longer verifies.
        auth.apply_keys(&FixedKeys {
            files: vec![channel(1), pairwise(2)],
        });
        assert!(auth.withdrawn());
        assert!(held.seal_control(&mut buffer, 8).is_none());
        assert!(auth.sealer().seal_control(&mut buffer, 8).is_none());
        auth.apply_keys(&FixedKeys {
            files: vec![channel(1), pairwise(1)],
        });
        assert!(held.seal_control(&mut buffer, 8).is_none());
    }

    /// H8 finding 4: a disabled store names no key: the image's verifier
    /// verifies nothing and its sealer is withdrawn.
    #[test]
    fn a_disabled_store_stops_an_image() {
        let mut auth = image();
        let mut sender = Sealer::new(&channel(1), SENDER, ALIAS).unwrap();
        let first = sealed(&mut sender);
        let now = auth.now();
        assert!(auth.check(&first, now).is_ok());
        auth.apply_keys(&FixedKeys::default());
        assert!(auth.withdrawn());
        let next = sealed(&mut sender);
        assert!(auth.check(&next, now).is_err());
    }

    /// H8 finding 4: the trusted authorities follow the key set: a key no
    /// longer named is dropped, and an unchanged set asks for no change
    /// (so the digest cache is kept).
    #[test]
    fn the_authorities_follow_the_key_set() {
        let mut applied = vec![(10_u32, Some(1_u32))];
        let changed = authorities_for(&FixedKeys::default(), &mut applied);
        assert_eq!(changed.map(|list| list.len()), Some(0));
        assert_eq!(applied, vec![(10, None)]);
        assert!(authorities_for(&FixedKeys::default(), &mut applied).is_none());
    }

    /// H8 finding 4: a queued copy of the RSP_SETUP proof is bound to the
    /// applied key generation: it seals while the keys stay as they were,
    /// and nothing once they change.
    #[test]
    fn a_queued_rsp_proof_seals_nothing_after_a_key_change() {
        use std::sync::Arc;

        use super::SubscriptionAuth;
        use crate::wire_auth::KeyGeneration;

        let auth = SubscriptionAuth::new(
            crate::agents::EndpointId(1),
            ALIAS,
            &channel(1),
            &pairwise(1),
            66,
        )
        .unwrap();
        let generation = Arc::new(KeyGeneration::default());
        let same = || FixedKeys {
            files: vec![channel(1), pairwise(1)],
        };
        generation.observe(&same());
        let mut queued = auth.rsp_sealer(ALIAS).bound_to(&generation);
        let mut buffer = [0u8; 8 + ENVELOPE_LEN];
        assert!(queued.seal_control(&mut buffer, 8).is_some());
        assert!(!generation.observe(&same()), "unchanged");
        assert!(queued.seal_control(&mut buffer, 8).is_some());
        assert!(generation.observe(&FixedKeys {
            files: vec![channel(1)],
        }));
        assert!(queued.seal_control(&mut buffer, 8).is_none());
    }
}
