// SPDX-License-Identifier: Apache-2.0

//! The wire authentication of a publication's sender frames: domain 1 of
//! the profile (`quantstratum-docs:
//! karyos/adr/0086-wire-authentication-profile-v1.md` sections 2, 5 and 6;
//! part of quantstratum/karyos#648).
//!
//! An authenticated publication seals every datagram its sender path
//! writes (DATA batches, PAD and ABORTED records, heartbeats, EOS and
//! repairs) with one [`Sealer`], so every transmission, a retransmission
//! included, takes a fresh envelope sequence of one key. Until the
//! establishment installs the session's sealer it sends nothing, and a
//! sealer that can seal no more stops it: fail closed. The log's frames
//! keep the inner budget; the datagram adds [`ENVELOPE_LEN`] bytes. The
//! network admission sizes the log at the channel MTU less the envelope
//! and gives the sender the channel MTU back (section 5).
//!
//! A manual multi-destination publication is protected per destination
//! (karyos#649; SPEC.md section 6, ADR-0114 section 5): each destination
//! is a receiver with its own establishment, so each fan-out target holds
//! its own sealer slot, and the publication's own slot only marks the
//! class (pending, never sealing). A routed or dynamic publication still
//! refuses protection.
//!
//! The `encrypted` class (ADR-0114, karyos#650) rides the same slot: an
//! encrypted publication waits in [`SenderAuth::EncPending`] until its
//! establishment installs the session's [`EncSealer`] (domain 1), which
//! rolls its `party_epoch` before any budget of the profile is reached;
//! every datagram grows by the encrypted envelope, 84 bytes. It never
//! falls back to bare or authenticated datagrams.

use thiserror::Error;

use super::Outbound;
use crate::embedded::StreamTerms;
use crate::wire_auth::{ENVELOPE_LEN, Sealer};
use crate::wire_enc::{DatagramSeal, EncSealer};
use karyos_protocol::protection::aes_gcm_siv::{
    Domain as EncDomain, ENVELOPE_LEN as ENC_ENVELOPE_LEN,
};

/// How a publication's sender frames are authenticated.
#[derive(Debug, Default)]
pub(crate) enum SenderAuth {
    /// A trusted channel: datagrams leave bare.
    #[default]
    Off,
    /// Authenticated, waiting for its session key: nothing leaves.
    Pending,
    /// Authenticated under the session's sealer.
    Sealing(Box<Sealer>),
    /// Encrypted, waiting for its session key: nothing leaves.
    EncPending,
    /// Encrypted under the session's domain 1 sealer.
    Encrypting(Box<EncSealer>),
}

/// Why a publication cannot be authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthUnsupported {
    /// It has several destinations or paths (ADR-0086 open point 6;
    /// karyos#649).
    #[error("only a unicast single-path publication can be authenticated")]
    NotUnicast,
    /// A sealer for a publication that was never made authenticated.
    #[error("the publication is not authenticated")]
    NotAuthenticated,
    /// The publication has already staged or sent bare datagrams: it
    /// must be authenticated from its creation, before any traffic.
    #[error("the publication already sent bare datagrams")]
    Started,
    /// A second sealer for the establishment already keyed: it would
    /// restart the envelope sequence under the same key.
    #[error("the establishment is already keyed")]
    SameEstablishment,
}

impl SenderAuth {
    /// Bytes each datagram grows by.
    pub(crate) fn envelope(&self) -> usize {
        match self {
            Self::Off => 0,
            Self::Pending | Self::Sealing(_) => ENVELOPE_LEN,
            Self::EncPending | Self::Encrypting(_) => ENC_ENVELOPE_LEN,
        }
    }

    /// Whether one more datagram can leave: always on a trusted channel,
    /// only with a sealer that can still seal on an authenticated one.
    pub(crate) fn ready(&self) -> bool {
        match self {
            Self::Off => true,
            Self::Pending | Self::EncPending => false,
            Self::Sealing(sealer) => sealer.can_seal(),
            // It rolls its epoch itself; a seal it refuses sends nothing.
            // A withdrawn sealer (H8 finding 4) seals nothing.
            Self::Encrypting(sealer) => !sealer.is_withdrawn(),
        }
    }

    /// Seals the first `frames` bytes of `datagram`, which has room for
    /// the envelope, and returns the length to send: `frames` itself on a
    /// trusted channel. `None` when it cannot be sealed; nothing may then
    /// be sent.
    pub(crate) fn seal(&mut self, datagram: &mut [u8], frames: usize) -> Option<usize> {
        match self {
            Self::Off => Some(frames),
            Self::Pending | Self::EncPending => None,
            // Nothing authenticated is sealed while the VM generation
            // fence is held (H8 R3-6).
            Self::Sealing(_) | Self::Encrypting(_)
                if crate::wire_enc::vm_generation::quiesced() =>
            {
                None
            }
            Self::Sealing(sealer) => sealer.seal(datagram, frames).ok(),
            Self::Encrypting(sealer) => sealer.seal(datagram, frames).ok(),
        }
    }

    /// The sealer of either class, if one is installed: repairs are sealed
    /// under it like every other datagram.
    pub(crate) fn sealer(&mut self) -> Option<&mut (dyn DatagramSeal + 'static)> {
        match self {
            Self::Sealing(sealer) => Some(&mut **sealer),
            Self::Encrypting(sealer) => Some(&mut **sealer),
            Self::Off | Self::Pending | Self::EncPending => None,
        }
    }
}

impl SenderAuth {
    /// Whether a sealer of either class is installed and not withdrawn.
    fn live(&self) -> bool {
        match self {
            Self::Sealing(sealer) => !sealer.is_withdrawn(),
            Self::Encrypting(sealer) => !sealer.is_withdrawn(),
            Self::Off | Self::Pending | Self::EncPending => false,
        }
    }
}

impl<T: StreamTerms> Outbound<T> {
    /// The provenance a datagram sealed now carries (H8 R5-03).
    pub(super) fn seal_stamp(&self) -> super::SealStamp {
        super::SealStamp {
            vm: crate::wire_enc::vm_generation::generation(),
            sealer: self.sealer_epoch,
        }
    }

    /// Its sealer was withdrawn, retired or replaced: every head sealed
    /// before is obsolete and never reaches the backend (H8 R5-03).
    fn obsolete_sealed(&mut self) {
        self.sealer_epoch = self.sealer_epoch.wrapping_add(1);
    }

    /// Makes the publication authenticated: from now on it sends nothing
    /// until [`Outbound::install_sealer`] gives it the session's key. The
    /// network admission sizes its log for the inner budget, the channel
    /// MTU less [`ENVELOPE_LEN`], and gives it the channel MTU: a frame
    /// larger than the budget is a read error, never a datagram over the
    /// MTU.
    ///
    /// # Errors
    ///
    /// [`AuthUnsupported::NotUnicast`] for a multi-destination, dynamic or
    /// routed publication; nothing changes.
    pub fn require_auth(&mut self) -> Result<(), AuthUnsupported> {
        // A dynamic publication is authenticated per registrant, through
        // its fan-out targets (ADR-0130).
        if self.routed.is_some() || (self.registration.is_some() && self.fanout.is_none()) {
            return Err(AuthUnsupported::NotUnicast);
        }
        match self.auth {
            SenderAuth::Off => {}
            SenderAuth::Pending | SenderAuth::Sealing(_) => return Ok(()),
            // An encrypted publication never changes class.
            SenderAuth::EncPending | SenderAuth::Encrypting(_) => {
                return Err(AuthUnsupported::Started);
            }
        }
        // Nothing bare may be queued or sent before: a staged datagram
        // would still leave unsealed (ADR-0086 section 2).
        let staged = self.tracks.iter().any(|track| !track.staged.is_empty())
            || (0..self.readers.len()).any(|lane| self.sender.pending(lane).unwrap_or(0) > 0);
        if self.counters.staged > 0 || staged {
            return Err(AuthUnsupported::Started);
        }
        if let Some(repair) = self.repair.as_deref_mut() {
            repair.reserve_envelope(ENVELOPE_LEN);
        }
        if let Some(fanout) = self.fanout.as_deref_mut() {
            fanout.set_protected(false);
        }
        self.auth = SenderAuth::Pending;
        Ok(())
    }

    /// Installs the session's sealer, made at establishment. A
    /// re-establishment (a new receiver boot id or nonce) derives a new
    /// key and replaces it; the same establishment keeps the installed one
    /// and its envelope sequence.
    ///
    /// # Errors
    ///
    /// [`AuthUnsupported::NotAuthenticated`] unless
    /// [`Outbound::require_auth`] was called first, and
    /// [`AuthUnsupported::SameEstablishment`] for a sealer of the
    /// establishment already installed, or of another domain.
    pub fn install_sealer(&mut self, sealer: Sealer) -> Result<(), AuthUnsupported> {
        match &self.auth {
            SenderAuth::Off => return Err(AuthUnsupported::NotAuthenticated),
            SenderAuth::Sealing(current) if current.party() == sealer.party() => {
                return Err(AuthUnsupported::SameEstablishment);
            }
            SenderAuth::Pending | SenderAuth::Sealing(_) => {}
            SenderAuth::EncPending | SenderAuth::Encrypting(_) => {
                return Err(AuthUnsupported::NotAuthenticated);
            }
        }
        if sealer.domain() != karyos_protocol::protection::hmac_sha256::Domain::Data {
            return Err(AuthUnsupported::SameEstablishment);
        }
        self.obsolete_sealed();
        self.auth = SenderAuth::Sealing(Box::new(sealer));
        Ok(())
    }

    /// Where its authenticated session sealer seals next (file epoch,
    /// `party_epoch`, `envelope_seq`); `None` without one. An authenticated
    /// multicast ANSWER states it as its floor (ADR-0129 decision 4).
    pub(crate) fn sealer_position(&self) -> Option<(u32, u8, u64)> {
        match &self.auth {
            SenderAuth::Sealing(sealer) => Some(sealer.position()),
            _ => None,
        }
    }

    /// Binds the publication to its role's key `fence` (H8 R3-1).
    pub(crate) fn set_key_fence(&mut self, fence: std::sync::Arc<crate::wire_auth::KeyGeneration>) {
        self.key_fence = Some(fence);
    }

    /// Whether its role's key fence admits the sender now; always without
    /// one.
    pub(crate) fn fence_admits(&self) -> bool {
        self.key_fence
            .as_ref()
            .is_none_or(|fence| fence.admits_now(crate::wire_auth::Side::Sender))
    }

    /// Whether one more datagram can leave: a trusted one always, an
    /// authenticated or encrypted one with a sealer that can seal and
    /// while the key fence admits it (H8 R3-1: a stale or unapplied key
    /// view stops it at the point of use).
    pub(crate) fn auth_ready(&self) -> bool {
        self.auth.ready() && (matches!(self.auth, SenderAuth::Off) || self.fence_admits())
    }

    /// Lends the installed sealer, to seal one of the publication's
    /// sender controls (PATH_HB, ERR, RTTM REPLY) in domain 1 under the
    /// same envelope sequence as its DATA; [`Outbound::return_sealer`]
    /// gives it back. `None` while no sealer is installed. Moves a box:
    /// allocates nothing.
    pub(crate) fn lend_sealer(&mut self) -> Option<Box<Sealer>> {
        if !self.fence_admits() {
            return None;
        }
        match core::mem::replace(&mut self.auth, SenderAuth::Pending) {
            SenderAuth::Sealing(sealer) => Some(sealer),
            other => {
                self.auth = other;
                None
            }
        }
    }

    /// Gives back the sealer [`Outbound::lend_sealer`] lent.
    pub(crate) fn return_sealer(&mut self, sealer: Box<Sealer>) {
        if matches!(self.auth, SenderAuth::Pending) {
            self.auth = SenderAuth::Sealing(sealer);
        }
    }

    /// Applies the key store's current key set to the installed session
    /// sealer of either class (H8 finding 4, ADR-0086 section 7). An
    /// authenticated one is kept while its channel
    /// file signs; on a routine file epoch rotation, while its own file
    /// still verifies through the overlap, re-keyed to the new signing
    /// file under the same establishment (no re-establishment; the new key
    /// starts its own sequence); otherwise (revoked, expired, no longer
    /// verifying, or the store disabled) withdrawn, its key erased in
    /// place. A withdrawn one stays installed as a tombstone (H8 N1): it
    /// seals nothing, does not come back if its file does, and a sealer of
    /// the same establishment (party) is refused, so no sequence restarts
    /// under its key; only a new establishment, with new key derivation
    /// inputs, replaces it.
    pub(crate) fn follow_keys(&mut self, keys: &dyn crate::wire_auth::KeySet) {
        // Each destination's own sealer follows the keys as the
        // publication's would (karyos#649).
        if let Some(fanout) = self.fanout.as_deref_mut() {
            for (auth, epoch) in fanout.sealer_slots() {
                if follow_one(auth, keys) {
                    *epoch = epoch.wrapping_add(1);
                }
            }
        }
        let live = self.auth.live();
        let mut rekeyed = false;
        match &mut self.auth {
            SenderAuth::Sealing(sealer) => {
                let before = sealer.key_ref();
                sealer.follow(keys);
                rekeyed = sealer.key_ref() != before;
            }
            // An encrypted publication's domain 1 sealer: withdrawn, its
            // key erased in place, once its key epoch is revoked or
            // expired. It stays installed as a tombstone: it seals nothing,
            // and a sealer of the same establishment (salt) is refused, so
            // no sequence ever restarts under its key; only a new
            // establishment replaces it.
            SenderAuth::Encrypting(sealer) => sealer.apply_keys(keys),
            SenderAuth::Off | SenderAuth::Pending | SenderAuth::EncPending => {}
        }
        // A withdrawal makes what it sealed obsolete, and so does a routine
        // re-key (H8 R6-01): a head sealed under the predecessor file would
        // otherwise keep a current stamp, and a later view revoking that
        // file while the re-keyed sealer stays live would not stop it. The
        // obsolete heads are returned unsent; the endpoint reset rewinds a
        // reliable lane, so their data leaves sealed under the new file.
        if (live && !self.auth.live()) || rekeyed {
            self.obsolete_sealed();
        }
    }

    /// Whether an installed authenticated sealer still seals (tests): a
    /// withdrawn one stays installed as a tombstone.
    #[cfg(test)]
    pub(crate) fn sealer_live(&self) -> bool {
        matches!(&self.auth, SenderAuth::Sealing(sealer) if sealer.can_seal())
    }

    /// Moves the installed session sealer to in-band `party_epoch` at
    /// `seq` (tests).
    #[cfg(test)]
    pub(crate) fn jump_sealer(&mut self, party_epoch: u8, seq: u64) {
        if let SenderAuth::Sealing(sealer) = &mut self.auth {
            sealer.jump_to(party_epoch, seq);
        }
    }

    /// The installed session sealer's in-band epoch and key file (tests).
    #[cfg(test)]
    pub(crate) fn sealer_keys(&self) -> Option<(u8, (u32, u32))> {
        match &self.auth {
            SenderAuth::Sealing(sealer) => Some((sealer.party_epoch(), sealer.key_ref())),
            _ => None,
        }
    }

    /// The installed sealer's party (tests).
    #[cfg(test)]
    pub(crate) fn sealer_party(&self) -> Option<crate::wire_auth::Party> {
        match &self.auth {
            SenderAuth::Sealing(sealer) => Some(sealer.party()),
            SenderAuth::Off
            | SenderAuth::Pending
            | SenderAuth::EncPending
            | SenderAuth::Encrypting(_) => None,
        }
    }

    /// Makes the publication encrypted (ADR-0114): from now on it sends
    /// nothing until `Outbound::install_enc_sealer` gives it the
    /// session's domain 1 key. Its log must be sized for the encrypted
    /// inner budget, the channel MTU (at most 1408) less the 84-byte
    /// envelope.
    ///
    /// # Errors
    ///
    /// [`AuthUnsupported::NotUnicast`] for a multi-destination, dynamic or
    /// routed publication, and [`AuthUnsupported::Started`] once anything
    /// was staged or sent bare, or the publication is already of another
    /// class; nothing changes.
    pub fn require_enc(&mut self) -> Result<(), AuthUnsupported> {
        // A dynamic publication is encrypted per registrant, through its
        // fan-out targets (ADR-0130).
        if self.routed.is_some() || (self.registration.is_some() && self.fanout.is_none()) {
            return Err(AuthUnsupported::NotUnicast);
        }
        match self.auth {
            SenderAuth::EncPending | SenderAuth::Encrypting(_) => return Ok(()),
            SenderAuth::Pending | SenderAuth::Sealing(_) => return Err(AuthUnsupported::Started),
            SenderAuth::Off => {}
        }
        let staged = self.tracks.iter().any(|track| !track.staged.is_empty())
            || (0..self.readers.len()).any(|lane| self.sender.pending(lane).unwrap_or(0) > 0);
        if self.counters.staged > 0 || staged {
            return Err(AuthUnsupported::Started);
        }
        if let Some(repair) = self.repair.as_deref_mut() {
            repair.reserve_envelope(ENC_ENVELOPE_LEN);
        }
        if let Some(fanout) = self.fanout.as_deref_mut() {
            fanout.set_protected(true);
        }
        self.auth = SenderAuth::EncPending;
        Ok(())
    }

    /// The key and party epochs the session's encrypted sealer holds, which
    /// its ENC ANSWER states (H8-06).
    pub(crate) fn enc_epochs(&self) -> Option<(u32, u16)> {
        match &self.auth {
            SenderAuth::Encrypting(sealer) => {
                Some((sealer.context().key_epoch, sealer.context().party_epoch))
            }
            _ => None,
        }
    }

    /// Lends the installed encrypted sealer, to seal one of the
    /// publication's sender controls in domain 1 under the same envelope
    /// sequence as its DATA; [`Outbound::return_enc_sealer`] gives it back.
    /// Moves a box: allocates nothing.
    pub(crate) fn lend_enc_sealer(&mut self) -> Option<Box<EncSealer>> {
        if !self.fence_admits() {
            return None;
        }
        match core::mem::replace(&mut self.auth, SenderAuth::EncPending) {
            SenderAuth::Encrypting(sealer) => Some(sealer),
            other => {
                self.auth = other;
                None
            }
        }
    }

    /// Gives back the sealer [`Outbound::lend_enc_sealer`] lent.
    pub(crate) fn return_enc_sealer(&mut self, sealer: Box<EncSealer>) {
        if matches!(self.auth, SenderAuth::EncPending) {
            self.auth = SenderAuth::Encrypting(sealer);
        }
    }

    /// Moves the session's encrypted sealer `count` epochs on, as its
    /// budgets would (tests).
    #[cfg(test)]
    pub(crate) fn roll_enc_epochs(&mut self, count: u16) {
        if let SenderAuth::Encrypting(sealer) = &mut self.auth {
            for _ in 0..count {
                sealer.roll_now();
            }
        }
    }

    /// Whether [`Outbound::install_enc_sealer`] would install `sealer`,
    /// changing nothing (H8-25).
    pub(crate) fn admits_enc_sealer(&self, sealer: &EncSealer) -> bool {
        let state = match &self.auth {
            SenderAuth::EncPending => true,
            SenderAuth::Encrypting(current) => current.context().salt != sealer.context().salt,
            SenderAuth::Off | SenderAuth::Pending | SenderAuth::Sealing(_) => false,
        };
        state && sealer.domain() == EncDomain::Sender
    }

    /// Installs the session's domain 1 sealer of an encrypted publication,
    /// made at establishment. A new binding replaces it; its own sealer
    /// is never installed twice, so no envelope sequence restarts under
    /// one key.
    ///
    /// # Errors
    ///
    /// [`AuthUnsupported::NotAuthenticated`] unless
    /// [`Outbound::require_enc`] was called first, and
    /// [`AuthUnsupported::SameEstablishment`] for a sealer of the
    /// establishment already installed, or of another domain.
    pub(crate) fn install_enc_sealer(&mut self, sealer: EncSealer) -> Result<(), AuthUnsupported> {
        match &self.auth {
            SenderAuth::EncPending => {}
            SenderAuth::Encrypting(current) if current.context().salt != sealer.context().salt => {}
            SenderAuth::Encrypting(_) => return Err(AuthUnsupported::SameEstablishment),
            SenderAuth::Off | SenderAuth::Pending | SenderAuth::Sealing(_) => {
                return Err(AuthUnsupported::NotAuthenticated);
            }
        }
        if sealer.domain() != EncDomain::Sender {
            return Err(AuthUnsupported::SameEstablishment);
        }
        self.obsolete_sealed();
        self.auth = SenderAuth::Encrypting(Box::new(sealer));
        Ok(())
    }

    /// Drops the session's encrypted sealer, which erases its key and
    /// sequence (ADR-0114 section 10 step 2): the publication stays
    /// encrypted and sends nothing until another is installed. Nothing
    /// changes for a publication of another class.
    pub(crate) fn retire_enc_sealer(&mut self) {
        if matches!(self.auth, SenderAuth::Encrypting(_)) {
            self.obsolete_sealed();
            self.auth = SenderAuth::EncPending;
        }
    }

    /// Takes out and erases the authenticated session sealer (a VM
    /// generation change; karyos#648): the publication sends nothing until
    /// a fresh establishment installs another. Nothing changes for a
    /// publication of another class.
    pub(crate) fn retire_auth_sealer(&mut self) {
        if matches!(self.auth, SenderAuth::Sealing(_)) {
            self.obsolete_sealed();
            self.auth = SenderAuth::Pending;
        }
    }

    /// Whether it is of the authenticated class (not the encrypted one):
    /// it seals under a publication binding, or waits for one.
    pub(crate) fn needs_auth_binding(&self) -> bool {
        matches!(self.auth, SenderAuth::Sealing(_) | SenderAuth::Pending)
    }

    /// Whether the publication is authenticated.
    #[must_use]
    pub fn authenticated(&self) -> bool {
        !matches!(self.auth, SenderAuth::Off)
    }
}

/// Applies `keys` to one sealer slot as [`Outbound::follow_keys`] does to
/// the publication's; true when what it sealed became obsolete (a
/// withdrawal or a re-key).
fn follow_one(auth: &mut SenderAuth, keys: &dyn crate::wire_auth::KeySet) -> bool {
    let live = auth.live();
    let mut rekeyed = false;
    match auth {
        SenderAuth::Sealing(sealer) => {
            let before = sealer.key_ref();
            sealer.follow(keys);
            rekeyed = sealer.key_ref() != before;
        }
        SenderAuth::Encrypting(sealer) => sealer.apply_keys(keys),
        SenderAuth::Off | SenderAuth::Pending | SenderAuth::EncPending => {}
    }
    (live && !auth.live()) || rekeyed
}

/// Installs `sealer` in an authenticated slot under
/// [`Outbound::install_sealer`]'s rules.
fn install_into(auth: &mut SenderAuth, sealer: Sealer) -> Result<(), AuthUnsupported> {
    match &*auth {
        SenderAuth::Off => return Err(AuthUnsupported::NotAuthenticated),
        SenderAuth::Sealing(current) if current.party() == sealer.party() => {
            return Err(AuthUnsupported::SameEstablishment);
        }
        SenderAuth::Pending | SenderAuth::Sealing(_) => {}
        SenderAuth::EncPending | SenderAuth::Encrypting(_) => {
            return Err(AuthUnsupported::NotAuthenticated);
        }
    }
    if sealer.domain() != karyos_protocol::protection::hmac_sha256::Domain::Data {
        return Err(AuthUnsupported::SameEstablishment);
    }
    *auth = SenderAuth::Sealing(Box::new(sealer));
    Ok(())
}

/// Whether an encrypted slot would take `sealer` under
/// [`Outbound::install_enc_sealer`]'s rules.
fn admits_enc(auth: &SenderAuth, sealer: &EncSealer) -> bool {
    let state = match auth {
        SenderAuth::EncPending => true,
        SenderAuth::Encrypting(current) => current.context().salt != sealer.context().salt,
        SenderAuth::Off | SenderAuth::Pending | SenderAuth::Sealing(_) => false,
    };
    state && sealer.domain() == EncDomain::Sender
}

impl<T: StreamTerms> Outbound<T> {
    /// Binds a protected multi-destination publication's destinations to
    /// their receivers, `(destination, receiver_id)` in configuration
    /// order (karyos#649): only that receiver's establishment installs a
    /// destination's sealer.
    pub(crate) fn key_destinations(&mut self, receivers: &[(std::net::SocketAddr, u64)]) {
        if let Some(fanout) = self.fanout.as_deref_mut() {
            fanout.key_destinations(receivers);
        }
    }

    /// Whether a verified control of `receiver_id` arriving from `source`
    /// may act on this publication (karyos#649): always on a publication
    /// that is not protected per destination; on one that is, only when
    /// `source` is the destination bound to that receiver, so no
    /// receiver's SM, NAK or RTTM, sealed under its own key, drives
    /// another destination's flow control or repairs.
    pub(crate) fn admits_control_from(
        &self,
        source: std::net::SocketAddr,
        receiver_id: u64,
    ) -> bool {
        match self.fanout.as_deref().filter(|fanout| fanout.protected()) {
            None => true,
            Some(fanout) => fanout.receiver_at(source) == Some(receiver_id),
        }
    }

    /// Whether its sends go to several destinations, each with its own
    /// sealer.
    pub(crate) fn seals_per_destination(&self) -> bool {
        self.fanout
            .as_deref()
            .is_some_and(|fanout| fanout.protected())
    }

    /// Installs `sealer`, the domain 1 sealer of `receiver_id`'s
    /// establishment answered at `destination`: on a protected
    /// multi-destination publication into that destination's own slot,
    /// and only when the destination is bound to that receiver
    /// (karyos#649); otherwise as [`Outbound::install_sealer`].
    ///
    /// # Errors
    ///
    /// As [`Outbound::install_sealer`]; [`AuthUnsupported::NotUnicast`]
    /// when no destination at `destination` is bound to `receiver_id`.
    pub(crate) fn install_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
        receiver_id: u64,
        sealer: Sealer,
    ) -> Result<(), AuthUnsupported> {
        if !self.seals_per_destination() {
            return self.install_sealer(sealer);
        }
        let target = self
            .fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.keyed_target(destination, receiver_id))
            .ok_or(AuthUnsupported::NotUnicast)?;
        install_into(&mut target.auth, sealer)?;
        target.sealer_epoch = target.sealer_epoch.wrapping_add(1);
        Ok(())
    }

    /// Whether [`Outbound::install_enc_sealer_to`] would install `sealer`,
    /// changing nothing.
    pub(crate) fn admits_enc_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
        receiver_id: u64,
        sealer: &EncSealer,
    ) -> bool {
        if !self.seals_per_destination() {
            return self.admits_enc_sealer(sealer);
        }
        self.fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.keyed_target(destination, receiver_id))
            .is_some_and(|target| admits_enc(&target.auth, sealer))
    }

    /// [`Outbound::install_sealer_to`] for an encrypted publication's
    /// domain 1 sealer.
    ///
    /// # Errors
    ///
    /// As [`Outbound::install_enc_sealer`]; [`AuthUnsupported::NotUnicast`]
    /// when no destination at `destination` is bound to `receiver_id`.
    pub(crate) fn install_enc_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
        receiver_id: u64,
        sealer: EncSealer,
    ) -> Result<(), AuthUnsupported> {
        if !self.seals_per_destination() {
            return self.install_enc_sealer(sealer);
        }
        let target = self
            .fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.keyed_target(destination, receiver_id))
            .ok_or(AuthUnsupported::NotUnicast)?;
        if !admits_enc(&target.auth, &sealer) {
            return Err(if matches!(target.auth, SenderAuth::Encrypting(_)) {
                AuthUnsupported::SameEstablishment
            } else {
                AuthUnsupported::NotAuthenticated
            });
        }
        target.auth = SenderAuth::Encrypting(Box::new(sealer));
        target.sealer_epoch = target.sealer_epoch.wrapping_add(1);
        Ok(())
    }

    /// The key and party epochs of the encrypted sealer that seals toward
    /// `destination`: that destination's own on a protected
    /// multi-destination publication.
    pub(crate) fn enc_epochs_to(
        &mut self,
        destination: std::net::SocketAddr,
    ) -> Option<(u32, u16)> {
        if !self.seals_per_destination() {
            return self.enc_epochs();
        }
        match &self.fanout.as_deref_mut()?.target_to(destination)?.auth {
            SenderAuth::Encrypting(sealer) => {
                Some((sealer.context().key_epoch, sealer.context().party_epoch))
            }
            _ => None,
        }
    }

    /// Lends the authenticated sealer that seals toward `destination`, as
    /// [`Outbound::lend_sealer`]: that destination's own on a protected
    /// multi-destination publication.
    pub(crate) fn lend_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
    ) -> Option<Box<Sealer>> {
        if !self.seals_per_destination() {
            return self.lend_sealer();
        }
        if !self.fence_admits() {
            return None;
        }
        let target = self.fanout.as_deref_mut()?.target_to(destination)?;
        match core::mem::replace(&mut target.auth, SenderAuth::Pending) {
            SenderAuth::Sealing(sealer) => Some(sealer),
            other => {
                target.auth = other;
                None
            }
        }
    }

    /// Gives back the sealer [`Outbound::lend_sealer_to`] lent.
    pub(crate) fn return_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
        sealer: Box<Sealer>,
    ) {
        if !self.seals_per_destination() {
            return self.return_sealer(sealer);
        }
        if let Some(target) = self
            .fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.target_to(destination))
            && matches!(target.auth, SenderAuth::Pending)
        {
            target.auth = SenderAuth::Sealing(sealer);
        }
    }

    /// Lends the encrypted sealer that seals toward `destination`, as
    /// [`Outbound::lend_enc_sealer`].
    pub(crate) fn lend_enc_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
    ) -> Option<Box<EncSealer>> {
        if !self.seals_per_destination() {
            return self.lend_enc_sealer();
        }
        if !self.fence_admits() {
            return None;
        }
        let target = self.fanout.as_deref_mut()?.target_to(destination)?;
        match core::mem::replace(&mut target.auth, SenderAuth::EncPending) {
            SenderAuth::Encrypting(sealer) => Some(sealer),
            other => {
                target.auth = other;
                None
            }
        }
    }

    /// Gives back the sealer [`Outbound::lend_enc_sealer_to`] lent.
    pub(crate) fn return_enc_sealer_to(
        &mut self,
        destination: std::net::SocketAddr,
        sealer: Box<EncSealer>,
    ) {
        if !self.seals_per_destination() {
            return self.return_enc_sealer(sealer);
        }
        if let Some(target) = self
            .fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.target_to(destination))
            && matches!(target.auth, SenderAuth::EncPending)
        {
            target.auth = SenderAuth::Encrypting(sealer);
        }
    }

    /// Runs `send` with target `at`'s sealer as the publication's own, so
    /// the unicast send paths (heartbeats, EOS) seal toward that
    /// destination under its key (karyos#649); as `send` alone on a
    /// trusted publication.
    pub(super) fn with_target_auth<R>(
        &mut self,
        at: usize,
        send: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let slot = self
            .fanout
            .as_deref_mut()
            .filter(|fanout| fanout.protected())
            .and_then(|fanout| fanout.sealer_slots().nth(at))
            .map(|(auth, epoch)| (core::mem::take(auth), *epoch));
        let Some((auth, epoch)) = slot else {
            return send(self);
        };
        let own = core::mem::replace(&mut self.auth, auth);
        let own_epoch = core::mem::replace(&mut self.sealer_epoch, epoch);
        let result = send(self);
        let auth = core::mem::replace(&mut self.auth, own);
        let epoch = core::mem::replace(&mut self.sealer_epoch, own_epoch);
        if let Some((slot, slot_epoch)) = self
            .fanout
            .as_deref_mut()
            .and_then(|fanout| fanout.sealer_slots().nth(at))
        {
            *slot = auth;
            *slot_epoch = epoch;
        }
        result
    }
}

#[cfg(test)]
mod fence_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use karyos_protocol::network::{Alias, Identity};

    use super::SenderAuth;
    use crate::wire_auth::{ENVELOPE_LEN, Party, Sealer};
    use crate::wire_enc::VmGenerationWatch;
    use crate::wire_enc::vm_generation::{self, InjectedSignal};

    /// H8 R3-6, the fence alone: an installed DATA sealer seals nothing
    /// while the VM generation fence is held, and seals again once it is
    /// released. No key view is involved at this point.
    #[test]
    fn a_held_fence_seals_no_data() {
        let channel = crate::wire_keys::parse(
            "3-1.key",
            b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n",
        )
        .unwrap();
        let alias = Alias {
            session_id: 5,
            stream_id: 6,
        };
        let party = Party::Sender {
            identity: Identity {
                driver_id: [1, 2],
                registration_id: 3,
                incarnation: 1,
            },
            lane_count: 1,
            receiver_boot_id: [4, 4],
            nonce: [5, 5],
        };
        let mut auth = SenderAuth::Sealing(Box::new(Sealer::new(&channel, party, alias).unwrap()));
        let mut datagram = [0u8; 64 + ENVELOPE_LEN];
        assert!(!vm_generation::quiesced());
        assert!(auth.seal(&mut datagram, 64).is_some(), "seals before");
        // A role that never redraws keeps the fence held.
        vm_generation::register();
        let (signal, injector) = InjectedSignal::new();
        let mut watch = VmGenerationWatch::new(Box::new(signal));
        injector.change();
        assert_eq!(watch.poll(0), 1);
        assert!(vm_generation::quiesced());
        assert!(auth.seal(&mut datagram, 64).is_none(), "nothing sealed");
    }
}
