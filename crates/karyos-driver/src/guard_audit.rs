// SPDX-License-Identifier: Apache-2.0

//! Authenticated replicated guards and their audit import
//! (`quantstratum-docs: karyos/issues/M04-replicated-cluster/075-authenticated-replicated-guards.md`,
//! `karyos/design/replicated-guards-delivery.md` sections 7 and 10,
//! `karyos/adr/0086-wire-authentication-profile-v1.md` section 8,
//! `karyos/adr/0076-authenticated-traffic-under-its-own-capability-gate.md`
//! decision clause 5; quantstratum/karyos#689).
//!
//! The replicated authority of karyos#683 decides a guard's epoch through
//! the Cluster's log. This module is its authenticated half:
//!
//! - **The authority change.** [`ReplicatedAuthority::sign`] turns a
//!   committed epoch of the replicated table into a GUARD STATE signed in
//!   domain 2 under the authority's Ed25519 key. A receiving driver hands
//!   the datagram to [`AuthenticatedGuards::apply`], which verifies it
//!   before [`RemoteGuard::on_state`] sees it: an unsigned, forged,
//!   misbound or foreign datagram is refused with a typed
//!   [`AuthError`] and never moves a guard. Stale reopen rejection, epoch
//!   application and bounded authority loss are then
//!   [`RemoteGuard`]'s rules, reached only through a verified datagram.
//! - **Capture and replay.** Every accepted authority change is kept, as
//!   the signed datagram itself, in a [`GuardAuditLog`] with the time it
//!   applied and its outcome. [`GuardAuditLog::replay`] reruns those
//!   datagrams, in order, through a fresh [`RemoteGuard`] per guard and
//!   reproduces the history: the floor, the phase and each outcome.
//! - **Audit import.** [`GuardAuditLog::export`] writes the log in a
//!   versioned format; [`GuardAuditLog::import`] reads one written
//!   elsewhere and believes nothing in it: each datagram is verified under
//!   the importer's own authority keys, its fields are compared with the
//!   record's, each guard's epochs must rise strictly, and every
//!   transition must replay to the change it records. A forged, altered,
//!   reordered or truncated record refuses the whole import. The one
//!   unsigned claim is a guard's starting floor (its
//!   [`RecordKind::Follow`] record), exposed as
//!   [`Replayed::claimed_start`].
//! - **The profile gate.** Every path above is refused with
//!   [`AuthError::GateClosed`] until the authenticated profile gate has
//!   passed ([`ProfileGate`]; ADR-0076 clause 5: the security gate alone
//!   does not release it, and the replicated authority must exist).
//!
//! The multi-driver effective-close acknowledgement is
//! [`crate::guard_ack::ClusterCloseAck`].
//!
//! Item 36's four tests (`owner-decisions/2026-10-21/decisions.md:187`):
//! stale reopen rejection, epoch application and bounded authority loss
//! are karyos#683's semantically (the driver half and the table) and this
//! module's in their authenticated form; audit import is this module's
//! only. None is claimed by both.

use std::collections::BTreeMap;

use karyos_protocol::network::authenticated::{AuthControl, GuardState, GuardWord};
use karyos_protocol::protection::Rejection;
use karyos_protocol::protection::signed::{
    AuthoritySigner, MAX_BODY_LEN, SIGNATURE_LEN, SignedBinding, SignedDomain, open_signed,
    seal_signed,
};
use thiserror::Error;

use crate::authority::{Ed25519Signer, Ed25519Verifier};
use karyos_protocol::network::Receiver;

use crate::remote_guard::{GuardChange, GuardRefusal, MarkError, MarkStore, Phase, RemoteGuard};
use crate::sessions::NonceSource;

/// The longest signed GUARD datagram: the 32-byte header, the body and the
/// signature.
pub const MAX_DATAGRAM_LEN: usize = 32 + MAX_BODY_LEN + SIGNATURE_LEN;

/// The most records one audit log holds or imports.
pub const MAX_RECORDS: usize = 65_536;

/// The audit format's magic, `KYGA`.
pub const AUDIT_MAGIC: [u8; 4] = *b"KYGA";

/// The audit format's version.
pub const AUDIT_VERSION: u16 = 1;

/// Whether the authenticated profile gate has passed (ADR-0076 clause 5,
/// karyos#648). Until it has, every authenticated guard path is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileGate {
    /// The gate has not passed: everything here is refused.
    #[default]
    Closed,
    /// The gate passed for this profile: the signed-domain profile id
    /// ([`karyos_protocol::protection::signed::PROFILE_ID`]).
    Passed {
        /// The profile the gate passed for.
        profile_id: u8,
    },
}

impl ProfileGate {
    /// The gate as a channel's protection class sets it: passed only for
    /// the authenticated class, which owner decision D56 enabled
    /// (karyos#648); closed for every other class.
    #[must_use]
    pub const fn of(security: &karyos_protocol::channel::Security) -> Self {
        match security {
            karyos_protocol::channel::Security::Authenticated(_) => Self::Passed {
                profile_id: karyos_protocol::protection::signed::PROFILE_ID,
            },
            _ => Self::Closed,
        }
    }

    /// Whether the gate passed for the profile this build signs with.
    #[must_use]
    pub const fn passed(self) -> bool {
        matches!(self, Self::Passed { profile_id } if profile_id == karyos_protocol::protection::signed::PROFILE_ID)
    }

    const fn check(self) -> Result<(), AuthError> {
        if self.passed() {
            Ok(())
        } else {
            Err(AuthError::GateClosed)
        }
    }
}

/// One authority key a driver trusts for authenticated guards.
#[derive(Debug, Clone)]
pub struct TrustedAuthority {
    /// The authority, at least 1.
    pub authority_id: u64,
    /// The authority key file.
    pub key_id: u32,
    /// The key's epoch.
    pub party_epoch: u8,
    /// Its public key.
    pub verifier: Ed25519Verifier,
}

impl TrustedAuthority {
    const fn binding(&self) -> SignedBinding {
        SignedBinding {
            domain: SignedDomain::Guard,
            party_epoch: self.party_epoch,
            session_id: 0,
            stream_id: 0,
            key_id: self.key_id,
        }
    }
}

/// Why an authenticated guard operation was refused. Every refusal
/// changes no guard and records nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// The authenticated profile gate has not passed.
    #[error("the authenticated profile gate has not passed")]
    GateClosed,
    /// The datagram names no trusted authority key.
    #[error("no trusted authority key {key_id}")]
    UnknownKey {
        /// The key the envelope names, if it names one.
        key_id: u32,
    },
    /// The envelope or its signature does not verify: unsigned, forged or
    /// misbound.
    #[error("the GUARD datagram does not verify: {0:?}")]
    Unauthenticated(Rejection),
    /// The verified body is not a GUARD STATE or STATUS, or not the one
    /// expected.
    #[error("the verified body is not the GUARD message expected")]
    NotGuard,
    /// The message names another authority than its key's.
    #[error("authority {named} is not key {key_id}'s authority")]
    Scope {
        /// The authority the STATE names.
        named: u64,
        /// The key that signed it.
        key_id: u32,
    },
    /// The verified message names a guard this driver does not follow.
    #[error("guard {guard_id} of authority {authority_id} is not followed")]
    NotFollowed {
        /// The authority.
        authority_id: u64,
        /// The guard.
        guard_id: u64,
    },
    /// The guard refused the verified message (stale, latched,
    /// recovering, unpersisted, or a nonce it did not draw).
    #[error("the guard refused it: {0:?}")]
    Refused(GuardRefusal),
    /// The epoch cannot be a GUARD word.
    #[error("epoch {0} is not a guard epoch")]
    Epoch(u64),
    /// The audit log is full.
    #[error("the audit log holds {MAX_RECORDS} records")]
    Full,
    /// The guard is already followed.
    #[error("guard {guard_id} of authority {authority_id} is already followed")]
    AlreadyFollowed {
        /// The authority.
        authority_id: u64,
        /// The guard.
        guard_id: u64,
    },
    /// The GUARD message could not be encoded or sealed: a lifetime of 0
    /// or above `MAX_LIFETIME_MS`, or an output too short.
    #[error("the GUARD message could not be sealed")]
    Seal,
}

/// The authenticated authority of a replicated guard table: signs the
/// epochs the table committed.
#[derive(Debug)]
pub struct ReplicatedAuthority {
    gate: ProfileGate,
    authority_id: u64,
    binding: SignedBinding,
    signer: Ed25519Signer,
    seq: u64,
}

impl ReplicatedAuthority {
    /// The authority `authority_id` signing with `signer` under key
    /// `key_id` of epoch `party_epoch`.
    #[must_use]
    pub const fn new(
        gate: ProfileGate,
        authority_id: u64,
        key_id: u32,
        party_epoch: u8,
        signer: Ed25519Signer,
    ) -> Self {
        Self {
            gate,
            authority_id,
            binding: SignedBinding {
                domain: SignedDomain::Guard,
                party_epoch,
                session_id: 0,
                stream_id: 0,
                key_id,
            },
            signer,
            seq: 0,
        }
    }

    /// Signs a GUARD STATE for `guard_id` at the committed `epoch` (odd
    /// closed, even open; an `Open` lives `lifetime_ms`), into `out`, and
    /// returns its length.
    ///
    /// # Errors
    ///
    /// [`AuthError::GateClosed`] before the gate passes;
    /// [`AuthError::Epoch`] for an epoch no word can carry;
    /// [`AuthError::Seal`] for a lifetime out of range or an `out` too
    /// short.
    pub fn sign(
        &mut self,
        guard_id: u64,
        epoch: u64,
        lifetime_ms: u32,
        out: &mut [u8; MAX_DATAGRAM_LEN],
    ) -> Result<usize, AuthError> {
        self.gate.check()?;
        let word = GuardWord::from_epoch(epoch).map_err(|_| AuthError::Epoch(epoch))?;
        // The encoder does not check the lifetime; a receiver's decoder
        // would refuse the STATE, so it is never signed.
        if lifetime_ms == 0
            || lifetime_ms > karyos_protocol::network::authenticated::MAX_LIFETIME_MS
        {
            return Err(AuthError::Seal);
        }
        let body = AuthControl::State(GuardState {
            authority_id: self.authority_id,
            guard_id,
            word,
            lifetime_ms,
        })
        .encode(out)
        .map_err(|_| AuthError::Seal)?;
        self.seq = self.seq.wrapping_add(1);
        seal_signed(
            out,
            body,
            &self.binding,
            self.seq,
            &self.signer as &dyn AuthoritySigner,
        )
        .map_err(|_| AuthError::Seal)
    }

    /// Signs a GUARD STATUS answering `challenge` with the committed
    /// `epoch`, into `out`, and returns its length. The authority's own
    /// challenge checks and budgets are [`crate::guard_authority`]'s.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn answer(
        &mut self,
        challenge: &karyos_protocol::network::authenticated::StatusChallenge,
        epoch: u64,
        out: &mut [u8; MAX_DATAGRAM_LEN],
    ) -> Result<usize, AuthError> {
        self.gate.check()?;
        let word = GuardWord::from_epoch(epoch).map_err(|_| AuthError::Epoch(epoch))?;
        let body = AuthControl::Status(karyos_protocol::network::authenticated::GuardStatus {
            authority_id: self.authority_id,
            guard_id: challenge.guard_id,
            receiver: challenge.receiver,
            nonce: challenge.nonce,
            word,
        })
        .encode(out)
        .map_err(|_| AuthError::Seal)?;
        self.seq = self.seq.wrapping_add(1);
        seal_signed(
            out,
            body,
            &self.binding,
            self.seq,
            &self.signer as &dyn AuthoritySigner,
        )
        .map_err(|_| AuthError::Seal)
    }
}

/// What one audit record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// The driver started following the guard; `epoch` is its durable
    /// mark, and there is no datagram.
    Follow,
    /// A verified GUARD STATE: an authority change.
    State,
    /// A verified GUARD STATUS answering this driver's challenge: a
    /// recovery, a confirmation or a renewal.
    Status,
}

impl RecordKind {
    const fn byte(self) -> u8 {
        match self {
            Self::Follow => 1,
            Self::State => 2,
            Self::Status => 3,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Follow),
            2 => Some(Self::State),
            3 => Some(Self::Status),
            _ => None,
        }
    }
}

/// One captured guard transition: the signed datagram as received, when
/// it applied and what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// What the record is.
    pub kind: RecordKind,
    /// When it applied, in the driver's clock.
    pub at: u64,
    /// The authority.
    pub authority_id: u64,
    /// The guard.
    pub guard_id: u64,
    /// The epoch the datagram carries; the durable mark for
    /// [`RecordKind::Follow`].
    pub epoch: u64,
    /// What the guard did with it; `None` for [`RecordKind::Follow`] and
    /// only for it: a refused datagram is never recorded.
    pub change: Option<GuardChange>,
    /// The signed datagram, the evidence; empty for
    /// [`RecordKind::Follow`].
    pub datagram: Vec<u8>,
}

/// Why an audit import or a replay was refused. Nothing is imported on a
/// refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ImportError {
    /// The authenticated profile gate has not passed.
    #[error("the authenticated profile gate has not passed")]
    GateClosed,
    /// Not an audit log of this format and version, or truncated.
    #[error("malformed audit log at byte {at}")]
    Malformed {
        /// Where reading stopped.
        at: usize,
    },
    /// More records than [`MAX_RECORDS`].
    #[error("more than {MAX_RECORDS} records")]
    TooMany,
    /// A record's datagram does not verify under a trusted key: forged,
    /// altered or unknown.
    #[error("record {index} does not verify: {error}")]
    Forged {
        /// The record, from 0.
        index: usize,
        /// Why.
        error: AuthError,
    },
    /// A record's fields differ from its verified datagram, or its replay
    /// does not reproduce what it records.
    #[error("record {index} differs from its signed datagram or its replay")]
    Mismatch {
        /// The record, from 0.
        index: usize,
    },
    /// A record's time runs backwards, a STATE does not raise its guard's
    /// epoch, or a guard has a transition before it is followed or is
    /// followed twice.
    #[error("record {index} is out of order")]
    OutOfOrder {
        /// The record, from 0.
        index: usize,
    },
}

/// A guard's state after a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replayed {
    /// The authority.
    pub authority_id: u64,
    /// The guard.
    pub guard_id: u64,
    /// The floor the guard was followed from: the exporter's claim, since
    /// a [`RecordKind::Follow`] record carries no signature. Every
    /// transition after it is verified and must replay to its recorded
    /// change, so a false claim can only make an import fail, never make
    /// a signed transition read as refused.
    pub claimed_start: u64,
    /// The floor after the last record.
    pub floor: u64,
    /// The phase after the last record, at its time.
    pub phase: Phase,
}

/// Guard marks in memory for a replay: the floor only rises.
#[derive(Debug, Default)]
struct ReplayMarks(BTreeMap<u64, u64>);

impl MarkStore for ReplayMarks {
    fn load(&self, guard_id: u64) -> Result<u64, MarkError> {
        Ok(self.0.get(&guard_id).copied().unwrap_or(0))
    }

    fn latched(&self, _guard_id: u64) -> Result<bool, MarkError> {
        Ok(false)
    }

    fn persist(&mut self, guard_id: u64, epoch: u64) -> Result<(), MarkError> {
        let held = self.0.entry(guard_id).or_insert(0);
        *held = (*held).max(epoch);
        Ok(())
    }

    fn latch(&mut self, _guard_id: u64) -> Result<(), MarkError> {
        Err(MarkError::Commit)
    }
}

/// The nonce a recorded STATUS answered, drawn again for its replay.
struct Echo(Option<[u64; 2]>);

impl NonceSource for Echo {
    fn nonce(&mut self) -> Option<[u64; 2]> {
        self.0.take()
    }
}

/// The captured, verifiable history of guard transitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardAuditLog {
    records: Vec<AuditRecord>,
}

impl GuardAuditLog {
    /// The records, in the order they applied.
    #[must_use]
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    fn push(&mut self, record: AuditRecord) -> Result<(), AuthError> {
        if self.records.len() >= MAX_RECORDS {
            return Err(AuthError::Full);
        }
        self.records.push(record);
        Ok(())
    }

    /// Replays the records in order: each followed guard starts afresh at
    /// its recorded mark, each STATE is applied at its time, and each
    /// STATUS answers a challenge drawn again with its own nonce at its
    /// time. Every replayed change must equal the recorded one. The
    /// datagrams are not verified here ([`Self::import`] does that).
    ///
    /// # Errors
    ///
    /// [`ImportError::Mismatch`] for a record whose replay differs from
    /// what it records; [`ImportError::OutOfOrder`] for a transition of a
    /// guard not followed yet, or one followed twice.
    pub fn replay(&self) -> Result<Vec<Replayed>, ImportError> {
        // One mark store per authority: a guard id is unique only within
        // its authority, so two authorities' guards never share a floor.
        let mut marks: BTreeMap<u64, ReplayMarks> = BTreeMap::new();
        let mut starts: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        let mut guards: BTreeMap<(u64, u64), RemoteGuard> = BTreeMap::new();
        for (index, record) in self.records.iter().enumerate() {
            let key = (record.authority_id, record.guard_id);
            if record.kind == RecordKind::Follow {
                if guards.contains_key(&key) {
                    return Err(ImportError::OutOfOrder { index });
                }
                marks
                    .entry(key.0)
                    .or_default()
                    .0
                    .insert(record.guard_id, record.epoch);
                starts.insert(key, record.epoch);
                guards.insert(key, RemoteGuard::new(key.0, key.1, record.epoch));
                continue;
            }
            let guard = guards
                .get_mut(&key)
                .ok_or(ImportError::OutOfOrder { index })?;
            let mismatch = ImportError::Mismatch { index };
            let marks = marks.entry(key.0).or_default();
            let control = body_of(&record.datagram).ok_or(mismatch)?;
            let change = match (record.kind, control) {
                (RecordKind::State, AuthControl::State(state)) => {
                    guard.on_state(&state, record.at, marks)
                }
                (RecordKind::Status, AuthControl::Status(status)) => {
                    guard
                        .challenge(status.receiver, record.at, &mut Echo(Some(status.nonce)))
                        .ok_or(mismatch)?;
                    guard.on_status(&status, status.receiver, record.at, marks)
                }
                _ => return Err(mismatch),
            };
            if change.ok() != record.change {
                return Err(mismatch);
            }
        }
        let now = self.records.last().map_or(0, |r| r.at);
        Ok(guards
            .iter()
            .map(|(&(authority_id, guard_id), guard)| Replayed {
                authority_id,
                guard_id,
                claimed_start: starts.get(&(authority_id, guard_id)).copied().unwrap_or(0),
                floor: guard.floor(),
                phase: guard.phase(now),
            })
            .collect())
    }

    /// The log in the audit format: [`AUDIT_MAGIC`], [`AUDIT_VERSION`]
    /// (u16 LE), the record count (u32 LE), then per record the kind
    /// byte, `at`, `authority_id`, `guard_id`, `epoch` (u64 LE), the
    /// change (a byte: 0 none, 1 confirmation due, 2 recovering, 3
    /// closed, 4 open, 5 latched; then the open epoch and its lapse, u64
    /// LE, for open), the datagram length (u16 LE) and the datagram.
    #[must_use]
    pub fn export(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.records.len() * (52 + MAX_DATAGRAM_LEN));
        out.extend_from_slice(&AUDIT_MAGIC);
        out.extend_from_slice(&AUDIT_VERSION.to_le_bytes());
        let count = u32::try_from(self.records.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_le_bytes());
        for record in &self.records {
            out.push(record.kind.byte());
            for field in [
                record.at,
                record.authority_id,
                record.guard_id,
                record.epoch,
            ] {
                out.extend_from_slice(&field.to_le_bytes());
            }
            match record.change {
                None => out.push(0),
                Some(GuardChange::ConfirmationDue) => out.push(1),
                Some(GuardChange::Applied(Phase::Recovering)) => out.push(2),
                Some(GuardChange::Applied(Phase::Closed)) => out.push(3),
                Some(GuardChange::Applied(Phase::Open { epoch, until })) => {
                    out.push(4);
                    out.extend_from_slice(&epoch.to_le_bytes());
                    out.extend_from_slice(&until.to_le_bytes());
                }
                Some(GuardChange::Applied(Phase::Latched)) => out.push(5),
            }
            let len = u16::try_from(record.datagram.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&record.datagram);
        }
        out
    }

    /// Imports an audit log written elsewhere, believing nothing in it:
    /// each transition's datagram must verify under one of `trusted` and
    /// carry the record's kind, authority, guard and epoch; a STATE must
    /// raise its guard's epoch; times must not run backwards; and the
    /// replay must reproduce every recorded change.
    ///
    /// # Errors
    ///
    /// The first [`ImportError`]; nothing is imported.
    pub fn import(
        bytes: &[u8],
        gate: ProfileGate,
        trusted: &[TrustedAuthority],
    ) -> Result<Self, ImportError> {
        if !gate.passed() {
            return Err(ImportError::GateClosed);
        }
        let mut reader = Reader { bytes, at: 0 };
        if reader.take(4)? != AUDIT_MAGIC || reader.u16()? != AUDIT_VERSION {
            return Err(ImportError::Malformed { at: 0 });
        }
        let count = usize::try_from(reader.u32()?).map_err(|_| ImportError::TooMany)?;
        if count > MAX_RECORDS {
            return Err(ImportError::TooMany);
        }
        let mut log = Self {
            records: Vec::with_capacity(count),
        };
        let mut last: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        let mut time = 0_u64;
        for index in 0..count {
            let record = reader.record()?;
            if record.at < time {
                return Err(ImportError::OutOfOrder { index });
            }
            time = record.at;
            if record.kind == RecordKind::Follow {
                if !record.datagram.is_empty() || record.change.is_some() {
                    return Err(ImportError::Mismatch { index });
                }
                log.records.push(record);
                continue;
            }
            if record.change.is_none() {
                return Err(ImportError::Mismatch { index });
            }
            let control = verify(&record.datagram, trusted)
                .map_err(|error| ImportError::Forged { index, error })?;
            let carried = match control {
                AuthControl::State(s) if record.kind == RecordKind::State => {
                    (s.authority_id, s.guard_id, s.word.epoch())
                }
                AuthControl::Status(s) if record.kind == RecordKind::Status => {
                    (s.authority_id, s.guard_id, s.word.epoch())
                }
                _ => return Err(ImportError::Mismatch { index }),
            };
            if carried != (record.authority_id, record.guard_id, record.epoch) {
                return Err(ImportError::Mismatch { index });
            }
            if record.kind == RecordKind::State {
                let previous = last
                    .entry((record.authority_id, record.guard_id))
                    .or_insert(0);
                if record.epoch <= *previous {
                    return Err(ImportError::OutOfOrder { index });
                }
                *previous = record.epoch;
            }
            log.records.push(record);
        }
        if reader.at != bytes.len() {
            return Err(ImportError::Malformed { at: reader.at });
        }
        log.replay()?;
        Ok(log)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ImportError> {
        let end = self
            .at
            .checked_add(len)
            .ok_or(ImportError::Malformed { at: self.at })?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(ImportError::Malformed { at: self.at })?;
        self.at = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ImportError> {
        let at = self.at;
        self.take(N)?
            .try_into()
            .map_err(|_| ImportError::Malformed { at })
    }

    fn u8(&mut self) -> Result<u8, ImportError> {
        self.array().map(u8::from_le_bytes)
    }

    fn u16(&mut self) -> Result<u16, ImportError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, ImportError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, ImportError> {
        self.array().map(u64::from_le_bytes)
    }

    fn record(&mut self) -> Result<AuditRecord, ImportError> {
        let at = self.at;
        let kind = RecordKind::from_byte(self.u8()?).ok_or(ImportError::Malformed { at })?;
        let time = self.u64()?;
        let authority_id = self.u64()?;
        let guard_id = self.u64()?;
        let epoch = self.u64()?;
        let at = self.at;
        let change = match self.u8()? {
            0 => None,
            1 => Some(GuardChange::ConfirmationDue),
            2 => Some(GuardChange::Applied(Phase::Recovering)),
            3 => Some(GuardChange::Applied(Phase::Closed)),
            4 => Some(GuardChange::Applied(Phase::Open {
                epoch: self.u64()?,
                until: self.u64()?,
            })),
            5 => Some(GuardChange::Applied(Phase::Latched)),
            _ => return Err(ImportError::Malformed { at }),
        };
        let len = usize::from(self.u16()?);
        if len > MAX_DATAGRAM_LEN {
            return Err(ImportError::Malformed { at: self.at });
        }
        let datagram = self.take(len)?.to_vec();
        Ok(AuditRecord {
            kind,
            at: time,
            authority_id,
            guard_id,
            epoch,
            change,
            datagram,
        })
    }
}

/// The key id a signed envelope names (header bytes 20 to 23).
fn key_id(datagram: &[u8]) -> Option<u32> {
    datagram
        .get(20..24)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

/// Verifies `datagram` under the trusted key it names and decodes its
/// GUARD STATE or STATUS, checked against that key's authority.
fn verify(datagram: &[u8], trusted: &[TrustedAuthority]) -> Result<AuthControl, AuthError> {
    let named = key_id(datagram).ok_or(AuthError::Unauthenticated(Rejection::Short))?;
    let authority = trusted
        .iter()
        .find(|t| t.key_id == named)
        .ok_or(AuthError::UnknownKey { key_id: named })?;
    let opened = open_signed(datagram, &authority.binding(), &authority.verifier)
        .map_err(AuthError::Unauthenticated)?;
    let body = datagram
        .get(opened.start..opened.start.saturating_add(opened.body))
        .ok_or(AuthError::NotGuard)?;
    let control = AuthControl::decode(body).map_err(|_| AuthError::NotGuard)?;
    let named_authority = match control {
        AuthControl::State(s) => s.authority_id,
        AuthControl::Status(s) => s.authority_id,
        _ => return Err(AuthError::NotGuard),
    };
    if named_authority != authority.authority_id {
        return Err(AuthError::Scope {
            named: named_authority,
            key_id: named,
        });
    }
    Ok(control)
}

/// The control a datagram carries, read without verifying it: for the
/// replay of records already verified.
fn body_of(datagram: &[u8]) -> Option<AuthControl> {
    let body = datagram.get(HEADER..datagram.len().checked_sub(SIGNATURE_LEN)?)?;
    AuthControl::decode(body).ok()
}

/// The signed envelope's header length.
const HEADER: usize = 32;

/// A driver's authenticated view of the replicated guards it follows:
/// verifies every authority message before its guard sees it, and
/// captures each transition.
#[derive(Debug)]
pub struct AuthenticatedGuards {
    gate: ProfileGate,
    trusted: Vec<TrustedAuthority>,
    guards: Vec<RemoteGuard>,
    log: GuardAuditLog,
}

impl AuthenticatedGuards {
    /// Trusting `trusted`, behind `gate`, following no guard yet.
    #[must_use]
    pub const fn new(gate: ProfileGate, trusted: Vec<TrustedAuthority>) -> Self {
        Self {
            gate,
            trusted,
            guards: Vec::new(),
            log: GuardAuditLog {
                records: Vec::new(),
            },
        }
    }

    /// Follows guard `guard_id` of `authority_id` from `now`, loaded from
    /// `marks` ([`RemoteGuard::load`]), and captures it.
    ///
    /// # Errors
    ///
    /// [`AuthError::GateClosed`], [`AuthError::Full`], or
    /// [`AuthError::AlreadyFollowed`].
    pub fn follow(
        &mut self,
        authority_id: u64,
        guard_id: u64,
        now: u64,
        marks: &dyn MarkStore,
    ) -> Result<(), AuthError> {
        self.gate.check()?;
        let now = self.monotonic(now);
        if self.find(authority_id, guard_id).is_some() {
            return Err(AuthError::AlreadyFollowed {
                authority_id,
                guard_id,
            });
        }
        let guard = RemoteGuard::load(authority_id, guard_id, marks);
        self.log.push(AuditRecord {
            kind: RecordKind::Follow,
            at: now,
            authority_id,
            guard_id,
            epoch: guard.floor(),
            change: None,
            datagram: Vec::new(),
        })?;
        self.guards.push(guard);
        Ok(())
    }

    /// The followed guards.
    #[must_use]
    pub fn guards(&self) -> &[RemoteGuard] {
        &self.guards
    }

    /// The captured transitions.
    #[must_use]
    pub const fn audit(&self) -> &GuardAuditLog {
        &self.log
    }

    /// `now`, held at the last captured transition's time if the clock
    /// stepped back. A clock step never refuses a guard change (a close
    /// must always apply); the guard sees, and the log records, this
    /// monotonic time, so the export imports and replays the same.
    fn monotonic(&self, now: u64) -> u64 {
        self.log.records.last().map_or(now, |last| now.max(last.at))
    }

    fn find(&self, authority_id: u64, guard_id: u64) -> Option<usize> {
        self.guards
            .iter()
            .position(|g| (g.authority_id(), g.guard_id()) == (authority_id, guard_id))
    }

    fn guard(&mut self, authority_id: u64, guard_id: u64) -> Result<&mut RemoteGuard, AuthError> {
        let at = self
            .find(authority_id, guard_id)
            .ok_or(AuthError::NotFollowed {
                authority_id,
                guard_id,
            })?;
        self.guards.get_mut(at).ok_or(AuthError::NotFollowed {
            authority_id,
            guard_id,
        })
    }

    /// Starts a challenge round for a followed guard
    /// ([`RemoteGuard::challenge`]).
    ///
    /// # Errors
    ///
    /// [`AuthError::GateClosed`] or [`AuthError::NotFollowed`]; `Ok(None)`
    /// when the guard draws no challenge.
    pub fn challenge(
        &mut self,
        authority_id: u64,
        guard_id: u64,
        receiver: Receiver,
        now: u64,
        nonces: &mut dyn NonceSource,
    ) -> Result<Option<karyos_protocol::network::authenticated::StatusChallenge>, AuthError> {
        self.gate.check()?;
        Ok(self
            .guard(authority_id, guard_id)?
            .challenge(receiver, now, nonces))
    }

    /// Applies a signed authority change, a GUARD STATE, received at
    /// `now`: verified, then handed to its guard, then captured.
    ///
    /// # Errors
    ///
    /// The [`AuthError`]; a refusal captures nothing, and only the
    /// guard's own refusal can have moved it. A `now` before the last
    /// captured transition is held at that transition's time, for the
    /// guard and the record alike.
    pub fn apply(
        &mut self,
        datagram: &[u8],
        now: u64,
        marks: &mut dyn MarkStore,
    ) -> Result<GuardChange, AuthError> {
        self.receive(datagram, None, now, marks)
    }

    /// Applies a signed GUARD STATUS answering this driver's challenge for
    /// `receiver`, received at `now`: verified, then handed to its guard,
    /// then captured.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub fn confirm(
        &mut self,
        datagram: &[u8],
        receiver: Receiver,
        now: u64,
        marks: &mut dyn MarkStore,
    ) -> Result<GuardChange, AuthError> {
        self.receive(datagram, Some(receiver), now, marks)
    }

    fn receive(
        &mut self,
        datagram: &[u8],
        receiver: Option<Receiver>,
        now: u64,
        marks: &mut dyn MarkStore,
    ) -> Result<GuardChange, AuthError> {
        self.gate.check()?;
        if self.log.records.len() >= MAX_RECORDS {
            return Err(AuthError::Full);
        }
        let now = self.monotonic(now);
        let control = verify(datagram, &self.trusted)?;
        let (kind, authority_id, guard_id, epoch) = match (&control, receiver) {
            (AuthControl::State(s), None) => (
                RecordKind::State,
                s.authority_id,
                s.guard_id,
                s.word.epoch(),
            ),
            (AuthControl::Status(s), Some(_)) => (
                RecordKind::Status,
                s.authority_id,
                s.guard_id,
                s.word.epoch(),
            ),
            _ => return Err(AuthError::NotGuard),
        };
        let guard = self.guard(authority_id, guard_id)?;
        let change = match (control, receiver) {
            (AuthControl::State(state), _) => guard.on_state(&state, now, marks),
            (AuthControl::Status(status), Some(receiver)) => {
                guard.on_status(&status, receiver, now, marks)
            }
            _ => return Err(AuthError::NotGuard),
        }
        .map_err(AuthError::Refused)?;
        self.log.push(AuditRecord {
            kind,
            at: now,
            authority_id,
            guard_id,
            epoch,
            change: Some(change),
            datagram: datagram.to_vec(),
        })?;
        Ok(change)
    }
}

#[cfg(test)]
mod tests;
