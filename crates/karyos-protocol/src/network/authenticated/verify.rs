// SPDX-License-Identifier: Apache-2.0

//! Verifying a signed GUARD message under the authority keys a party
//! trusts (ADR-0086 section 8; karyos#689, karyos#649), shared by the
//! driver (`karyos_driver::guard_audit`) and the agent's import of
//! replicated guard decisions, which may not depend on the driver.
//!
//! - **The profile gate.** [`ProfileGate`]: every authenticated guard path
//!   is refused until the authenticated profile gate has passed, which a
//!   channel's protection class decides (ADR-0076 clause 5, owner decision
//!   D56, karyos#648).
//! - **The keys.** A [`GuardKey`] names an authority, the key file and key
//!   epoch it signs with, and an [`AuthorityVerifier`] for its public key.
//!   The key is found by the id the envelope names; the envelope is opened
//!   under that key's binding, its body decoded, and the authority the
//!   message names must be the key's.
//! - **A verified state.** [`VerifiedGuardState`] is a GUARD STATE that
//!   verified: it is made only by [`verify_state`], so a party holding one
//!   holds an authority change some trusted key signed.

use super::{AuthControl, GuardState};
use crate::channel::Security;
use crate::protection::Rejection;
use crate::protection::signed::{
    AuthorityVerifier, PROFILE_ID, SignedBinding, SignedDomain, open_signed,
};

/// Whether the authenticated profile gate has passed (ADR-0076 clause 5,
/// karyos#648). Until it has, every authenticated guard path is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileGate {
    /// The gate has not passed: everything here is refused.
    #[default]
    Closed,
    /// The gate passed for this profile: the signed-domain profile id
    /// ([`PROFILE_ID`]).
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
    pub const fn of(security: &Security) -> Self {
        match security {
            Security::Authenticated(_) => Self::Passed {
                profile_id: PROFILE_ID,
            },
            _ => Self::Closed,
        }
    }

    /// Whether the gate passed for the profile this build signs with.
    #[must_use]
    pub const fn passed(self) -> bool {
        matches!(self, Self::Passed { profile_id } if profile_id == PROFILE_ID)
    }
}

/// One authority key trusted for GUARD messages.
#[derive(Clone, Copy)]
pub struct GuardKey<'a> {
    /// The authority, at least 1.
    pub authority_id: u64,
    /// The authority key file.
    pub key_id: u32,
    /// The key's epoch.
    pub party_epoch: u8,
    /// Its public key.
    pub verifier: &'a dyn AuthorityVerifier,
}

impl core::fmt::Debug for GuardKey<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardKey")
            .field("authority_id", &self.authority_id)
            .field("key_id", &self.key_id)
            .field("party_epoch", &self.party_epoch)
            .finish_non_exhaustive()
    }
}

impl GuardKey<'_> {
    /// The binding a GUARD envelope signed under this key carries.
    #[must_use]
    pub const fn binding(&self) -> SignedBinding {
        SignedBinding {
            domain: SignedDomain::Guard,
            party_epoch: self.party_epoch,
            session_id: 0,
            stream_id: 0,
            key_id: self.key_id,
        }
    }
}

/// Why a GUARD message did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The datagram names no trusted authority key.
    UnknownKey {
        /// The key the envelope names.
        key_id: u32,
    },
    /// The envelope or its signature does not verify: unsigned, forged,
    /// misbound or too short.
    Unauthenticated(Rejection),
    /// The verified body is not a GUARD STATE or STATUS, or not the one
    /// expected.
    NotGuard,
    /// The message names another authority than its key's.
    Scope {
        /// The authority the message names.
        named: u64,
        /// The key that signed it.
        key_id: u32,
    },
}

/// The envelope header's length.
const HEADER: usize = 32;

/// The key id a signed envelope names, read without verifying it.
#[must_use]
pub fn named_key(datagram: &[u8]) -> Option<u32> {
    datagram
        .get(20..24)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

/// The control a signed envelope carries, read without verifying it: for
/// the replay of datagrams already verified.
#[must_use]
pub fn body_unverified(datagram: &[u8]) -> Option<AuthControl> {
    let end = datagram
        .len()
        .checked_sub(crate::protection::signed::SIGNATURE_LEN)?;
    AuthControl::decode(datagram.get(HEADER..end)?).ok()
}

/// Verifies `datagram` under the key of `keys` it names and decodes its
/// GUARD STATE or STATUS, checked against that key's authority.
///
/// # Errors
///
/// The first [`VerifyError`].
pub fn verify(datagram: &[u8], keys: &[GuardKey<'_>]) -> Result<AuthControl, VerifyError> {
    let named = named_key(datagram).ok_or(VerifyError::Unauthenticated(Rejection::Short))?;
    let key = keys
        .iter()
        .find(|key| key.key_id == named)
        .ok_or(VerifyError::UnknownKey { key_id: named })?;
    let opened = open_signed(datagram, &key.binding(), key.verifier)
        .map_err(VerifyError::Unauthenticated)?;
    let body = datagram
        .get(opened.start..opened.start.saturating_add(opened.body))
        .ok_or(VerifyError::NotGuard)?;
    let control = AuthControl::decode(body).map_err(|_| VerifyError::NotGuard)?;
    let authority = match control {
        AuthControl::State(state) => state.authority_id,
        AuthControl::Status(status) => status.authority_id,
        _ => return Err(VerifyError::NotGuard),
    };
    if authority != key.authority_id {
        return Err(VerifyError::Scope {
            named: authority,
            key_id: named,
        });
    }
    Ok(control)
}

/// A GUARD STATE that verified under a trusted authority key: made only
/// by [`verify_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedGuardState {
    state: GuardState,
    key_id: u32,
}

impl VerifiedGuardState {
    /// The verified STATE.
    #[must_use]
    pub const fn state(&self) -> &GuardState {
        &self.state
    }

    /// The key that signed it.
    #[must_use]
    pub const fn key_id(&self) -> u32 {
        self.key_id
    }
}

/// Verifies `datagram` as a GUARD STATE under `keys`.
///
/// # Errors
///
/// As [`verify`]; [`VerifyError::NotGuard`] for a verified STATUS.
pub fn verify_state(
    datagram: &[u8],
    keys: &[GuardKey<'_>],
) -> Result<VerifiedGuardState, VerifyError> {
    match verify(datagram, keys)? {
        AuthControl::State(state) => Ok(VerifiedGuardState {
            state,
            key_id: named_key(datagram).unwrap_or(0),
        }),
        _ => Err(VerifyError::NotGuard),
    }
}
