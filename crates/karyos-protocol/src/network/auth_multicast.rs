// SPDX-License-Identifier: Apache-2.0

//! SETUP variant 4, AUTH MC ANSWER, of the `authenticated` class on a
//! multicast channel (`quantstratum-docs: karyos/adr/0129-group-key-scheme-for-authenticated-multicast.md`
//! decision 4; `karyos/design/network-control-schemas.md` 4.1; part of
//! quantstratum/karyos#649).
//!
//! AUTH MC ANSWER is the variant 2 ANSWER with a 16-byte floor block
//! inserted after the challenge block:
//!
//! | Offset | Width | Field |
//! | --- | --- | --- |
//! | 0 | 24 | common header, `frame_type = 5`, `variant = 4`, `count` the lane count |
//! | 24 | 32 | identity block |
//! | 56 | 16 | term parameters |
//! | 72 | 32 | challenge block |
//! | 104 | 4 | `file_epoch` u32, the sender's current domain 1 `group` key file epoch, at least 1 |
//! | 108 | 1 | `party_epoch` u8, the sender's current domain 1 `party_epoch` |
//! | 109 | 3 | reserved, 0 |
//! | 112 | 8 | `seq_floor` u64, the next domain 1 `envelope_seq` the sender will use under that epoch pair |
//! | 120 | `8n` | `join_position[n]` |
//!
//! Size `120 + 8n` (128 to 152). It is used only on authenticated
//! multicast channels, as the inner frame of a domain 5 datagram, where it
//! replaces variant 2. The trusted decoder, [`super::Control::decode`],
//! keeps refusing variant 4 with [`ControlError::InvalidVariant`], which is
//! the refusal on every other channel; on an authenticated multicast
//! channel [`decode_setup`] refuses variant 2 the same way. Decoding
//! allocates nothing, reads no clock and changes no state.

use super::{ControlError, MAX_LANES, SetupAnnounce, SetupAnswer};
use crate::frame::FrameType;

/// The variant byte of AUTH MC ANSWER.
pub const AUTH_MC_ANSWER_VARIANT: u8 = 4;
/// Bytes of the floor block.
pub const FLOOR_BLOCK_LENGTH: usize = 16;
/// Offset of the floor block.
pub const FLOOR_BLOCK_OFFSET: usize = 104;
/// Offset of the join positions.
const JOINS_OFFSET: usize = FLOOR_BLOCK_OFFSET + FLOOR_BLOCK_LENGTH;
/// Length of the largest AUTH MC ANSWER: four lanes.
pub const MAX_AUTH_MC_ANSWER_LENGTH: usize = JOINS_OFFSET + 8 * MAX_LANES;

/// SETUP AUTH MC ANSWER: a variant 2 answer, the epoch pair of the
/// sender's current domain 1 key and the first `envelope_seq` it will use
/// under that pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthMcAnswer {
    /// The answer: alias, identity, term parameters, echoed challenge and
    /// join points.
    pub answer: SetupAnswer,
    /// The file epoch of the sender's current domain 1 `group` key; at
    /// least 1.
    pub file_epoch: u32,
    /// The sender's current domain 1 `party_epoch`.
    pub party_epoch: u8,
    /// The next domain 1 `envelope_seq` the sender will use under
    /// `(file_epoch, party_epoch)`: a receiver that accepts the answer
    /// processes no domain 1 datagram of that pair below it.
    pub seq_floor: u64,
}

/// A SETUP on an authenticated multicast channel: ANNOUNCE or AUTH MC
/// ANSWER.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMcSetup {
    /// Variant 1.
    Announce(SetupAnnounce),
    /// Variant 4.
    Answer(AuthMcAnswer),
}

impl AuthMcAnswer {
    /// The encoded length: `120 + 8n`.
    #[must_use]
    pub fn encoded_length(&self) -> usize {
        JOINS_OFFSET + 8 * usize::from(self.answer.joins.count())
    }

    /// Encodes into the start of `out`; returns the length. Every field is
    /// validated before anything is written.
    ///
    /// # Errors
    ///
    /// [`ControlError::InvalidValue`] for `file_epoch` 0, the answer's own
    /// encode errors, and [`ControlError::BufferTooShort`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, ControlError> {
        if self.file_epoch == 0 {
            return Err(ControlError::InvalidValue);
        }
        let mut inner = [0u8; MAX_AUTH_MC_ANSWER_LENGTH];
        let inner_length = self.answer.encode(&mut inner)?;
        let length = inner_length.saturating_add(FLOOR_BLOCK_LENGTH);
        let frame_length = i32::try_from(length).map_err(|_| ControlError::InvalidLength)?;
        let available = out.len();
        let target = out.get_mut(..length).ok_or(ControlError::BufferTooShort {
            required: length,
            available,
        })?;
        let (head, rest) = target
            .split_at_mut_checked(FLOOR_BLOCK_OFFSET)
            .ok_or(ControlError::InvalidLength)?;
        head.copy_from_slice(inner.get(..FLOOR_BLOCK_OFFSET).unwrap_or_default());
        if let Some(slot) = head.get_mut(..4) {
            slot.copy_from_slice(&frame_length.to_le_bytes());
        }
        if let Some(slot) = head.get_mut(8) {
            *slot = AUTH_MC_ANSWER_VARIANT;
        }
        let (block, joins) = rest
            .split_at_mut_checked(FLOOR_BLOCK_LENGTH)
            .ok_or(ControlError::InvalidLength)?;
        block.copy_from_slice(&floor_block(
            self.file_epoch,
            self.party_epoch,
            self.seq_floor,
        ));
        joins.copy_from_slice(
            inner
                .get(FLOOR_BLOCK_OFFSET..inner_length)
                .unwrap_or_default(),
        );
        Ok(length)
    }

    /// Decodes one datagram holding exactly an AUTH MC ANSWER.
    ///
    /// The common word and variant come first, then the length and count,
    /// then the floor block (reserved bytes, then `file_epoch`), then every
    /// check of the variant 2 body in its own order.
    ///
    /// # Errors
    ///
    /// [`ControlError::WrongKind`] for another frame type;
    /// [`ControlError::InvalidVariant`] for any other variant, a variant 2
    /// ANSWER included; [`ControlError::Truncated`],
    /// [`ControlError::InvalidGrouping`], [`ControlError::InvalidLength`]
    /// or [`ControlError::InvalidCount`] for a length that is not
    /// `120 + 8n`; [`ControlError::ReservedBits`] for a nonzero reserved
    /// byte of the floor block; [`ControlError::InvalidValue`] for
    /// `file_epoch` 0; then every error of the variant 2 body.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        let code = u16::from_le_bytes([byte(bytes, 6)?, byte(bytes, 7)?]);
        if code != FrameType::Setup.code() {
            return Err(ControlError::WrongKind { code });
        }
        if bytes.len() < super::CONTROL_HEADER_LENGTH {
            return Err(ControlError::Truncated);
        }
        if byte(bytes, 8)? != AUTH_MC_ANSWER_VARIANT {
            return Err(ControlError::InvalidVariant);
        }
        let count = byte(bytes, 9)?;
        if count == 0 || usize::from(count) > MAX_LANES {
            return Err(ControlError::InvalidCount);
        }
        let length = JOINS_OFFSET + 8 * usize::from(count);
        let frame_length = usize::try_from(i32::from_le_bytes(word(bytes, 0)?))
            .map_err(|_| ControlError::InvalidLength)?;
        match frame_length.cmp(&bytes.len()) {
            core::cmp::Ordering::Greater => return Err(ControlError::Truncated),
            core::cmp::Ordering::Less => return Err(ControlError::InvalidGrouping),
            core::cmp::Ordering::Equal => {}
        }
        if frame_length != length {
            return Err(ControlError::InvalidLength);
        }
        if bytes.get(109..112) != Some(&[0, 0, 0][..]) {
            return Err(ControlError::ReservedBits);
        }
        let file_epoch = u32::from_le_bytes(word(bytes, FLOOR_BLOCK_OFFSET)?);
        if file_epoch == 0 {
            return Err(ControlError::InvalidValue);
        }
        let party_epoch = byte(bytes, 108)?;
        let seq_floor = u64::from_le_bytes(
            bytes
                .get(112..120)
                .and_then(|slice| slice.try_into().ok())
                .ok_or(ControlError::Truncated)?,
        );
        // The variant 2 image: the same bytes without the floor block.
        let inner_length = length - FLOOR_BLOCK_LENGTH;
        let mut inner = [0u8; MAX_AUTH_MC_ANSWER_LENGTH];
        let (head, joins) = inner
            .split_at_mut_checked(FLOOR_BLOCK_OFFSET)
            .ok_or(ControlError::InvalidLength)?;
        head.copy_from_slice(bytes.get(..FLOOR_BLOCK_OFFSET).unwrap_or_default());
        let tail = bytes.get(JOINS_OFFSET..).unwrap_or_default();
        joins
            .get_mut(..tail.len())
            .ok_or(ControlError::Truncated)?
            .copy_from_slice(tail);
        let inner_frame = i32::try_from(inner_length).map_err(|_| ControlError::InvalidLength)?;
        if let Some(slot) = inner.get_mut(..4) {
            slot.copy_from_slice(&inner_frame.to_le_bytes());
        }
        if let Some(slot) = inner.get_mut(8) {
            *slot = 2;
        }
        let answer = SetupAnswer::decode(inner.get(..inner_length).unwrap_or_default())?;
        Ok(Self {
            answer,
            file_epoch,
            party_epoch,
            seq_floor,
        })
    }
}

/// Decodes the one SETUP an authenticated multicast domain 5 datagram may
/// carry: ANNOUNCE (variant 1) or AUTH MC ANSWER (variant 4).
///
/// # Errors
///
/// [`ControlError::InvalidVariant`] for a variant 2 ANSWER or any other
/// variant: an authenticated multicast channel never takes a variant 2
/// answer, which carries no floor; [`ControlError::WrongKind`] for another
/// frame type; otherwise the variant's own errors.
pub fn decode_setup(bytes: &[u8]) -> Result<AuthMcSetup, ControlError> {
    let code = u16::from_le_bytes([byte(bytes, 6)?, byte(bytes, 7)?]);
    if code != FrameType::Setup.code() {
        return Err(ControlError::WrongKind { code });
    }
    match byte(bytes, 8)? {
        1 => SetupAnnounce::decode(bytes).map(AuthMcSetup::Announce),
        AUTH_MC_ANSWER_VARIANT => AuthMcAnswer::decode(bytes).map(AuthMcSetup::Answer),
        _ => Err(ControlError::InvalidVariant),
    }
}

/// The 16 bytes of the floor block.
fn floor_block(file_epoch: u32, party_epoch: u8, seq_floor: u64) -> [u8; FLOOR_BLOCK_LENGTH] {
    let mut out = [0u8; FLOOR_BLOCK_LENGTH];
    let (epochs, floor) = out.split_at_mut(8);
    if let Some(slot) = epochs.get_mut(..4) {
        slot.copy_from_slice(&file_epoch.to_le_bytes());
    }
    if let Some(slot) = epochs.get_mut(4) {
        *slot = party_epoch;
    }
    floor.copy_from_slice(&seq_floor.to_le_bytes());
    out
}

fn byte(bytes: &[u8], at: usize) -> Result<u8, ControlError> {
    bytes.get(at).copied().ok_or(ControlError::Truncated)
}

fn word(bytes: &[u8], at: usize) -> Result<[u8; 4], ControlError> {
    bytes
        .get(at..at.saturating_add(4))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ControlError::Truncated)
}

#[cfg(test)]
mod tests;
