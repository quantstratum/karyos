// SPDX-License-Identifier: Apache-2.0

//! A node's durable record of its voters (ADR-0152 section 2): written once
//! when the node's directory is created, before its identity, and never
//! rewritten. Without it a log that holds no configuration entry does not
//! say who its voters are.
//!
//! The record, little endian, 82 bytes:
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 0..4 | magic `KRCM` |
//! | 4..8 | version, 1 |
//! | 8..78 | one `Membership` message (schema 5, template 2) at schema version 2, with the core's ids: a server's id plus one |
//! | 78..82 | CRC-32C of bytes 0..78 |
//!
//! Version 1 of the record holds schema version 2 and no other, whatever a
//! reader of the log takes. A record of another length, magic, version or
//! CRC, a message that the schema refuses, and one with a learner are
//! refused: never defaulted.

use std::io;
use std::path::Path;

use karyos_archive::crc32c::crc32c;
use karyos_archive::disk::Disk;
use karyos_codec::{CodecError, Envelope};

use crate::file;
use crate::membership::{Membership, MembershipEntry};

/// The file of the record.
pub const CLUSTER_MEMBERS_FILE: &str = "cluster-members";
/// The record's length.
pub const CLUSTER_MEMBERS_LEN: usize = 82;
const MAGIC: [u8; 4] = *b"KRCM";
const VERSION: u32 = 1;
/// The schema version of the message, frozen with the record's version.
const SCHEMA_VERSION: u16 = 2;
const HEAD: usize = 8;
const BODY: usize = 78;

/// Why a stored record is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MembersProblem {
    /// Not [`CLUSTER_MEMBERS_LEN`] bytes: torn or foreign.
    #[error("{0} bytes, not {CLUSTER_MEMBERS_LEN}")]
    Length(u64),
    /// The CRC does not match: torn or damaged.
    #[error("its CRC does not match")]
    Checksum,
    /// Another magic or version.
    #[error("another magic or version")]
    Foreign,
    /// Another schema version of the message.
    #[error("schema version {0} of its message, not {SCHEMA_VERSION}")]
    Schema(u16),
    /// A message that is no membership.
    #[error("its message does not decode: {0:?}")]
    Message(CodecError),
    /// It names a learner.
    #[error("it names a learner")]
    Learner,
}

/// Why the record cannot be loaded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MembersError {
    /// The disk failed.
    #[error("the disk failed: {0}")]
    Io(#[from] io::Error),
    /// The stored record is refused.
    #[error("the record of the voters is refused: {0}")]
    Refused(MembersProblem),
}

/// The record of `membership`.
#[must_use]
pub fn encode(membership: Membership) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CLUSTER_MEMBERS_LEN);
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&MembershipEntry(membership).to_vec());
    let crc = crc32c(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes
}

/// Decodes a stored record.
///
/// # Errors
///
/// The [`MembersProblem`] of a record that is not one this version wrote
/// whole.
pub fn decode(bytes: &[u8]) -> Result<Membership, MembersProblem> {
    let length = MembersProblem::Length(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    let record: &[u8; CLUSTER_MEMBERS_LEN] = bytes.try_into().map_err(|_| length)?;
    let (body, crc) = record.split_first_chunk::<BODY>().ok_or(length)?;
    if crc != crc32c(body).to_le_bytes() {
        return Err(MembersProblem::Checksum);
    }
    let (head, message) = body.split_first_chunk::<HEAD>().ok_or(length)?;
    let (magic, version) = head.split_at(MAGIC.len());
    if magic != MAGIC || version != VERSION.to_le_bytes() {
        return Err(MembersProblem::Foreign);
    }
    let envelope = Envelope::read(message).map_err(MembersProblem::Message)?;
    let membership = MembershipEntry::decode(message)
        .map_err(MembersProblem::Message)?
        .0;
    if envelope.version != SCHEMA_VERSION {
        return Err(MembersProblem::Schema(envelope.version));
    }
    if membership.learners().next().is_some() {
        return Err(MembersProblem::Learner);
    }
    Ok(membership)
}

/// The record stored in `dir`, or nothing when there is none.
///
/// # Errors
///
/// The disk's error, or the stored record's refusal.
pub fn load<D: Disk>(disk: &mut D, dir: &Path) -> Result<Option<Membership>, MembersError> {
    match file::read(disk, dir, CLUSTER_MEMBERS_FILE, CLUSTER_MEMBERS_LEN)? {
        file::Read::Missing => Ok(None),
        file::Read::TooLong(length) => Err(MembersError::Refused(MembersProblem::Length(length))),
        file::Read::Bytes(bytes) => decode(&bytes).map(Some).map_err(MembersError::Refused),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The golden record of ADR-0152 section 2, servers 1, 2 and 3.
    const THREE: [u8; CLUSTER_MEMBERS_LEN] = [
        0x4b, 0x52, 0x43, 0x4d, 1, 0, 0, 0, 5, 0, 2, 0, 2, 0, 0x3a, 0, 0x46, 0, 0, 0, 3, 0, //
        2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, //
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
        0xc7, 0x9b, 0x94, 0xe6,
    ];

    fn resealed(change: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut bytes = THREE.to_vec();
        change(&mut bytes);
        let crc = crc32c(&bytes[..BODY]);
        bytes[BODY..].copy_from_slice(&crc.to_le_bytes());
        bytes
    }

    #[test]
    fn the_record_is_the_golden_one() {
        let three = Membership::new(&[2, 3, 4], &[]).unwrap();
        assert_eq!(encode(three), THREE);
        assert_eq!(decode(&THREE), Ok(three));
        let five = Membership::new(&[6, 5, 4, 3, 2], &[]).unwrap();
        let bytes = encode(five);
        assert_eq!(bytes.len(), CLUSTER_MEMBERS_LEN);
        assert_eq!(bytes[HEAD + 12], 5);
        assert_eq!(bytes[BODY..], [0x3c, 0x41, 0x35, 0x0f]);
        assert_eq!(decode(&bytes), Ok(five));
    }

    #[test]
    fn each_rule_refuses_its_record() {
        assert_eq!(decode(&THREE[..81]), Err(MembersProblem::Length(81)));
        let mut long = THREE.to_vec();
        long.push(0);
        assert_eq!(decode(&long), Err(MembersProblem::Length(83)));
        let mut torn = THREE;
        torn[22] ^= 1;
        assert_eq!(decode(&torn), Err(MembersProblem::Checksum));
        for at in [0, 4] {
            assert_eq!(
                decode(&resealed(|bytes| bytes[at] ^= 0x10)),
                Err(MembersProblem::Foreign)
            );
        }
        // The log's reader takes schema version 1 too.
        assert_eq!(
            decode(&resealed(|bytes| bytes[12] = 1)),
            Err(MembersProblem::Schema(1))
        );
        for (at, value) in [(12, 3), (10, 9), (22, 0), (20, 7), (22, 9), (70, 1)] {
            let refused = decode(&resealed(|bytes| bytes[at] = value));
            assert!(
                matches!(refused, Err(MembersProblem::Message(_))),
                "{at}: {refused:?}"
            );
        }
        let learner = Membership::new(&[2, 3, 4], &[5]).unwrap();
        assert_eq!(decode(&encode(learner)), Err(MembersProblem::Learner));
    }
}
