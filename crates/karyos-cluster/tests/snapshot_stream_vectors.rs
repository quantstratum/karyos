// SPDX-License-Identifier: Apache-2.0

//! The reader and the writer of a snapshot's stream against the golden vectors
//! of schema 7 version 1 (karyos#1717), which another session derived from the
//! note alone. `tests/vectors/README.md` says how, and the head of the file
//! explains its lines.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::BTreeMap;

use karyos_archive::crc32c::crc32c;
use karyos_cluster::snapshot::{Section, SectionKind};
use karyos_cluster::snapshot_stream::{
    StreamEnd, StreamError, StreamPiece, StreamReader, WriteError, write_stream,
};

const VECTORS: &str = include_str!("vectors/snapshot-stream-v1.txt");
/// The lines of each kind that the file has, so that a reading that skips some
/// fails.
const LINES: [(&str, usize); 5] = [
    ("bad", 116),
    ("cuts", 2),
    ("ok", 15),
    ("other", 7),
    ("parts", 118),
];
/// The voters of the receiver, with the core's ids.
const OWN: [u64; 3] = [2, 3, 4];

/// What the checks before the seal make of a stream.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Taken,
    /// The reason of the status that goes back.
    Refused(u8),
    /// Voters and learners.
    Other(Vec<u64>, Vec<u64>),
}

fn bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in text.split_whitespace().filter(|piece| *piece != "empty") {
        if let Some(length) = piece.strip_prefix("pat:") {
            let length: usize = length.parse().unwrap();
            out.extend((0..length).map(|at| u8::try_from(at % 256).unwrap()));
        } else {
            assert_eq!(piece.len() % 2, 0, "{piece}");
            out.extend(
                (0..piece.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&piece[at..at + 2], 16).unwrap()),
            );
        }
    }
    out
}

/// A section as the reader gave it out: kind, version, offset of its payload
/// and the payload.
type Read = (SectionKind, u64, usize, Vec<u8>);

/// Reads the stream that comes as `pieces` and was announced with `total`.
fn read<'a>(
    pieces: impl Iterator<Item = &'a [u8]>,
    total: u64,
) -> Result<(Vec<Read>, StreamEnd), StreamError> {
    let mut reader = StreamReader::new(total);
    let mut sections: Vec<Read> = Vec::new();
    let mut before = 0;
    for piece in pieces {
        let mut rest = piece;
        while let Some(found) = reader.next(&mut rest)? {
            match found {
                StreamPiece::Section(header) => {
                    let at = before + piece.len() - rest.len();
                    sections.push((header.kind, header.version, at, Vec::new()));
                }
                StreamPiece::Bytes(bytes) => sections.last_mut().unwrap().3.extend(bytes),
                other => panic!("{other:?}"),
            }
        }
        before += piece.len();
    }
    reader.finish().map(|end| (sections, end))
}

/// What a receiver does: the digest first, then the framing, and only then
/// another membership.
fn verdict(stream: &[u8], piece: usize, digest: u32) -> Verdict {
    if crc32c(stream) != digest {
        return Verdict::Refused(2);
    }
    match read(stream.chunks(piece), stream.len() as u64) {
        Err(_) => Verdict::Refused(4),
        Ok((_, end)) => {
            assert_eq!((end.total, end.digest), (stream.len() as u64, digest));
            let voters: Vec<u64> = end.membership.voters().collect();
            let learners: Vec<u64> = end.membership.learners().collect();
            if voters == OWN && learners.is_empty() {
                Verdict::Taken
            } else {
                Verdict::Other(voters, learners)
            }
        }
    }
}

/// The kinds as the note numbers them.
const fn code(kind: SectionKind) -> u32 {
    match kind {
        SectionKind::Consensus => 1,
        SectionKind::Sessions => 2,
        SectionKind::Timers => 3,
        SectionKind::Guards => 4,
        SectionKind::Service => 5,
        _ => 0,
    }
}

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    let value = text
        .split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='));
    value.unwrap_or_else(|| panic!("no {name} in {text}"))
}

fn number(text: &str) -> u64 {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
        None => text.parse().unwrap(),
    }
}

fn list(text: &str) -> Vec<&str> {
    let inside = text.strip_prefix('[').unwrap().strip_suffix(']').unwrap();
    inside.split(',').filter(|item| !item.is_empty()).collect()
}

fn numbers(text: &str) -> Vec<u64> {
    list(text).into_iter().map(number).collect()
}

#[test]
fn every_vector_has_its_verdict() {
    let mut streams: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    let mut lines: BTreeMap<&str, usize> = BTreeMap::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let (what, id) = parts[0].split_once(' ').unwrap();
        *lines.entry(what).or_default() += 1;
        match what {
            "ok" | "bad" | "other" => {
                let stream = bytes(parts[1]);
                assert_eq!(
                    number(field(parts[2], "total")),
                    stream.len() as u64,
                    "{id}"
                );
                let digest = u32::try_from(number(field(parts[2], "digest"))).unwrap();
                let expected = match what {
                    "ok" => Verdict::Taken,
                    "bad" => Verdict::Refused(field(parts[3], "reason").parse().unwrap()),
                    _ => Verdict::Other(
                        numbers(field(parts[3], "voters")),
                        numbers(field(parts[3], "learners")),
                    ),
                };
                for piece in [1, 5, 24, 1_024, usize::MAX] {
                    assert_eq!(verdict(&stream, piece, digest), expected, "{id} by {piece}");
                }
                if what == "ok" {
                    check_sections(id, &stream, field(parts[3], "sections"));
                    assert!(streams.insert(id, stream).is_none(), "{id} twice");
                }
            }
            "parts" => {
                let (id, size) = id.split_once('/').unwrap();
                let (stream, size) = (&streams[id], size.parse().unwrap());
                let sums: Vec<u32> = parts[1]
                    .split_whitespace()
                    .map(|sum| u32::from_str_radix(sum, 16).unwrap())
                    .collect();
                let found: Vec<u32> = stream.chunks(size).map(crc32c).collect();
                assert_eq!(found, sums, "{id} by {size}");
                assert_eq!(verdict(stream, size, crc32c(stream)), Verdict::Taken);
            }
            "cuts" => {
                let (stream, taken) = (&streams[id], numbers(field(parts[2], "ok")));
                let last = parts[1].strip_prefix("0..").unwrap().parse().unwrap();
                for length in 0..=last {
                    let cut = &stream[..length];
                    let expected = if taken.contains(&(length as u64)) {
                        Verdict::Taken
                    } else {
                        Verdict::Refused(4)
                    };
                    assert_eq!(verdict(cut, 7, crc32c(cut)), expected, "{id} at {length}");
                    // As it was announced, with the rest still to come.
                    let total = stream.len() as u64;
                    let left = total - length as u64;
                    let begun = read(cut.chunks(7), total);
                    assert_eq!(begun, Err(StreamError::Unfinished { left }), "{id}");
                    assert_eq!(verdict(cut, 7, crc32c(stream)), Verdict::Refused(2));
                }
            }
            other => panic!("a line of kind {other}"),
        }
    }
    assert_eq!(lines.into_iter().collect::<Vec<_>>(), LINES);
}

/// The sections are where the vector has them, and the writer gives the same
/// bytes, but for a version that this build reads and does not write.
fn check_sections(id: &str, stream: &[u8], expected: &str) {
    let (sections, end) = read(std::iter::once(stream), stream.len() as u64).unwrap();
    let found: Vec<String> = sections
        .iter()
        .map(|(kind, version, at, bytes)| {
            format!("{}/{version:#x}/{at}/{}", code(*kind), bytes.len())
        })
        .collect();
    assert_eq!(found, list(expected), "{id}");
    for (_, _, at, bytes) in &sections {
        assert_eq!(&stream[*at..*at + bytes.len()], bytes, "{id}");
    }
    let sections: Vec<Section<'_>> = sections
        .iter()
        .map(|(kind, version, _, bytes)| Section::new(*kind, *version, bytes))
        .collect();
    let mut written = Vec::new();
    let result = write_stream(&sections, &mut written);
    if id == "sessions-version-1" {
        let version = StreamError::Version {
            kind: SectionKind::Sessions,
            version: 1,
        };
        assert_eq!(result, Err(WriteError::Rule(version)));
    } else {
        assert_eq!(result, Ok(end), "{id}");
        assert_eq!(written, stream, "{id}");
    }
}
