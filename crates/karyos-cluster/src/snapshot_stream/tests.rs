// SPDX-License-Identifier: Apache-2.0

//! The rules of a snapshot's stream on both sides, and the size of the
//! largest one.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_archive::crc32c::crc32c;
use proptest::prelude::*;

use super::*;
use crate::membership::MembershipEntry;

/// A section by its kind's code, its version and its payload.
type Raw = (u32, u64, Vec<u8>);

fn three() -> Membership {
    Membership::new(&[2, 3, 4], &[]).unwrap()
}

fn consensus() -> Raw {
    (1, 1, MembershipEntry(three()).to_vec())
}

/// The word of a part, built from the note and not by the writer.
fn word(part: u16, version: u32) -> u64 {
    u64::from(part) * (1 << 32) + u64::from(version)
}

/// A stream with everything: guards and two parts, one of them empty.
fn whole() -> Vec<Raw> {
    vec![
        consensus(),
        (2, 2, b"sessions".to_vec()),
        (3, 1, b"timers".to_vec()),
        (4, 1, b"guards".to_vec()),
        (5, word(2, 3), b"part".to_vec()),
        (5, word(9, 0), Vec::new()),
    ]
}

/// The stream of `sections`, in any order and with any value.
fn raw(sections: &[Raw]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, version, bytes) in sections {
        out.extend(b"KRSN");
        out.extend(kind.to_le_bytes());
        out.extend(version.to_le_bytes());
        out.extend((bytes.len() as u64).to_le_bytes());
        out.extend(bytes);
    }
    out
}

/// What a reader makes of `stream`, given to it in pieces of `piece` bytes.
fn read(stream: &[u8], piece: usize) -> Result<(Vec<Raw>, StreamEnd), StreamError> {
    let mut reader = StreamReader::new(stream.len() as u64);
    let mut sections: Vec<Raw> = Vec::new();
    let mut take = |mut input: &[u8]| {
        while let Some(piece) = reader.next(&mut input)? {
            match piece {
                StreamPiece::Section(header) => {
                    assert!(header.length <= stream.len() as u64);
                    sections.push((header.kind.code(), header.version, Vec::new()));
                }
                StreamPiece::Bytes(bytes) => {
                    assert!(!bytes.is_empty());
                    sections.last_mut().unwrap().2.extend(bytes);
                }
            }
        }
        assert!(input.is_empty());
        Ok(())
    };
    // Also one without a byte.
    take(&[])?;
    stream.chunks(piece).try_for_each(&mut take)?;
    reader.finish().map(|end| (sections, end))
}

/// The refusal of `sections`, the same in whatever pieces they come.
fn refused(sections: &[Raw]) -> StreamError {
    refused_bytes(&raw(sections))
}

fn refused_bytes(stream: &[u8]) -> StreamError {
    let error = read(stream, usize::MAX).unwrap_err();
    for piece in [1, 7, 24, 25] {
        assert_eq!(read(stream, piece), Err(error), "pieces of {piece}");
    }
    error
}

fn written(sections: &[Raw], out: &mut Vec<u8>) -> Result<StreamEnd, WriteError> {
    let sections: Vec<_> = sections
        .iter()
        .map(|(kind, version, bytes)| {
            Section::new(SectionKind::from_code(*kind).unwrap(), *version, bytes)
        })
        .collect();
    write_stream(&sections, out)
}

#[test]
fn a_stream_reads_the_same_in_any_pieces_and_is_written_the_same() {
    let sections = whole();
    let stream = raw(&sections);
    let end = StreamEnd {
        total: stream.len() as u64,
        digest: crc32c(&stream),
        membership: three(),
    };
    for piece in 1..=stream.len() {
        assert_eq!(read(&stream, piece), Ok((sections.clone(), end)));
    }
    let mut out = b"before".to_vec();
    assert_eq!(written(&sections, &mut out), Ok(end));
    assert_eq!(out.strip_prefix(b"before"), Some(&stream[..]));
}

/// The least stream, the earlier sessions version, and every part there is.
#[test]
fn what_the_framing_allows_is_read() {
    let least = vec![consensus(), (2, 1, Vec::new()), (3, 1, Vec::new())];
    assert_eq!(read(&raw(&least), 5).unwrap().0, least);
    let mut most = whole();
    most.truncate(4);
    // The highest version of a part is below the lowest of the next one.
    most.extend((0..64).map(|part| (5, word(part * 1040, u32::MAX - u32::from(part)), vec![7])));
    assert_eq!(read(&raw(&most), 1000).unwrap().0, most);
    most.push((5, word(u16::MAX, 0), Vec::new()));
    assert_eq!(refused(&most), StreamError::Parts);
}

/// Every order of kinds but the one, and what repeats or is absent.
#[test]
fn another_order_is_refused() {
    let all = whole();
    for (first, second) in (0..all.len()).flat_map(|a| (a + 1..all.len()).map(move |b| (a, b))) {
        let mut swapped = all.clone();
        swapped.swap(first, second);
        let error = refused(&swapped);
        assert!(
            matches!(error, StreamError::Order { .. } | StreamError::Missing(_)),
            "{first} {second}: {error:?}"
        );
    }
    for at in 0..all.len() {
        let mut twice = all.clone();
        twice.insert(at, all[at].clone());
        assert!(matches!(refused(&twice), StreamError::Order { .. }), "{at}");
    }
    // The same part at a later version is that part again.
    let mut twice = all.clone();
    twice.insert(5, (5, word(2, 4), Vec::new()));
    let version = word(2, 4);
    let kind = SectionKind::Service;
    assert_eq!(refused(&twice), StreamError::Order { kind, version });

    for (at, kind) in REQUIRED.into_iter().enumerate() {
        let mut without = all.clone();
        let _ = without.remove(at);
        assert_eq!(refused(&without), StreamError::Missing(kind));
        assert_eq!(refused(&all[..at]), StreamError::Missing(kind));
    }
}

#[test]
fn a_kind_or_a_version_that_no_build_knows_is_refused() {
    for kind in [0, 6, 0x0100_0001, u32::MAX] {
        let mut sections = whole();
        sections.push((kind, 1, Vec::new()));
        assert_eq!(refused(&sections), StreamError::Kind(kind));
    }
    let word = word(9, 0);
    for (at, versions) in [
        (0, vec![0, 2, 1 << 32 | 1]),
        (1, vec![0, 3, 1 << 32 | 2]),
        (2, vec![0, 2]),
        (3, vec![0, 2]),
        (5, (48..64).map(|bit| 1 << bit | word).collect()),
    ] {
        for version in versions {
            let mut sections = whole();
            sections[at].1 = version;
            let kind = SectionKind::from_code(sections[at].0).unwrap();
            assert_eq!(refused(&sections), StreamError::Version { kind, version });
        }
    }
}

#[test]
fn the_consensus_section_is_one_membership() {
    let with = |bytes: Vec<u8>| {
        let mut sections = whole();
        sections[0].2 = bytes;
        match refused(&sections) {
            StreamError::Consensus(problem) => problem,
            other => panic!("{other:?}"),
        }
    };
    let good = consensus().2;
    assert_eq!(good.len(), 70);
    assert_eq!(with(Vec::new()), SectionProblem::Length(0));
    assert_eq!(with(good[..69].to_vec()), SectionProblem::Length(69));
    assert_eq!(with([&good[..], &[0]].concat()), SectionProblem::Length(71));
    let changed = |at: usize, value| {
        let mut bytes = good.clone();
        bytes[at] = value;
        with(bytes)
    };
    // Schema version 1, which other readers take; another template; a voter 0.
    assert_eq!(changed(4, 1), SectionProblem::Schema(1));
    assert!(matches!(changed(2, 9), SectionProblem::Entry(_)));
    assert!(matches!(changed(14, 0), SectionProblem::Entry(_)));
}

#[test]
fn lengths_are_compared_with_what_is_left() {
    let stream = raw(&whole());
    let mut magic = stream.clone();
    magic[3] ^= 1;
    assert_eq!(refused_bytes(&magic), StreamError::Magic);
    // The last section has no byte, so these are parts of a header.
    for left in 1..24 {
        let mut longer = stream.clone();
        longer.extend(&stream[..left]);
        let left = left as u64;
        assert_eq!(refused_bytes(&longer), StreamError::Header { left });
    }
    let last = stream.len() - 8;
    for length in [1, u64::MAX] {
        let mut longer = stream.clone();
        longer[last..].copy_from_slice(&length.to_le_bytes());
        let refused = refused_bytes(&longer);
        assert_eq!(refused, StreamError::Length { length, left: 0 });
    }
    assert_eq!(
        refused_bytes(&[]),
        StreamError::Missing(SectionKind::Consensus)
    );
}

/// The announced total rules, and a refusal stays.
#[test]
fn a_stream_of_another_length_is_refused() {
    let stream = raw(&whole());
    let total = stream.len() as u64;
    let mut reader = StreamReader::new(total);
    let mut input = &stream[..stream.len() - 1];
    while reader.next(&mut input).unwrap().is_some() {}
    assert_eq!(
        reader.clone().finish(),
        Err(StreamError::Unfinished { left: 1 })
    );
    let mut input = &[0, 0][..];
    let error = loop {
        match reader.next(&mut input) {
            Ok(Some(_)) => {}
            Ok(None) => panic!("it ended"),
            Err(error) => break error,
        }
    };
    assert_eq!(error, StreamError::Excess);
    assert_eq!(reader.next(&mut &[][..]), Err(error));
    assert_eq!(reader.finish(), Err(error));
}

#[test]
fn a_writer_refuses_what_a_reader_refuses_and_leaves_no_byte() {
    let mut old = whole();
    old[1].1 = 1;
    let mut swapped = whole();
    swapped.swap(4, 5);
    let mut other = whole();
    other[0].2 = MembershipEntry(Membership::new(&[1, 2, 3], &[]).unwrap()).to_vec();
    let mut short = whole();
    let _ = short[0].2.pop();
    // The last part is the one too many, after more bytes than are reserved.
    let mut parts = whole();
    parts.truncate(4);
    parts.extend((0..65).map(|part| (5, word(part, 1), vec![7; 4096])));
    for sections in [
        old,
        swapped,
        whole()[..2].to_vec(),
        Vec::new(),
        other,
        short,
        parts,
    ] {
        let mut out = b"before".to_vec();
        out.shrink_to_fit();
        let room = out.capacity();
        let refused = written(&sections, &mut out).unwrap_err();
        assert!(matches!(refused, WriteError::Rule(_)), "{refused:?}");
        assert_eq!((&out[..], out.capacity()), (&b"before"[..], room));
    }
}

/// Lengths whose sum has no number, and more bytes than an allocation has.
#[test]
fn a_stream_that_cannot_be_held_is_refused() {
    let header = SECTION_HEADER as u64;
    assert_eq!(total([u64::MAX - header].into_iter()), Ok(u64::MAX));
    assert_eq!(
        total([u64::MAX - header + 1].into_iter()),
        Err(WriteError::Length)
    );
    assert_eq!(
        total([u64::MAX - 2 * header, 1].into_iter()),
        Err(WriteError::Length)
    );
    let mut out = b"before".to_vec();
    let bytes = u64::MAX;
    assert_eq!(reserve(&mut out, bytes), Err(WriteError::Memory { bytes }));
    assert_eq!(out, b"before");
}

/// The widest membership, and its bytes with the learners in another order,
/// one of them twice, and counts that no array has.
#[test]
fn five_voters_and_two_learners_are_the_most() {
    let most = Membership::new(&[2, 3, 4, 5, 6], &[7, 8]).unwrap();
    let good = MembershipEntry(most).to_vec();
    let with = |changes: &[(usize, u8)]| {
        let mut sections = whole();
        sections[0].2.clone_from(&good);
        for &(at, value) in changes {
            sections[0].2[at] = value;
        }
        read(&raw(&sections), 7).map(|(_, end)| end.membership)
    };
    assert_eq!(with(&[]), Ok(most));
    // The counts are at 12 and 13, the voters from 14 and the learners from 54.
    assert_eq!((good[12], good[13], good[54], good[62]), (5, 2, 7, 8));
    for changes in [
        &[(54, 8), (62, 7)][..],
        &[(62, 7)],
        &[(12, 255)],
        &[(13, 255)],
    ] {
        let got = with(changes);
        assert!(
            matches!(got, Err(StreamError::Consensus(SectionProblem::Entry(_)))),
            "{got:?}"
        );
    }
}

/// The numbers of the note, one byte at a time.
#[test]
fn the_largest_stream_is_the_formula_of_the_note() {
    let table = DedupConfig::default();
    assert_eq!(largest_stream(&table, 64, 0), Some(33_632_744));
    let small = table
        .with_sessions(3)
        .with_window(5)
        .with_response_bytes(100);
    let expected = 20_712 + 3 * (44 + 5 * (13 + 100)) + 24 * 2 + 1000;
    assert_eq!(largest_stream(&small, 2, 1000), Some(expected));
    let widest = table
        .with_sessions(u32::MAX)
        .with_window(u32::MAX)
        .with_response_bytes(u32::MAX);
    assert_eq!(largest_stream(&widest, 1, 0), None);
    if usize::BITS == 64 {
        let most = usize::MAX - (20_712 + 3 * (44 + 5 * 113) + 24);
        assert_eq!(largest_stream(&small, 1, most), Some(u64::MAX));
        assert_eq!(largest_stream(&small, 1, most + 1), None);
    }
}

fn any_section() -> impl Strategy<Value = Raw> {
    let bytes = || proptest::collection::vec(any::<u8>(), 0..80);
    prop_oneof![
        Just(consensus()),
        (2u32..=4, 0u64..4, bytes()),
        (Just(5u32), (0u16..4, 0u32..3), bytes()).prop_map(|(kind, (part, version), bytes)| (
            kind,
            word(part, version),
            bytes
        )),
        (0u32..8, any::<u64>(), bytes()),
    ]
}

proptest! {
    /// Any sections, with one byte changed or not: a reader never panics,
    /// answers the same in any pieces, and takes only what it gives back.
    #[test]
    fn a_reader_takes_only_whole_streams(
        mut sections in proptest::collection::vec(any_section(), 0..6),
        valid in any::<bool>(),
        change in proptest::option::of((any::<proptest::sample::Index>(), any::<u8>())),
        piece in 1usize..100,
    ) {
        if valid {
            sections.retain(|(kind, ..)| *kind == 5);
            sections.sort_by_key(|(_, version, _)| *version);
            sections.splice(0..0, whole().into_iter().take(3));
        }
        let mut stream = raw(&sections);
        if let Some((at, value)) = change
            && !stream.is_empty()
        {
            let at = at.index(stream.len());
            stream[at] = value;
        }
        let got = read(&stream, piece);
        prop_assert_eq!(&got, &read(&stream, usize::MAX));
        if let Ok((sections, end)) = got {
            prop_assert_eq!(raw(&sections), &stream[..]);
            prop_assert_eq!(end.digest, crc32c(&stream));
        }
    }
}
