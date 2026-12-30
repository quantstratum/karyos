// SPDX-License-Identifier: Apache-2.0

//! A message of the user's own schema is written with the generated encoder,
//! framed by `karyos-sbe`, and read back with both generated decoders
//! (karyos#1718).

use karyos_sbe::adapter::SbeSchema;
use karyos_sbe::ironsbe_core::decoder::{DecodeError, SbeDecoder};
use karyos_sbe::ironsbe_core::error::EncodeError;
use sbe_consumer::codec::{
    Flags, NoteDecoder, NoteEncoder, NoteReader, SCHEMA_ID, SCHEMA_VERSION, Side,
};

/// The entries of the group: a quantity and its memo. One memo is empty.
const LINES: [(u32, &[u8]); 2] = [(5, b"one"), (u32::MAX, b"")];

/// The header (8), the root block (31), the group's header (4), its entries
/// (4 + 2 + 3 and 4 + 2 + 0) and the text (2 + 5).
const LENGTH: usize = 8 + 31 + 4 + 9 + 6 + 7;

/// Writes the message into `buffer` and returns its length.
fn encode(buffer: &mut [u8]) -> Result<usize, EncodeError> {
    let mut note = NoteEncoder::wrap(buffer, 0)?;
    let mut flags = Flags::new();
    flags.set_replay();
    note.set_id(0x0102_0304_0506_0708)
        .set_side(Side::Sell)
        .set_flags(flags)
        .set_symbol(b"KARYOS\0\0")
        .set_revision(9);
    note.set_price().set_mantissa(-12_345).set_exponent(-2);
    let mut lines = note.lines_count(2)?;
    for (quantity, memo) in LINES {
        let mut line = lines.next_entry()?.expect("an entry for each line");
        line.set_quantity(quantity).try_set_memo(memo)?;
    }
    drop(lines);
    note.try_set_text(b"hello")?;
    note.finish()
}

#[test]
fn a_message_of_the_users_schema_reads_back() -> Result<(), DecodeError> {
    let mut buffer = [0xff_u8; 128];
    let length = encode(&mut buffer).expect("the message fits");
    assert_eq!(length, LENGTH);
    let frame = &buffer[..length];

    let schema = SbeSchema {
        schema_id: SCHEMA_ID,
        max_version: SCHEMA_VERSION,
    };
    assert!(schema.frame(frame).is_some(), "karyos-sbe frames it");

    let note = NoteDecoder::decode(frame)?;
    assert_eq!(note.id(), 0x0102_0304_0506_0708);
    assert_eq!(note.side(), Side::Sell);
    assert!(note.flags().is_replay() && !note.flags().is_urgent());
    assert_eq!(
        (note.price().mantissa(), note.price().exponent()),
        (-12_345, -2)
    );
    assert_eq!(note.symbol_as_str(), "KARYOS");
    assert_eq!(note.revision(), Some(9));
    let mut read = Vec::new();
    for line in note.lines()? {
        let line = line?;
        read.push((line.quantity(), line.memo()?));
    }
    assert_eq!(read, LINES);
    assert_eq!(note.text()?, b"hello");

    // The sequential reader takes the variable parts in the schema's order.
    let mut note = NoteReader::decode(frame)?;
    let mut read = Vec::new();
    let mut lines = note.lines()?;
    while let Some(mut line) = lines.next_entry()? {
        read.push((line.quantity(), line.memo()?));
    }
    drop(lines);
    assert_eq!(read, LINES);
    assert_eq!(note.text()?, b"hello");
    assert_eq!(note.finish()?, LENGTH);
    Ok(())
}

#[test]
fn a_buffer_too_short_is_a_typed_error() {
    let mut buffer = [0_u8; LENGTH - 1];
    assert!(matches!(
        encode(&mut buffer),
        Err(EncodeError::BufferTooShort { .. })
    ));
}
