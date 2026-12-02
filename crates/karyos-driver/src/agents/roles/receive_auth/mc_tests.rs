// SPDX-License-Identifier: Apache-2.0

//! The receive side of authenticated multicast with real `group` keys
//! (ADR-0129 decisions 3 and 4, and its test list): an image bound by an
//! AUTH MC ANSWER takes, before any MAC, only its own sender's key at or
//! above the floor of the ANSWER's epoch pair, or a later pair; a datagram
//! recorded before a receiver restart, an idle sender's replayed heartbeat
//! at the join position, another sender's datagram and a pre-restart
//! sender's datagram are refused without moving the window.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use karyos_protocol::network::{Alias, Identity};

use super::{ImageAuth, SubscriptionAuth};
use crate::agents::EndpointId;
use crate::wire_auth::{ENVELOPE_LEN, FixedKeys, FloorDrop, Party, Sealer, SeqFloor};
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
const SENDER: Party = Party::GroupSender {
    identity: IDENTITY,
    lane_count: 1,
};
const RECEIVER: Party = Party::Receiver {
    identity: IDENTITY,
    receiver_boot_id: [7, 8],
    receiver_id: 66,
};

/// The `group` file `key_id` of `publisher_id` at `epoch`; the secret
/// depends on the key and the epoch.
fn group(key_id: u32, publisher_id: u64, epoch: u32) -> KeyFile {
    crate::wire_keys::parse(
        &format!("{key_id}-{epoch}.key"),
        format!(
            "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch={epoch}\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={:02x}{:02x}{}\nchannel_id=7\nstream_id=6\npublisher_id={publisher_id}\n",
            key_id % 256,
            epoch % 256,
            "55".repeat(30)
        )
        .as_bytes(),
    )
    .unwrap()
}

fn pairwise() -> KeyFile {
    crate::wire_keys::parse(
        "9-1.key",
        b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
    .unwrap()
}

/// The image of sender 5 (key 21, epoch 1) bound by an ANSWER whose floor
/// is `(1, party_epoch, seq_floor)`.
fn image(party_epoch: u8, seq_floor: u64) -> ImageAuth {
    let subscription =
        SubscriptionAuth::new(EndpointId(1), ALIAS, &group(21, 5, 1), &pairwise(), 66).unwrap();
    assert_eq!(subscription.group_key(), Some(21));
    let mut image = subscription.image(ALIAS, SENDER, RECEIVER).unwrap();
    image.set_clock(|| 1_000);
    image.set_floor(SeqFloor {
        key_id: 21,
        file_epoch: 1,
        party_epoch,
        seq_floor,
    });
    image
}

/// A DATA-sized datagram sealed by `sealer` at its next sequence.
fn sealed(sealer: &mut Sealer) -> Vec<u8> {
    let mut bytes = vec![0u8; 32 + ENVELOPE_LEN];
    let length = sealer.seal(&mut bytes, 32).unwrap();
    bytes.truncate(length);
    bytes
}

/// The sender's datagrams at `party_epoch`, sequences `from..to`.
fn run(file: &KeyFile, party_epoch: u8, from: u64, to: u64) -> Vec<Vec<u8>> {
    let mut sealer = Sealer::new(file, SENDER, ALIAS).unwrap();
    sealer.jump_to(party_epoch, from);
    (from..to).map(|_| sealed(&mut sealer)).collect()
}

/// Opens `datagram` as the receive path does: the floor before the MAC,
/// the MAC and window, the floor under the verifying epoch, the commit.
fn open(image: &mut ImageAuth, datagram: &[u8]) -> Result<(), String> {
    if let Some(drop) = image.floor_before(datagram) {
        return Err(format!("{drop:?}"));
    }
    let checked = image.check(datagram, 1_000).map_err(|e| format!("{e:?}"))?;
    if let Some(drop) = image.floor_after(&checked) {
        return Err(format!("{drop:?}"));
    }
    image
        .commit(checked, 1_000)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

/// ADR-0129 test: a restarted receiver, replayed the datagrams and the
/// heartbeats its sender sealed before the restart, all with valid MACs,
/// delivers none of them: they are below the floor of the ANSWER it
/// accepted, dropped before the MAC, and move no window; the sender's next
/// datagram, at the floor, opens.
#[test]
fn a_restarted_receiver_refuses_every_pre_floor_datagram_and_heartbeat() {
    let file = group(21, 5, 1);
    let before = run(&file, 0, 0, 40);
    // An idle sender's heartbeats repeat the join position: their bytes
    // differ only in their sequence, which is below the floor.
    let mut image = image(0, 40);
    for datagram in &before {
        assert_eq!(image.floor_before(datagram), Some(FloorDrop::BeforeFloor));
    }
    // Each still carries a valid MAC: only the floor refuses it.
    assert!(image.check(&before[39], 1_000).is_ok());
    let after = run(&file, 0, 40, 44);
    for datagram in &after {
        open(&mut image, datagram).unwrap();
    }
    // A replay of an accepted one is the window's.
    assert!(open(&mut image, &after[0]).is_err());
}

/// ADR-0129 decision 4: a later epoch pair passes the floor with any
/// sequence, an earlier one never does.
#[test]
fn a_later_party_epoch_passes_and_an_earlier_one_never_does() {
    let file = group(21, 5, 1);
    let mut image = image(1, 1_000);
    for datagram in run(&file, 0, 5_000, 5_004) {
        assert_eq!(image.floor_before(&datagram), Some(FloorDrop::BeforeFloor));
    }
    for datagram in run(&file, 1, 1_000, 1_002) {
        open(&mut image, &datagram).unwrap();
    }
    for datagram in run(&file, 2, 0, 2) {
        open(&mut image, &datagram).unwrap();
    }
}

/// ADR-0129 decision 3: a datagram under another sender's `group` key is
/// refused for the image before its MAC, whatever its sequence, and moves
/// nothing: the image's own sender then opens as before.
#[test]
fn another_senders_datagram_is_refused_before_its_mac() {
    let mut image = image(0, 0);
    for datagram in run(&group(22, 6, 1), 0, 0, 4) {
        assert_eq!(image.floor_before(&datagram), Some(FloorDrop::WrongSender));
    }
    for datagram in run(&group(21, 5, 1), 0, 0, 4) {
        open(&mut image, &datagram).unwrap();
    }
}

/// ADR-0129 decision 5: after a sender restart (a new `driver_id`, so new
/// domain 1 keys) the old incarnation's datagrams fail their MAC at the
/// new binding, even above its floor.
#[test]
fn a_pre_restart_senders_datagram_fails_its_mac_at_the_new_binding() {
    let file = group(21, 5, 1);
    let old = Party::GroupSender {
        identity: Identity {
            driver_id: [9, 9],
            ..IDENTITY
        },
        lane_count: 1,
    };
    let mut sealer = Sealer::new(&file, old, ALIAS).unwrap();
    sealer.jump_to(0, 100);
    let datagram = sealed(&mut sealer);
    let mut image = image(0, 0);
    assert_eq!(image.floor_before(&datagram), None);
    assert!(image.check(&datagram, 1_000).is_err());
    open(&mut image, &run(&file, 0, 0, 1)[0]).unwrap();
}

/// ADR-0129 test: a rotation through two `group` file epochs mid-stream,
/// with the floor taken under the older one. While both verify the header,
/// which names no file epoch, cannot tell them apart: a datagram of the
/// older epoch below the floor passes the pre-MAC check as a possible
/// newer-epoch one, and is refused after its MAC under the epoch that
/// verified it, before its window moves. With one epoch loaded the same
/// datagram is refused before its MAC. The newer epoch, a later pair,
/// opens from sequence 0.
#[test]
fn a_group_file_rotation_with_the_floor_under_the_older_epoch() {
    let (older, newer) = (group(21, 5, 1), group(21, 5, 2));
    let mut image = image(0, 50);
    let below = run(&older, 0, 10, 11).remove(0);
    assert_eq!(image.floor_before(&below), Some(FloorDrop::BeforeFloor));
    image.apply_keys(&FixedKeys {
        files: vec![group(21, 5, 1), group(21, 5, 2), pairwise()],
    });
    assert_eq!(image.floor_before(&below), None);
    let checked = image.check(&below, 1_000).unwrap();
    assert_eq!(checked.file_epoch(), 1);
    assert_eq!(image.floor_after(&checked), Some(FloorDrop::BeforeFloor));
    // Its MAC verified, yet the drop moved no window: the same sequence
    // still checks, which a recorded one would not.
    assert!(image.check(&below, 1_000).is_ok());
    open(&mut image, &run(&older, 0, 50, 51)[0]).unwrap();
    for datagram in run(&newer, 0, 0, 3) {
        open(&mut image, &datagram).unwrap();
    }
}

/// ADR-0129 decision 7: an unknown key, another sender, a sequence below
/// the floor and a truncated envelope are dropped on their fixed fields
/// alone: none touches the window, so the next valid datagram opens.
#[test]
fn unverified_load_changes_no_state() {
    let file = group(21, 5, 1);
    let mut image = image(0, 10);
    let mut unknown = run(&file, 0, 20, 21).remove(0);
    unknown[20..24].copy_from_slice(&777_u32.to_le_bytes());
    let loads = [
        unknown,
        run(&group(22, 6, 1), 0, 20, 21).remove(0),
        run(&file, 0, 0, 1).remove(0),
        vec![0_u8; 16],
    ];
    for datagram in &loads {
        assert!(image.floor_before(datagram).is_some());
    }
    open(&mut image, &run(&file, 0, 10, 11)[0]).unwrap();
}

/// Review of #1339 (impl-b6 Low 1, impl-b5 Low): an unverified DATA
/// header is only a hint for an unpinned source; a verified SETUP pins a
/// source to its key, and nothing replaces or evicts a pin; an ANSWER is
/// accepted only under the key the receiver challenged that source for.
#[test]
fn a_pinned_source_holds_and_only_the_challenged_key_answers() {
    use super::GroupSources;
    let (a, b, c) = (
        "10.0.0.1:1".parse().unwrap(),
        "10.0.0.2:1".parse().unwrap(),
        "10.0.0.3:1".parse().unwrap(),
    );
    let mut sources = GroupSources::default();
    sources.reserve(2);
    // A hint fills an unknown source; a verified SETUP pins it.
    sources.hint(6, a, 22, 2);
    assert_eq!(sources.key_of(6, a), Some(22));
    assert!(sources.pin(6, a, 21, 2));
    assert_eq!(sources.key_of(6, a), Some(21));
    // Neither a hint nor another sender's verified SETUP moves a pin.
    sources.hint(6, a, 22, 2);
    assert!(!sources.pin(6, a, 22, 2));
    assert_eq!(sources.key_of(6, a), Some(21));
    // A full stream: a hint never evicts a pin.
    assert!(sources.pin(6, b, 22, 2));
    sources.hint(6, c, 23, 2);
    assert_eq!(sources.key_of(6, c), None);
    // An ANSWER answers only the key its source was challenged for.
    sources.challenged(6, a, 21, 2);
    assert!(sources.answers(6, a, 21));
    assert!(!sources.answers(6, a, 22));
    assert!(!sources.answers(6, b, 22), "never challenged");
    // A challenge sealed for a key the source is not pinned to answers
    // nothing either.
    sources.challenged(6, a, 22, 2);
    assert!(!sources.answers(6, a, 22));
}

/// Review of #1339, finding 2: the floor reads the header through the one
/// layout the encoder writes: a sealed datagram's key, epoch and sequence.
#[test]
fn the_floor_reads_the_selectors_the_sealer_wrote() {
    let file = group(21, 5, 1);
    let datagram = run(&file, 3, 4_242, 4_243).remove(0);
    assert_eq!(super::envelope_selectors(&datagram), Some((21, 3, 4_242)));
    assert_eq!(super::envelope_key_id(&datagram), Some(21));
}

/// Review of #1339 (impl-b5, re-review): a key pins at most one source per
/// stream, so a hostile sender cannot pin a set of spoofed addresses; its
/// pin moves with its latest verified SETUP, and a released pin (its image
/// retired) frees the source for another sender.
#[test]
fn a_key_pins_one_source_and_a_retired_image_releases_it() {
    use super::GroupSources;
    let (a, b, c) = (
        "10.0.0.1:1".parse().unwrap(),
        "10.0.0.2:1".parse().unwrap(),
        "10.0.0.3:1".parse().unwrap(),
    );
    let mut sources = GroupSources::default();
    sources.reserve(2);
    // B's key 22 tries to pin two addresses: only its latest holds.
    assert!(sources.pin(6, a, 22, 2));
    assert!(sources.pin(6, b, 22, 2));
    assert_eq!(
        (sources.key_of(6, a), sources.key_of(6, b)),
        (None, Some(22))
    );
    // The first address is free for its real sender, key 21.
    assert!(sources.pin(6, a, 21, 2));
    assert!(!sources.pin(6, a, 22, 2), "a pinned source holds");
    // A table full of pins still admits a pin that moves.
    assert!(sources.pin(6, c, 22, 2));
    assert_eq!(
        (sources.key_of(6, b), sources.key_of(6, c)),
        (None, Some(22))
    );
    // The image of `a` retires: its pin and challenge go, and another key
    // may pin it.
    sources.challenged(6, a, 21, 2);
    sources.release(6, a);
    assert_eq!(sources.key_of(6, a), None);
    assert!(!sources.answers(6, a, 21));
    assert!(sources.pin(6, a, 23, 2));
}
