// SPDX-License-Identifier: Apache-2.0

//! The table of joined multicast publications: one boot id and one sequence
//! for each, whatever images come and go, and a bound that never takes what
//! is in use.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::wire_auth::{ENVELOPE_LEN, FixedKeys, Party};
use crate::wire_keys::KeyFile;

const MEMBERSHIP: Membership = Membership {
    alias: Alias {
        session_id: 5,
        stream_id: 6,
    },
    group_key: 21,
    receiver_id: 66,
    pairwise_key: 9,
};

fn publication(incarnation: u64) -> Identity {
    Identity {
        driver_id: [1, 2],
        registration_id: 3,
        incarnation,
    }
}

fn pairwise(epoch: u32) -> KeyFile {
    let text = format!(
        "format=karyos-wire-key-v1\nkey_id=9\nfile_epoch={epoch}\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={}\nreceiver_id=66\npublisher_id=5\n",
        format!("2{epoch}").repeat(32)
    );
    crate::wire_keys::parse(&format!("9-{epoch}.key"), text.as_bytes()).unwrap()
}

/// The sealer of an image of `identity` joined under `boot_id`.
fn image(
    table: &mut GroupIdentities,
    identity: Identity,
    boot_id: [u64; 2],
    pending: &[[u64; 2]],
) -> Result<SharedSealer, KeyError> {
    let party = Party::Receiver {
        identity,
        receiver_boot_id: boot_id,
        receiver_id: 66,
    };
    table.sealer(
        MEMBERSHIP,
        identity,
        boot_id,
        |held| pending.contains(&held),
        || Sealer::new(&pairwise(1), party, MEMBERSHIP.alias),
    )
}

fn seal(sealer: &mut SharedSealer) {
    let mut bytes = [0_u8; 32 + ENVELOPE_LEN];
    sealer.seal_control(&mut bytes, 32).unwrap();
}

/// Images one after another, two at a time and a control that waits use one
/// sequence, and the end of one leaves the others as they are.
#[test]
fn every_image_of_a_publication_goes_on_with_one_sequence() {
    let mut table = GroupIdentities::new(2, 2);
    let identity = publication(1);
    assert_eq!(table.boot_id(&MEMBERSHIP, None), None);
    for round in 0..20 {
        let mut first = image(&mut table, identity, [7, 8], &[]).unwrap();
        let mut second = image(&mut table, identity, [7, 8], &[]).unwrap();
        let mut waiting = first.clone();
        seal(&mut first);
        seal(&mut second);
        drop(first);
        seal(&mut waiting);
        assert_eq!(table.positions(), [([7, 8], 3 * (round + 1))]);
        assert_eq!(table.boot_id(&MEMBERSHIP, None), Some([7, 8]));
        assert_eq!(table.boot_id(&MEMBERSHIP, Some(&identity)), Some([7, 8]));
    }
}

/// A publication that starts again on the alias has a state of its own, and
/// a boot id kept for one does not join another.
#[test]
fn another_publication_on_the_alias_has_its_own_state() {
    let mut table = GroupIdentities::new(2, 2);
    let mut old = image(&mut table, publication(1), [7, 8], &[]).unwrap();
    seal(&mut old);
    assert!(table.fits([7, 8], &publication(1)));
    assert!(!table.fits([7, 8], &publication(2)));
    assert_eq!(table.boot_id(&MEMBERSHIP, None), None, "no longer assumed");
    assert_eq!(table.boot_id(&MEMBERSHIP, Some(&publication(2))), None);
    assert_eq!(
        image(&mut table, publication(2), [7, 8], &[]).unwrap_err(),
        KeyError::Scope
    );
    image(&mut table, publication(2), [9, 9], &[]).unwrap();
    assert_eq!(table.boot_id(&MEMBERSHIP, None), Some([9, 9]));
    assert_eq!(table.positions(), [([7, 8], 1), ([9, 9], 0)]);
    let other = Membership {
        pairwise_key: 10,
        ..MEMBERSHIP
    };
    assert_eq!(table.boot_id(&other, Some(&publication(2))), None);
}

/// At its bound the table drops the oldest state nothing uses; what an
/// image, a control or a pending establishment uses stays, and with all in
/// use a further one is refused.
#[test]
fn the_bound_never_takes_a_state_in_use() {
    let mut table = GroupIdentities::new(2, 2);
    let held = image(&mut table, publication(1), [1, 1], &[]).unwrap();
    image(&mut table, publication(2), [2, 2], &[]).unwrap();
    image(&mut table, publication(3), [3, 3], &[]).unwrap();
    assert_eq!(
        table.boot_id(&MEMBERSHIP, Some(&publication(1))),
        Some([1, 1])
    );
    assert_eq!(table.boot_id(&MEMBERSHIP, Some(&publication(2))), None);
    assert_eq!(
        image(&mut table, publication(4), [4, 4], &[[3, 3]]).unwrap_err(),
        KeyError::NoKey
    );
    drop(held);
    image(&mut table, publication(4), [4, 4], &[[3, 3]]).unwrap();
    assert_eq!(table.positions().len(), 2);
    assert_eq!(table.boot_id(&MEMBERSHIP, Some(&publication(1))), None);
}

/// A state follows its key file with no image installed, once however many
/// images share it; once the file is withdrawn, or the machine's
/// generation changed, it is not used again.
#[test]
fn a_state_follows_its_keys_without_an_image() {
    let mut table = GroupIdentities::new(2, 2);
    let mut kept = image(&mut table, publication(1), [7, 8], &[]).unwrap();
    seal(&mut kept);
    let both = FixedKeys {
        files: vec![pairwise(1), pairwise(2)],
    };
    table.apply_keys(&both);
    assert_eq!(kept.next_seq(), Some(0), "a fresh key");
    seal(&mut kept);
    table.apply_keys(&both);
    assert_eq!(kept.next_seq(), Some(1), "applied once");
    assert_eq!(table.boot_id(&MEMBERSHIP, None), Some([7, 8]));
    table.apply_keys(&FixedKeys::default());
    assert_eq!(table.boot_id(&MEMBERSHIP, None), None);
    assert_eq!(
        image(&mut table, publication(1), [7, 8], &[]).unwrap_err(),
        KeyError::NoKey
    );

    image(&mut table, publication(1), [9, 9], &[]).unwrap();
    let mut last = image(&mut table, publication(1), [9, 9], &[]).unwrap();
    table.clear();
    assert!(table.is_empty());
    assert_eq!(last.seal_control(&mut [0; 80], 32), None);
}

/// The image of a publication that was asked for takes its boot id over and
/// leaves its place among those asked for, also when every place is in use.
/// With every place of the joined ones in use it is refused, and the
/// publication is still asked for with the same boot id.
#[test]
fn a_publication_that_is_joined_leaves_its_place_among_those_asked_for() {
    let mut table = GroupIdentities::new(1, 2);
    let other = |stream_id: i32| Membership {
        alias: Alias {
            session_id: 5,
            stream_id,
        },
        ..MEMBERSHIP
    };
    table.asked(MEMBERSHIP, None, [1, 1], |_| true);
    table.asked(other(2), None, [2, 2], |_| true);
    table.asked(other(3), None, [3, 3], |_| true);
    assert_eq!(table.boot_id(&other(3), None), None, "every place is used");

    let held = image(&mut table, publication(1), [1, 1], &[[1, 1], [2, 2]]).unwrap();
    assert_eq!(table.positions(), [([1, 1], 0)]);
    assert_eq!(table.boot_id(&MEMBERSHIP, None), Some([1, 1]));
    table.asked(other(3), None, [3, 3], |_| true);
    assert_eq!(table.boot_id(&other(3), None), Some([3, 3]));
    assert_eq!(table.boot_id(&other(2), None), Some([2, 2]));

    // The one joined place is in use.
    let join = |table: &mut GroupIdentities| {
        let party = Party::Receiver {
            identity: publication(2),
            receiver_boot_id: [2, 2],
            receiver_id: 66,
        };
        let make = || Sealer::new(&pairwise(1), party, other(2).alias);
        table.sealer(other(2), publication(2), [2, 2], |_| true, make)
    };
    assert_eq!(join(&mut table).unwrap_err(), KeyError::NoKey);
    assert_eq!(table.boot_id(&other(2), None), Some([2, 2]));
    drop(held);
    let refused = join(&mut table).unwrap_err();
    assert_eq!(refused, KeyError::NoKey, "an establishment uses it");
}

/// Before its first image a publication keeps the boot id it was asked for
/// with, over any number of windows; the image takes it over. What is only
/// asked for has a table of its own, where the oldest that nothing uses goes.
#[test]
fn a_publication_asked_for_keeps_its_boot_id_until_it_is_joined() {
    let mut table = GroupIdentities::new(1, 2);
    let mut kept = image(&mut table, publication(1), [7, 8], &[]).unwrap();
    seal(&mut kept);
    drop(kept);
    let other = |stream_id: i32| Membership {
        alias: Alias {
            session_id: 5,
            stream_id,
        },
        ..MEMBERSHIP
    };
    table.asked(other(1), None, [1, 1], |_| false);
    assert_eq!(table.boot_id(&other(1), None), Some([1, 1]));
    assert_eq!(
        table.boot_id(&other(1), Some(&publication(2))),
        Some([1, 1])
    );
    table.asked(other(1), Some(publication(2)), [1, 1], |_| false);
    assert!(table.fits([1, 1], &publication(2)));
    assert!(!table.fits([1, 1], &publication(3)));
    assert_eq!(table.boot_id(&other(1), None), None);
    assert_eq!(table.boot_id(&other(1), Some(&publication(3))), None);
    assert_eq!(
        table.boot_id(&other(1), Some(&publication(2))),
        Some([1, 1])
    );

    // The oldest unused one goes; what was joined stays.
    table.asked(other(2), None, [2, 2], |_| false);
    table.asked(other(3), None, [3, 3], |held| held == [1, 1]);
    assert_eq!(table.boot_id(&other(2), None), None);
    assert_eq!(table.boot_id(&other(3), None), Some([3, 3]));
    assert_eq!(table.boot_id(&MEMBERSHIP, None), Some([7, 8]));
    table.asked(other(4), None, [4, 4], |_| true);
    assert_eq!(table.boot_id(&other(4), None), None, "every place is used");
    assert!(!table.is_empty());
    table.clear();
    assert_eq!(table.boot_id(&other(3), None), None);
    assert!(table.is_empty());
}
