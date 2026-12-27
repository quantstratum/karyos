// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::backend::Reason;

const FALLBACK: CapabilityState = CapabilityState::Fallback(Reason::Platform);

fn empty() -> CapabilitySnapshot {
    CapabilitySnapshot::new(
        InstanceId::FIRST,
        BackendEpoch::FIRST,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4000)),
        1408,
        ClockInfo {
            domain: ClockDomain::HostMonotonic,
            epoch: ClockEpoch::new(1),
            granularity_ns: 1,
        },
    )
}

/// A capability that a backend says nothing about is not requested, so
/// requiring it fails the open.
#[test]
fn a_new_snapshot_has_no_capability() {
    let snapshot = empty();
    for capability in ALL_CAPABILITIES {
        assert_eq!(snapshot.state(capability), CapabilityState::NotRequested);
    }
}

/// Each capability is in the table once, at its own bit: one that is missing
/// would pass [`CapabilitySnapshot::check_required`] unseen.
#[test]
fn a_set_holds_each_capability_at_its_own_bit() {
    let mut set = CapabilitySet::EMPTY;
    for (position, capability) in ALL_CAPABILITIES.into_iter().enumerate() {
        assert_eq!(bit(capability), 1 << position, "{capability:?}");
        assert!(!set.contains(capability), "{capability:?}");
        set = set.with(capability);
    }
    assert!(set.iter().eq(ALL_CAPABILITIES));
}

/// Each capability has a place of its own: setting one moves no other.
#[test]
fn a_state_that_is_set_is_that_of_its_capability_alone() {
    for set in ALL_CAPABILITIES {
        let mut snapshot = empty();
        snapshot.set_state(set, FALLBACK);
        for capability in ALL_CAPABILITIES {
            let expected = if capability == set {
                FALLBACK
            } else {
                CapabilityState::NotRequested
            };
            assert_eq!(
                snapshot.state(capability),
                expected,
                "{set:?}, {capability:?}"
            );
        }
    }
}

/// Setting the state of a buffer keeps what was asked and read back.
#[test]
fn the_state_of_a_buffer_keeps_its_sizes() {
    let mut snapshot = empty();
    snapshot.send_buffer = BufferSize {
        requested: NonZeroU32::new(4096),
        effective: Some(2048),
        state: FALLBACK,
    };
    snapshot.set_state(Capability::SendBuffer, CapabilityState::Active);
    assert_eq!(
        snapshot.send_buffer,
        BufferSize {
            requested: NonZeroU32::new(4096),
            effective: Some(2048),
            state: CapabilityState::Active,
        }
    );
}

/// Every capability but the path MTU, which a route has, can be required.
#[test]
fn a_required_capability_has_to_be_active() {
    for capability in ALL_CAPABILITIES {
        let require = CapabilitySet::EMPTY.with(capability);
        let mut snapshot = empty();
        snapshot.set_state(capability, FALLBACK);
        let refused = if capability == Capability::PathMtu {
            Ok(())
        } else {
            Err(OpenError::RequiredCapability {
                capability,
                state: FALLBACK,
            })
        };
        assert_eq!(snapshot.check_required(require), refused);
        snapshot.set_state(capability, CapabilityState::Active);
        assert_eq!(snapshot.check_required(require), Ok(()));
    }
}
