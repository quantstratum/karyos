// SPDX-License-Identifier: Apache-2.0

//! The control path's conversions (design §1).

use super::*;

#[test]
fn every_command_maps_to_its_control_path_request() {
    let cases = [
        (None, cnc::ManagedRequest::Read),
        (
            Some(ManagedCommand::Close { word: 4 }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::Close { word: 4 }),
        ),
        (
            Some(ManagedCommand::ExtendCutoff {
                generation: 2,
                until: 90,
            }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::ExtendCutoff {
                generation: 2,
                until: 90,
            }),
        ),
        (
            Some(ManagedCommand::RecoveryCutoff {
                generation: 3,
                token: 7,
                until: 80,
                grant: 11,
            }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::RecoveryCutoff {
                generation: 3,
                token: 7,
                until: 80,
                grant: 11,
            }),
        ),
        (
            Some(ManagedCommand::Reopen {
                word: 5,
                generation: 3,
            }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::Reopen {
                word: 5,
                generation: 3,
            }),
        ),
        (
            Some(ManagedCommand::RecoveryReopen {
                word: 5,
                generation: 3,
                token: 7,
            }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::RecoveryReopen {
                word: 5,
                generation: 3,
                token: 7,
            }),
        ),
        (
            Some(ManagedCommand::Invalidate { generation: 6 }),
            cnc::ManagedRequest::Command(cnc::ManagedCommand::Invalidate { generation: 6 }),
        ),
    ];
    for (command, request) in cases {
        assert_eq!(managed_request(command), request, "{command:?}");
    }
    assert_eq!(
        managed_id(CommandId::new(5, 9)),
        cnc::ManagedId {
            session: 5,
            sequence: 9
        }
    );
}

#[test]
fn the_view_carries_the_recovery_token() {
    let view = cnc::ManagedView {
        word: 3,
        latched: true,
        generation: 4,
        loss: 2,
        recovery: Some(7),
        cutoff: Some(500),
        live: true,
    };
    assert_eq!(
        driver_guard(view),
        DriverGuard::new(3, true, 4, 2, Some(7), Some(500), true)
    );
    let none = cnc::ManagedView {
        recovery: None,
        cutoff: None,
        live: false,
        ..view
    };
    assert_eq!(
        driver_guard(none),
        DriverGuard::new(3, true, 4, 2, None, None, false)
    );
}

#[test]
fn every_refusal_is_not_applied() {
    assert_eq!(outcome(cnc::ManagedOutcome::Read), Outcome::Read);
    assert_eq!(outcome(cnc::ManagedOutcome::Applied), Outcome::Applied);
    for refused in [
        cnc::ManagedOutcome::Stale,
        cnc::ManagedOutcome::Condition,
        cnc::ManagedOutcome::Word,
    ] {
        assert_eq!(outcome(refused), Outcome::Refused);
    }
}
