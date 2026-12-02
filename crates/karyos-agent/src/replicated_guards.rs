// SPDX-License-Identifier: Apache-2.0

//! Replicated guards delivery to this host's drivers (karyos#683, C9 part
//! b; quantstratum-docs: karyos/design/replicated-guards-delivery.md),
//! behind the opt-in `replicated-guards` feature (owner decision,
//! 2026-11-30, karyos#683, on owner item 52).
//!
//! The agent hosts one [`GuardDelivery`] per driver: a [`GuardFollower`]
//! driven against the driver's control path (a [`ManagedPort`]) and the
//! product's Cluster (a [`Proposer`]). On Linux, `DriverPort` is that
//! control path over a `karyos_client::ipc::RemoteClient`:
//! `ManagedAttach` and `ManagedGuard`, each answer correlated by its
//! request sequence, never reused under the client's id (design §1).
//! `ReplicatedGuards` is the loop over it. These three are Linux only, so
//! they are named here, not linked: the links would not resolve when the
//! crate is documented on another platform.
//!
//! The product feeds the loop what its Cluster applies: each guard entry's
//! effects ([`GuardDelivery::effect`]) and each snapshot install
//! ([`GuardDelivery::install`]), and steps it on host monotonic time, the
//! clock the driver's cutoffs use. Operator guard requests pass
//! [`check_operator_close`] before they are proposed.

use karyos_protocol::cnc;

pub use karyos_cluster::guard_delivery::{
    GuardDelivery, ManagedPort, OperatorRefusal, Outcome, Proposer, READ_ID, Response, Stepped,
    check_operator_close,
};
pub use karyos_cluster::guard_follower::{
    Action, Answer, CommandId, ConfigError, DriverGuard, FollowerConfig, GuardFollower,
    ManagedCommand, Report, Sent,
};

/// The control path's id for the follower's command id `id`.
#[must_use]
pub const fn managed_id(id: CommandId) -> cnc::ManagedId {
    cnc::ManagedId {
        session: id.session,
        sequence: id.seq,
    }
}

/// The control path's request for `command`: a read when `None`.
#[must_use]
pub const fn managed_request(command: Option<ManagedCommand>) -> cnc::ManagedRequest {
    let command = match command {
        None => return cnc::ManagedRequest::Read,
        Some(ManagedCommand::Close { word }) => cnc::ManagedCommand::Close { word },
        Some(ManagedCommand::ExtendCutoff { generation, until }) => {
            cnc::ManagedCommand::ExtendCutoff { generation, until }
        }
        Some(ManagedCommand::RecoveryCutoff {
            generation,
            token,
            until,
            grant,
        }) => cnc::ManagedCommand::RecoveryCutoff {
            generation,
            token,
            until,
            grant,
        },
        Some(ManagedCommand::Reopen { word, generation }) => {
            cnc::ManagedCommand::Reopen { word, generation }
        }
        Some(ManagedCommand::RecoveryReopen {
            word,
            generation,
            token,
        }) => cnc::ManagedCommand::RecoveryReopen {
            word,
            generation,
            token,
        },
        Some(ManagedCommand::Invalidate { generation }) => {
            cnc::ManagedCommand::Invalidate { generation }
        }
    };
    cnc::ManagedRequest::Command(command)
}

/// The follower's view of the guard a driver reports. The driver reports
/// the recovery cutoff's token only: the follower keeps the grant of its
/// own applied `RecoveryCutoff`, and the driver enforces a later grant
/// itself (design §1).
#[must_use]
pub const fn driver_guard(view: cnc::ManagedView) -> DriverGuard {
    DriverGuard::new(
        view.word,
        view.latched,
        view.generation,
        view.loss,
        view.recovery,
        view.cutoff,
        view.live,
    )
}

/// How the follower reads a driver's answer: applied, a read, or any
/// refusal (stale, its condition, or the word), which it treats as not
/// applied (design §1).
#[must_use]
pub const fn outcome(outcome: cnc::ManagedOutcome) -> Outcome {
    match outcome {
        cnc::ManagedOutcome::Read => Outcome::Read,
        cnc::ManagedOutcome::Applied => Outcome::Applied,
        _ => Outcome::Refused,
    }
}

/// The replicated decision an applied guard `effect` of `cluster`
/// records, for the journal's import by operation id (karyos#703; see
/// [`crate::guard_import`]), relayed to this agent by `relay` (0 when the
/// agent read it from the Cluster itself). `None` for an effect that is no
/// operator decision: a definition, a lapse, or a lease change.
#[must_use]
pub fn decision<'a>(
    effect: &karyos_cluster::guards::GuardEffect,
    cluster: &'a str,
    relay: u64,
) -> Option<crate::guard_import::GuardDecision<'a>> {
    use crate::guard_import::{Action, GuardDecision};
    use karyos_cluster::guards::GuardEffect;

    let GuardEffect::Guard { guard, index, .. } = *effect else {
        return None;
    };
    if guard.last.operation == 0 || guard.last.index != index {
        return None;
    }
    let action = if guard.open() {
        Action::Reopen
    } else {
        Action::Close
    };
    Some(GuardDecision::new(
        cluster,
        guard.guard,
        action,
        guard.last.operation,
        guard.last.requester,
        relay,
        guard.epoch,
        index,
        guard.last.reason,
    ))
}

#[cfg(target_os = "linux")]
pub use linux::{AttachState, DriverPort, PortError, ReplicatedGuards};

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;

    use karyos_client::Outcome as Completed;
    use karyos_client::conductor::ConductorError;
    use karyos_client::ipc::RemoteClient;

    use super::{
        CommandId, GuardDelivery, ManagedCommand, ManagedPort, Response, driver_guard, managed_id,
        managed_request, outcome,
    };

    /// Why the port sent nothing.
    #[derive(Debug, thiserror::Error)]
    #[non_exhaustive]
    pub enum PortError {
        /// The client refused the submission.
        #[error(transparent)]
        Conductor(#[from] ConductorError),
        /// A command before the agent is attached with the driver's `σ`.
        #[error("not attached with the driver's handoff bound")]
        NotAttached,
    }

    /// Completions read per [`ManagedPort::poll`].
    const POLL_LIMIT: usize = 256;

    /// Where the agent's attach to the managed guards stands.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum AttachState {
        /// Not sent.
        Detached,
        /// Sent, not answered yet.
        Pending,
        /// The driver latched every managed guard for this agent, and its
        /// `σ` is the agent's.
        Attached,
        /// The driver's `σ` differs from the agent's: no command is sent,
        /// so every managed guard stays latched (design §4).
        HandoffMismatch {
            /// The driver's `σ`.
            driver: u64,
        },
        /// The driver's `θ` is above the agent's: the agent's cutoff margin
        /// would not pay for the driver's latch delay, so no command is
        /// sent and every managed guard stays latched (design §2).
        SlackMismatch {
            /// The driver's `θ`.
            driver: u64,
        },
        /// The driver refused it, or its answer was lost: attach again.
        Failed,
    }

    /// A driver's control path for the managed guards, over the agent's
    /// own client of that driver (design §1). Its correlation is the
    /// request sequence, never reused under the client's id.
    #[derive(Debug)]
    pub struct DriverPort {
        client: RemoteClient,
        handoff: u64,
        slack: u64,
        attach: Option<u64>,
        state: AttachState,
        /// The guard each request in flight names.
        guards: BTreeMap<u64, u64>,
    }

    impl DriverPort {
        /// A port over `client`, attached to the driver as a client, for an
        /// agent whose cutoffs pay the handoff bound `handoff` (`σ`) and the
        /// cutoff slack `slack` (`θ`), host nanoseconds, the follower's. It
        /// attaches only to a driver with the same `σ` and a `θ` no larger.
        #[must_use]
        pub const fn new(client: RemoteClient, handoff: u64, slack: u64) -> Self {
            Self {
                client,
                handoff,
                slack,
                attach: None,
                state: AttachState::Detached,
                guards: BTreeMap::new(),
            }
        }

        /// Where the attach stands.
        #[must_use]
        pub const fn attach_state(&self) -> AttachState {
            self.state
        }

        /// The client.
        #[must_use]
        pub const fn client(&self) -> &RemoteClient {
            &self.client
        }
    }

    impl ManagedPort for DriverPort {
        type Error = PortError;

        fn attach(&mut self) -> Result<(), PortError> {
            let sequence = self.client.managed_attach()?;
            self.attach = Some(sequence);
            self.state = AttachState::Pending;
            Ok(())
        }

        /// A command is sent only once attached with the driver's `σ`
        /// equal to the agent's and its `θ` no larger; before that, or after
        /// a mismatch, it is
        /// not sent ([`PortError::NotAttached`]) and the loop times it out. A read is
        /// always sent.
        fn send(
            &mut self,
            guard: u64,
            id: CommandId,
            command: Option<ManagedCommand>,
        ) -> Result<u64, PortError> {
            if command.is_some() && self.state != AttachState::Attached {
                return Err(PortError::NotAttached);
            }
            let sequence =
                self.client
                    .managed_guard(guard, managed_id(id), managed_request(command))?;
            self.guards.insert(sequence, guard);
            Ok(sequence)
        }

        fn poll(&mut self) -> Vec<Response> {
            let mut responses = Vec::new();
            let attach = self.attach;
            let mut attached = None;
            let guards = &mut self.guards;
            self.client.poll(POLL_LIMIT, |completion| {
                if Some(completion.sequence) == attach {
                    attached = Some(match completion.outcome {
                        Completed::ManagedConfig {
                            handoff_bound,
                            cutoff_slack,
                        } => Some((handoff_bound, cutoff_slack)),
                        _ => None,
                    });
                    return;
                }
                let Some(guard) = guards.remove(&completion.sequence) else {
                    return;
                };
                // A refusal, or an answer lost, carries no guard: the loop
                // times the command out and invalidates (design §1).
                if let Completed::ManagedState {
                    outcome: answered,
                    view,
                } = completion.outcome
                {
                    responses.push(Response::new(
                        completion.sequence,
                        guard,
                        outcome(answered),
                        driver_guard(view),
                    ));
                }
            });
            if let Some(answer) = attached {
                self.attach = None;
                self.state = match answer {
                    Some((driver, _)) if driver != self.handoff => {
                        AttachState::HandoffMismatch { driver }
                    }
                    Some((_, driver)) if driver > self.slack => {
                        AttachState::SlackMismatch { driver }
                    }
                    Some(_) => AttachState::Attached,
                    None => AttachState::Failed,
                };
            }
            responses
        }
    }

    /// The delivery loop over a driver's control path.
    pub type ReplicatedGuards<L> = GuardDelivery<DriverPort, L>;
}

#[cfg(test)]
mod tests;
