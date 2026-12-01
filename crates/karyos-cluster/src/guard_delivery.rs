// SPDX-License-Identifier: Apache-2.0

//! The delivery loop around a [`GuardFollower`]: the agent's side of
//! replicated guards' delivery to one driver (C9 part (b), karyos#683;
//! quantstratum-docs: karyos/design/replicated-guards-delivery.md §§1, 3).
//!
//! [`GuardDelivery`] is transport neutral. It drives a follower against
//! two ports its host supplies:
//!
//! - a [`ManagedPort`], the driver's control path: it attaches, sends a
//!   managed command or a read and returns the request's correlation, and
//!   hands back each answer by that correlation;
//! - a [`Proposer`], the Cluster: it proposes the follower's recovery
//!   closes.
//!
//! What it adds to the follower, each from the design:
//!
//! - **Replies by correlation (§1).** A reply names its command through
//!   the control path's correlation, never reused under the agent's
//!   client id; the loop maps each correlation to the command's
//!   [`CommandId`]. An answer for a correlation it does not know (another
//!   client's, or a read's) ends nothing.
//! - **Re-read after every reply (§1).** Each answer carries the guard's
//!   state after it; the loop hands it to the follower before deciding
//!   again.
//! - **Timeouts (§1).** A command unanswered after its timeout is timed out
//!   in the follower, which then sends an `Invalidate`.
//! - **Proposals retried (§3).** A recovery close is proposed again when
//!   its proposal failed, or once a timeout passes without its close seen
//!   applied (a retry of the same operation is the table's `Retry`), until
//!   the follower no longer awaits it: its close applied, or a new token
//!   replaced it.
//! - **Operator requests (§3).** [`check_operator_close`] refuses an
//!   operator's close that carries the reserved reason or a token's
//!   operation, so only a follower produces them.

use std::collections::BTreeMap;

use crate::guard_follower::{
    Action, Answer, CommandId, DRIVER_LOSS_REASON, DriverGuard, GuardFollower, ManagedCommand,
    Sent, TOKEN_BIT,
};
use crate::guards::{GuardEffect, GuardEntry, GuardTable};

#[cfg(test)]
mod tests;

/// The command id a read carries: it names no command, since a follower's
/// sequence starts at 1.
pub const READ_ID: CommandId = CommandId::new(0, 0);

/// How the driver answered a managed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// A read: nothing changed.
    Read,
    /// Applied.
    Applied,
    /// Refused (stale, its condition, or the word).
    Refused,
}

/// One answer from the driver's control path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Response {
    /// The request's correlation, as [`ManagedPort::send`] returned it.
    pub correlation: u64,
    /// The guard it answers for.
    pub guard: u64,
    /// The outcome.
    pub outcome: Outcome,
    /// The guard's state after it.
    pub view: DriverGuard,
}

impl Response {
    /// A response.
    #[must_use]
    pub const fn new(correlation: u64, guard: u64, outcome: Outcome, view: DriverGuard) -> Self {
        Self {
            correlation,
            guard,
            outcome,
            view,
        }
    }
}

/// The driver's control path, as the host provides it.
pub trait ManagedPort {
    /// The transport's error.
    type Error;

    /// Attaches this agent: the driver latches every managed guard and
    /// raises each generation (§6).
    ///
    /// # Errors
    ///
    /// The transport's.
    fn attach(&mut self) -> Result<(), Self::Error>;

    /// Sends `command` for `guard` under the follower's command id `id`
    /// (a read when `None`, under [`READ_ID`]) and returns the request's
    /// correlation, which its answer names.
    ///
    /// # Errors
    ///
    /// The transport's: nothing was sent.
    fn send(
        &mut self,
        guard: u64,
        id: CommandId,
        command: Option<ManagedCommand>,
    ) -> Result<u64, Self::Error>;

    /// The answers received since the last call.
    fn poll(&mut self) -> Vec<Response>;
}

/// The Cluster, as the host provides it.
pub trait Proposer {
    /// The proposal's error.
    type Error;

    /// Proposes `entry`. Success means submitted, not applied: the close
    /// is known applied only from its effect.
    ///
    /// # Errors
    ///
    /// The proposal's: retried on the next step.
    fn propose(&mut self, entry: GuardEntry) -> Result<(), Self::Error>;
}

/// Why an operator's close is refused (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OperatorRefusal {
    /// The reason is reserved for a follower's recovery close.
    #[error("the reason {DRIVER_LOSS_REASON} is reserved for recovery closes")]
    ReservedReason,
    /// The operation id is at or past 2^63, the tokens' range.
    #[error("operation ids at or past 2^63 are reserved for recovery tokens")]
    ReservedOperation,
}

/// Checks an operator's guard entry before the agent proposes it: a
/// recovery close's reason and a token's operation are the follower's
/// alone, so a token never equals an operator's operation (§3).
///
/// # Errors
///
/// [`OperatorRefusal`].
pub const fn check_operator_close(entry: &GuardEntry) -> Result<(), OperatorRefusal> {
    let (operation, reason) = match *entry {
        GuardEntry::Close {
            operation, reason, ..
        }
        | GuardEntry::Reopen {
            operation, reason, ..
        } => (operation, reason),
        _ => return Ok(()),
    };
    if reason == DRIVER_LOSS_REASON {
        return Err(OperatorRefusal::ReservedReason);
    }
    if operation & TOKEN_BIT != 0 {
        return Err(OperatorRefusal::ReservedOperation);
    }
    Ok(())
}

/// A command sent and not yet answered.
#[derive(Debug, Clone, Copy)]
struct Pending {
    id: CommandId,
    sent_at: u64,
}

/// What a step did, for the host's logs and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stepped {
    /// Commands sent.
    pub sent: Vec<Sent>,
    /// Commands timed out.
    pub timed_out: Vec<CommandId>,
    /// Recovery closes proposed.
    pub proposed: Vec<GuardEntry>,
    /// Sends or proposals that failed, retried on a later step.
    pub failures: usize,
}

/// The delivery loop (see the module).
#[derive(Debug)]
pub struct GuardDelivery<P, L> {
    follower: GuardFollower,
    port: P,
    proposer: L,
    /// Correlation to command.
    pending: BTreeMap<u64, Pending>,
    /// Correlation to an unanswered read: its guard, and when it was sent
    /// (`None` until the next step sees it). A read unanswered after the
    /// timeout is sent again, so a lost answer never leaves a guard
    /// unread.
    reads: BTreeMap<u64, (u64, Option<u64>)>,
    /// Recovery closes the follower asked for, until their close is seen
    /// applied, with when each was last proposed (`None`: not yet, or its
    /// last proposal failed).
    proposals: Vec<(GuardEntry, Option<u64>)>,
    timeout: u64,
    guards: Vec<u64>,
}

impl<P: ManagedPort, L: Proposer> GuardDelivery<P, L> {
    /// A loop for `follower`, whose commands time out after `timeout` (in
    /// the host's clock units, the same as [`GuardDelivery::step`]'s
    /// `now`), over `guards`.
    pub fn new(
        follower: GuardFollower,
        port: P,
        proposer: L,
        guards: &[u64],
        timeout: u64,
    ) -> Self {
        Self {
            follower,
            port,
            proposer,
            pending: BTreeMap::new(),
            reads: BTreeMap::new(),
            proposals: Vec::new(),
            timeout,
            guards: guards.to_vec(),
        }
    }

    /// Attaches to the driver and reads every managed guard: the first
    /// act of an agent that starts (§6).
    ///
    /// # Errors
    ///
    /// The port's: nothing is decided until an attach succeeds.
    /// Every command still pending is timed out in the follower first:
    /// its answer may never come, and the follower then invalidates it
    /// under the new attach.
    pub fn attach(&mut self) -> Result<(), P::Error> {
        self.port.attach()?;
        for (_, pending) in std::mem::take(&mut self.pending) {
            self.follower.timeout(pending.id);
        }
        self.reads.clear();
        for at in 0..self.guards.len() {
            if let Some(&guard) = self.guards.get(at) {
                let correlation = self.port.send(guard, READ_ID, None)?;
                self.reads.insert(correlation, (guard, None));
            }
        }
        Ok(())
    }

    /// Queues an applied guard effect, in log order.
    pub fn effect(&mut self, effect: GuardEffect) {
        self.follower.effect(effect);
    }

    /// Begins an install of `table`, the snapshot at `index`.
    pub fn install(&mut self, index: u64, table: GuardTable) {
        self.follower.install(index, table);
    }

    /// The follower.
    pub const fn follower(&self) -> &GuardFollower {
        &self.follower
    }

    /// The follower, for its reports.
    pub const fn follower_mut(&mut self) -> &mut GuardFollower {
        &mut self.follower
    }

    /// The port.
    pub const fn port(&self) -> &P {
        &self.port
    }

    /// The port, for tests and hosts.
    pub const fn port_mut(&mut self) -> &mut P {
        &mut self.port
    }

    /// The proposer.
    pub const fn proposer(&self) -> &L {
        &self.proposer
    }

    /// The proposer, for tests and hosts.
    pub const fn proposer_mut(&mut self) -> &mut L {
        &mut self.proposer
    }

    /// One step at the host's time `now`: the answers received, the
    /// timeouts due, then the follower's decisions sent and proposed.
    pub fn step(&mut self, now: u64) -> Stepped {
        let mut stepped = Stepped::default();
        // Answers: the reply, then the state after it, which is the re-read
        // the follower waits for before it delivers or decides again (§1).
        for response in self.port.poll() {
            self.reads.remove(&response.correlation);
            if let Some(pending) = self.pending.remove(&response.correlation) {
                let answer = match response.outcome {
                    Outcome::Applied => Answer::Applied,
                    Outcome::Read | Outcome::Refused => Answer::Refused,
                };
                self.follower.reply(pending.id, answer);
            }
            self.follower.observe(response.guard, response.view);
        }
        // Reads: one unanswered past the timeout is sent again.
        let mut again = Vec::new();
        for (&correlation, (guard, sent)) in &mut self.reads {
            match *sent {
                None => *sent = Some(now),
                Some(at) if now.saturating_sub(at) >= self.timeout => {
                    again.push((correlation, *guard));
                }
                Some(_) => {}
            }
        }
        for (correlation, guard) in again {
            self.reads.remove(&correlation);
            match self.port.send(guard, READ_ID, None) {
                Ok(next) => {
                    self.reads.insert(next, (guard, Some(now)));
                }
                Err(_) => {
                    // Nothing was sent: it is due again on the next step.
                    self.reads
                        .insert(correlation, (guard, Some(now.saturating_sub(self.timeout))));
                    stepped.failures += 1;
                }
            }
        }
        // Timeouts: the follower sends an `Invalidate` for each.
        let due: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.sent_at) >= self.timeout)
            .map(|(&c, _)| c)
            .collect();
        for correlation in due {
            if let Some(pending) = self.pending.remove(&correlation) {
                self.follower.timeout(pending.id);
                stepped.timed_out.push(pending.id);
            }
        }
        // Decisions.
        let mut asked = Vec::new();
        for action in self.follower.step() {
            match action {
                Action::Send(sent) => match self.port.send(sent.guard, sent.id, Some(sent.command))
                {
                    Ok(correlation) => {
                        self.pending.insert(
                            correlation,
                            Pending {
                                id: sent.id,
                                sent_at: now,
                            },
                        );
                        stepped.sent.push(sent);
                    }
                    Err(_) => {
                        // Nothing was sent: the same as a lost command, so
                        // the follower times it out now and invalidates.
                        self.follower.timeout(sent.id);
                        stepped.failures += 1;
                    }
                },
                Action::Propose(entry) => asked.push(entry),
            }
        }
        // A recovery close is proposed until its close is seen applied: the
        // follower asks once per token, the loop keeps it until the token's
        // close shows in the follower's evidence or a new token replaces it.
        for entry in asked {
            if !self.proposals.iter().any(|(e, _)| *e == entry) {
                self.proposals.push((entry, None));
            }
        }
        let follower = &self.follower;
        self.proposals
            .retain(|(entry, _)| follower.awaits_close(entry));
        let timeout = self.timeout;
        for (entry, last) in &mut self.proposals {
            if last.is_some_and(|at| now.saturating_sub(at) < timeout) {
                continue;
            }
            match self.proposer.propose(*entry) {
                Ok(()) => {
                    *last = Some(now);
                    stepped.proposed.push(*entry);
                }
                Err(_) => {
                    *last = None;
                    stepped.failures += 1;
                }
            }
        }
        stepped
    }
}
