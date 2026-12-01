// SPDX-License-Identifier: Apache-2.0

//! The guard follower: the agent's side of replicated guards' delivery to
//! a driver (C9 part (b), karyos#683; quantstratum-docs:
//! karyos/design/replicated-guards-delivery.md).
//!
//! A [`GuardFollower`] is a pure state machine, transport neutral and
//! clock free, one per driver. It consumes the guard table's effects
//! ([`GuardEffect`]) in log order and snapshot installs, reads the
//! driver's managed guards ([`DriverGuard`]), and decides:
//!
//! - **commands** for the driver ([`ManagedCommand`]), each with an
//!   identifier its reply must name (design §1);
//! - **recovery closes** for the node to propose ([`GuardEntry::Close`]
//!   with this session's token, design §3).
//!
//! It never writes a word or a lease cell itself, and safety never waits
//! on it: the driver closes at its cutoff on its own.
//!
//! The rules it keeps, each from the design and its model
//! (`tests/guards_follower_model.rs`):
//!
//! - **Synchronous reopen** (§1): while a reopen it sent has no definitive
//!   answer (its own reply, or the reply to its `Invalidate` after a
//!   timeout), it applies no effect and takes no install.
//! - **Replies by identifier** (§1): only the reply to its own command
//!   ends that command's wait.
//! - **Close obligation** (§1): a replicated close applied while the word
//!   is open is owed until the driver reports the word closed; no reopen is
//!   decided meanwhile.
//! - **Provenance** (§5): an open is provenanced when its fence equals the
//!   last applied close's, or when an install's open is at or above the
//!   highest close fence applied; after a latch, also at or above the
//!   recovery fence.
//! - **Recovery** (§3): a token per driver loss, its close proposed and
//!   matched on operation, requester and reason, a recovery cutoff from a
//!   grant applied after that close, then a recovery reopen.
//! - **Install** (§6): it closes every open word first, waiting for each
//!   close's reply, then discards the queued effects, replaces its image
//!   and mints fresh tokens for latched guards.

use std::collections::VecDeque;

use crate::guards::{GuardEffect, GuardEntry, GuardTable, Lease};

#[cfg(test)]
mod tests;

/// The reason of a recovery close, reserved next to
/// [`LAPSE_REASON`](crate::guards::LAPSE_REASON): an agent refuses it on an
/// operator's request, so only a follower produces it (design §3).
pub const DRIVER_LOSS_REASON: u32 = u32::MAX - 1;

/// The bit every recovery token carries; operator operations are below it.
pub const TOKEN_BIT: u64 = 1 << 63;

/// Session epochs at or past this are exhausted (39 bits).
pub const SESSION_EPOCH_LIMIT: u64 = 1 << 39;

/// Loss counts at or past this are exhausted (24 bits, the last value
/// reserved).
pub const LOSS_LIMIT: u32 = (1 << 24) - 1;

/// Why a token cannot be minted: the agent registers a new session, and
/// until it does every latched guard stays latched (design §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The session epoch is at or past [`SESSION_EPOCH_LIMIT`].
    #[error("the session epoch {0} is exhausted")]
    SessionExhausted(u64),
    /// The session's loss count reached [`LOSS_LIMIT`].
    #[error("the session's loss count is exhausted")]
    LossesExhausted,
}

/// The recovery token for this session's `loss`:
/// `2^63 | session_epoch << 24 | loss` (design §3). Never wrapped.
///
/// # Errors
///
/// [`TokenError`] on an exhausted epoch or loss count.
pub const fn recovery_token(session_epoch: u64, loss: u32) -> Result<u64, TokenError> {
    if session_epoch >= SESSION_EPOCH_LIMIT {
        return Err(TokenError::SessionExhausted(session_epoch));
    }
    if loss >= LOSS_LIMIT {
        return Err(TokenError::LossesExhausted);
    }
    Ok(TOKEN_BIT | session_epoch << 24 | loss as u64)
}

/// The follower's configuration (design §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FollowerConfig {
    /// The agent's Cluster client id: the requester of its recovery
    /// closes.
    pub requester: u64,
    /// The epoch of the agent's Cluster session.
    pub session_epoch: u64,
    /// `δ`: the skew between the Cluster's event clock and this host's.
    pub skew: u64,
    /// `θ`: how late the driver closes after the cutoff.
    pub slack: u64,
    /// `σ`: the declared bound on the backend's handoff.
    pub handoff: u64,
}

/// Why a follower refuses to start: every managed guard stays closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// `lifetime` is not above `δ + θ + σ + renew_every`.
    #[error("the lease lifetime {lifetime} is not above δ + θ + σ + renew_every ({needed})")]
    LifetimeTooShort {
        /// The table's lease lifetime.
        lifetime: u64,
        /// `δ + θ + σ + renew_every`, saturated.
        needed: u64,
    },
    /// The session epoch is exhausted.
    #[error(transparent)]
    Token(#[from] TokenError),
}

impl FollowerConfig {
    /// A configuration.
    #[must_use]
    pub const fn new(
        requester: u64,
        session_epoch: u64,
        skew: u64,
        slack: u64,
        handoff: u64,
    ) -> Self {
        Self {
            requester,
            session_epoch,
            skew,
            slack,
            handoff,
        }
    }

    /// The margin a cutoff keeps before `until`: `δ + θ + σ`, saturated.
    #[must_use]
    pub const fn margin(&self) -> u64 {
        self.skew
            .saturating_add(self.slack)
            .saturating_add(self.handoff)
    }

    /// The host-time cutoff for a lease's `until`: `until - δ - θ - σ`,
    /// or `None` (no cutoff, the guard stays closed) on underflow.
    #[must_use]
    pub const fn cutoff(&self, until: u64) -> Option<u64> {
        until.checked_sub(self.margin())
    }

    /// Checks the start condition `lifetime > δ + θ + σ + renew_every`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when it does not hold, or the session epoch is
    /// exhausted.
    pub const fn validate(&self, lifetime: u64, renew_every: u64) -> Result<(), ConfigError> {
        let needed = self.margin().saturating_add(renew_every);
        if lifetime <= needed {
            return Err(ConfigError::LifetimeTooShort { lifetime, needed });
        }
        if self.session_epoch >= SESSION_EPOCH_LIMIT {
            return Err(ConfigError::Token(TokenError::SessionExhausted(
                self.session_epoch,
            )));
        }
        Ok(())
    }
}

/// A command for one managed guard (design §1). Each names the word and
/// latch generation it was decided on; the driver refuses a mismatch.
/// Exhaustive: the control path fixes the six kinds (karyos-protocol
/// `ManagedGuard`), and the agent maps each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManagedCommand {
    /// Closes the word at `word`.
    Close {
        /// The open local epoch.
        word: u64,
    },
    /// Raises the cutoff, unlatched, before the current cutoff.
    ExtendCutoff {
        /// The latch generation read.
        generation: u64,
        /// The new cutoff, host time.
        until: u64,
    },
    /// Installs a cutoff bound to `token` on a latched guard.
    RecoveryCutoff {
        /// The latch generation read.
        generation: u64,
        /// This loss's token.
        token: u64,
        /// The cutoff, host time.
        until: u64,
        /// The grant's log index, applied after the token's close.
        grant: u64,
    },
    /// Opens the word, unlatched, under a live cutoff.
    Reopen {
        /// The closed local epoch.
        word: u64,
        /// The latch generation read.
        generation: u64,
    },
    /// Clears the latch and opens, in one step, under `token`'s recovery
    /// cutoff.
    RecoveryReopen {
        /// The closed local epoch.
        word: u64,
        /// The latch generation read.
        generation: u64,
        /// This loss's token.
        token: u64,
    },
    /// Raises the generation, latch and word unchanged.
    Invalidate {
        /// The latch generation read.
        generation: u64,
    },
}

impl ManagedCommand {
    const fn is_reopen(self) -> bool {
        matches!(self, Self::Reopen { .. } | Self::RecoveryReopen { .. })
    }
}

/// A command's identifier: the agent's session epoch and a sequence
/// number within it, so a reply to a previous session's command never
/// matches a new session's (design §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct CommandId {
    /// The session epoch of the agent that sent it.
    pub session: u64,
    /// Its sequence number within that session, from 1.
    pub seq: u64,
}

impl CommandId {
    /// An identifier.
    #[must_use]
    pub const fn new(session: u64, seq: u64) -> Self {
        Self { session, seq }
    }
}

/// A command with its identifier and guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Sent {
    /// The identifier its reply names.
    pub id: CommandId,
    /// The managed guard.
    pub guard: u64,
    /// The command.
    pub command: ManagedCommand,
}

/// What the follower asks of its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Send this command to the driver.
    Send(Sent),
    /// Propose this recovery close to the Cluster, retried until its close
    /// is seen applied.
    Propose(GuardEntry),
}

/// A driver's managed guard, as the agent last read it (design §§1, 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DriverGuard {
    /// The local word: odd closed, even open.
    pub word: u64,
    /// Whether the latch is set.
    pub latched: bool,
    /// The latch generation.
    pub generation: u64,
    /// The driver's loss count for this guard.
    pub loss: u64,
    /// The token of the installed recovery cutoff. Its grant is not
    /// reported: the follower remembers the grant of its own applied
    /// `RecoveryCutoff`, and the driver enforces a later grant itself.
    pub recovery: Option<u64>,
    /// The current cutoff, host time.
    pub cutoff: Option<u64>,
    /// Whether the driver's clock is before the cutoff.
    pub live: bool,
}

impl DriverGuard {
    /// A driver guard's view.
    #[must_use]
    pub const fn new(
        word: u64,
        latched: bool,
        generation: u64,
        loss: u64,
        recovery: Option<u64>,
        cutoff: Option<u64>,
        live: bool,
    ) -> Self {
        Self {
            word,
            latched,
            generation,
            loss,
            recovery,
            cutoff,
            live,
        }
    }

    const fn open(&self) -> bool {
        self.word.is_multiple_of(2)
    }
}

/// How a command was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// Applied.
    Applied,
    /// Refused (stale, or its condition failed).
    Refused,
}

/// A guard the follower reports (design §6 step 4, §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Report {
    /// The guard is absent from an installed table: disabled, closed.
    Disabled {
        /// The guard.
        guard: u64,
    },
    /// No token can be minted: the guard stays latched.
    Exhausted {
        /// The guard.
        guard: u64,
        /// Why.
        error: TokenError,
    },
}

/// The follower's state for one managed guard.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Managed {
    guard: u64,
    /// The image: fence and open state.
    fence: u64,
    open: bool,
    provenanced: bool,
    /// The highest close fence applied (fence-only closes and installs).
    close_fence: u64,
    /// Disabled by an install that lacks it.
    disabled: bool,
    /// The driver's view.
    driver: Option<DriverGuard>,
    /// The token for the driver loss `token_loss`.
    token: Option<u64>,
    token_loss: u64,
    /// The token's close, applied: (index, fence).
    recovery: Option<(u64, u64)>,
    /// Whether this token's close was proposed.
    proposed: bool,
    /// The grant of its own applied `RecoveryCutoff`: (token, generation,
    /// grant), valid while the driver reports that token at that
    /// generation.
    recovery_grant: Option<(u64, u64, u64)>,
    /// A close owed for this open word.
    obligation: Option<u64>,
    /// The command in flight, without a definitive answer.
    in_flight: Option<Sent>,
    /// Timed out: an `Invalidate` is owed or in flight.
    invalidating: Option<CommandId>,
    timed_out: bool,
    /// A reply ended a wait and the driver's view predates it: nothing is
    /// delivered or decided until the guard is read again (§1, a re-read
    /// after every reply).
    stale: bool,
}

impl Managed {
    const fn new(guard: u64) -> Self {
        Self {
            guard,
            fence: 0,
            open: false,
            provenanced: false,
            close_fence: 0,
            disabled: false,
            driver: None,
            token: None,
            token_loss: 0,
            recovery: None,
            proposed: false,
            recovery_grant: None,
            obligation: None,
            in_flight: None,
            invalidating: None,
            timed_out: false,
            stale: false,
        }
    }

    /// A reopen, or an install's close, without a definitive answer.
    fn barrier(&self) -> bool {
        self.in_flight.is_some_and(|s| s.command.is_reopen())
            || self.invalidating.is_some()
            || self.stale
    }

    fn waiting(&self) -> bool {
        self.in_flight.is_some() || self.invalidating.is_some() || self.timed_out || self.stale
    }
}

/// A grant the follower knows: (index, until, ended a lapse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Grant {
    index: u64,
    until: u64,
    after_lapse: bool,
}

/// The follower (see the module).
#[derive(Debug, Clone)]
pub struct GuardFollower {
    config: FollowerConfig,
    guards: Vec<Managed>,
    queue: VecDeque<GuardEffect>,
    /// The last grant, and the lease state before it.
    grant: Option<Grant>,
    lease: Lease,
    /// A pending install: its index and table.
    install: Option<(u64, GuardTable)>,
    losses: u32,
    next_seq: u64,
    reports: Vec<Report>,
}

impl GuardFollower {
    /// A follower for `guards`, the managed guard ids.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the table's lease cannot pay the margin
    /// (`lifetime`, `renew_every` from its bounds).
    pub fn new(
        config: FollowerConfig,
        guards: &[u64],
        lifetime: u64,
        renew_every: u64,
    ) -> Result<Self, ConfigError> {
        config.validate(lifetime, renew_every)?;
        let mut managed: Vec<Managed> = guards.iter().map(|&g| Managed::new(g)).collect();
        managed.sort_by_key(|m| m.guard);
        managed.dedup_by_key(|m| m.guard);
        Ok(Self {
            config,
            guards: managed,
            queue: VecDeque::new(),
            grant: None,
            lease: Lease::NeverGranted,
            install: None,
            losses: 0,
            next_seq: 1,
            reports: Vec::new(),
        })
    }

    fn slot(&mut self, guard: u64) -> Option<&mut Managed> {
        self.guards
            .binary_search_by_key(&guard, |m| m.guard)
            .ok()
            .and_then(|at| self.guards.get_mut(at))
    }

    /// Queues an applied effect, in log order.
    pub fn effect(&mut self, effect: GuardEffect) {
        self.queue.push_back(effect);
    }

    /// Begins an install of `table`, the snapshot at log index `index`.
    /// It completes once every managed word is closed by its own reply.
    pub fn install(&mut self, index: u64, table: GuardTable) {
        self.install = Some((index, table));
    }

    /// Records the driver's managed guard `guard` as read.
    pub fn observe(&mut self, guard: u64, view: DriverGuard) {
        if let Some(m) = self.slot(guard) {
            m.driver = Some(view);
            m.stale = false;
        }
    }

    /// The reply to command `id`: it ends only that command's wait. The
    /// guard is then read again ([`GuardFollower::observe`]) before any
    /// effect is delivered or any command decided (§1).
    pub fn reply(&mut self, id: CommandId, answer: Answer) {
        for m in &mut self.guards {
            if answer == Answer::Applied
                && let Some(Sent {
                    id: sent,
                    command:
                        ManagedCommand::RecoveryCutoff {
                            generation,
                            token,
                            grant,
                            ..
                        },
                    ..
                }) = m.in_flight
                && sent == id
            {
                m.recovery_grant = Some((token, generation, grant));
            }
            if m.invalidating == Some(id) {
                // The `Invalidate`'s reply, applied or refused (the
                // generation already moved), is definitive for every
                // command decided before it.
                m.invalidating = None;
                m.in_flight = None;
                m.timed_out = false;
                m.stale = true;
            } else if m.in_flight.is_some_and(|s| s.id == id) {
                // Its own reply is definitive too; an `Invalidate` already
                // in flight still holds the barrier until answered.
                m.in_flight = None;
                m.timed_out = false;
                m.stale = true;
            }
        }
    }

    /// Command `id` timed out, or its answer was `NoAnswer`: its guard
    /// sends an `Invalidate`, and waits for that reply.
    pub fn timeout(&mut self, id: CommandId) {
        for m in &mut self.guards {
            if m.in_flight.is_some_and(|s| s.id == id) || m.invalidating == Some(id) {
                m.timed_out = true;
                // A lost `Invalidate` is sent again.
                m.invalidating = None;
            }
        }
    }

    /// Whether `entry` is a recovery close this follower still awaits: its
    /// guard's current token, whose close it has not yet seen applied.
    #[must_use]
    pub fn awaits_close(&self, entry: &GuardEntry) -> bool {
        let GuardEntry::Close {
            guard, operation, ..
        } = *entry
        else {
            return false;
        };
        self.guards
            .binary_search_by_key(&guard, |m| m.guard)
            .ok()
            .and_then(|at| self.guards.get(at))
            .is_some_and(|m| m.token == Some(operation) && m.recovery.is_none())
    }

    /// The guards reported since the last call.
    pub fn reports(&mut self) -> Vec<Report> {
        std::mem::take(&mut self.reports)
    }

    /// Advances: applies the queued effects the barriers allow, completes
    /// an install, mints tokens, and returns what to send and propose.
    pub fn step(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        self.deliver();
        // An install that completes lets the effects above its snapshot
        // apply in the same step.
        if self.complete_install() {
            self.deliver();
        }
        self.mint();
        for at in 0..self.guards.len() {
            if let Some(action) = self.decide(at) {
                actions.push(action);
            }
        }
        actions
    }

    fn any_barrier(&self) -> bool {
        self.guards.iter().any(Managed::barrier)
    }

    /// Applies queued effects until a barrier or an install stops it.
    fn deliver(&mut self) {
        while self.install.is_none() && !self.any_barrier() {
            let Some(effect) = self.queue.pop_front() else {
                return;
            };
            match effect {
                GuardEffect::Guard { guard, index, .. } => {
                    let requester = self.config.requester;
                    let Some(m) = self.slot(guard.guard) else {
                        continue;
                    };
                    // An effect establishes the guard in the replicated
                    // table: one an install disabled is served again,
                    // closed and without provenance until §1 reopens it.
                    m.disabled = false;
                    let word_open = m.driver.is_some_and(|d| d.open());
                    if guard.open() {
                        m.provenanced = guard.fence == m.close_fence;
                    } else {
                        m.close_fence = m.close_fence.max(guard.fence);
                        m.provenanced = false;
                        if word_open {
                            m.obligation = m.driver.map(|d| d.word);
                        }
                        let last = guard.last;
                        if m.token == Some(last.operation)
                            && last.requester == requester
                            && last.reason == DRIVER_LOSS_REASON
                        {
                            m.recovery = Some((index, guard.fence));
                        }
                    }
                    m.fence = guard.fence;
                    m.open = guard.open();
                }
                GuardEffect::Lease { lease, index, .. } => {
                    if let Lease::Active { until, .. } = lease {
                        let after_lapse = matches!(self.lease, Lease::Lapsed { .. });
                        self.grant = Some(Grant {
                            index,
                            until,
                            after_lapse,
                        });
                    }
                    self.lease = lease;
                }
            }
        }
    }

    /// Completes a pending install once every managed word is closed and
    /// no command waits (design §6).
    fn complete_install(&mut self) -> bool {
        let Some((index, _)) = self.install else {
            return false;
        };
        let ready = self
            .guards
            .iter()
            .all(|m| !m.waiting() && m.driver.is_some_and(|d| !d.open()));
        if !ready {
            return false;
        }
        let Some((_, table)) = self.install.take() else {
            return false;
        };
        self.queue.retain(|e| match e {
            GuardEffect::Guard { index: i, .. } | GuardEffect::Lease { index: i, .. } => *i > index,
        });
        self.lease = table.lease();
        self.grant = match table.lease() {
            Lease::Active { until, .. } => Some(Grant {
                index,
                until,
                after_lapse: false,
            }),
            _ => None,
        };
        for m in &mut self.guards {
            m.obligation = None;
            // Recovery evidence is not carried in snapshots.
            m.recovery = None;
            m.token = None;
            m.proposed = false;
            m.recovery_grant = None;
            m.token_loss = 0;
            match table.guard(m.guard) {
                Some(g) => {
                    m.disabled = false;
                    m.provenanced = g.open() && g.fence >= m.close_fence;
                    m.fence = g.fence;
                    m.open = g.open();
                    m.close_fence = m.close_fence.max(g.fence);
                }
                None => {
                    m.disabled = true;
                    m.open = false;
                    m.provenanced = false;
                    self.reports.push(Report::Disabled { guard: m.guard });
                }
            }
        }
        true
    }

    /// A token for each latched guard's current loss (design §3).
    fn mint(&mut self) {
        let epoch = self.config.session_epoch;
        for at in 0..self.guards.len() {
            let Some(m) = self.guards.get(at) else {
                continue;
            };
            let Some(d) = m.driver else {
                continue;
            };
            if !d.latched || m.disabled || (m.token.is_some() && m.token_loss == d.loss) {
                continue;
            }
            let guard = m.guard;
            match recovery_token(epoch, self.losses.saturating_add(1)) {
                Ok(token) => {
                    self.losses = self.losses.saturating_add(1);
                    if let Some(m) = self.guards.get_mut(at) {
                        m.token = Some(token);
                        m.token_loss = d.loss;
                        m.recovery = None;
                        m.proposed = false;
                    }
                }
                Err(error) => {
                    if !self
                        .reports
                        .iter()
                        .any(|r| matches!(r, Report::Exhausted { guard: g, .. } if *g == guard))
                    {
                        self.reports.push(Report::Exhausted { guard, error });
                    }
                }
            }
        }
    }

    fn send(&mut self, at: usize, command: ManagedCommand) -> Option<Action> {
        let id = CommandId::new(self.config.session_epoch, self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        let m = self.guards.get_mut(at)?;
        let sent = Sent {
            id,
            guard: m.guard,
            command,
        };
        if let ManagedCommand::Invalidate { .. } = command {
            m.invalidating = Some(id);
        } else {
            m.in_flight = Some(sent);
        }
        Some(Action::Send(sent))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the decision of design §§1-6, in order"
    )]
    fn decide(&mut self, at: usize) -> Option<Action> {
        let config = self.config;
        let installing = self.install.is_some();
        let grant = self.grant;
        let m = self.guards.get(at)?;
        let d = m.driver?;
        if m.invalidating.is_some() || m.stale {
            return None;
        }
        if m.timed_out {
            return self.send(
                at,
                ManagedCommand::Invalidate {
                    generation: d.generation,
                },
            );
        }
        if m.in_flight.is_some() {
            return None;
        }
        // The obligation, then the install's closes, then the image's.
        if m.obligation.is_some()
            && !d.open()
            && let Some(m) = self.guards.get_mut(at)
        {
            m.obligation = None;
        }
        let m = self.guards.get(at)?;
        // The word may be open only while the image is open with
        // provenance (§1's rule): a fence gap loses provenance and closes
        // it, and it is never extended meanwhile.
        if d.open()
            && (m.obligation == Some(d.word)
                || installing
                || !m.open
                || !m.provenanced
                || m.disabled)
        {
            return self.send(at, ManagedCommand::Close { word: d.word });
        }
        if installing || m.disabled {
            return None;
        }
        if d.latched {
            let token = m.token?;
            if m.token_loss != d.loss {
                return None;
            }
            let Some((close_index, recovery_fence)) = m.recovery else {
                if m.proposed {
                    return None;
                }
                let guard = m.guard;
                if let Some(m) = self.guards.get_mut(at) {
                    m.proposed = true;
                }
                return Some(Action::Propose(GuardEntry::Close {
                    guard,
                    operation: token,
                    requester: config.requester,
                    reason: DRIVER_LOSS_REASON,
                }));
            };
            let installed = d.recovery == Some(token);
            // The grant of the installed cutoff, if this follower applied
            // it at this generation; unknown otherwise, and the driver
            // refuses an equal or earlier grant itself.
            let known = m
                .recovery_grant
                .filter(|&(t, generation, _)| t == token && generation == d.generation)
                .map(|(_, _, grant)| grant);
            if let Some(g) = grant
                && g.index > close_index
                && (!installed || (!d.live && known.is_none_or(|index| g.index > index)))
                && let Some(cutoff) = config.cutoff(g.until)
            {
                return self.send(
                    at,
                    ManagedCommand::RecoveryCutoff {
                        generation: d.generation,
                        token,
                        until: cutoff,
                        grant: g.index,
                    },
                );
            }
            if m.open && m.provenanced && m.fence >= recovery_fence && installed && d.live {
                return self.send(
                    at,
                    ManagedCommand::RecoveryReopen {
                        word: d.word,
                        generation: d.generation,
                        token,
                    },
                );
            }
            return None;
        }
        if let Some(g) = grant
            && let Some(cutoff) = config.cutoff(g.until)
            && d.cutoff.is_none_or(|c| cutoff > c)
            // A grant that ended a lapse extends only a closed word.
            && (!g.after_lapse || !d.open())
        {
            return self.send(
                at,
                ManagedCommand::ExtendCutoff {
                    generation: d.generation,
                    until: cutoff,
                },
            );
        }
        if m.open && m.provenanced && !d.open() && d.live && m.obligation.is_none() {
            return self.send(
                at,
                ManagedCommand::Reopen {
                    word: d.word,
                    generation: d.generation,
                },
            );
        }
        None
    }
}
