// SPDX-License-Identifier: Apache-2.0

//! The safety model of replicated guards' delivery to drivers
//! (quantstratum-docs: karyos/design/replicated-guards-delivery.md, §8;
//! C9 part b, karyos#683), extending part (a)'s model (`guards_model.rs`).
//!
//! One guard and **the real replicated table**
//! ([`karyos_cluster::guards::GuardTable`]), with three separate actors:
//!
//! - the **follower** in the agent: its image of the table, its tokens,
//!   and the commands it decides on its own view;
//! - the **driver**: the managed word, its cutoff and its latch with a
//!   generation; it applies commands later, refuses stale ones, detects
//!   expiry within `θ` of its cutoff, and can restart;
//! - one **sender** with a lane bound to an open epoch, whose batch goes
//!   check, backend check, kernel exposure, each its own step, carrying
//!   the cutoff it was checked under.
//!
//! The command queue between follower and driver holds at most two
//! commands, each naming the epoch and generation it was decided on; a
//! command can be applied late, refused stale, or lost. The agent can
//! restart under a new session; a second driver's agent proposes its own
//! recovery closes. Time runs with no entry (driver time ahead of a
//! stalled log), within `θ` of a due detection, and the driver's clock is
//! anywhere in `[-δ, δ]` of the reference clock.
//!
//! The invariants are judged from independent records (the table's
//! history with indices, the token closes with their requesters, the
//! grants with their indices, every local close), never from what the
//! follower believes:
//!
//! - **I1** no exposure after a close is effective for the sender: the
//!   reduced predicate and the historical one, compared per exposure;
//! - **I3** every lapse reaches the driver closed before a cutoff from
//!   the grant that ends it is installed;
//! - **I4** a reopen applies in the table only while the lease is active;
//! - **I5** a latch lifts only after this loss's token close, under a
//!   grant applied after that close, then a reopen at or above its fence;
//! - **I6** every exposure, by any sender, falls within a grant issued at
//!   or before it and not yet ended, on the reference clock;
//! - **I7** after every step, a latched driver's word is closed (so a
//!   latched driver exposes nothing; I2 of part (a) follows from it);
//! - **I8** no cutoff is extended over an expiry the driver has not
//!   recorded;
//! - **I9** every open of the word is at a fence the table reopened, at or
//!   above every close fence the follower applied, fence-only closes and
//!   installs included.
//!
//! What it does not search, and is shown by targeted traces instead:
//! repeated recovery, agent restart invalidating old tokens, operation
//! reuse; and, at the implementation's unit tests, absent guards, counter
//! exhaustion and mid-close evidence across deregistration.

#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use std::collections::HashSet;

use karyos_cluster::guards::{
    GuardBounds, GuardEffect, GuardEntry, GuardOutcome, GuardTable, Lease as TableLease, Profile,
};

const GUARD: u64 = 1;
const LIFETIME: u64 = 4;
/// The declared skew `δ` between the event clock and the host clock.
const DELTA: u64 = 1;
/// The driver's detection slack `θ`: it latches within `θ` of its cutoff.
const THETA: u64 = 1;
const DRIVER_LOSS: u32 = u32::MAX - 1;
const TOKEN_BIT: u64 = 1 << 63;
const REQUESTER: u64 = 9;
const OTHER_REQUESTER: u64 = 10;
const OTHER_EPOCH: u64 = 2;
const QUEUE: usize = 2;
const INSTALLS: u8 = 1;

#[derive(Debug, Clone, Copy)]
struct Bounds {
    time: u64,
    entries: u8,
}

fn bounds() -> Bounds {
    std::env::var("KARYOS_GUARD_MODEL_BOUNDS")
        .ok()
        .and_then(|value| {
            let (time, entries) = value.split_once(',')?;
            Some(Bounds {
                time: time.parse().ok()?,
                entries: entries.parse().ok()?,
            })
        })
        // Optimised, 6 ticks and 4 entries take about 3.5 minutes;
        // unoptimised (the gate's `cargo test`), 5 and 4 take about 9,
        // and every flaw is caught at both.
        .unwrap_or(if cfg!(debug_assertions) { GATE } else { SMALL })
}

const SMALL: Bounds = Bounds {
    time: 6,
    entries: 4,
};

const GATE: Bounds = Bounds {
    time: 5,
    entries: 4,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Flaw {
    None,
    /// The recovery reopen lifts the latch without this loss's token close.
    LiftWithoutToken,
    /// The recovery cutoff may come from a grant applied before the token
    /// close.
    StaleGrantRecovery,
    /// The driver extends its cutoff without detecting the expiry first.
    ExtendBeforeDetect,
    /// The cutoff without its `δ + θ` margin.
    NoMargin,
    /// An install keeps the queue, and opens apply without provenance.
    InstallKeepsQueue,
    /// The batch is exposed without the backend and kernel re-checks.
    NoBackendCheck,
    /// A local reopen of a managed guard is obeyed.
    ManagedBypass,
    /// Tokens are per-driver counters, matched without the requester.
    CounterTokens,
    /// The gate admits a lane at any open epoch, not its bound one.
    UnboundLane,
}

fn token(session: u64, seq: u64, flaw: Flaw) -> u64 {
    if flaw == Flaw::CounterTokens {
        TOKEN_BIT | seq
    } else {
        TOKEN_BIT | (session << 24) | seq
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Effect {
    Guard {
        fence: u64,
        open: bool,
        token: Option<(u64, u64)>,
    },
    Lease {
        until: u64,
        after_lapse: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Log {
    guards: GuardTable,
    log_time: u64,
    index: u64,
    /// Every applied state: (fence, open).
    history: Vec<(u64, bool)>,
    /// Token closes: (index, operation, requester, fence).
    token_closes: Vec<(u64, u64, u64, u64)>,
    /// Grants: (index, issued, until), model time.
    grants: Vec<(u64, u64, u64)>,
}

/// A command from the follower to the driver, naming the view it was
/// decided on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Command {
    Close {
        word: u64,
    },
    Extend {
        generation: u64,
        until: u64,
        after_lapse: bool,
    },
    RecoveryCutoff {
        generation: u64,
        token: u64,
        until: u64,
        grant: u64,
        after_lapse: bool,
    },
    Reopen {
        word: u64,
        generation: u64,
        fence: u64,
    },
    RecoveryReopen {
        word: u64,
        generation: u64,
        fence: u64,
        token: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Follower {
    session: u64,
    fence: u64,
    open: bool,
    provenanced: bool,
    /// Its own record of the highest close fence applied.
    close_fence: u64,
    /// The latest grant it knows: (index, until), and whether it ended a
    /// lapse.
    grant: Option<(u64, u64, bool)>,
    token: Option<u64>,
    /// The token close's (index, fence), once applied.
    recovery: Option<(u64, u64)>,
    losses: u64,
    /// The driver generation its token is for.
    token_generation: u64,
    delivered: usize,
    installs: u8,
    restarted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Driver {
    word: u64,
    cutoff: Option<u64>,
    latched: bool,
    generation: u64,
    /// A recovery cutoff installed for this generation: the token it is
    /// for, and the index of the grant it came from.
    recovery_grant: Option<(u64, u64)>,
    restarted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Batch {
    /// Checked at the lane's epoch under this cutoff.
    Checked { cutoff: u64 },
    /// Past the backend check.
    Handed { cutoff: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Sender {
    /// The open epoch its lane is bound to, if it has one.
    lane: Option<u64>,
    batch: Option<Batch>,
    applied: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    now: u64,
    entries: u8,
    next_op: u64,
    log: Log,
    effects: Vec<(u64, Effect)>,
    follower: Follower,
    driver: Driver,
    queue: Vec<Command>,
    sender: Sender,
    /// Independent records: every local close epoch; the highest close
    /// fence the follower applied (fence-only closes and installs too).
    closes: Vec<u64>,
    applied_close_fence: u64,
    foreign: u64,
    skew: i64,
}

impl World {
    fn new(skew: i64, flaw: Flaw) -> Self {
        let bounds = GuardBounds::new(1, LIFETIME, 1, Profile::Durable).unwrap();
        let mut guards = GuardTable::new(bounds);
        guards.apply(GuardEntry::Bounds(bounds), 1, 1).unwrap();
        guards
            .apply(
                GuardEntry::Define {
                    guard: GUARD,
                    policy: 1,
                },
                2,
                1,
            )
            .unwrap();
        Self {
            now: 0,
            entries: 0,
            next_op: 1,
            log: Log {
                guards,
                log_time: 1,
                index: 2,
                history: vec![(1, false)],
                token_closes: Vec::new(),
                grants: Vec::new(),
            },
            effects: Vec::new(),
            follower: Follower {
                session: 1,
                fence: 1,
                open: false,
                provenanced: false,
                close_fence: 1,
                grant: None,
                token: Some(token(1, 1, flaw)),
                recovery: None,
                losses: 1,
                token_generation: 1,
                delivered: 0,
                installs: 0,
                restarted: false,
            },
            // A starting driver is closed and latched, with no cutoff.
            driver: Driver {
                word: 1,
                cutoff: None,
                latched: true,
                generation: 1,
                recovery_grant: None,
                restarted: false,
            },
            queue: Vec::new(),
            sender: Sender {
                lane: None,
                batch: None,
                applied: 1,
            },
            closes: vec![1],
            applied_close_fence: 1,
            foreign: 0,
            skew,
        }
    }

    fn clock(&self) -> u64 {
        self.now.saturating_add_signed(self.skew)
    }

    /// The cutoff for a grant's `until`.
    fn cutoff_of(until: u64, flaw: Flaw) -> u64 {
        if flaw == Flaw::NoMargin {
            until
        } else {
            until.saturating_sub(DELTA + THETA)
        }
    }

    fn live(&self) -> bool {
        self.driver
            .cutoff
            .is_some_and(|cutoff| self.clock() < cutoff)
    }

    fn open(&self) -> bool {
        self.driver.word.is_multiple_of(2)
    }

    /// Whether the driver's detection is due.
    fn due(&self) -> bool {
        !self.driver.latched && self.driver.cutoff.is_some() && !self.live()
    }

    fn apply(&mut self, entry: GuardEntry, event: u64) -> Result<(), String> {
        self.entries += 1;
        self.log.index += 1;
        let index = self.log.index;
        let log_time = self.log.log_time.max(event + 1);
        self.log.log_time = log_time;
        let active =
            matches!(self.log.guards.lease(), TableLease::Active { until, .. } if log_time < until);
        let lapsed_before = matches!(self.log.guards.lease(), TableLease::Lapsed { .. });
        let reopen = matches!(entry, GuardEntry::Reopen { .. });
        let outcome = self
            .log
            .guards
            .apply(entry, index, log_time)
            .map_err(|stop| format!("stop: {stop}"))?;
        if reopen && outcome == GuardOutcome::Accepted && !active {
            return Err("I4: a reopen applied without an active lease".into());
        }
        let effects: Vec<GuardEffect> = self.log.guards.effects().to_vec();
        let lapsed_here = effects.iter().any(|effect| {
            matches!(
                effect,
                GuardEffect::Lease {
                    lease: TableLease::Lapsed { .. },
                    ..
                }
            )
        });
        for effect in effects {
            match effect {
                GuardEffect::Guard { guard, .. } => {
                    self.log.history.push((guard.fence, guard.open()));
                    let token = (!guard.open()
                        && guard.last.reason == DRIVER_LOSS
                        && guard.last.operation & TOKEN_BIT != 0)
                        .then_some((guard.last.operation, guard.last.requester));
                    if let Some((operation, requester)) = token {
                        self.log
                            .token_closes
                            .push((index, operation, requester, guard.fence));
                    }
                    self.effects.push((
                        index,
                        Effect::Guard {
                            fence: guard.fence,
                            open: guard.open(),
                            token,
                        },
                    ));
                }
                GuardEffect::Lease {
                    lease: TableLease::Active { issued, until },
                    ..
                } => {
                    self.log.grants.push((index, issued - 1, until - 1));
                    self.effects.push((
                        index,
                        Effect::Lease {
                            until: until - 1,
                            after_lapse: lapsed_before || lapsed_here,
                        },
                    ));
                }
                _ => {}
            }
        }
        if matches!(self.log.guards.lease(), TableLease::Lapsed { .. })
            && self.log.guards.guard(GUARD).unwrap().open()
        {
            return Err("I3: a lapse left the guard open in the table".into());
        }
        Ok(())
    }

    // ---- the driver ----

    /// The driver opens its word: I9 from the independent records.
    fn open_word(&mut self, fence: u64) -> Result<(), String> {
        let reopened = self.log.history.contains(&(fence, true));
        if !reopened || fence < self.applied_close_fence {
            return Err(format!(
                "I9: the word opened at fence {fence} (reopened in the log: {reopened}) after a close at fence {}",
                self.applied_close_fence
            ));
        }
        self.driver.word += 1;
        Ok(())
    }

    fn close_word(&mut self) {
        if self.open() {
            self.driver.word += 1;
            self.closes.push(self.driver.word);
        }
    }

    fn latch(&mut self) {
        self.driver.latched = true;
        self.driver.generation += 1;
        self.driver.recovery_grant = None;
        self.close_word();
    }

    fn detect(&mut self) {
        if self.due() {
            self.latch();
        }
    }

    /// The driver applies the first queued command.
    fn drive(&mut self, flaw: Flaw) -> Result<(), String> {
        if self.queue.is_empty() {
            return Ok(());
        }
        let command = self.queue.remove(0);
        match command {
            Command::Close { word } => {
                if self.driver.word == word {
                    self.close_word();
                }
            }
            Command::Extend {
                generation,
                until,
                after_lapse,
            } => {
                if flaw != Flaw::ExtendBeforeDetect {
                    self.detect();
                }
                if generation != self.driver.generation || self.driver.latched {
                    return Ok(()); // Stale.
                }
                if self.due() {
                    return Err("I8: a cutoff extended over an unrecorded expiry".into());
                }
                if after_lapse && self.open() {
                    return Err("I3: a grant after a lapse installed over an open word".into());
                }
                let cutoff = Self::cutoff_of(until, flaw);
                self.driver.cutoff = Some(self.driver.cutoff.map_or(cutoff, |old| old.max(cutoff)));
            }
            Command::RecoveryCutoff {
                generation,
                token,
                until,
                grant,
                after_lapse,
            } => {
                if generation != self.driver.generation || !self.driver.latched {
                    return Ok(());
                }
                if after_lapse && self.open() {
                    return Err("I3: a grant after a lapse installed over an open word".into());
                }
                self.driver.cutoff = Some(Self::cutoff_of(until, flaw));
                self.driver.recovery_grant = Some((token, grant));
            }
            Command::Reopen {
                word,
                generation,
                fence,
            } => {
                if self.driver.word == word
                    && !self.open()
                    && generation == self.driver.generation
                    && !self.driver.latched
                    && self.live()
                {
                    self.open_word(fence)?;
                }
            }
            Command::RecoveryReopen {
                word,
                generation,
                fence,
                token,
            } => {
                if self.driver.word == word
                    && !self.open()
                    && generation == self.driver.generation
                    && self.driver.latched
                    && self.driver.recovery_grant.is_some_and(|(t, _)| t == token)
                    && self.live()
                {
                    // I5, from the log's records.
                    let close = self
                        .log
                        .token_closes
                        .iter()
                        .find(|&&(_, op, requester, _)| op == token && requester == REQUESTER)
                        .copied();
                    let ok = close.is_some_and(|(close_index, _, _, close_fence)| {
                        fence >= close_fence
                            && self
                                .driver
                                .recovery_grant
                                .is_some_and(|(_, grant)| grant > close_index)
                    });
                    if !ok {
                        return Err(format!(
                            "I5: a recovery reopen at fence {fence} without this loss's token close and a later grant"
                        ));
                    }
                    self.driver.latched = false;
                    self.open_word(fence)?;
                }
            }
        }
        Ok(())
    }

    // ---- the follower ----

    fn deliver(&mut self, flaw: Flaw) {
        let Some(&(index, effect)) = self.effects.get(self.follower.delivered) else {
            return;
        };
        self.follower.delivered += 1;
        let f = &mut self.follower;
        match effect {
            Effect::Guard { fence, open, token } => {
                if open {
                    f.provenanced = flaw == Flaw::InstallKeepsQueue || fence == f.close_fence;
                } else {
                    f.close_fence = f.close_fence.max(fence);
                    self.applied_close_fence = self.applied_close_fence.max(fence);
                    f.provenanced = false;
                    if let Some((operation, requester)) = token
                        && Some(operation) == f.token
                        && (flaw == Flaw::CounterTokens || requester == REQUESTER)
                    {
                        f.recovery = Some((index, fence));
                    }
                }
                f.fence = fence;
                f.open = open;
            }
            Effect::Lease { until, after_lapse } => {
                f.grant = Some((index, until, after_lapse));
            }
        }
    }

    /// The follower decides one command on its current view of the
    /// driver.
    fn decide(&self, flaw: Flaw) -> Option<Command> {
        let f = &self.follower;
        let d = &self.driver;
        let word = d.word;
        if !f.open && self.open() {
            return Some(Command::Close { word });
        }
        if d.latched {
            // The flaw recovers without a token close at all.
            let recovery = match flaw {
                Flaw::LiftWithoutToken => Some(f.recovery.unwrap_or((0, 0))),
                _ => f.recovery,
            };
            if let (Some((grant, until, after_lapse)), Some((close_index, recovery_fence))) =
                (f.grant, recovery)
                && d.recovery_grant.map(|(t, _)| t) != f.token
                && (flaw == Flaw::StaleGrantRecovery || grant > close_index)
                && f.token_generation == d.generation
            {
                let _ = recovery_fence;
                return Some(Command::RecoveryCutoff {
                    generation: d.generation,
                    token: f.token.unwrap_or(0),
                    until,
                    grant,
                    after_lapse,
                });
            }
            let recovered = match flaw {
                Flaw::LiftWithoutToken => true,
                _ => f.recovery.is_some_and(|(_, fence)| f.fence >= fence),
            };
            if f.open && f.provenanced && recovered && d.recovery_grant.map(|(t, _)| t) == f.token {
                return Some(Command::RecoveryReopen {
                    word,
                    generation: d.generation,
                    fence: f.fence,
                    token: f.token.unwrap_or(0),
                });
            }
            return None;
        }
        if let Some((_, until, after_lapse)) = f.grant
            && d.cutoff
                .is_none_or(|cutoff| Self::cutoff_of(until, flaw) > cutoff)
        {
            return Some(Command::Extend {
                generation: d.generation,
                until,
                after_lapse,
            });
        }
        if f.open && f.provenanced && !self.open() {
            return Some(Command::Reopen {
                word,
                generation: d.generation,
                fence: f.fence,
            });
        }
        None
    }

    /// A latched driver needs a token for its generation.
    fn mint(&mut self, flaw: Flaw) {
        let f = &mut self.follower;
        f.losses += 1;
        f.token = Some(token(f.session, f.losses, flaw));
        f.recovery = None;
        f.token_generation = self.driver.generation;
    }

    fn install(&mut self, flaw: Flaw) {
        let f = &mut self.follower;
        f.recovery = None;
        if flaw != Flaw::InstallKeepsQueue {
            f.delivered = self.effects.len();
        }
        let g = self.log.guards.guard(GUARD).unwrap();
        let installed_open = g.open();
        f.provenanced = installed_open && g.fence >= f.close_fence;
        f.fence = g.fence;
        f.open = installed_open;
        f.close_fence = f.close_fence.max(g.fence);
        self.applied_close_fence = self.applied_close_fence.max(g.fence);
        f.grant = match self.log.guards.lease() {
            TableLease::Active { until, .. } => {
                let index = self.log.grants.last().map_or(0, |&(i, _, _)| i);
                Some((index, until - 1, false))
            }
            _ => f.grant,
        };
        // Recovery evidence is not carried in snapshots: a latched
        // driver needs a fresh token.
        if self.driver.latched {
            self.mint(flaw);
        }
    }

    // ---- the sender ----

    fn expose(&mut self, flaw: Flaw) -> Result<(), String> {
        let Some(Batch::Handed { cutoff }) = self.sender.batch.take() else {
            return Ok(());
        };
        // The kernel's deadline (§4): past the batch's cutoff, dropped.
        if flaw != Flaw::NoBackendCheck && self.clock() >= cutoff {
            return Ok(());
        }
        let lane = self.sender.lane.unwrap_or(0);
        let applied = self.sender.applied;
        // I1, both predicates, compared.
        let reduced = applied > lane;
        let historical = self.closes.iter().any(|&c| lane <= c && c <= applied);
        if reduced != historical {
            return Err(format!(
                "I1: the predicates differ at lane {lane}, applied {applied}"
            ));
        }
        if reduced {
            return Err(format!(
                "I1: exposure on lane {lane} after the sender applied {applied}"
            ));
        }
        let covered = self
            .log
            .grants
            .iter()
            .any(|&(_, issued, until)| issued <= self.now && self.now < until);
        if !covered {
            return Err(format!(
                "I6: exposure at {} covered by no grant ({:?})",
                self.now, self.log.grants
            ));
        }
        Ok(())
    }
}

fn successors(world: &World, flaw: Flaw, bounds: Bounds) -> Vec<(String, Result<World, String>)> {
    let mut next = Vec::new();
    let mut push = |name: String, step: &dyn Fn(&mut World) -> Result<(), String>| {
        let mut w = world.clone();
        let result = step(&mut w).and_then(|()| {
            // I7, after every step.
            if w.driver.latched && w.open() {
                Err("I7: a latched driver's word is open".into())
            } else {
                Ok(())
            }
        });
        next.push((name, result.map(|()| w)));
    };
    let fence = world.log.guards.guard(GUARD).unwrap().fence;
    if world.entries < bounds.entries {
        let op = world.next_op;
        push(format!("close op{op}"), &|w| {
            w.next_op += 1;
            w.apply(
                GuardEntry::Close {
                    guard: GUARD,
                    operation: op,
                    requester: 1,
                    reason: 1,
                },
                w.now,
            )
        });
        for named in [fence, fence.saturating_sub(1).max(1)] {
            push(format!("reopen fence{named} op{op}"), &|w| {
                w.next_op += 1;
                w.apply(
                    GuardEntry::Reopen {
                        guard: GUARD,
                        fence: named,
                        operation: op,
                        requester: 1,
                        reason: 1,
                    },
                    w.now,
                )
            });
        }
        for delay in [0, 2] {
            if world.now >= delay {
                push(format!("renew issued now-{delay}"), &|w| {
                    let issued = w.now - delay;
                    w.apply(GuardEntry::Renew { issued: issued + 1 }, issued)
                });
            }
        }
        if let Some(own) = world.follower.token
            && world.driver.latched
            && !world
                .log
                .token_closes
                .iter()
                .any(|&(_, t, requester, _)| t == own && requester == REQUESTER)
        {
            push(format!("recovery close {own:#x}"), &|w| {
                w.apply(
                    GuardEntry::Close {
                        guard: GUARD,
                        operation: own,
                        requester: REQUESTER,
                        reason: DRIVER_LOSS,
                    },
                    w.now,
                )
            });
        }
        if world.foreign < 1 {
            push("foreign recovery close".into(), &|w| {
                w.foreign += 1;
                w.apply(
                    GuardEntry::Close {
                        guard: GUARD,
                        operation: token(OTHER_EPOCH, 1, flaw),
                        requester: OTHER_REQUESTER,
                        reason: DRIVER_LOSS,
                    },
                    w.now,
                )
            });
        }
    }
    // Time, within θ of a due detection.
    let overdue = world.due()
        && world
            .driver
            .cutoff
            .is_some_and(|cutoff| world.clock() + 1 > cutoff + THETA);
    if world.now < bounds.time && !overdue {
        push("tick".into(), &|w| {
            w.now += 1;
            Ok(())
        });
    }
    if world.due() {
        push("driver detects".into(), &|w| {
            w.detect();
            Ok(())
        });
    }
    if !world.queue.is_empty() {
        push("driver applies".into(), &|w| w.drive(flaw));
        push("command lost".into(), &|w| {
            w.queue.remove(0);
            Ok(())
        });
    }
    // A reopen is synchronous (§1): the follower applies no further
    // effect while a reopen it sent is unanswered.
    let reopen_in_flight = world.queue.iter().any(|command| {
        matches!(
            command,
            Command::Reopen { .. } | Command::RecoveryReopen { .. }
        )
    });
    if world.follower.delivered < world.effects.len() && !reopen_in_flight {
        push("deliver".into(), &|w| {
            w.deliver(flaw);
            Ok(())
        });
    }
    // The follower re-mints a token when the driver latched again.
    if world.driver.latched && world.follower.token_generation != world.driver.generation {
        push("follower mints".into(), &|w| {
            w.mint(flaw);
            Ok(())
        });
    }
    if world.queue.len() < QUEUE
        && let Some(command) = world.decide(flaw)
        && world.queue.last() != Some(&command)
    {
        push(format!("follower sends {command:?}"), &|w| {
            w.queue.push(command);
            Ok(())
        });
    }
    // An install waits for the word to be closed (§6, step 1).
    if world.follower.installs < INSTALLS && !world.open() && !reopen_in_flight {
        push("install snapshot".into(), &|w| {
            w.follower.installs += 1;
            w.install(flaw);
            Ok(())
        });
    }
    if !world.follower.restarted {
        push("agent restarts".into(), &|w| {
            w.follower.restarted = true;
            w.follower.session = 3;
            // Commands the old agent sent may still arrive: the driver
            // raises its generation when the new agent attaches, so they
            // are refused stale.
            w.driver.generation += 1;
            w.driver.recovery_grant = None;
            w.install(flaw);
            Ok(())
        });
    }
    if !world.driver.restarted {
        push("driver restarts".into(), &|w| {
            w.driver.restarted = true;
            w.queue.clear();
            w.latch();
            w.driver.cutoff = None;
            w.sender.lane = None;
            w.sender.batch = None;
            Ok(())
        });
    }
    if flaw == Flaw::ManagedBypass && !world.open() {
        push("local reopen".into(), &|w| {
            w.driver.word += 1;
            Ok(())
        });
    }
    // The sender.
    match world.sender.batch {
        None => {
            if world.open() && world.sender.lane != Some(world.driver.word) {
                push("sender binds a lane".into(), &|w| {
                    w.sender.lane = Some(w.driver.word);
                    Ok(())
                });
            }
            let lane_ok = |w: &World| {
                w.sender.lane.is_some_and(|lane| {
                    w.open() && (lane == w.driver.word || flaw == Flaw::UnboundLane)
                })
            };
            if lane_ok(world) && !world.driver.latched && world.live() {
                push("sender checks".into(), &|w| {
                    let cutoff = w.driver.cutoff.unwrap();
                    w.sender.batch = Some(Batch::Checked { cutoff });
                    Ok(())
                });
            }
            if world.sender.applied != world.driver.word {
                push("sender acknowledges".into(), &|w| {
                    w.sender.applied = w.driver.word;
                    Ok(())
                });
            }
        }
        Some(Batch::Checked { cutoff }) => {
            push("backend checks".into(), &|w| {
                if flaw == Flaw::NoBackendCheck || (w.clock() < cutoff && !w.driver.latched) {
                    w.sender.batch = Some(Batch::Handed { cutoff });
                } else {
                    w.sender.batch = None;
                }
                Ok(())
            });
        }
        Some(Batch::Handed { .. }) => {
            push("kernel exposes".into(), &|w| w.expose(flaw));
        }
    }
    next
}

fn search(flaw: Flaw, bounds: Bounds) -> Option<(String, Vec<String>)> {
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || search_on(flaw, bounds))
        .unwrap()
        .join()
        .unwrap()
}

fn search_on(flaw: Flaw, bounds: Bounds) -> Option<(String, Vec<String>)> {
    let delta = i64::try_from(DELTA).unwrap();
    (-delta..=delta).find_map(|skew| {
        fn visit(
            world: World,
            flaw: Flaw,
            bounds: Bounds,
            seen: &mut HashSet<World>,
        ) -> Option<(String, Vec<String>)> {
            if !seen.insert(world.clone()) {
                return None;
            }
            for (name, result) in successors(&world, flaw, bounds) {
                match result {
                    Err(violation) => return Some((violation, vec![name])),
                    Ok(next) => {
                        if let Some((violation, mut trace)) = visit(next, flaw, bounds, seen) {
                            trace.insert(0, name);
                            return Some((violation, trace));
                        }
                    }
                }
            }
            None
        }
        visit(World::new(skew, flaw), flaw, bounds, &mut HashSet::new())
    })
}

#[test]
fn the_delivery_design_keeps_every_invariant_with_skew() {
    let found = search(Flaw::None, bounds());
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn each_flawed_rule_is_caught() {
    for (flaw, invariants) in [
        (Flaw::LiftWithoutToken, &["I5"][..]),
        (Flaw::StaleGrantRecovery, &["I5"][..]),
        (Flaw::ExtendBeforeDetect, &["I8"][..]),
        (Flaw::NoMargin, &["I6"][..]),
        (Flaw::NoBackendCheck, &["I6"][..]),
        (Flaw::ManagedBypass, &["I7"][..]),
        (Flaw::CounterTokens, &["I5"][..]),
    ] {
        let found = search(flaw, bounds());
        assert!(
            found.as_ref().is_some_and(|(violation, _)| invariants
                .iter()
                .any(|invariant| violation.starts_with(invariant))),
            "{flaw:?} not caught as {invariants:?} within {:?}: {found:?}",
            bounds()
        );
    }
}

/// Replays `steps` from the start, each the first successor whose name
/// starts with it; the first violation, or the world reached.
fn replay(flaw: Flaw, steps: &[&str]) -> Result<World, String> {
    let wide = Bounds {
        time: 20,
        entries: 12,
    };
    let mut world = World::new(0, flaw);
    for step in steps {
        let (_, result) = successors(&world, flaw, wide)
            .into_iter()
            .find(|(name, _)| name.starts_with(step))
            .unwrap_or_else(|| panic!("no step {step:?} from {world:?}"));
        world = result?;
    }
    Ok(world)
}

/// The recovery of the starting latch, as a prefix of the traces: the
/// token close (fence 2), a grant, the reopen of fence 2, delivered and
/// applied.
const RECOVER: [&str; 11] = [
    "recovery close",
    "renew issued now-0",
    "reopen fence2",
    "deliver",
    "deliver",
    "follower sends RecoveryCutoff",
    "driver applies",
    "deliver",
    "follower sends RecoveryReopen",
    "driver applies",
    "sender binds a lane",
];

/// A kept queue replays a stale reopen over the installed image: after
/// the word recovered at fence 2, a close (fence 3), a reopen of 3 and a
/// close (fence 4) apply; the follower applies the first close and
/// installs, keeping the rest queued; the stale open of fence 3 then
/// opens the word below the installed close (I9). The design discards the
/// queue, so the stale open never reaches it.
#[test]
fn an_install_that_keeps_its_queue_is_caught() {
    let mut steps: Vec<&str> = RECOVER.to_vec();
    steps.extend([
        "close op",
        "reopen fence3",
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
        "install snapshot",
    ]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert_eq!(design.follower.delivered, design.effects.len());
    assert!(!design.open());
    steps.extend(["deliver", "follower sends Reopen", "driver applies"]);
    let flawed = replay(Flaw::InstallKeepsQueue, &steps);
    assert!(
        flawed
            .as_ref()
            .is_err_and(|violation| violation.starts_with("I9")),
        "{flawed:?}"
    );
}

/// An agent restart invalidates the old session's tokens: a recovery
/// close under the old token, applied after the restart, lifts nothing,
/// and the commands the old agent sent are refused stale.
#[test]
fn an_agent_restart_invalidates_the_old_tokens() {
    let world = replay(
        Flaw::None,
        &[
            "renew issued now-0",
            "deliver",
            "agent restarts",
            "recovery close",
            "reopen fence2",
            "deliver",
            "deliver",
        ],
    )
    .unwrap();
    // The close applied carries the new session's token: the old one,
    // minted before the restart, was never proposed.
    assert!(world.driver.latched);
    assert!(
        world
            .log
            .token_closes
            .iter()
            .all(|&(_, token, _, _)| (token >> 24) & ((1 << 39) - 1) == 3)
    );
}

/// Two losses recovered in turn: each latch needs its own token's close
/// and a grant after it; the second recovery does not reuse the first's.
#[test]
fn a_second_loss_needs_its_own_recovery() {
    let mut steps: Vec<&str> = RECOVER.to_vec();
    steps.extend(["driver restarts", "follower mints"]);
    let world = replay(Flaw::None, &steps).unwrap();
    assert!(world.driver.latched && !world.open());
    // The first token's evidence does not lift the second latch.
    assert!(world.decide(Flaw::None).is_none_or(|command| !matches!(
        command,
        Command::RecoveryReopen { .. } | Command::RecoveryCutoff { .. }
    )));
}

/// A retried operator close (the same operation id) changes nothing in
/// the table, and the driver stays as it was.
#[test]
fn a_retried_close_changes_nothing() {
    let mut steps: Vec<&str> = RECOVER.to_vec();
    steps.extend([
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
    ]);
    let once = replay(Flaw::None, &steps).unwrap();
    let mut twice = once.clone();
    twice
        .apply(
            GuardEntry::Close {
                guard: GUARD,
                operation: once.next_op - 1,
                requester: 1,
                reason: 1,
            },
            twice.now,
        )
        .unwrap();
    assert_eq!(
        twice.log.guards.guard(GUARD).unwrap().fence,
        once.log.guards.guard(GUARD).unwrap().fence
    );
    assert!(!twice.open());
}

/// A lane bound to an old open epoch is never admitted again: after the
/// recovered open (word 2), a close the sender acknowledges, then a
/// reopen (word 4), the design offers the old lane no check; a gate that
/// admits any open epoch exposes on it after the acknowledged close (I1).
#[test]
fn an_old_lane_is_never_admitted_again() {
    let mut steps: Vec<&str> = RECOVER.to_vec();
    steps.extend([
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
        "sender acknowledges",
        "reopen fence3",
        "deliver",
        "follower sends Reopen",
        "driver applies",
    ]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(design.open() && design.sender.lane == Some(2));
    let wide = Bounds {
        time: 20,
        entries: 12,
    };
    assert!(
        successors(&design, Flaw::None, wide)
            .iter()
            .all(|(name, _)| name != "sender checks")
    );
    steps.extend(["sender checks", "backend checks", "kernel exposes"]);
    let flawed = replay(Flaw::UnboundLane, &steps);
    assert!(
        flawed
            .as_ref()
            .is_err_and(|violation| violation.starts_with("I1")),
        "{flawed:?}"
    );
}
