// SPDX-License-Identifier: Apache-2.0

//! The safety model of replicated guards' delivery to drivers
//! (quantstratum-docs: karyos/design/replicated-guards-delivery.md, §8;
//! C9 part b, karyos#683), extending part (a)'s model (`guards_model.rs`).
//!
//! One guard and **the real replicated table**
//! ([`karyos_cluster::guards::GuardTable`]), with three separate actors:
//!
//! - the **follower** in the agent: its image of the table, its token, its
//!   close obligation, its install (a pending operation that closes the
//!   word first), and the commands it decides on its own view;
//! - the **driver**: the managed word, its cutoff, its latch with a
//!   generation, and its recovery cutoff bound to a token and a grant. It
//!   applies commands later, refuses stale ones, detects expiry within `θ`
//!   of its cutoff, takes a clock fault at any point (keeping the queue and
//!   the senders' batches), can restart, and raises its generation when an
//!   agent attaches or on `Invalidate`;
//! - one **sender** with a lane bound to an open epoch, whose batch goes
//!   check, backend check, exposure, each its own step, carrying the
//!   cutoff it was checked under. The exposure follows the backend check
//!   within `σ`, taken as 0 ticks: the design's declared bound (§4); a
//!   breach of it is the implementation's, not the search's.
//!
//! The queue between follower and driver holds at most two commands. A
//! command can be applied with its reply delivered, applied with its reply
//! lost, or lost; the follower cannot tell the last two apart, so a reopen
//! without a definitive reply holds its barrier until an `Invalidate` is
//! answered.
//!
//! The invariants are judged from independent records, never from what
//! the follower believes or a command claims:
//! - the table's history with indices;
//! - the token closes with their requesters;
//! - the grants with their indices and whether each ended a lapse;
//! - the token minted for each of the driver's losses;
//! - every local close, and the fence each local open came from.
//!
//! - **I1** no exposure after a close is effective for the sender: the
//!   reduced predicate and the historical one, compared per exposure;
//! - **I3** a cutoff from a grant that ended a lapse is installed only over
//!   a closed word: commands carry no lapse flag; the driver and the
//!   invariant read the grant's classification from the log by its index,
//!   so no follower flag can hide it;
//! - **I4** a reopen applies in the table only while the lease is active;
//! - **I5** a latch lifts only on the token minted for this loss, whose
//!   close the log applied, under a recovery cutoff equal to a real
//!   grant's applied after that close, then a reopen at or above its fence;
//! - **I6** every exposure, by any sender, falls within a grant issued at
//!   or before it and not yet ended, on the reference clock;
//! - **I7** after every step, a latched driver's word is closed (I2 of
//!   part (a) follows from it);
//! - **I8** no cutoff is extended over an expiry the driver has not
//!   recorded;
//! - **I9** every open of the word is at a fence the table reopened, at
//!   or above the highest close fence the follower applied (fence-only
//!   closes and installs included);
//! - **I10** a close owed to the word (a replicated close applied while it
//!   was open) is never dropped: an idle follower, with nothing queued or
//!   undelivered, never holds one. An exposure before the driver acts on
//!   that close is in-flight work, judged by I1 as the local guard judges
//!   it;
//! - **I11** a batch is handed to the backend only at the open epoch it
//!   was checked under: old work is aborted for good.

#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

/// A world's 128-bit fingerprint: two keyed hashes. The visited set keeps
/// fingerprints, not worlds, so the search fits in memory at its bounds;
/// a collision would skip a state, with probability about `n² / 2^129`
/// for `n` states visited.
fn fingerprint(world: &World) -> u128 {
    let mut a = DefaultHasher::new();
    0x5eed_u64.hash(&mut a);
    world.hash(&mut a);
    let mut b = DefaultHasher::new();
    0xfeed_u64.hash(&mut b);
    world.hash(&mut b);
    (u128::from(a.finish()) << 64) | u128::from(b.finish())
}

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
/// `Invalidate`s a run sends at most: each raises the generation, so
/// they are bounded as installs and faults are.
const INVALIDATES: u8 = 2;
/// Commands and replies a run loses at most: each loss makes the
/// follower resend under a fresh identifier, so losses are bounded as
/// faults and installs are.
const LOSSES: u8 = 2;
/// Commands a run sends at most. A command the driver refuses (a reopen
/// under an expired cutoff, say) is resent under a fresh identifier, which
/// the real agent rate-limits; the model bounds it instead, or the search
/// would never close.
const SENDS: u64 = 8;

/// The fault dimensions a search explores on top of its base steps.
///
/// The base steps are every entry, tick, detection, delivery, command and
/// sender step, with commands applied and replies delivered in the order
/// sent. Each dimension adds its own steps; the gate splits the search into
/// one test per dimension, each at the largest bound that fits its share of
/// the gate's hour, because all of them together do not finish at a useful
/// bound (design §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Faults {
    /// Commands applied, and replies delivered, in any order.
    reorder: bool,
    /// A command or a reply lost, at most `LOSSES` per run.
    losses: bool,
    /// A clock fault and a driver restart.
    clock: bool,
    /// An install and an agent restart.
    install: bool,
}

const BASE: Faults = Faults {
    reorder: false,
    losses: false,
    clock: false,
    install: false,
};

const ALL: Faults = Faults {
    reorder: true,
    losses: true,
    clock: true,
    install: true,
};

#[derive(Debug, Clone, Copy)]
struct Bounds {
    time: u64,
    entries: u8,
    faults: Faults,
}

/// The bound for the search named `name`: `KARYOS_GUARD_MODEL_BOUNDS_<NAME>`
/// or `KARYOS_GUARD_MODEL_BOUNDS` as `time,entries` overrides the gate's
/// `default`, so larger bounds run outside the gate.
fn bounds(name: &str, time: u64, entries: u8, faults: Faults) -> Bounds {
    let parse = |value: String| {
        let (time, entries) = value.split_once(',')?;
        Some((time.parse().ok()?, entries.parse().ok()?))
    };
    let (time, entries) = std::env::var(format!("KARYOS_GUARD_MODEL_BOUNDS_{name}"))
        .ok()
        .or_else(|| std::env::var("KARYOS_GUARD_MODEL_BOUNDS").ok())
        .and_then(parse)
        .unwrap_or((time, entries));
    Bounds {
        time,
        entries,
        faults,
    }
}

/// Bounds wide enough for scripted traces, which pick their steps.
const WIDE: Bounds = Bounds {
    time: 20,
    entries: 16,
    faults: ALL,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Flaw {
    None,
    /// Recovery without a token close at all.
    LiftWithoutToken,
    /// The recovery cutoff may come from a grant applied before the token
    /// close.
    StaleGrantRecovery,
    /// A second loss reuses the first loss's token and evidence.
    ReuseOldToken,
    /// The recovery cutoff pairs the newest grant's index with the oldest
    /// grant's `until`.
    MismatchedGrant,
    /// The driver extends its cutoff without detecting the expiry first.
    ExtendBeforeDetect,
    /// The cutoff without its `δ + θ` margin.
    NoMargin,
    /// An install keeps the queue (provenance still on).
    InstallKeepsQueue,
    /// A combined-fault control: an install keeps the queue and opens
    /// apply without provenance.
    KeepQueueNoProvenance,
    /// The batch is exposed without the backend's re-check.
    NoBackendCheck,
    /// The backend's re-check reads the cutoff and the latch, not the
    /// batch's epoch: a batch checked before a loss survives recovery.
    NoHandoffEpoch,
    /// A local reopen of a managed guard is obeyed.
    ManagedBypass,
    /// Tokens are per-driver counters, matched without the requester.
    CounterTokens,
    /// The gate admits a lane at any open epoch, not its bound one.
    UnboundLane,
    /// A later open erases a close the driver has not applied.
    EraseClose,
    /// `Invalidate` does not raise the generation.
    NoInvalidateBump,
    /// Any reply ends the barrier, not only the reply to its own command.
    AcceptAnyReply,
    /// After an agent restart the follower keeps the old session's token.
    OldSessionToken,
    /// A reopen's barrier ends on its timeout, the command still in flight,
    /// without an `Invalidate`.
    TimeoutEndsBarrier,
    /// An install completes from the latest table, not the snapshot at
    /// `S`, and discards every queued effect.
    InstallLatest,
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

/// A grant as the log applied it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Grant {
    index: u64,
    issued: u64,
    until: u64,
    after_lapse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Log {
    guards: GuardTable,
    log_time: u64,
    index: u64,
    history: Vec<(u64, bool)>,
    /// Token closes: (index, operation, requester, fence).
    token_closes: Vec<(u64, u64, u64, u64)>,
    grants: Vec<Grant>,
}

impl Log {
    fn grant(&self, index: u64) -> Option<Grant> {
        self.grants.iter().find(|g| g.index == index).copied()
    }
}

/// A command from the follower to the driver, naming the view it was
/// decided on. A cutoff command names the grant by its log index; what
/// it installs, and whether that grant ended a lapse, the driver and the
/// invariants read from that grant (the model's driver trusts the
/// follower's `until`, the oracle checks it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Command {
    Close {
        word: u64,
    },
    Extend {
        generation: u64,
        grant: u64,
        until: u64,
    },
    RecoveryCutoff {
        generation: u64,
        token: u64,
        grant: u64,
        until: u64,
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
    Invalidate {
        generation: u64,
    },
}

impl Command {
    fn is_reopen(self) -> bool {
        matches!(self, Self::Reopen { .. } | Self::RecoveryReopen { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Follower {
    session: u64,
    fence: u64,
    open: bool,
    provenanced: bool,
    close_fence: u64,
    /// The grants it knows: (index, until, after_lapse), in order.
    grants: Vec<(u64, u64, bool)>,
    token: Option<u64>,
    recovery: Option<(u64, u64)>,
    losses: u64,
    /// The driver loss its token is for.
    token_loss: u64,
    /// A close the driver still owes, for the word's open epoch.
    obligation: Option<u64>,
    /// A reopen sent without a definitive reply.
    outstanding: Option<u64>,
    /// The `Invalidate` it sent for that reopen, until answered.
    invalidating: Option<u64>,
    /// A close the install sent, until its reply or an `Invalidate`.
    install_close: Option<u64>,
    installing: bool,
    invalidates: u8,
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
    /// Its losses, counted by the driver itself.
    loss: u64,
    /// A recovery cutoff: (token, grant index, cutoff).
    recovery: Option<(u64, u64, u64)>,
    restarted: bool,
    faulted: bool,
    /// The fence each local open came from, by word.
    opened: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// A sender's batch, with the cutoff and the open epoch (word) it was
/// checked under: the handoff refuses it once the word moved (design §4).
enum Batch {
    Checked { cutoff: u64, word: u64 },
    Handed { cutoff: u64, word: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Sender {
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
    /// Commands in flight: (identifier, command). The driver takes any of
    /// them next, so a later command can overtake an earlier one.
    queue: Vec<(u64, Command)>,
    /// Replies in flight, by command identifier, delivered in any order.
    replies: Vec<u64>,
    /// The snapshot an install began from: its index `S`, its table, and
    /// the last grant at or below `S` (design §6).
    snapshot: Option<(u64, GuardTable, Option<Grant>)>,
    /// Commands sent so far, at most [`SENDS`].
    sends: u64,
    losses: u8,
    sender: Sender,
    /// Independent records.
    closes: Vec<u64>,
    applied_close_fence: u64,
    /// The token minted for each driver loss: (loss, token).
    loss_tokens: Vec<(u64, u64)>,
    /// A close owed to the word at this open epoch: recorded when the
    /// follower applies a replicated close while the word is open there,
    /// cleared when the word moves past it.
    owed: Option<u64>,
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
        let first = token(1, 1, flaw);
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
                grants: Vec::new(),
                token: Some(first),
                recovery: None,
                losses: 1,
                token_loss: 1,
                obligation: None,
                outstanding: None,
                invalidating: None,
                install_close: None,
                installing: false,
                invalidates: 0,
                delivered: 0,
                installs: 0,
                restarted: false,
            },
            // A starting driver is closed and latched (its first loss),
            // with no cutoff.
            driver: Driver {
                word: 1,
                cutoff: None,
                latched: true,
                generation: 1,
                loss: 1,
                recovery: None,
                restarted: false,
                faulted: false,
                opened: Vec::new(),
            },
            queue: Vec::new(),
            replies: Vec::new(),
            snapshot: None,
            sends: 0,
            losses: 0,
            sender: Sender {
                lane: None,
                batch: None,
                applied: 1,
            },
            closes: vec![1],
            applied_close_fence: 1,
            loss_tokens: vec![(1, first)],
            owed: None,
            foreign: 0,
            skew,
        }
    }

    /// The smallest identifier no command, reply or follower record holds:
    /// it tells every live command and reply apart, which is all matching
    /// needs, and keeps equivalent states equal whatever was sent before.
    fn fresh_id(&self) -> u64 {
        let f = &self.follower;
        let live = |id: u64| {
            self.queue.iter().any(|&(q, _)| q == id)
                || self.replies.contains(&id)
                || [f.outstanding, f.invalidating, f.install_close].contains(&Some(id))
        };
        (1..).find(|&id| !live(id)).unwrap()
    }

    fn clock(&self) -> u64 {
        self.now.saturating_add_signed(self.skew)
    }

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

    fn due(&self) -> bool {
        !self.driver.latched && self.driver.cutoff.is_some() && !self.live()
    }

    /// The barrier of design §1: a reopen without a definitive reply, or
    /// an `Invalidate` not yet answered.
    fn barrier(&self, flaw: Flaw) -> bool {
        if flaw == Flaw::TimeoutEndsBarrier {
            return false;
        }
        self.follower.outstanding.is_some()
            || self.follower.invalidating.is_some()
            || self.follower.install_close.is_some()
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
                    let after_lapse = lapsed_before || lapsed_here;
                    self.log.grants.push(Grant {
                        index,
                        issued: issued - 1,
                        until: until - 1,
                        after_lapse,
                    });
                    self.effects.push((
                        index,
                        Effect::Lease {
                            until: until - 1,
                            after_lapse,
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

    fn open_word(&mut self, fence: u64) -> Result<(), String> {
        let reopened = self.log.history.contains(&(fence, true));
        if !reopened || fence < self.applied_close_fence {
            return Err(format!(
                "I9: the word opened at fence {fence} (reopened in the log: {reopened}) after a close at fence {}",
                self.applied_close_fence
            ));
        }
        self.driver.word += 1;
        let word = self.driver.word;
        self.driver.opened.push((word, fence));
        Ok(())
    }

    fn close_word(&mut self) {
        if self.open() {
            self.driver.word += 1;
            self.closes.push(self.driver.word);
        }
    }

    /// A loss: expiry, a clock fault, or a restart.
    fn latch(&mut self) {
        self.driver.latched = true;
        self.driver.generation += 1;
        self.driver.loss += 1;
        self.driver.recovery = None;
        self.close_word();
    }

    fn detect(&mut self) {
        if self.due() {
            self.latch();
        }
    }

    /// I3, from the log's classification of the grant a command names.
    fn check_lapse(&self, grant: u64) -> Result<(), String> {
        if self.log.grant(grant).is_some_and(|g| g.after_lapse) && self.open() {
            return Err(format!(
                "I3: a cutoff from grant {grant}, which ended a lapse, installed over an open word"
            ));
        }
        Ok(())
    }

    /// The follower receives the reply to command `id`: it ends a barrier
    /// only for its own command, by identifier.
    fn receive(&mut self, id: u64, flaw: Flaw) {
        let f = &mut self.follower;
        if flaw == Flaw::AcceptAnyReply {
            f.outstanding = None;
            f.install_close = None;
        }
        if f.outstanding == Some(id) {
            f.outstanding = None;
        }
        if f.install_close == Some(id) {
            f.install_close = None;
        }
        if f.invalidating == Some(id) {
            f.invalidating = None;
            f.outstanding = None;
            f.install_close = None;
        }
    }

    /// Applies the queued command at `at`; its reply goes in flight.
    fn drive(&mut self, flaw: Flaw, at: usize) -> Result<(), String> {
        if at >= self.queue.len() {
            return Ok(());
        }
        let (id, command) = self.queue.remove(at);
        // Every applied command that a follower can wait on (a close, a
        // reopen, an `Invalidate`) answers, whatever the follower now
        // expects: a reply can reach a follower that no longer waits on
        // that command, a previous agent's included (design §1). Cutoff
        // commands are never waited on, so their replies change nothing
        // and are not generated.
        if !matches!(
            command,
            Command::Extend { .. } | Command::RecoveryCutoff { .. }
        ) {
            self.replies.push(id);
        }
        match command {
            Command::Close { word } => {
                if self.driver.word == word {
                    self.close_word();
                }
            }
            Command::Invalidate { generation } => {
                if generation == self.driver.generation && flaw != Flaw::NoInvalidateBump {
                    self.driver.generation += 1;
                    self.driver.recovery = None;
                }
            }
            Command::Extend {
                generation,
                grant,
                until,
            } => {
                if flaw != Flaw::ExtendBeforeDetect {
                    self.detect();
                }
                if generation != self.driver.generation || self.driver.latched {
                    return Ok(());
                }
                if self.due() {
                    return Err("I8: a cutoff extended over an unrecorded expiry".into());
                }
                self.check_lapse(grant)?;
                let cutoff = Self::cutoff_of(until, flaw);
                self.driver.cutoff = Some(self.driver.cutoff.map_or(cutoff, |old| old.max(cutoff)));
            }
            Command::RecoveryCutoff {
                generation,
                token,
                grant,
                until,
            } => {
                if generation != self.driver.generation || !self.driver.latched {
                    return Ok(());
                }
                // A refresh needs a later grant for the same token.
                if self
                    .driver
                    .recovery
                    .is_some_and(|(t, g, _)| t == token && g >= grant)
                {
                    return Ok(());
                }
                self.check_lapse(grant)?;
                let cutoff = Self::cutoff_of(until, flaw);
                self.driver.cutoff = Some(cutoff);
                self.driver.recovery = Some((token, grant, cutoff));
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
                    && self.driver.recovery.is_some_and(|(t, _, _)| t == token)
                    && self.live()
                {
                    self.check_recovery(fence, token, flaw)?;
                    self.driver.latched = false;
                    self.open_word(fence)?;
                }
            }
        }
        Ok(())
    }

    /// I5, from the independent records.
    fn check_recovery(&self, fence: u64, token: u64, flaw: Flaw) -> Result<(), String> {
        let ours = self
            .loss_tokens
            .iter()
            .rev()
            .find(|&&(loss, _)| loss == self.driver.loss)
            .map(|&(_, t)| t);
        if ours != Some(token) {
            return Err(format!(
                "I5: the recovery token {token:#x} is not the one minted for loss {}",
                self.driver.loss
            ));
        }
        let Some((close_index, _, _, close_fence)) = self
            .log
            .token_closes
            .iter()
            .find(|&&(_, op, requester, _)| op == token && requester == REQUESTER)
            .copied()
        else {
            return Err(format!("I5: no close of token {token:#x} in the log"));
        };
        let Some((_, grant, cutoff)) = self.driver.recovery else {
            return Err("I5: no recovery cutoff".into());
        };
        let real = self.log.grant(grant);
        if !real.is_some_and(|g| g.index > close_index && Self::cutoff_of(g.until, flaw) == cutoff)
        {
            return Err(format!(
                "I5: the recovery cutoff {cutoff} is not a grant's applied after the token close ({real:?})"
            ));
        }
        if fence < close_fence {
            return Err(format!(
                "I5: a recovery reopen at fence {fence} below the token close's {close_fence}"
            ));
        }
        Ok(())
    }

    // ---- the follower ----

    fn deliver(&mut self, flaw: Flaw) {
        let Some(&(index, effect)) = self.effects.get(self.follower.delivered) else {
            return;
        };
        self.follower.delivered += 1;
        let word_open = self.open();
        let word = self.driver.word;
        if let Effect::Guard { open: false, .. } = effect
            && word_open
        {
            self.owed = Some(word);
        }
        let f = &mut self.follower;
        match effect {
            Effect::Guard { fence, open, token } => {
                if open {
                    f.provenanced = flaw == Flaw::KeepQueueNoProvenance || fence == f.close_fence;
                } else {
                    f.close_fence = f.close_fence.max(fence);
                    self.applied_close_fence = self.applied_close_fence.max(fence);
                    f.provenanced = false;
                    if word_open && flaw != Flaw::EraseClose {
                        f.obligation = Some(word);
                    }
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
                f.grants.push((index, until, after_lapse));
            }
        }
    }

    fn obligation_pending(&self) -> bool {
        self.follower
            .obligation
            .is_some_and(|w| self.driver.word == w && self.open())
    }

    fn decide(&self, flaw: Flaw) -> Option<Command> {
        let f = &self.follower;
        let d = &self.driver;
        let word = d.word;
        if self.obligation_pending() || (f.installing && self.open() && f.install_close.is_none()) {
            return Some(Command::Close { word });
        }
        if f.invalidating.is_some() && flaw != Flaw::TimeoutEndsBarrier {
            // Resend while bounded: a lost `Invalidate` ends nothing, and
            // a refused one (the generation already moved) still answers.
            if f.invalidates >= INVALIDATES {
                return None;
            }
            return Some(Command::Invalidate {
                generation: d.generation,
            });
        }
        if (f.outstanding.is_some() || f.install_close.is_some())
            && flaw != Flaw::TimeoutEndsBarrier
        {
            if f.invalidates >= INVALIDATES {
                return None;
            }
            return Some(Command::Invalidate {
                generation: d.generation,
            });
        }
        if f.installing {
            return None;
        }
        if !f.open && self.open() {
            return Some(Command::Close { word });
        }
        if d.latched {
            if flaw != Flaw::ReuseOldToken
                && flaw != Flaw::OldSessionToken
                && f.token_loss != d.loss
            {
                return None;
            }
            let recovery = match flaw {
                Flaw::LiftWithoutToken => Some(f.recovery.unwrap_or((0, 0))),
                _ => f.recovery,
            };
            if let Some((close_index, _)) = recovery {
                let installed = d.recovery.filter(|&(t, _, _)| Some(t) == f.token);
                let eligible = f.grants.iter().rev().find(|&&(index, _, _)| {
                    (flaw == Flaw::StaleGrantRecovery || index > close_index)
                        && installed.is_none_or(|(_, g, _)| index > g)
                });
                if let Some(&(grant, until, _)) = eligible {
                    let until = if flaw == Flaw::MismatchedGrant {
                        f.grants.first().map_or(until, |&(_, u, _)| u)
                    } else {
                        until
                    };
                    let refresh = installed.is_none() || !self.live();
                    if refresh {
                        return Some(Command::RecoveryCutoff {
                            generation: d.generation,
                            token: f.token.unwrap_or(0),
                            grant,
                            until,
                        });
                    }
                }
            }
            let recovered = match flaw {
                Flaw::LiftWithoutToken => true,
                _ => f.recovery.is_some_and(|(_, fence)| f.fence >= fence),
            };
            if f.open && f.provenanced && recovered && d.recovery.map(|(t, _, _)| t) == f.token {
                return Some(Command::RecoveryReopen {
                    word,
                    generation: d.generation,
                    fence: f.fence,
                    token: f.token.unwrap_or(0),
                });
            }
            return None;
        }
        if let Some(&(grant, until, _)) = f.grants.last()
            && d.cutoff
                .is_none_or(|cutoff| Self::cutoff_of(until, flaw) > cutoff)
        {
            return Some(Command::Extend {
                generation: d.generation,
                grant,
                until,
            });
        }
        if f.open && f.provenanced && !self.open() && f.obligation.is_none_or(|w| w != word) {
            return Some(Command::Reopen {
                word,
                generation: d.generation,
                fence: f.fence,
            });
        }
        None
    }

    /// A token for the driver's current loss.
    fn mint(&mut self, flaw: Flaw) {
        let f = &mut self.follower;
        f.losses += 1;
        let t = token(f.session, f.losses, flaw);
        f.token = Some(t);
        f.recovery = None;
        f.token_loss = self.driver.loss;
        self.loss_tokens.push((self.driver.loss, t));
    }

    /// The snapshot at the log's current index, as an install takes it.
    fn take_snapshot(&mut self) {
        let index = self.log.index;
        let grant = self
            .log
            .grants
            .iter()
            .rev()
            .find(|g| g.index <= index)
            .copied();
        self.snapshot = Some((index, self.log.guards.clone(), grant));
    }

    /// The install's replacement, once the word is closed (design §6): the
    /// image is the snapshot at `S`, and only the effects at or below `S`
    /// are discarded; later ones are delivered after it.
    fn complete_install(&mut self, flaw: Flaw) {
        let Some((index, table, grant)) = self.snapshot.take() else {
            return;
        };
        let (index, table) = if flaw == Flaw::InstallLatest {
            (self.log.index, self.log.guards.clone())
        } else {
            (index, table)
        };
        let through = self
            .effects
            .iter()
            .take_while(|&&(i, _)| i <= index)
            .count();
        let f = &mut self.follower;
        f.installing = false;
        if flaw != Flaw::InstallKeepsQueue && flaw != Flaw::KeepQueueNoProvenance {
            f.delivered = f.delivered.max(through);
        }
        let g = *table.guard(GUARD).unwrap();
        let installed_open = g.open();
        f.provenanced = installed_open && g.fence >= f.close_fence;
        f.fence = g.fence;
        f.open = installed_open;
        f.close_fence = f.close_fence.max(g.fence);
        // The mutant keeps the old session's token and its evidence.
        if !(flaw == Flaw::OldSessionToken && f.restarted) {
            f.recovery = None;
        }
        self.applied_close_fence = self.applied_close_fence.max(g.fence);
        // The install replaces the lease (design §6): an inactive one
        // leaves no grant.
        f.grants = match (table.lease(), grant) {
            (TableLease::Active { .. }, Some(last)) => {
                vec![(last.index, last.until, last.after_lapse)]
            }
            _ => Vec::new(),
        };
        if self.driver.latched && !(flaw == Flaw::OldSessionToken && self.follower.restarted) {
            self.mint(flaw);
        }
    }

    // ---- the sender ----

    fn expose(&mut self) -> Result<(), String> {
        let Some(Batch::Handed { cutoff, word }) = self.sender.batch.take() else {
            return Ok(());
        };
        let _ = (cutoff, word);
        let lane = self.sender.lane.unwrap_or(0);
        let applied = self.sender.applied;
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
            .any(|g| g.issued <= self.now && self.now < g.until);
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
            if w.owed.is_some_and(|epoch| w.driver.word != epoch) {
                w.owed = None;
            }
            if w.driver.latched && w.open() {
                Err("I7: a latched driver's word is open".into())
            } else if w.owed.is_some()
                && w.queue.is_empty()
                && w.follower.delivered == w.effects.len()
                && !w.barrier(flaw)
                && w.decide(flaw).is_none()
            {
                Err("I10: the follower is idle with a close still owed".into())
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
    let overdue = world.due()
        && world
            .driver
            .cutoff
            .is_some_and(|cutoff| world.clock() + 1 > cutoff + THETA);
    // `σ = 0` ticks: a batch past the backend check is exposed before time
    // moves on (design §4, the declared bound).
    let handed = matches!(world.sender.batch, Some(Batch::Handed { .. }));
    if world.now < bounds.time && !overdue && !handed {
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
    if bounds.faults.clock && !world.driver.faulted {
        push("clock fault".into(), &|w| {
            w.driver.faulted = true;
            w.latch();
            Ok(())
        });
    }
    let reach = |len: usize| {
        if bounds.faults.reorder {
            len
        } else {
            len.min(1)
        }
    };
    for at in 0..reach(world.queue.len()) {
        push(format!("driver applies #{at}"), &|w| w.drive(flaw, at));
        if bounds.faults.losses && world.losses < LOSSES {
            push(format!("command lost #{at}"), &|w| {
                w.losses += 1;
                w.queue.remove(at);
                Ok(())
            });
        }
    }
    for at in 0..reach(world.replies.len()) {
        push(format!("reply delivered #{at}"), &|w| {
            let id = w.replies.remove(at);
            w.receive(id, flaw);
            Ok(())
        });
        if bounds.faults.losses && world.losses < LOSSES {
            push(format!("reply lost #{at}"), &|w| {
                w.losses += 1;
                w.replies.remove(at);
                Ok(())
            });
        }
    }
    if world.follower.delivered < world.effects.len()
        && !world.barrier(flaw)
        && !world.follower.installing
    {
        push("deliver".into(), &|w| {
            w.deliver(flaw);
            Ok(())
        });
    }
    if world.driver.latched
        && world.follower.token_loss != world.driver.loss
        && flaw != Flaw::ReuseOldToken
        && !(flaw == Flaw::OldSessionToken && world.follower.restarted)
    {
        push("follower mints".into(), &|w| {
            w.mint(flaw);
            Ok(())
        });
    }
    if world.queue.len() < QUEUE
        && world.sends < SENDS
        && let Some(command) = world.decide(flaw)
        && world.queue.last().map(|&(_, c)| c) != Some(command)
    {
        push(format!("follower sends {command:?}"), &|w| {
            let id = w.fresh_id();
            w.sends += 1;
            if command.is_reopen() {
                w.follower.outstanding = Some(id);
            }
            if matches!(command, Command::Invalidate { .. }) {
                w.follower.invalidating = Some(id);
                w.follower.invalidates += 1;
            }
            if w.follower.installing && matches!(command, Command::Close { .. }) {
                w.follower.install_close = Some(id);
            }
            w.queue.push((id, command));
            Ok(())
        });
    }
    if bounds.faults.install
        && world.follower.installs < INSTALLS
        && !world.follower.installing
        && !world.barrier(flaw)
    {
        push("install begins".into(), &|w| {
            w.follower.installs += 1;
            w.follower.installing = true;
            w.take_snapshot();
            Ok(())
        });
    }
    if world.follower.installing && !world.open() && !world.barrier(flaw) {
        push("install completes".into(), &|w| {
            w.complete_install(flaw);
            Ok(())
        });
    }
    if bounds.faults.install && !world.follower.restarted {
        push("agent restarts".into(), &|w| {
            w.follower.restarted = true;
            w.follower.session = 3;
            w.follower.outstanding = None;
            w.follower.invalidating = None;
            w.follower.install_close = None;
            w.follower.obligation = None;
            // An attach is a loss (design §6): the driver latches every
            // managed guard and raises its generation, so the old agent's
            // commands are refused stale and the new agent recovers with
            // its own token.
            w.latch();
            w.follower.installing = true;
            w.take_snapshot();
            Ok(())
        });
    }
    if bounds.faults.clock && !world.driver.restarted {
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
                    let word = w.driver.word;
                    w.sender.batch = Some(Batch::Checked { cutoff, word });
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
        Some(Batch::Checked { cutoff, word }) => {
            push("backend checks".into(), &|w| {
                let epoch = flaw == Flaw::NoHandoffEpoch || w.driver.word == word;
                if flaw == Flaw::NoBackendCheck
                    || (w.clock() < cutoff && !w.driver.latched && epoch)
                {
                    // I11: old work is aborted for good: a batch is handed
                    // to the backend only at the open epoch it was checked
                    // under (design §4).
                    if w.driver.word != word {
                        return Err(format!(
                            "I11: a batch checked at epoch {word} handed over at epoch {}",
                            w.driver.word
                        ));
                    }
                    w.sender.batch = Some(Batch::Handed { cutoff, word });
                } else {
                    w.sender.batch = None;
                }
                Ok(())
            });
        }
        Some(Batch::Handed { .. }) => {
            push("sender exposes".into(), &|w| w.expose());
        }
    }
    next
}

/// Searches every driver skew in `[-δ, δ]` at once, one thread each with
/// its own visited set and a stack that holds the depth-first search; the
/// first violation, in skew order.
fn search(flaw: Flaw, bounds: Bounds) -> Option<(String, Vec<String>)> {
    let delta = i64::try_from(DELTA).unwrap();
    let handles: Vec<_> = (-delta..=delta)
        .map(|skew| {
            std::thread::Builder::new()
                .stack_size(1 << 30)
                .spawn(move || search_at(flaw, bounds, skew))
                .unwrap()
        })
        .collect();
    // Every thread is joined before a result is chosen, so no search keeps
    // running behind the next one; the first violation in skew order.
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    results.into_iter().flatten().next()
}

fn search_at(flaw: Flaw, bounds: Bounds, skew: i64) -> Option<(String, Vec<String>)> {
    fn visit(
        world: World,
        flaw: Flaw,
        bounds: Bounds,
        seen: &mut HashSet<u128>,
    ) -> Option<(String, Vec<String>)> {
        if !seen.insert(fingerprint(&world)) {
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
}

// The gate's searches, one per fault dimension, each at a bound that fits
// its share of the gate's hour (design §8; optimised, on studiom4: base
// 8,5 in 260 s, reordering 6,4 in 28 s, losses 6,4 in 34 s, clock 6,4 in
// 116 s, installs 5,4 in 386 s, every fault 1,3 in 321 s). Every one runs
// every driver skew in `[-δ, δ]`.

#[test]
fn the_design_keeps_every_invariant_in_order() {
    let found = search(Flaw::None, bounds("BASE", 8, 5, BASE));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn the_design_keeps_every_invariant_with_reordering() {
    let faults = Faults {
        reorder: true,
        ..BASE
    };
    let found = search(Flaw::None, bounds("REORDER", 6, 4, faults));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn the_design_keeps_every_invariant_with_losses() {
    let faults = Faults {
        losses: true,
        ..BASE
    };
    let found = search(Flaw::None, bounds("LOSSES", 6, 4, faults));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn the_design_keeps_every_invariant_with_clock_faults() {
    let faults = Faults {
        clock: true,
        ..BASE
    };
    let found = search(Flaw::None, bounds("CLOCK", 6, 4, faults));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn the_design_keeps_every_invariant_with_installs() {
    let faults = Faults {
        install: true,
        ..BASE
    };
    let found = search(Flaw::None, bounds("INSTALL", 5, 4, faults));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn the_design_keeps_every_invariant_with_every_fault() {
    let found = search(Flaw::None, bounds("ALL", 1, 3, ALL));
    assert_eq!(found, None, "{found:?}");
}

#[test]
fn each_flawed_rule_is_caught() {
    let bounds = bounds("FLAWS", 5, 3, BASE);
    for (flaw, invariants) in [
        (Flaw::LiftWithoutToken, &["I5"][..]),
        (Flaw::StaleGrantRecovery, &["I5"][..]),
        (Flaw::NoMargin, &["I6"][..]),
        (Flaw::NoBackendCheck, &["I6", "I11"][..]),
        (Flaw::ManagedBypass, &["I7"][..]),
    ] {
        let found = search(flaw, bounds);
        assert!(
            found.as_ref().is_some_and(|(violation, _)| invariants
                .iter()
                .any(|invariant| violation.starts_with(invariant))),
            "{flaw:?} not caught as {invariants:?} within {bounds:?}: {found:?}"
        );
    }
}

/// Replays `steps` from the start, each the first successor whose name
/// starts with it; the first violation, or the world reached.
fn replay(flaw: Flaw, steps: &[&str]) -> Result<World, String> {
    let mut world = World::new(0, flaw);
    for step in steps {
        let (_, result) = successors(&world, flaw, WIDE)
            .into_iter()
            .find(|(name, _)| name.starts_with(step))
            .unwrap_or_else(|| panic!("no step {step:?} from {world:#?}"));
        world = result?;
    }
    Ok(world)
}

fn has_step(world: &World, flaw: Flaw, step: &str) -> bool {
    successors(world, flaw, WIDE)
        .iter()
        .any(|(name, _)| name.starts_with(step))
}

/// The recovery of the starting latch: the token close (fence 2), a
/// grant, the reopen of fence 2, delivered and applied, and a lane.
const RECOVER: [&str; 12] = [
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
    "reply delivered #0",
    "sender binds a lane",
];

fn after_recover(extra: &[&'static str]) -> Vec<&'static str> {
    let mut steps = RECOVER.to_vec();
    steps.extend_from_slice(extra);
    steps
}

/// Kept queue alone (provenance on): the stale open after an install is
/// refused by provenance, so no reopen is even decided: the queue's
/// discard is a second defence. The combined-fault control, which also
/// disables provenance, opens the word below the installed close (I9).
#[test]
fn a_kept_queue_is_refused_by_provenance_and_the_combined_fault_is_caught() {
    let steps = after_recover(&[
        "close op",
        "reopen fence3",
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
        "install begins",
        "install completes",
        "deliver",
    ]);
    let kept = replay(Flaw::InstallKeepsQueue, &steps).unwrap();
    assert!(kept.follower.open && !kept.follower.provenanced);
    assert!(kept.decide(Flaw::InstallKeepsQueue).is_none());
    let mut combined = steps.clone();
    combined.extend(["follower sends Reopen", "driver applies"]);
    let flawed = replay(Flaw::KeepQueueNoProvenance, &combined);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I9")),
        "{flawed:?}"
    );
}

/// A lane bound to an old open epoch is never admitted again.
#[test]
fn an_old_lane_is_never_admitted_again() {
    let mut steps = after_recover(&[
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
    assert!(!has_step(&design, Flaw::None, "sender checks"));
    steps.extend(["sender checks", "backend checks", "sender exposes"]);
    let flawed = replay(Flaw::UnboundLane, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I1")),
        "{flawed:?}"
    );
}

/// A close delivered with a later open before the driver acts is never
/// erased: the obligation closes the word (lane 2 invalidated); erasing
/// it leaves the follower idle with the close owed (I10).
#[test]
fn a_close_is_never_erased_by_a_later_open() {
    let steps = after_recover(&["close op", "reopen fence3", "deliver", "deliver"]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(matches!(
        design.decide(Flaw::None),
        Some(Command::Close { word: 2 })
    ));
    let flawed = replay(Flaw::EraseClose, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I10")),
        "{flawed:?}"
    );
}

/// A reopen whose reply times out keeps its barrier until an
/// `Invalidate` is answered: the later close is applied only after the
/// delayed reopen has landed or been refused, and then closes the word.
/// Ending the barrier on the timeout lets the delayed reopen land after
/// that close (I9).
#[test]
fn a_timed_out_reopen_holds_its_barrier_until_invalidated() {
    let steps = after_recover(&[
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
        "reply delivered #0",
        "reopen fence3",
        "deliver",
        "follower sends Reopen",
        "close op",
    ]);
    let held = replay(Flaw::None, &steps).unwrap();
    assert!(held.follower.outstanding.is_some());
    assert!(!has_step(&held, Flaw::None, "deliver"));
    let mut done = steps.clone();
    done.extend([
        "follower sends Invalidate",
        "driver applies #0",
        "driver applies #0",
        "reply delivered #1",
        "deliver",
    ]);
    let after = replay(Flaw::None, &done).unwrap();
    assert!(matches!(
        after.decide(Flaw::None),
        Some(Command::Close { .. })
    ));
    let mut raced = steps.clone();
    raced.extend(["deliver", "driver applies"]);
    let flawed = replay(Flaw::TimeoutEndsBarrier, &raced);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I9")),
        "{flawed:?}"
    );
}

/// An expired recovery cutoff is refreshed from a later grant for the
/// same token, and recovery completes.
#[test]
fn an_expired_recovery_cutoff_is_refreshed() {
    let world = replay(
        Flaw::None,
        &[
            "recovery close",
            "renew issued now-0",
            "deliver",
            "deliver",
            "follower sends RecoveryCutoff",
            "driver applies",
            "tick",
            "tick",
            "tick",
            "renew issued now-0",
            "reopen fence2",
            "deliver",
            "deliver",
            "follower sends RecoveryCutoff",
            "driver applies",
            "follower sends RecoveryReopen",
            "driver applies",
        ],
    )
    .unwrap();
    assert!(world.open() && !world.driver.latched);
}

/// A recovery cutoff that pairs a newer grant's index with an older
/// grant's `until` is caught (I5).
#[test]
fn a_mismatched_recovery_grant_is_caught() {
    let flawed = replay(
        Flaw::MismatchedGrant,
        &[
            "renew issued now-0",
            "recovery close",
            "tick",
            "renew issued now-0",
            "reopen fence2",
            "deliver",
            "deliver",
            "deliver",
            "deliver",
            "follower sends RecoveryCutoff",
            "driver applies",
            "follower sends RecoveryReopen",
            "driver applies",
        ],
    );
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I5")),
        "{flawed:?}"
    );
}

/// A clock fault during recovery, with a recovery reopen queued, latches
/// again and the queued reopen is refused stale.
#[test]
fn a_clock_fault_during_recovery_refuses_the_queued_reopen() {
    let world = replay(
        Flaw::None,
        &[
            "recovery close",
            "renew issued now-0",
            "reopen fence2",
            "deliver",
            "deliver",
            "follower sends RecoveryCutoff",
            "driver applies",
            "deliver",
            "follower sends RecoveryReopen",
            "clock fault",
            "driver applies",
        ],
    )
    .unwrap();
    assert!(world.driver.latched && !world.open());
}

/// An install over an open word closes it first: after a replicated close
/// the follower has not acted on, an agent restart cannot complete its
/// install while the word is open, and its first command is the close.
#[test]
fn an_install_closes_the_word_before_it_replaces_the_image() {
    let steps = after_recover(&["close op", "install begins"]);
    let world = replay(Flaw::None, &steps).unwrap();
    assert!(world.open() && world.follower.installing);
    assert!(!has_step(&world, Flaw::None, "install completes"));
    assert!(matches!(
        world.decide(Flaw::None),
        Some(Command::Close { .. })
    ));
}

/// Extending before detecting: after the recovery, the clock reaches the
/// cutoff and a later grant arrives. The design's driver detects first
/// and latches, refusing the extension; the flawed one extends over the
/// unrecorded expiry (I8). It needs a fourth entry, beyond the gate's
/// search.
#[test]
fn an_extension_before_detection_is_caught() {
    let steps = after_recover(&[
        "tick",
        "tick",
        "renew issued now-0",
        "deliver",
        "follower sends Extend",
        "driver applies",
    ]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(design.driver.latched && !design.open());
    let flawed = replay(Flaw::ExtendBeforeDetect, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I8")),
        "{flawed:?}"
    );
}

/// Counter tokens: another driver's recovery close carries the same
/// operation as this driver's token; matched without the requester, it
/// lifts this driver's latch (I5, whose records always name the
/// requester). With session-epoch tokens the operations differ.
#[test]
fn counter_tokens_are_caught() {
    let steps = [
        "foreign recovery close",
        "renew issued now-0",
        "reopen fence2",
        "deliver",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies",
        "follower sends RecoveryReopen",
        "driver applies",
    ];
    let flawed = replay(Flaw::CounterTokens, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I5")),
        "{flawed:?}"
    );
    let design = replay(Flaw::None, &steps[..6]).unwrap();
    assert!(
        design.follower.recovery.is_none(),
        "a foreign close is not ours"
    );
}

/// An `Invalidate` that overtakes a delayed reopen: the reopen times out,
/// the `Invalidate` is applied and answered first, a later close is
/// delivered, and the old reopen arrives last; the generation it names is
/// gone, so it is refused. Without the generation bump it opens below the
/// close (I9).
#[test]
fn an_invalidate_overtakes_a_delayed_reopen() {
    let steps = after_recover(&[
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies #0",
        "reply delivered #0",
        "reopen fence3",
        "deliver",
        "follower sends Reopen",
        "follower sends Invalidate",
        "driver applies #1",
        "reply delivered #",
        "close op",
        "deliver",
        "driver applies #0",
    ]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(!design.open(), "the delayed reopen was refused");
    let flawed = replay(Flaw::NoInvalidateBump, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I9")),
        "{flawed:?}"
    );
}

/// The same for a delayed recovery reopen: overtaken by its `Invalidate`,
/// it is refused and the driver stays latched; without the bump it opens
/// below the later close (I9).
#[test]
fn an_invalidate_overtakes_a_delayed_recovery_reopen() {
    let steps = [
        "recovery close",
        "renew issued now-0",
        "reopen fence2",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies #0",
        "deliver",
        "follower sends RecoveryReopen",
        "follower sends Invalidate",
        "driver applies #1",
        "reply delivered #",
        "close op",
        "deliver",
        "driver applies #0",
    ];
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(design.driver.latched && !design.open());
    let flawed = replay(Flaw::NoInvalidateBump, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I9")),
        "{flawed:?}"
    );
}

/// An old reply that lands during a newer barrier ends nothing: the
/// barrier of a later reopen holds until that reopen's own reply.
/// Accepting any reply lets a close overtake the later reopen (I9).
#[test]
fn an_old_reply_does_not_end_a_newer_barrier() {
    let prefix = after_recover(&[
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies #0",
        "reply delivered #0",
        "reopen fence3",
        "deliver",
        "follower sends Reopen",
        "driver applies #0",
        "follower sends Invalidate",
        "driver applies #0",
        "reply delivered #1",
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies #0",
        "reply delivered #1",
        "reopen fence4",
        "deliver",
        "follower sends Reopen",
        "reply delivered #0",
    ]);
    let design = replay(Flaw::None, &prefix).unwrap();
    assert!(design.follower.outstanding.is_some());
    assert!(!has_step(&design, Flaw::None, "deliver"));
    let mut raced = prefix.clone();
    raced.extend(["close op", "deliver", "driver applies #"]);
    let flawed = replay(Flaw::AcceptAnyReply, &raced);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I9")),
        "{flawed:?}"
    );
}

/// An install whose close reply is lost does not complete on the closed
/// word alone: it holds until an `Invalidate` is answered.
#[test]
fn an_install_waits_for_its_close_reply() {
    let steps = after_recover(&[
        "install begins",
        "follower sends Close",
        "driver applies #0",
        "reply lost #0",
    ]);
    let held = replay(Flaw::None, &steps).unwrap();
    assert!(!held.open() && held.follower.install_close.is_some());
    assert!(!has_step(&held, Flaw::None, "install completes"));
    let mut done = steps.clone();
    done.extend([
        "follower sends Invalidate",
        "driver applies #0",
        "reply delivered #0",
        "install completes",
    ]);
    replay(Flaw::None, &done).unwrap();
}

/// An agent restart is a loss: with the word open under a live cutoff,
/// the attach latches it; a command the old agent left in flight is
/// refused; the new session's token close and a reopen after it are
/// needed. Keeping the old session's token is caught (I5).
#[test]
fn an_agent_restart_needs_a_fresh_recovery() {
    let restarted = after_recover(&[
        "close op",
        "deliver",
        "follower sends Close",
        "agent restarts",
        "driver applies #0",
        "install completes",
    ]);
    let world = replay(Flaw::None, &restarted).unwrap();
    assert!(world.driver.latched && !world.open());
    assert_eq!(
        world.loss_tokens.last().unwrap().1 >> 24 & ((1 << 39) - 1),
        3
    );
    assert!(!matches!(
        world.decide(Flaw::None),
        Some(Command::RecoveryReopen { .. } | Command::Reopen { .. })
    ));
    // With its own token's close, a grant and a reopen, it recovers.
    let mut full = restarted.clone();
    full.extend([
        "recovery close",
        "tick",
        "renew issued now-0",
        "reopen fence4",
        "deliver",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies #0",
        "follower sends RecoveryReopen",
        "driver applies #0",
    ]);
    let recovered = replay(Flaw::None, &full).unwrap();
    assert!(recovered.open() && !recovered.driver.latched);
    // The old session's token: its close is in the log, but it is not
    // this loss's.
    let mut old = restarted.clone();
    old.extend([
        "tick",
        "renew issued now-0",
        "reopen fence3",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies #0",
        "follower sends RecoveryReopen",
        "driver applies #0",
    ]);
    let flawed = replay(Flaw::OldSessionToken, &old);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I5")),
        "{flawed:?}"
    );
}

/// A batch checked before a loss, handed over after a full recovery: the
/// handoff compares the batch's epoch with the word and drops it. Without
/// that comparison it is handed over under the new epoch (I11).
#[test]
fn a_batch_checked_before_a_loss_is_not_exposed_after_recovery() {
    let steps = after_recover(&[
        "sender checks",
        "clock fault",
        "follower mints",
        "recovery close",
        "tick",
        "renew issued now-0",
        "reopen fence3",
        "deliver",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies",
        "follower sends RecoveryReopen",
        "driver applies",
        "backend checks",
    ]);
    let design = replay(Flaw::None, &steps).unwrap();
    assert!(design.open() && !design.driver.latched, "recovered");
    assert_eq!(design.sender.batch, None, "the old batch is dropped");
    let flawed = replay(Flaw::NoHandoffEpoch, &steps);
    assert!(
        flawed.as_ref().is_err_and(|v| v.starts_with("I11")),
        "{flawed:?}"
    );
}

/// Two full recoveries, the second with its own token, close, grant and
/// reopen; reusing the first loss's token is caught (I5).
#[test]
fn a_second_loss_needs_its_own_full_recovery() {
    let second = after_recover(&[
        "clock fault",
        "follower mints",
        "recovery close",
        "tick",
        "renew issued now-0",
        "reopen fence3",
        "deliver",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies",
        "follower sends RecoveryReopen",
        "driver applies",
    ]);
    let world = replay(Flaw::None, &second).unwrap();
    assert!(world.open() && !world.driver.latched);
    assert_eq!(world.loss_tokens.len(), 2);
    assert_ne!(world.loss_tokens[0].1, world.loss_tokens[1].1);
    let reused = replay(
        Flaw::ReuseOldToken,
        // The first loss's token, close and grant, reused for the second.
        &after_recover(&[
            "clock fault",
            "follower sends RecoveryCutoff",
            "driver applies",
            "follower sends RecoveryReopen",
            "driver applies",
        ]),
    );
    assert!(
        reused.as_ref().is_err_and(|v| v.starts_with("I5")),
        "{reused:?}"
    );
}

/// A previous agent's reopen, applied after the restart, is refused and
/// answered; that reply ends nothing for the new agent, whose own
/// barrier holds until its own reply (design §1).
#[test]
fn a_previous_agents_reply_ends_no_barrier_of_the_new_agent() {
    let mut steps = after_recover(&[
        "close op",
        "deliver",
        "follower sends Close",
        "driver applies",
        "reply delivered",
        "reopen fence3",
        "deliver",
        "follower sends Reopen",
        "agent restarts",
    ]);
    let world = replay(Flaw::None, &steps).unwrap();
    let old = world.queue.first().map(|&(id, _)| id).unwrap();
    // The new agent's barrier: its install's close is answered, then it
    // recovers up to its recovery reopen, sent and unanswered.
    steps.extend_from_slice(&[
        "install completes",
        "recovery close",
        "tick",
        "renew issued now-0",
        "deliver",
        "deliver",
        "follower sends RecoveryCutoff",
        "driver applies #1",
        "reopen fence4",
        "deliver",
        "follower sends RecoveryReopen",
    ]);
    let world = replay(Flaw::None, &steps).unwrap();
    assert!(
        world.follower.outstanding.is_some(),
        "the new agent's recovery reopen holds its barrier"
    );
    // The old agent's reopen arrives and is refused; its reply arrives.
    let at = world.queue.iter().position(|&(id, _)| id == old).unwrap();
    let mut late = world.clone();
    late.drive(Flaw::None, at).unwrap();
    assert!(late.replies.contains(&old), "a refusal still answers");
    let barrier = late.follower.outstanding.or(late.follower.install_close);
    late.receive(old, Flaw::None);
    assert_eq!(
        late.follower.outstanding.or(late.follower.install_close),
        barrier,
        "the previous agent's reply ends nothing"
    );
    assert!(barrier.is_some());
    let mut any = world;
    any.drive(Flaw::AcceptAnyReply, at).unwrap();
    any.receive(old, Flaw::AcceptAnyReply);
    assert!(
        any.follower.outstanding.is_none(),
        "the mutant ends the new barrier on the old reply"
    );
}

/// An install begun at `S` while a close applies at `S + 1`: the image is
/// the snapshot at `S`, and the close's effect is delivered after it.
#[test]
fn an_install_keeps_the_effects_after_its_snapshot() {
    let steps = after_recover(&[
        "install begins",
        "follower sends Close",
        "driver applies",
        "reply delivered",
        "close op",
    ]);
    let world = replay(Flaw::None, &steps).unwrap();
    let (index, _, _) = world.snapshot.clone().unwrap();
    assert!(world.log.index > index, "a close applied after S");
    let installed = replay(Flaw::None, &[&steps[..], &["install completes"]].concat()).unwrap();
    assert!(installed.follower.open, "the image is the snapshot at S");
    assert!(
        installed.follower.delivered < installed.effects.len(),
        "the effect above S is still to deliver"
    );
    let delivered = replay(
        Flaw::None,
        &[&steps[..], &["install completes", "deliver"]].concat(),
    )
    .unwrap();
    assert!(!delivered.follower.open, "then the close applies");
    // The latest-table mutant folds the close into the image and drops its
    // effect: nothing is left to deliver.
    let latest = replay(
        Flaw::InstallLatest,
        &[&steps[..], &["install completes"]].concat(),
    )
    .unwrap();
    assert!(!latest.follower.open);
    assert_eq!(latest.follower.delivered, latest.effects.len());
}
