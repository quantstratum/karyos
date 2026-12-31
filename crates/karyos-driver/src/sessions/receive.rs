// SPDX-License-Identifier: Apache-2.0

//! The receiver agent's session table (`quantstratum-docs:
//! karyos/design/network-sessions.md`, "Fresh establishment", "Aliases,
//! retirement and quarantine", S1 and S5).
//!
//! - **Key.** A binding key is the local endpoint, the source endpoint and
//!   the `(stream_id, session_id)` alias. A SETUP for an unbound key gets a
//!   challenge; the answer must come from the same key.
//! - **Challenge.** At most one per key. An identical announcement resends
//!   the current challenge without extending its expiry; any other one, or
//!   one after expiry, replaces it with a fresh nonce. Pending challenges
//!   are bounded globally and per source address; a full table is scanned
//!   for expired entries before an announcement is refused.
//! - **Answer.** It must match the key, the identity, the term parameters,
//!   the lane count, this receiver's boot id and the current nonce, before
//!   `setup_challenge_timeout` (checked here, whatever the timers did). The
//!   caller reserves the conductor command chain first (S1); on success the
//!   challenge is `Answered`: a second answer is ignored, and no timer frees
//!   it until the conductor replies.
//! - **Installation.** `ImageReady` installs the image in one transition
//!   if the challenge is still within its timeout, and bumps the slot's
//!   checked generation; otherwise the image is released. `ImageRefused`
//!   removes the challenge.
//! - **Bound.** A SETUP for the bound identity is ignored and counted; one
//!   for another identity is rejected until the image retires; neither
//!   refreshes liveness. A bound path silent for `path_evict_silent` gets a
//!   challenge for a SETUP of its image, and only its answer renews it
//!   ([`AnswerOutcome::PathRenewed`]; karyos#1639).
//! - **One owner per identity.** An identity challenged or answered under
//!   one key is refused under any other. An identity active under one key
//!   may gain a later path under another (`quantstratum-docs:
//!   karyos/design/redundant-paths.md`, RP-1): with the image's term
//!   parameters and lane count and a free path, the announcement gets a
//!   path challenge, whose answer binds the path in [`super::paths`]
//!   ([`AnswerOutcome::PathBound`]) and creates no image; otherwise it is
//!   refused. An authenticated unicast image has one path. The quarantine
//!   and this uniqueness are checked at the announcement and again at the
//!   answer and at `ImageReady`, so a challenge created before a retirement
//!   or before another key bound the identity never installs it.
//! - **Retirement.** The binding goes at once; the full identity stays
//!   quarantined for `alias_quarantine`, and the slot stays charged until
//!   both the quarantine has passed and the conductor reclaimed the
//!   storage. An unexpired tombstone is never evicted.
//!
//! Every deadline is an elapsed time from `host_clock::age_ns`, never an
//! addition. Counters are checked and sticky on overflow.

use std::net::SocketAddr;

use karyos_protocol::network::{
    Alias, ChallengeBlock, Identity, Lanes, RspChallenge, RspSolicit, SetupAnnounce, SetupAnswer,
    TermParams,
};
use karyos_sys::host_clock::age_ns;

use super::NonceSource;
use super::paths::{PathBindings, PathBindingsConfig};
use crate::agents::EndpointId;

/// A binding key: the local endpoint, the datagram's source and its alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BindingKey {
    /// The local endpoint the datagram arrived on.
    pub endpoint: EndpointId,
    /// The datagram's source, from backend metadata.
    pub source: SocketAddr,
    /// Stream and session alias.
    pub alias: Alias,
}

/// The table's limits and timeouts (S5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    /// Entries: images, pending challenges and quarantined tombstones
    /// together (`max_images`, default 64).
    pub max_images: usize,
    /// Pending challenges at once (default 16), at most `max_images`.
    pub max_pending_challenges: usize,
    /// Pending challenges per source address (default 4), at most
    /// `max_pending_challenges`.
    pub max_pending_per_source: usize,
    /// How long a challenge lives, in ns (default 1 s).
    pub setup_challenge_timeout: u64,
    /// How long a retired identity stays quarantined, in ns (default 10 s).
    pub alias_quarantine: u64,
    /// Timer actions per receiver duty (default 64).
    pub timer_actions: u32,
    /// The least time between two sends of one challenge, in ns
    /// (`challenge_resend_interval`, network-control-schemas.md §7.4,
    /// default 50 ms).
    pub challenge_resend_interval: u64,
    /// The first wait for a SOLICIT's ANSWER before its retry, in ns
    /// (`solicit_retry_initial`, network-control-schemas.md §6.3 and §7.4,
    /// default 50 ms): it doubles at each retry up to
    /// `setup_challenge_timeout`.
    pub solicit_retry_initial: u64,
    /// SOLICITs of one entry at most, the first included
    /// (`solicit_attempts`, default 6). An entry also stops retrying
    /// `solicit_retry_window`, 2 × `setup_challenge_timeout`, after its
    /// first SOLICIT.
    pub solicit_attempts: u8,
    /// Paths of one image (`max_paths`, redundant-paths.md section 5,
    /// default 4), 1 to `super::paths::MAX_PATHS`.
    pub max_paths: u8,
    /// A path with no fresh evidence for this long is lost, in ns
    /// (`path_liveness_timeout`, RP-2; provisional default 10 s, the image
    /// liveness timeout).
    pub path_liveness_timeout: u64,
    /// A path with no fresh evidence for this long may give its place to
    /// a new address of the same image when `max_paths` are full, in ns
    /// (`path_evict_silent`, RP-2; default 1 s, 10 `PATH_HB`s of 100 ms).
    /// Must be several times the publisher's `path_heartbeat_interval`: at
    /// 1 s or more, an idle but live path counts as silent and can lose
    /// its place.
    pub path_evict_silent: u64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_images: 64,
            max_pending_challenges: 16,
            max_pending_per_source: 4,
            setup_challenge_timeout: 1_000_000_000,
            alias_quarantine: 10_000_000_000,
            timer_actions: 64,
            challenge_resend_interval: 50_000_000,
            solicit_retry_initial: 50_000_000,
            solicit_attempts: 6,
            max_paths: 4,
            path_liveness_timeout: 10_000_000_000,
            path_evict_silent: 1_000_000_000,
        }
    }
}

/// A configuration the table refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid session configuration: {0}")]
pub struct SessionConfigError(pub &'static str);

/// The most pending challenges an authenticated or encrypted channel's
/// driver may hold, both challenge kinds together (ADR-0086 section 6,
/// challenge table bounds).
pub const AUTH_MAX_PENDING_CHALLENGES: usize = 256;

/// The most pending challenges an authenticated or encrypted channel's
/// driver may hold for one source address (ADR-0086 section 6).
pub const AUTH_MAX_PENDING_PER_SOURCE: usize = 8;

impl SessionConfig {
    /// Whether the challenge table stays within the authenticated
    /// profile's hard ceilings ([`AUTH_MAX_PENDING_CHALLENGES`],
    /// [`AUTH_MAX_PENDING_PER_SOURCE`]): a protected channel is admitted
    /// only on a driver whose configuration does (H8 R5-04).
    #[must_use]
    pub const fn within_auth_ceilings(&self) -> bool {
        self.max_pending_challenges <= AUTH_MAX_PENDING_CHALLENGES
            && self.max_pending_per_source <= AUTH_MAX_PENDING_PER_SOURCE
    }

    fn validate(&self) -> Result<(), SessionConfigError> {
        if self.max_images == 0
            || self.max_pending_challenges == 0
            || self.max_pending_per_source == 0
            || self.timer_actions == 0
            || self.solicit_attempts == 0
            || self.solicit_retry_initial == 0
        {
            return Err(SessionConfigError("a capacity or budget is zero"));
        }
        if self.max_pending_challenges > self.max_images {
            return Err(SessionConfigError(
                "max_pending_challenges above max_images",
            ));
        }
        if self.max_pending_per_source > self.max_pending_challenges {
            return Err(SessionConfigError(
                "max_pending_per_source above max_pending_challenges",
            ));
        }
        if self.setup_challenge_timeout == 0
            || self.alias_quarantine == 0
            || self.path_liveness_timeout == 0
            || self.path_evict_silent == 0
        {
            return Err(SessionConfigError("a timeout is zero"));
        }
        if self.max_paths == 0 || self.max_paths > super::paths::MAX_PATHS {
            return Err(SessionConfigError("max_paths is not in 1..=MAX_PATHS"));
        }
        Ok(())
    }
}

/// Names one session slot at one generation: a delayed command for a
/// reused slot never matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlotRef {
    /// The slot index.
    pub slot: u32,
    /// The slot's generation.
    pub generation: u32,
}

/// What the receiver does with an announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnounceOutcome {
    /// Send this challenge (new or resent).
    Challenge(RspChallenge),
    /// Ignored and counted: the reason.
    Dropped(Ignored),
}

/// What the receiver does with DATA for an unbound key
/// (network-control-schemas.md §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolicitOutcome {
    /// Send this SOLICIT, the entry's first: the receiver's duty retries it
    /// while no ANSWER comes ([`ReceiveSessions::due_solicits`]).
    Solicit(RspSolicit),
    /// Ignored and counted: the reason.
    Dropped(Ignored),
}

/// What the receiver does with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerOutcome {
    /// Accepted: post `CreateImage` for this slot with this geometry.
    CreateImage {
        /// The pending slot.
        slot: SlotRef,
        /// The answering incarnation.
        identity: Identity,
        /// Term parameters.
        term: TermParams,
        /// Each lane's join position.
        joins: karyos_protocol::network::Lanes<u64>,
        /// The boot id of its challenge, that of the image's controls.
        boot_id: [u64; 2],
        /// The establishment's challenge nonce: with the boot id it salts
        /// the unicast session keys (ADR-0086 section 4).
        nonce: [u64; 2],
    },
    /// Accepted as a later path of the active image (RP-1): bound, no
    /// image created.
    PathBound {
        /// The image's installed slot.
        image: SlotRef,
        /// The path's index in its bindings.
        path: usize,
    },
    /// Accepted for a path of the active image that was silent: it is live
    /// again in its place, no image created (karyos#1639).
    PathRenewed {
        /// The image's installed slot.
        image: SlotRef,
        /// The path's index in its bindings.
        path: usize,
    },
    /// Ignored and counted: the reason.
    Dropped(Ignored),
}

/// What the receiver does with the conductor's `ImageReady`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyOutcome {
    /// Installed: post `ImageInstalled`; the image is bound and its first SM
    /// is due.
    Installed(SlotRef),
    /// Too late or stale: post `ReleaseImage`; nothing is bound.
    Release(SlotRef),
}

/// How often each reason ignored a control, in a fixed array of
/// `(reason, count)` entries, the first free one taken by a new reason
/// (tests; no allocation).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IgnoredCounts {
    entries: [Option<(Ignored, u64)>; 32],
    /// Ignores of a reason past the 32 the array holds (never: there are
    /// fewer reasons), counted rather than dropped.
    others: u64,
}

#[cfg(test)]
impl IgnoredCounts {
    fn bump(&mut self, reason: Ignored) {
        for entry in &mut self.entries {
            match entry {
                Some((seen, count)) if *seen == reason => {
                    *count = count.saturating_add(1);
                    return;
                }
                None => {
                    *entry = Some((reason, 1));
                    return;
                }
                Some(_) => {}
            }
        }
        self.others = self.others.saturating_add(1);
    }

    /// Ignores of a reason the array had no room for.
    pub(crate) const fn others(&self) -> u64 {
        self.others
    }

    /// The reasons seen, with their counts.
    pub(crate) fn seen(&self) -> impl Iterator<Item = (Ignored, u64)> + '_ {
        self.entries.iter().flatten().copied()
    }
}

/// Why a control was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// The full identity is quarantined after retirement.
    Quarantined,
    /// The key is bound to this identity: a replayed or late SETUP.
    BoundSameIdentity,
    /// The key is bound to another identity.
    BoundOtherIdentity,
    /// The pending challenge tables are full (globally or for the source).
    ChallengeCapacity,
    /// No free session slot.
    TableFull,
    /// The nonce source failed.
    NoNonce,
    /// The key's challenge was answered and awaits the conductor; this
    /// announcement differs from it.
    AwaitingInstallation,
    /// No challenge for the key.
    NoChallenge,
    /// The answer does not match the challenge (identity, parameters, boot
    /// id or nonce).
    Mismatch,
    /// The challenge expired.
    Expired,
    /// The challenge was already answered.
    AlreadyAnswered,
    /// The conductor command chain could not be reserved.
    NoCommandCredit,
    /// The identity is challenged or answered under another key, or active
    /// under another key with other term parameters or lane count: a second
    /// writer, or a path that does not match its image (one receive owner
    /// per image, ADR-0018).
    DuplicateIdentity,
    /// The identity is active under another key and its image has
    /// `max_paths` paths.
    PathsFull,
    /// A later path's answer was refused by the path bindings (RP-1).
    PathRefused,
    /// The identity is active under another key, and its image has one path
    /// (authenticated unicast).
    SinglePath,
    /// The control's alias differs from the key's.
    AliasMismatch,
    /// The challenge was sent less than `challenge_resend_interval` ago.
    ResendHoldoff,
    /// DATA from a bound key: nothing to solicit.
    KeyBound,
    /// The key has a current challenge or solicit entry: DATA neither
    /// replaces it nor sends another SOLICIT.
    EntryPending,
    /// The key's solicit entry ended without a binding less than
    /// `solicit_holdoff` (`setup_challenge_timeout`) ago.
    SolicitHoldoff,
    /// The holdoff table is full of unexpired keys: no SOLICIT is sent
    /// whose end could not be held off.
    HoldoffFull,
}

/// Counters of the table; increments are checked and `overflowed` is
/// sticky.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionCounters {
    /// Challenges created.
    pub challenges: u64,
    /// Challenges resent for an identical announcement.
    pub challenge_resends: u64,
    /// Challenges replaced by another announcement or after expiry.
    pub challenges_replaced: u64,
    /// Challenges freed by the timer after expiry.
    pub challenges_expired: u64,
    /// SOLICITs sent (an entry whose send was refused is withdrawn and
    /// not counted here).
    pub solicits: u64,
    /// Solicit entries freed by the timer, ended without a binding: their
    /// attempts or their retry window spent (plan 164).
    pub solicits_expired: u64,
    /// SOLICITs retried with their entry's nonce (network-control-schemas.md
    /// §6.3, plan 164).
    pub solicit_retries: u64,
    /// Retries the RSP_SETUP rates or the control ring refused: not an
    /// attempt, they wait for the next step.
    pub solicit_retries_refused: u64,
    /// Solicited answers accepted (an image created or a path bound).
    pub solicits_answered: u64,
    /// Solicit entries withdrawn: never sent, answered with no command
    /// chain, of a subscription since removed, or answered for a publication
    /// that another receiver id has an image of; freed with no holdoff.
    pub solicits_withdrawn: u64,
    /// Exchanges cancelled before their ANSWER, with no holdoff: their control
    /// endpoint failed for good, or the path has to use its receive endpoint
    /// (ADR-0154).
    pub exchanges_cancelled: u64,
    /// Announcements, answers and DATA-driven solicits dropped, all
    /// reasons; DATA for a bound key or a key with an entry counts once
    /// per datagram.
    pub dropped: u64,
    /// Images installed.
    pub installed: u64,
    /// Later paths bound to installed images (RP-1).
    pub paths_bound: u64,
    /// Installed images whose first path could not be bound: a broken
    /// invariant (the path table has a row per slot).
    pub path_bind_failed: u64,
    /// Images released at `ImageReady` (too late) or refused.
    pub released: u64,
    /// Images retired.
    pub retired: u64,
    /// Slots retired for good because their generation is exhausted.
    pub slots_exhausted: u64,
    /// Conductor replies naming a slot at another generation or state,
    /// ignored.
    pub stale_commands: u64,
    /// CHALLENGEs and SOLICITs not sent because the host gave no random
    /// numbers for them; the next datagram tries again.
    pub no_random: u64,
    /// An increment did not apply.
    pub overflowed: bool,
}

impl SessionCounters {
    fn bump(&mut self, field: fn(&mut Self) -> &mut u64) {
        let value = field(self);
        match value.checked_add(1) {
            Some(next) => *value = next,
            None => self.overflowed = true,
        }
    }
}

/// Where the boot id of a new CHALLENGE or SOLICIT comes from (ADR-0118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootId {
    /// This receiver process's: the trusted and encrypted profiles.
    Process,
    /// One drawn with the nonce, for one association from its first
    /// request to the end of its image: authenticated unicast.
    Window,
    /// As `Window`, shared with no other entry: for a multicast publication
    /// nothing is kept of.
    Fresh,
    /// As `Window`, with the id the subscription already registered.
    Given([u64; 2]),
    /// The one kept for the publication, with a nonce of the window's own:
    /// authenticated multicast.
    Kept([u64; 2]),
}

impl BootId {
    /// Whether it is of authenticated unicast, whose image has one path.
    fn single(self) -> bool {
        matches!(self, Self::Window | Self::Given(_))
    }
}

/// A slot's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    /// A pending challenge; `answered` once the answer was accepted and the
    /// conductor asked to create the image.
    Challenged {
        key: BindingKey,
        identity: Identity,
        term: TermParams,
        lane_count: u8,
        /// The boot id of every CHALLENGE of the entry, and of its image.
        boot_id: [u64; 2],
        nonce: [u64; 2],
        /// It is of authenticated unicast, whose image has one path.
        single: bool,
        created_at: u64,
        /// When this challenge was last handed out for sending.
        last_sent: u64,
        answered: bool,
        /// A later path's challenge: the image it would add a path to.
        path_of: Option<SlotRef>,
        /// The answer's join points, kept for the first path's binding.
        joins: Option<Lanes<u64>>,
        /// It was a solicit entry (§6.3): a refusal at `ImageReady` ends it
        /// without a binding and starts the holdoff.
        solicited: bool,
        /// The endpoint its first frame left from (ADR-0154 decision 4).
        from: Option<EndpointId>,
    },
    /// A pending solicit (§6.3): DATA for an unbound key, no candidate
    /// identity. Its answer supplies identity, term parameters and lanes
    /// and, accepted, makes it an answered challenge.
    Solicited {
        key: BindingKey,
        /// The boot id of every SOLICIT of the entry, and of its image.
        boot_id: [u64; 2],
        /// It is of authenticated unicast, whose image has one path.
        single: bool,
        /// The nonce of every SOLICIT of the entry, its retries included.
        nonce: [u64; 2],
        /// The first SOLICIT: `solicit_retry_window` runs from here.
        created_at: u64,
        /// The last SOLICIT sent, or the retry the rates refused.
        last_sent: u64,
        /// The wait from `last_sent` before the next retry.
        wait: u64,
        /// SOLICITs sent, the first included.
        attempts: u8,
        /// The endpoint its first frame left from (ADR-0154 decision 4).
        from: Option<EndpointId>,
    },
    Active {
        key: BindingKey,
        identity: Identity,
        /// The boot id it was established with, that of its controls.
        boot_id: [u64; 2],
        /// The nonce it was established with.
        nonce: [u64; 2],
        /// It is of authenticated unicast: it has the path it was
        /// established on, and no other.
        single: bool,
    },
    /// Retired: the identity is quarantined; the storage may still be held.
    Retired {
        alias: Alias,
        identity: Identity,
        retired_at: u64,
        reclaimed: bool,
    },
    /// Generation exhausted: never reused.
    Exhausted,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    generation: u32,
    state: State,
}

/// The receiver agent's session table.
#[derive(Debug)]
pub struct ReceiveSessions {
    config: SessionConfig,
    boot_id: [u64; 2],
    slots: Vec<Slot>,
    counters: SessionCounters,
    /// How often each reason ignored a control (tests: the bind-time
    /// measurement, karyos#805), in a fixed array, so the cycle never
    /// allocates for it.
    #[cfg(test)]
    ignored: IgnoredCounts,
    /// The images' path bindings (redundant-paths.md sections 2 and 3).
    paths: PathBindings,
    /// Keys whose solicit entry ended without a binding, and until when no
    /// new SOLICIT goes out for them (`solicit_holdoff`, §7.4): at most
    /// `max_pending_challenges` (allocated at creation).
    holdoffs: Vec<(BindingKey, u64)>,
}

impl ReceiveSessions {
    /// Retired images whose `StorageReclaimed` arrived and whose tombstone
    /// still waits out its quarantine (tests).
    #[cfg(test)]
    pub(crate) fn reclaimed_tombstones(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| {
                matches!(
                    slot.state,
                    State::Retired {
                        reclaimed: true,
                        ..
                    }
                )
            })
            .count()
    }

    /// A table for the receiver started with `boot_id` (random, not all
    /// zero); every slot is allocated here.
    ///
    /// # Errors
    ///
    /// [`SessionConfigError`] for a configuration S5 refuses or a zero boot
    /// id.
    pub fn new(config: SessionConfig, boot_id: [u64; 2]) -> Result<Self, SessionConfigError> {
        config.validate()?;
        if boot_id == [0, 0] {
            return Err(SessionConfigError("receiver_boot_id is zero"));
        }
        let paths = PathBindings::new(PathBindingsConfig {
            max_images: u32::try_from(config.max_images)
                .map_err(|_| SessionConfigError("max_images above u32"))?,
            max_paths: config.max_paths,
            path_liveness_timeout: config.path_liveness_timeout,
            path_evict_silent: config.path_evict_silent,
        })
        .map_err(|_| SessionConfigError("a capacity or budget is zero"))?;
        Ok(Self {
            config,
            boot_id,
            slots: vec![
                Slot {
                    generation: 0,
                    state: State::Free,
                };
                config.max_images
            ],
            counters: SessionCounters::default(),
            #[cfg(test)]
            ignored: IgnoredCounts::default(),
            paths,
            holdoffs: Vec::with_capacity(config.max_pending_challenges),
        })
    }

    /// The images' path bindings: the receive owner refreshes a binding on
    /// fresh evidence, PATH_HB intake on its datagram, and the timer duty
    /// removes lost ones (`crate::paths::stats` says what is fresh).
    #[must_use]
    pub fn paths(&self) -> &PathBindings {
        &self.paths
    }

    /// The images' path bindings, for refresh, PATH_HB and timers.
    pub fn paths_mut(&mut self) -> &mut PathBindings {
        &mut self.paths
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> SessionCounters {
        self.counters
    }

    /// How often each reason ignored a control (tests).
    #[cfg(test)]
    pub(crate) fn ignored_counts(&self) -> IgnoredCounts {
        self.ignored
    }

    fn ignore(&mut self, reason: Ignored) -> Ignored {
        self.counters.bump(|c| &mut c.dropped);
        #[cfg(test)]
        self.ignored.bump(reason);
        reason
    }

    fn slot_ref(index: usize, slot: &Slot) -> Option<SlotRef> {
        Some(SlotRef {
            slot: u32::try_from(index).ok()?,
            generation: slot.generation,
        })
    }

    /// The bound image of `key`, for DATA admission: the slot to recheck
    /// immediately before the receive owner call.
    #[must_use]
    pub fn lookup(&self, key: &BindingKey) -> Option<SlotRef> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            self.bound_here(index, slot, key)
                .then(|| Self::slot_ref(index, slot))
                .flatten()
        })
    }

    /// Whether `key` is a live path of the active image in `slot` (the
    /// path rows are the truth for admission, redundant-paths.md section
    /// 3): a first path lost at its liveness timeout is no longer bound
    /// and returns only through a fresh challenge, as a later path. An
    /// image with no row (its first binding failed, counted) keeps its
    /// installing key.
    fn bound_here(&self, index: usize, slot: &Slot, key: &BindingKey) -> bool {
        let State::Active { key: founding, .. } = slot.state else {
            return false;
        };
        let Some(image) = Self::slot_ref(index, slot) else {
            return false;
        };
        if self.paths.image(image).is_none() {
            return founding == *key;
        }
        self.paths
            .lookup(*key)
            .is_some_and(|(bound, _)| bound == image)
    }

    /// The binding key and identity of the active image at `slot`: where
    /// its SMs go and what they report.
    #[must_use]
    pub fn binding(&self, slot: SlotRef) -> Option<(BindingKey, Identity)> {
        match self.get(slot)?.state {
            State::Active { key, identity, .. } => Some((key, identity)),
            _ => None,
        }
    }

    /// This receiver's boot id, the boot id of its SMs' receiver block.
    #[must_use]
    pub fn boot_id(&self) -> [u64; 2] {
        self.boot_id
    }

    /// Replaces the boot id after a VM generation change (ADR-0114
    /// section 10 step 3): every later CHALLENGE and SOLICIT names
    /// `boot_id`, so an answer to an earlier one no longer matches. An
    /// unanswered entry with a boot id of its own ends, and its answer
    /// finds nothing. A zero id is refused, as at creation.
    pub(crate) fn set_boot_id(&mut self, boot_id: [u64; 2]) {
        if boot_id == [0, 0] {
            return;
        }
        let process = self.boot_id;
        self.boot_id = boot_id;
        for slot in &mut self.slots {
            let ended = match &mut slot.state {
                State::Challenged {
                    boot_id: held,
                    answered,
                    ..
                } => {
                    if *held == process {
                        *held = boot_id;
                        false
                    } else {
                        !*answered
                    }
                }
                State::Solicited { boot_id: held, .. } => {
                    if *held == process {
                        *held = boot_id;
                        false
                    } else {
                        true
                    }
                }
                State::Active { boot_id: held, .. } => {
                    if *held == process {
                        *held = boot_id;
                    }
                    false
                }
                _ => false,
            };
            if ended {
                slot.state = State::Free;
            }
        }
    }

    /// Whether a pending entry or an active image has `boot_id`.
    pub(crate) fn names(&self, boot_id: [u64; 2]) -> bool {
        self.slots.iter().any(|slot| match slot.state {
            State::Challenged { boot_id: held, .. }
            | State::Solicited { boot_id: held, .. }
            | State::Active { boot_id: held, .. } => held == boot_id,
            _ => false,
        })
    }

    /// Whether `key` waits for the answer to a SOLICIT with `challenge`.
    pub(crate) fn asked(&self, key: &BindingKey, challenge: &ChallengeBlock) -> bool {
        self.slots.iter().any(|slot| match slot.state {
            State::Solicited {
                key: held,
                boot_id,
                nonce,
                ..
            } => held == *key && (boot_id, nonce) == (challenge.receiver_boot_id, challenge.nonce),
            _ => false,
        })
    }

    /// Whether an open window or an active image has `boot_id` at `now`.
    pub(crate) fn holds(&self, boot_id: [u64; 2], now: u64) -> bool {
        let timeout = self.config.setup_challenge_timeout;
        self.slots.iter().any(|slot| match slot.state {
            State::Challenged {
                boot_id: held,
                created_at,
                answered,
                ..
            } => held == boot_id && (answered || age_ns(now, created_at) < timeout),
            State::Solicited {
                boot_id: held,
                created_at,
                last_sent,
                wait,
                attempts,
                ..
            } => {
                held == boot_id && !self.solicit_over((created_at, last_sent, wait, attempts), now)
            }
            State::Active { boot_id: held, .. } => held == boot_id,
            _ => false,
        })
    }

    /// The keys of the active images and of the answered challenges whose
    /// image is not installed yet.
    pub(crate) fn established(&self) -> impl Iterator<Item = BindingKey> + '_ {
        self.slots.iter().filter_map(|slot| match slot.state {
            State::Active { key, .. }
            | State::Challenged {
                key,
                answered: true,
                ..
            } => Some(key),
            _ => None,
        })
    }

    /// Draws the boot id of a registration. `None`, counted, when the host
    /// gave no random numbers.
    pub(crate) fn draw_boot_id(&mut self, nonces: &mut impl NonceSource) -> Option<[u64; 2]> {
        let drawn = nonces.nonce();
        if drawn.is_none() {
            self.counters.bump(|c| &mut c.no_random);
        }
        drawn
    }

    /// The boot id and nonce the active image at `slot` was established
    /// with (tests).
    #[cfg(test)]
    fn image_pair(&self, slot: SlotRef) -> Option<([u64; 2], [u64; 2])> {
        match self.get(slot)?.state {
            State::Active { boot_id, nonce, .. } => Some((boot_id, nonce)),
            _ => None,
        }
    }

    /// The boot id and nonce of a new entry of `key`, for the publication
    /// `identity` if it is known.
    /// `None` when a number could not be drawn: nothing is then sent.
    fn pair(
        &self,
        key: &BindingKey,
        identity: Option<&Identity>,
        own: BootId,
        now: u64,
        nonces: &mut impl NonceSource,
    ) -> Option<([u64; 2], [u64; 2])> {
        let id = match own {
            BootId::Process => return Some((self.boot_id, nonces.nonce()?)),
            // The announcement of the publication that `key` asked keeps
            // the window and its nonce; another window has another.
            BootId::Kept(id) => {
                let asked = self.slots.iter().find_map(|slot| match slot.state {
                    State::Solicited {
                        key: held,
                        boot_id,
                        nonce,
                        created_at,
                        last_sent,
                        wait,
                        attempts,
                        ..
                    } if held == *key
                        && boot_id == id
                        && !self.solicit_over((created_at, last_sent, wait, attempts), now) =>
                    {
                        Some(nonce)
                    }
                    _ => None,
                });
                let nonce = match asked {
                    Some(nonce) => nonce,
                    None => nonces.nonce()?,
                };
                return Some((id, nonce));
            }
            BootId::Fresh => return Some((nonces.nonce()?, nonces.nonce()?)),
            BootId::Given(id) => Some(id),
            BootId::Window => None,
        };
        // One window, one pair. A registered boot id is never left for
        // another one.
        if let Some(held) = self.open_pair(key, identity, id, now) {
            return Some(held);
        }
        let id = match id {
            Some(id) => id,
            None => nonces.nonce()?,
        };
        Some((id, nonces.nonce()?))
    }

    /// The pair of the open window that a new entry of `key` belongs to:
    /// that of an entry, or with no `identity` known of an image. Until the
    /// publication is known an association is its endpoint, stream and alias
    /// (ADR-0118), and an endpoint has one receiver id for a stream; one that
    /// registered is the boot id `given`. An announcement that replaces
    /// `key`'s own challenge begins another window.
    fn open_pair(
        &self,
        key: &BindingKey,
        identity: Option<&Identity>,
        given: Option<[u64; 2]>,
        now: u64,
    ) -> Option<([u64; 2], [u64; 2])> {
        let timeout = self.config.setup_challenge_timeout;
        // A registered boot id is one for its receiver, publisher and stream,
        // whatever endpoints registered it, and the publisher takes one nonce
        // under it: the endpoints share the window of an alias.
        let same = |held: &BindingKey, boot_id: [u64; 2]| {
            held.alias == key.alias
                && match given {
                    Some(given) => boot_id == given,
                    None => held.endpoint == key.endpoint,
                }
        };
        let found = self.slots.iter().find_map(|slot| match slot.state {
            State::Active {
                key: held,
                boot_id,
                nonce,
                ..
            } if identity.is_none() && same(&held, boot_id) => Some((boot_id, nonce)),
            State::Challenged {
                key: held,
                identity: named,
                boot_id,
                nonce,
                created_at,
                answered,
                ..
            } if held != *key
                && same(&held, boot_id)
                && identity.is_none_or(|identity| *identity == named)
                && (answered || age_ns(now, created_at) < timeout) =>
            {
                Some((boot_id, nonce))
            }
            State::Solicited {
                key: held,
                boot_id,
                single: true,
                nonce,
                created_at,
                last_sent,
                wait,
                attempts,
                ..
            } if same(&held, boot_id)
                && !self.solicit_over((created_at, last_sent, wait, attempts), now) =>
            {
                Some((boot_id, nonce))
            }
            _ => None,
        });
        // An entry of another profile has this process's id: not shared.
        found.filter(|(boot_id, _)| *boot_id != self.boot_id)
    }

    /// A number could not be drawn: nothing is sent, and the next
    /// datagram tries again.
    fn no_nonce(&mut self) -> Ignored {
        self.counters.bump(|c| &mut c.no_random);
        self.ignore(Ignored::NoNonce)
    }

    /// Whether `slot` still names an active image (the admission recheck).
    #[must_use]
    pub fn is_active(&self, slot: SlotRef) -> bool {
        self.get(slot)
            .is_some_and(|entry| matches!(entry.state, State::Active { .. }))
    }

    fn get(&self, slot: SlotRef) -> Option<&Slot> {
        self.slots
            .get(usize::try_from(slot.slot).ok()?)
            .filter(|entry| entry.generation == slot.generation)
    }

    fn get_mut(&mut self, slot: SlotRef) -> Option<&mut Slot> {
        self.slots
            .get_mut(usize::try_from(slot.slot).ok()?)
            .filter(|entry| entry.generation == slot.generation)
    }

    /// Whether `identity` is a retired full identity still inside its
    /// `alias_quarantine` at `now` (SPEC.md section 5; ADR-0114 section 7,
    /// "Retired publication identities").
    #[must_use]
    pub fn is_quarantined(&self, identity: &Identity, now: u64) -> bool {
        self.quarantined(identity, now)
    }

    /// Every retired full identity and the end of its `alias_quarantine`
    /// (ADR-0127: what a receive shard drops before any derivation).
    pub(crate) fn quarantined_until(&self) -> impl Iterator<Item = (Identity, u64)> + '_ {
        self.slots.iter().filter_map(|slot| match slot.state {
            State::Retired {
                identity,
                retired_at,
                ..
            } => Some((
                identity,
                retired_at.saturating_add(self.config.alias_quarantine),
            )),
            _ => None,
        })
    }

    /// Slots of the table: how many identities can be retired at once.
    pub(crate) fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Puts `identity` in a free slot as retired at `now` (tests).
    #[cfg(test)]
    pub(crate) fn quarantine_for_test(&mut self, identity: Identity, now: u64) {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.state == State::Free)
            .expect("a free slot");
        slot.state = State::Retired {
            alias: Alias {
                session_id: 0,
                stream_id: 0,
            },
            identity,
            retired_at: now,
            reclaimed: false,
        };
    }

    fn quarantined(&self, identity: &Identity, now: u64) -> bool {
        self.slots.iter().any(|slot| match slot.state {
            State::Retired {
                identity: retired,
                retired_at,
                ..
            } => retired == *identity && age_ns(now, retired_at) < self.config.alias_quarantine,
            _ => false,
        })
    }

    /// Whether an image of `alias` ended less than `alias_quarantine` ago.
    fn alias_quarantined(&self, alias: Alias, now: u64) -> bool {
        self.slots.iter().any(|slot| match slot.state {
            State::Retired {
                alias: held,
                retired_at,
                ..
            } => held == alias && age_ns(now, retired_at) < self.config.alias_quarantine,
            _ => false,
        })
    }

    /// Whether `identity` is active, challenged or answered under a key
    /// other than `key`.
    fn elsewhere(&self, identity: &Identity, key: &BindingKey) -> bool {
        self.slots
            .iter()
            .enumerate()
            .any(|(index, slot)| match slot.state {
                State::Active { identity: held, .. } => {
                    held == *identity && !self.bound_here(index, slot, key)
                }
                State::Challenged {
                    key: other,
                    identity: held,
                    ..
                } => held == *identity && other != *key,
                _ => false,
            })
    }

    /// The installed image of `identity` under a key other than `key`.
    fn active_elsewhere(&self, identity: &Identity, key: &BindingKey) -> Option<SlotRef> {
        self.slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| match slot.state {
                State::Active { identity: held, .. }
                    if held == *identity && !self.bound_here(index, slot, key) =>
                {
                    Self::slot_ref(index, slot)
                }
                _ => None,
            })
    }

    /// Whether `identity` is challenged or answered under a key other than
    /// `key`: refused, one challenge at a time.
    fn pending_elsewhere(&self, identity: &Identity, key: &BindingKey) -> bool {
        self.slots.iter().any(|slot| match slot.state {
            State::Challenged {
                key: other,
                identity: held,
                ..
            } => held == *identity && other != *key,
            _ => false,
        })
    }

    /// What an announcement of `identity` from `key` may become while the
    /// identity is held under another key (RP-1): nothing held, a later
    /// path of the active image with its term parameters and lane count
    /// and a free path, or a refusal. An image of authenticated unicast has
    /// one path, and an announcement of that class (`single`) becomes no
    /// path of another image.
    fn path_target(
        &self,
        key: &BindingKey,
        announce: &SetupAnnounce,
        now: u64,
        single: bool,
    ) -> Result<Option<SlotRef>, Ignored> {
        let identity = &announce.identity;
        if self.pending_elsewhere(identity, key) {
            return Err(Ignored::DuplicateIdentity);
        }
        let Some(image) = self.active_elsewhere(identity, key) else {
            return Ok(None);
        };
        // Every path carries the same session and stream (redundant-paths.md
        // section 1): another alias for the identity is another writer.
        let same_alias = self.get(image).is_some_and(
            |slot| matches!(slot.state, State::Active { key: held, .. } if held.alias == key.alias),
        );
        if !same_alias {
            return Err(Ignored::DuplicateIdentity);
        }
        match self.paths.image_room(image, now) {
            Some((held, term, lanes, room))
                if held == *identity && term == announce.term && lanes == announce.lane_count =>
            {
                if single || self.has_one_path(image) {
                    Err(Ignored::SinglePath)
                } else if room {
                    Ok(Some(image))
                } else {
                    Err(Ignored::PathsFull)
                }
            }
            _ => Err(Ignored::DuplicateIdentity),
        }
    }

    /// Whether the active image at `slot` has the one path it was
    /// established on: authenticated unicast.
    fn has_one_path(&self, slot: SlotRef) -> bool {
        self.get(slot)
            .is_some_and(|slot| matches!(slot.state, State::Active { single: true, .. }))
    }

    /// The key of each image of `alias` that has one path, and of each such
    /// image being set up at `now`; whether it is installed.
    pub(crate) fn one_path_keys(
        &self,
        alias: Alias,
        now: u64,
    ) -> impl Iterator<Item = (BindingKey, bool)> {
        let timeout = self.config.setup_challenge_timeout;
        self.slots.iter().filter_map(move |slot| match slot.state {
            State::Active {
                key, single: true, ..
            } if key.alias == alias => Some((key, true)),
            State::Challenged {
                key,
                single: true,
                created_at,
                answered,
                ..
            } if key.alias == alias && (answered || age_ns(now, created_at) < timeout) => {
                Some((key, false))
            }
            _ => None,
        })
    }

    fn pending(&self, source: Option<SocketAddr>) -> usize {
        self.slots
            .iter()
            .filter(|slot| match slot.state {
                State::Challenged { key, .. } | State::Solicited { key, .. } => {
                    source.is_none_or(|source| source_ip(key.source) == source_ip(source))
                }
                _ => false,
            })
            .count()
    }

    /// Frees every expired, unanswered challenge and every tombstone whose
    /// quarantine passed with its storage reclaimed. Returns how many.
    fn sweep(&mut self, now: u64, limit: u32) -> u32 {
        let timeout = self.config.setup_challenge_timeout;
        let quarantine = self.config.alias_quarantine;
        let mut freed = 0u32;
        for index in 0..self.slots.len() {
            if freed >= limit {
                break;
            }
            let Some(slot) = self.slots.get(index).copied() else {
                break;
            };
            let free = match slot.state {
                State::Solicited {
                    key,
                    created_at,
                    last_sent,
                    wait,
                    attempts,
                    ..
                } => {
                    let expired = self.solicit_over((created_at, last_sent, wait, attempts), now);
                    if expired {
                        self.counters.bump(|c| &mut c.solicits_expired);
                        self.hold_off(key, now);
                    }
                    expired
                }
                State::Challenged {
                    created_at,
                    answered: false,
                    ..
                } => {
                    let expired = age_ns(now, created_at) >= timeout;
                    if expired {
                        self.counters.bump(|c| &mut c.challenges_expired);
                    }
                    expired
                }
                State::Retired {
                    retired_at,
                    reclaimed: true,
                    ..
                } => age_ns(now, retired_at) >= quarantine,
                _ => false,
            };
            if free {
                if let Some(slot) = self.slots.get_mut(index) {
                    slot.state = State::Free;
                }
                // Bounded by `limit`, a u32: it cannot overflow.
                freed = freed.checked_add(1).unwrap_or(freed);
            }
        }
        freed
    }

    /// Starts `key`'s solicit holdoff at `now`: its row is renewed, or an
    /// expired row reused, or a row added below capacity. A full table of
    /// unexpired rows records nothing; [`ReceiveSessions::solicit`] then
    /// refuses new SOLICITs until a row expires.
    fn hold_off(&mut self, key: BindingKey, now: u64) {
        let holdoff = self.config.setup_challenge_timeout;
        let row = self
            .holdoffs
            .iter()
            .position(|(held, _)| *held == key)
            .or_else(|| {
                self.holdoffs
                    .iter()
                    .position(|(_, since)| age_ns(now, *since) >= holdoff)
            });
        let below = self.holdoffs.len() < self.config.max_pending_challenges;
        match row.and_then(|row| self.holdoffs.get_mut(row)) {
            Some(entry) => *entry = (key, now),
            None if below => self.holdoffs.push((key, now)),
            None => {}
        }
    }

    /// Whether `key` is held off at `now`, and whether the holdoff table
    /// has no row free for another key.
    fn held_off(&self, key: &BindingKey, now: u64) -> (bool, bool) {
        let holdoff = self.config.setup_challenge_timeout;
        let held = self
            .holdoffs
            .iter()
            .any(|(held, since)| held == key && age_ns(now, *since) < holdoff);
        let full = self.holdoffs.len() >= self.config.max_pending_challenges
            && self
                .holdoffs
                .iter()
                .all(|(_, since)| age_ns(now, *since) < holdoff);
        (held, full)
    }

    /// The SOLICIT of a new entry was handed to the sender: counted in
    /// `solicits`, which counts only SOLICITs sent.
    pub fn solicit_sent(&mut self) {
        self.counters.bump(|c| &mut c.solicits);
    }

    /// Frees `key`'s solicit entry with no holdoff: its first SOLICIT was
    /// never sent (an RSP_SETUP limit or the control ring refused it).
    pub fn withdraw_solicit(&mut self, key: &BindingKey) {
        let found = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot.state, State::Solicited { key: held, .. } if held == *key));
        if let Some(slot) = found {
            slot.state = State::Free;
            self.counters.bump(|c| &mut c.solicits_withdrawn);
        }
    }

    /// The caller refuses the publication that answered: ends `key`'s solicit
    /// entry, with its holdoff, if it waits for the answer to `challenge`.
    pub(crate) fn refuse_solicited(
        &mut self,
        key: &BindingKey,
        challenge: &ChallengeBlock,
        now: u64,
    ) {
        if !self.asked(key, challenge) {
            return;
        }
        let found = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot.state, State::Solicited { key: held, .. } if held == *key));
        if let Some(slot) = found {
            slot.state = State::Free;
            self.hold_off(*key, now);
        }
    }

    /// The endpoint that the CHALLENGE or SOLICIT of `key`'s entry leaves
    /// from: `proposed` for its first frame, which is recorded, and the same
    /// one for each resend and retry (ADR-0154 decision 4).
    pub(crate) fn leaves_from(&mut self, key: &BindingKey, proposed: EndpointId) -> EndpointId {
        let entry = self
            .slots
            .iter_mut()
            .find_map(|slot| match &mut slot.state {
                State::Challenged {
                    key: held, from, ..
                }
                | State::Solicited {
                    key: held, from, ..
                } if held == key => Some(from),
                _ => None,
            });
        entry.map_or(proposed, |from| *from.get_or_insert(proposed))
    }

    /// The endpoint that `key`'s entry without an ANSWER sent its frames from, if
    /// it recorded one.
    pub(crate) fn left_from(&self, key: &BindingKey) -> Option<EndpointId> {
        self.slots.iter().find_map(|slot| match &slot.state {
            State::Challenged {
                key: held, from, ..
            }
            | State::Solicited {
                key: held, from, ..
            } if held == key => *from,
            _ => None,
        })
    }

    /// The endpoint that sent the frame whose ANSWER the entry at `slot`
    /// took; `None` for one that recorded none.
    pub(crate) fn answered_from(&self, slot: SlotRef) -> Option<EndpointId> {
        match self.get(slot)?.state {
            State::Challenged {
                answered: true,
                from,
                ..
            } => from,
            _ => None,
        }
    }

    /// The key of the entry at `slot`, whose ANSWER was accepted and whose image is not
    /// there yet.
    pub(crate) fn answered_key(&self, slot: SlotRef) -> Option<BindingKey> {
        match self.get(slot)?.state {
            State::Challenged {
                answered: true,
                key,
                ..
            } => Some(key),
            _ => None,
        }
    }

    /// Cancels each exchange without an ANSWER that `which` picks by its key,
    /// the endpoint it left from and, for a CHALLENGE, the identity it names:
    /// its nonce is invalid at once, and no holdoff starts (ADR-0154 decisions
    /// 2 and 4). Returns how many.
    pub(crate) fn cancel_exchanges(
        &mut self,
        mut which: impl FnMut(&BindingKey, EndpointId, Option<&Identity>) -> bool,
    ) -> u32 {
        let mut cancelled = 0u32;
        for slot in &mut self.slots {
            let picked = match &slot.state {
                State::Challenged {
                    key,
                    identity,
                    answered: false,
                    from: Some(from),
                    ..
                } => which(key, *from, Some(identity)),
                State::Solicited {
                    key,
                    from: Some(from),
                    ..
                } => which(key, *from, None),
                _ => false,
            };
            if picked {
                slot.state = State::Free;
                self.counters.bump(|c| &mut c.exchanges_cancelled);
                cancelled = cancelled.saturating_add(1);
            }
        }
        cancelled
    }

    /// Frees the solicit entries of `stream_id` on `endpoint`, whose
    /// subscription was removed: nothing more is asked for it. No holdoff:
    /// a new subscription asks at once.
    pub(crate) fn withdraw_solicits_of(&mut self, endpoint: EndpointId, stream_id: i32) {
        for slot in &mut self.slots {
            if matches!(slot.state, State::Solicited { key, .. }
                if (key.endpoint, key.alias.stream_id) == (endpoint, stream_id))
            {
                slot.state = State::Free;
                self.counters.bump(|c| &mut c.solicits_withdrawn);
            }
        }
    }

    /// Whether a solicit entry has ended without a binding at `now`: its
    /// attempts spent and the last one's wait over, or its retry window
    /// (2 × `setup_challenge_timeout`) spent since its first SOLICIT.
    fn solicit_over(
        &self,
        (created_at, last_sent, wait, attempts): (u64, u64, u64, u8),
        now: u64,
    ) -> bool {
        let window = self.config.setup_challenge_timeout.saturating_mul(2);
        age_ns(now, created_at) >= window
            || (attempts >= self.config.solicit_attempts && age_ns(now, last_sent) >= wait)
    }

    /// The keys of solicit entries due a retry at `now` (§6.3, plan 164):
    /// unanswered, their wait over, attempts and retry window left. Pushed
    /// into `due` up to its capacity (the caller's, preallocated).
    pub fn due_solicits(&self, now: u64, due: &mut Vec<BindingKey>) {
        let window = self.config.setup_challenge_timeout.saturating_mul(2);
        for slot in &self.slots {
            if due.len() >= due.capacity() {
                return;
            }
            if let State::Solicited {
                key,
                created_at,
                last_sent,
                wait,
                attempts,
                ..
            } = slot.state
                && attempts < self.config.solicit_attempts
                && age_ns(now, last_sent) >= wait
                && age_ns(now, created_at) < window
            {
                due.push(key);
            }
        }
    }

    /// The retry of `key`'s solicit entry, with the entry's nonce: an
    /// ANSWER to any of its SOLICITs binds within the retry window, as for
    /// a resent CHALLENGE (§6.3). `None` with no such entry.
    pub fn retry_solicit(&self, key: &BindingKey) -> Option<RspSolicit> {
        let (receiver_boot_id, nonce) = self.slots.iter().find_map(|slot| match slot.state {
            State::Solicited {
                key: held,
                boot_id,
                nonce,
                ..
            } if held == *key => Some((boot_id, nonce)),
            _ => None,
        })?;
        Some(RspSolicit {
            alias: key.alias,
            challenge: ChallengeBlock {
                receiver_boot_id,
                nonce,
            },
        })
    }

    /// `key`'s retry went out at `now`: the entry counts the attempt and
    /// doubles its wait up to `setup_challenge_timeout`.
    pub fn solicit_retried(&mut self, key: &BindingKey, now: u64) {
        let cap = self.config.setup_challenge_timeout;
        let found = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot.state, State::Solicited { key: held, .. } if held == *key));
        if let Some(slot) = found
            && let State::Solicited {
                last_sent,
                wait,
                attempts,
                ..
            } = &mut slot.state
        {
            *last_sent = now;
            *wait = wait.saturating_mul(2).min(cap);
            *attempts = attempts.saturating_add(1);
            self.counters.bump(|c| &mut c.solicit_retries);
        }
    }

    /// `key`'s retry was refused at `now` (a rate or the ring): not an
    /// attempt; it waits for the next step, within the retry window.
    pub fn solicit_refused(&mut self, key: &BindingKey, now: u64) {
        let cap = self.config.setup_challenge_timeout;
        let found = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot.state, State::Solicited { key: held, .. } if held == *key));
        if let Some(slot) = found
            && let State::Solicited {
                last_sent, wait, ..
            } = &mut slot.state
        {
            *last_sent = now;
            *wait = wait.saturating_mul(2).min(cap);
            self.counters.bump(|c| &mut c.solicit_retries_refused);
        }
    }

    /// `key`'s retry was held back at `now`: not an attempt; it is due again
    /// after the same wait, within the retry window.
    pub(crate) fn solicit_held(&mut self, key: &BindingKey, now: u64) {
        for slot in &mut self.slots {
            if let State::Solicited {
                key: held,
                last_sent,
                ..
            } = &mut slot.state
                && held == key
            {
                *last_sent = now;
            }
        }
    }

    /// DATA, PAD, ABORTED or a heartbeat from `key`, a key with no binding,
    /// on a subscribed stream, at `now` (network-control-schemas.md §6.3):
    /// a solicit entry and one SOLICIT, unless the key is bound, has a
    /// current challenge or solicit entry, or is held off, or the pending
    /// limits of challenges are reached. DATA never replaces a current
    /// entry or sends another SOLICIT; the duty retries an unanswered one
    /// (plan 164).
    pub fn solicit(
        &mut self,
        key: BindingKey,
        now: u64,
        nonces: &mut impl NonceSource,
    ) -> SolicitOutcome {
        self.solicit_with(key, now, nonces, BootId::Process)
    }

    /// Whether a SOLICIT for `key` may go out at `now` under a boot id of
    /// `own`, or why not. Changes nothing.
    pub(crate) fn may_solicit(
        &self,
        key: &BindingKey,
        now: u64,
        own: BootId,
    ) -> Result<(), Ignored> {
        if self.lookup(key).is_some() || self.paths.lookup(*key).is_some() {
            return Err(Ignored::KeyBound);
        }
        let pending = self.slots.iter().any(|slot| {
            matches!(slot.state,
                State::Challenged { key: held, .. } | State::Solicited { key: held, .. }
                    if held == *key)
        });
        if pending {
            return Err(Ignored::EntryPending);
        }
        // While the last image of its alias is quarantined the answer would
        // be refused: nothing is asked until then.
        if own != BootId::Process && self.alias_quarantined(key.alias, now) {
            return Err(Ignored::Quarantined);
        }
        // The image of its alias, or the one being set up, has one path: its
        // publication is asked nowhere else.
        if own.single() && self.one_path_keys(key.alias, now).next().is_some() {
            return Err(Ignored::SinglePath);
        }
        match self.held_off(key, now) {
            (true, _) => return Err(Ignored::SolicitHoldoff),
            (false, true) => return Err(Ignored::HoldoffFull),
            (false, false) => {}
        }
        // DATA comes at line rate: no sweep here, whose scan is not bounded
        // by what it frees. The timer duty frees expired entries.
        if self.pending(None) >= self.config.max_pending_challenges
            || self.pending(Some(key.source)) >= self.config.max_pending_per_source
        {
            return Err(Ignored::ChallengeCapacity);
        }
        Ok(())
    }

    /// [`ReceiveSessions::solicit`], whose entry has the boot id
    /// `own` says (see [`ReceiveSessions::announce_with`]).
    pub(crate) fn solicit_with(
        &mut self,
        key: BindingKey,
        now: u64,
        nonces: &mut impl NonceSource,
        own: BootId,
    ) -> SolicitOutcome {
        if let Err(reason) = self.may_solicit(&key, now, own) {
            return SolicitOutcome::Dropped(self.ignore(reason));
        }
        let Some(index) = self.slots.iter().position(|slot| slot.state == State::Free) else {
            return SolicitOutcome::Dropped(self.ignore(Ignored::TableFull));
        };
        let Some((boot_id, nonce)) = self.pair(&key, None, own, now, nonces) else {
            return SolicitOutcome::Dropped(self.no_nonce());
        };
        if let Some(slot) = self.slots.get_mut(index) {
            slot.state = State::Solicited {
                key,
                boot_id,
                single: own.single(),
                nonce,
                created_at: now,
                last_sent: now,
                wait: self.config.solicit_retry_initial,
                attempts: 1,
                from: None,
            };
        }
        SolicitOutcome::Solicit(RspSolicit {
            alias: key.alias,
            challenge: ChallengeBlock {
                receiver_boot_id: boot_id,
                nonce,
            },
        })
    }

    /// Timer duty, up to the configured `timer_actions` in all: frees
    /// expired entries, then removes path bindings with no fresh evidence
    /// for `path_liveness_timeout` (RP-2; an image keeps its other paths,
    /// and with none left its own liveness decides). Returns how many
    /// actions were taken.
    pub fn timers(&mut self, now: u64) -> u32 {
        self.timers_with(now, |_, _, _| {})
    }

    /// [`ReceiveSessions::timers`], reporting each lost path binding to
    /// `lost` (image, path, key), for its owner's path statistics.
    pub fn timers_with(
        &mut self,
        now: u64,
        lost: impl FnMut(SlotRef, usize, super::paths::PathKey),
    ) -> u32 {
        let budget = self.config.timer_actions;
        let freed = self.sweep(now, budget);
        // The sweep frees at most `budget`; whatever is left goes to the
        // paths.
        let lost = match budget.checked_sub(freed) {
            Some(left) if left > 0 => self.paths.timers(now, left, lost),
            _ => 0,
        };
        freed.checked_add(lost).unwrap_or(budget)
    }

    /// A SETUP ANNOUNCE from `key` at `now`.
    pub fn announce(
        &mut self,
        key: BindingKey,
        announce: &SetupAnnounce,
        now: u64,
        nonces: &mut impl NonceSource,
    ) -> AnnounceOutcome {
        self.announce_with(key, announce, now, nonces, true, BootId::Process)
    }

    /// [`ReceiveSessions::announce`], where a bound path that is silent is
    /// challenged again only if `renews`, which is for the trusted profile
    /// alone. The DATA key of an authenticated unicast image derives from
    /// the nonce it was established with, so its publisher refuses the bound
    /// boot id under another nonce and never answers a second challenge
    /// (ADR-0086 section 7). The ANSWER of an encrypted image that is
    /// installed resynchronises its keys instead (ADR-0114) and never comes
    /// to [`ReceiveSessions::answer_with`].
    ///
    /// `own` says which boot id a new challenge names, and its image keeps
    /// (ADR-0118). A resend repeats it, and the nonce.
    pub(crate) fn announce_with(
        &mut self,
        key: BindingKey,
        announce: &SetupAnnounce,
        now: u64,
        nonces: &mut impl NonceSource,
        renews: bool,
        own: BootId,
    ) -> AnnounceOutcome {
        if announce.alias != key.alias {
            return AnnounceOutcome::Dropped(self.ignore(Ignored::AliasMismatch));
        }
        if self.quarantined(&announce.identity, now) {
            return AnnounceOutcome::Dropped(self.ignore(Ignored::Quarantined));
        }
        // A bound path that is silent: its publisher may have left it and
        // come back, and waits for an answer (karyos#1639). The SETUP itself
        // renews nothing.
        let renewed = self
            .paths
            .renewable(
                key,
                announce.identity,
                announce.term,
                announce.lane_count,
                now,
            )
            .filter(|_| renews);
        // Any other bound key is bound: a replayed or late SETUP.
        if renewed.is_none()
            && let Some((image, _)) = self.paths.lookup(key)
        {
            let same = self
                .paths
                .image(image)
                .is_some_and(|(held, ..)| held == announce.identity);
            let reason = if same {
                Ignored::BoundSameIdentity
            } else {
                Ignored::BoundOtherIdentity
            };
            return AnnounceOutcome::Dropped(self.ignore(reason));
        }
        let path_of = if renewed.is_some() {
            // One challenge at a time for an identity, as for a new path.
            if self.pending_elsewhere(&announce.identity, &key) {
                return AnnounceOutcome::Dropped(self.ignore(Ignored::DuplicateIdentity));
            }
            renewed
        } else {
            match self.path_target(&key, announce, now, own.single()) {
                Ok(path_of) => path_of,
                Err(reason) => return AnnounceOutcome::Dropped(self.ignore(reason)),
            }
        };
        let timeout = self.config.setup_challenge_timeout;
        let existing = self
            .slots
            .iter()
            .enumerate()
            .position(|(index, slot)| match slot.state {
                State::Active { .. } => renewed.is_none() && self.bound_here(index, slot, &key),
                State::Challenged { key: bound, .. } | State::Solicited { key: bound, .. } => {
                    bound == key
                }
                _ => false,
            });
        if let Some(index) = existing
            && let Some(slot) = self.slots.get(index)
        {
            match slot.state {
                State::Active { identity, .. } => {
                    let reason = if identity == announce.identity {
                        Ignored::BoundSameIdentity
                    } else {
                        Ignored::BoundOtherIdentity
                    };
                    return AnnounceOutcome::Dropped(self.ignore(reason));
                }
                State::Challenged {
                    identity,
                    term,
                    lane_count,
                    boot_id,
                    nonce,
                    created_at,
                    last_sent,
                    answered,
                    ..
                } => {
                    let identical = identity == announce.identity
                        && term == announce.term
                        && lane_count == announce.lane_count;
                    if identical && (answered || age_ns(now, created_at) < timeout) {
                        // At most one resend per `challenge_resend_interval`
                        // (§7.4): a burst of identical announcements does
                        // not multiply the challenges.
                        if age_ns(now, last_sent) < self.config.challenge_resend_interval {
                            return AnnounceOutcome::Dropped(self.ignore(Ignored::ResendHoldoff));
                        }
                        if let Some(entry) = self.slots.get_mut(index)
                            && let State::Challenged { last_sent, .. } = &mut entry.state
                        {
                            *last_sent = now;
                        }
                        // The same challenge, its expiry unchanged.
                        self.counters.bump(|c| &mut c.challenge_resends);
                        return AnnounceOutcome::Challenge(Self::challenge(
                            key, identity, boot_id, nonce,
                        ));
                    }
                    if answered {
                        return AnnounceOutcome::Dropped(
                            self.ignore(Ignored::AwaitingInstallation),
                        );
                    }
                    // Replace: a fresh nonce makes the old answer unusable.
                    let Some((boot_id, fresh)) =
                        self.pair(&key, Some(&announce.identity), own, now, nonces)
                    else {
                        return AnnounceOutcome::Dropped(self.no_nonce());
                    };
                    if let Some(slot) = self.slots.get_mut(index) {
                        slot.state = State::Challenged {
                            key,
                            identity: announce.identity,
                            term: announce.term,
                            lane_count: announce.lane_count,
                            boot_id,
                            nonce: fresh,
                            single: own.single(),
                            created_at: now,
                            last_sent: now,
                            answered: false,
                            path_of,
                            joins: None,
                            solicited: false,
                            from: None,
                        };
                    }
                    self.counters.bump(|c| &mut c.challenges_replaced);
                    return AnnounceOutcome::Challenge(Self::challenge(
                        key,
                        announce.identity,
                        boot_id,
                        fresh,
                    ));
                }
                // An announcement names the identity a solicit lacks: it
                // replaces the entry, whose nonce stops matching.
                State::Solicited { .. } => {
                    let Some((boot_id, fresh)) =
                        self.pair(&key, Some(&announce.identity), own, now, nonces)
                    else {
                        return AnnounceOutcome::Dropped(self.no_nonce());
                    };
                    if let Some(slot) = self.slots.get_mut(index) {
                        slot.state = State::Challenged {
                            key,
                            identity: announce.identity,
                            term: announce.term,
                            lane_count: announce.lane_count,
                            boot_id,
                            nonce: fresh,
                            single: own.single(),
                            created_at: now,
                            last_sent: now,
                            answered: false,
                            path_of,
                            joins: None,
                            solicited: false,
                            from: None,
                        };
                    }
                    self.counters.bump(|c| &mut c.challenges_replaced);
                    return AnnounceOutcome::Challenge(Self::challenge(
                        key,
                        announce.identity,
                        boot_id,
                        fresh,
                    ));
                }
                _ => {}
            }
        }
        // A new challenge: capacity first, expired entries freed if needed.
        let full = |table: &Self| {
            table.pending(None) >= table.config.max_pending_challenges
                || table.pending(Some(key.source)) >= table.config.max_pending_per_source
                || !table.slots.iter().any(|slot| slot.state == State::Free)
        };
        if full(self) {
            self.sweep(now, u32::MAX);
        }
        if self.pending(None) >= self.config.max_pending_challenges
            || self.pending(Some(key.source)) >= self.config.max_pending_per_source
        {
            return AnnounceOutcome::Dropped(self.ignore(Ignored::ChallengeCapacity));
        }
        let Some(index) = self.slots.iter().position(|slot| slot.state == State::Free) else {
            return AnnounceOutcome::Dropped(self.ignore(Ignored::TableFull));
        };
        let Some((boot_id, nonce)) = self.pair(&key, Some(&announce.identity), own, now, nonces)
        else {
            return AnnounceOutcome::Dropped(self.no_nonce());
        };
        if let Some(slot) = self.slots.get_mut(index) {
            slot.state = State::Challenged {
                key,
                identity: announce.identity,
                term: announce.term,
                lane_count: announce.lane_count,
                boot_id,
                nonce,
                single: own.single(),
                created_at: now,
                last_sent: now,
                answered: false,
                path_of,
                joins: None,
                solicited: false,
                from: None,
            };
        }
        self.counters.bump(|c| &mut c.challenges);
        AnnounceOutcome::Challenge(Self::challenge(key, announce.identity, boot_id, nonce))
    }

    fn challenge(
        key: BindingKey,
        identity: Identity,
        receiver_boot_id: [u64; 2],
        nonce: [u64; 2],
    ) -> RspChallenge {
        RspChallenge {
            alias: key.alias,
            identity,
            challenge: ChallengeBlock {
                receiver_boot_id,
                nonce,
            },
        }
    }

    /// A SETUP ANSWER from `key` at `now`. `reserve` reserves the conductor
    /// command chain (S1); it runs only after every check passed, and a
    /// `false` leaves the challenge pending.
    pub fn answer(
        &mut self,
        key: BindingKey,
        answer: &SetupAnswer,
        now: u64,
        reserve: impl FnOnce() -> bool,
    ) -> AnswerOutcome {
        self.answer_with(key, answer, now, reserve, |_, _, _| {})
    }

    /// Like [`ReceiveSessions::answer`], reporting any silent path binding
    /// evicted to make room for a later path to `lost` as image, path and
    /// key, just as [`ReceiveSessions::timers_with`] does.
    pub fn answer_with(
        &mut self,
        key: BindingKey,
        answer: &SetupAnswer,
        now: u64,
        reserve: impl FnOnce() -> bool,
        lost: impl FnMut(SlotRef, usize, super::paths::PathKey),
    ) -> AnswerOutcome {
        let timeout = self.config.setup_challenge_timeout;
        let found = self
            .slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| match slot.state {
                State::Challenged { key: pending, .. } | State::Solicited { key: pending, .. }
                    if pending == key =>
                {
                    Some(index)
                }
                _ => None,
            });
        let Some(index) = found else {
            return AnswerOutcome::Dropped(self.ignore(Ignored::NoChallenge));
        };
        let Some(slot) = self.slots.get(index).copied() else {
            return AnswerOutcome::Dropped(self.ignore(Ignored::NoChallenge));
        };
        if let State::Solicited {
            boot_id,
            nonce,
            created_at,
            last_sent,
            wait,
            attempts,
            from,
            ..
        } = slot.state
        {
            let over = self.solicit_over((created_at, last_sent, wait, attempts), now);
            return self.answer_solicited(
                index,
                &slot,
                key,
                answer,
                (boot_id, nonce, created_at, over, from),
                now,
                reserve,
                lost,
            );
        }
        let State::Challenged {
            identity,
            term,
            lane_count,
            boot_id,
            nonce,
            created_at,
            answered,
            path_of,
            ..
        } = slot.state
        else {
            return AnswerOutcome::Dropped(self.ignore(Ignored::NoChallenge));
        };
        if answered {
            return AnswerOutcome::Dropped(self.ignore(Ignored::AlreadyAnswered));
        }
        if answer.alias != key.alias {
            return AnswerOutcome::Dropped(self.ignore(Ignored::AliasMismatch));
        }
        if answer.identity != identity
            || answer.term != term
            || answer.joins.count() != lane_count
            || answer.challenge.receiver_boot_id != boot_id
            || answer.challenge.nonce != nonce
        {
            return AnswerOutcome::Dropped(self.ignore(Ignored::Mismatch));
        }
        if age_ns(now, created_at) >= timeout {
            return AnswerOutcome::Dropped(self.ignore(Ignored::Expired));
        }
        // Rechecked here: the identity may have been retired, or bound under
        // another key, since its announcement was challenged.
        if self.quarantined(&identity, now) {
            return AnswerOutcome::Dropped(self.ignore(Ignored::Quarantined));
        }
        if let Some(image) = path_of {
            return self.answer_path(index, image, key, answer, now, lost);
        }
        if self.elsewhere(&identity, &key) {
            return AnswerOutcome::Dropped(self.ignore(Ignored::DuplicateIdentity));
        }
        if !reserve() {
            return AnswerOutcome::Dropped(self.ignore(Ignored::NoCommandCredit));
        }
        let Some(slot_ref) = Self::slot_ref(index, &slot) else {
            return AnswerOutcome::Dropped(self.ignore(Ignored::TableFull));
        };
        if let Some(entry) = self.slots.get_mut(index)
            && let State::Challenged {
                answered, joins, ..
            } = &mut entry.state
        {
            *answered = true;
            *joins = Some(answer.joins);
        }
        AnswerOutcome::CreateImage {
            slot: slot_ref,
            identity,
            term,
            joins: answer.joins,
            boot_id,
            nonce,
        }
    }

    /// The answer to a solicit entry (§6.3 step 3): its challenge block
    /// must match before expiry; identity, term parameters and lanes come
    /// from the answer. A quarantined or duplicate identity consumes the
    /// entry, binds nothing and starts the holdoff. An identity active
    /// under another key binds a later path of that image (RP-1), as a
    /// challenged later path does, or none if the image is of authenticated
    /// unicast, which has one; otherwise the entry becomes an answered
    /// challenge and the image is created as for an announcement.
    #[expect(
        clippy::too_many_arguments,
        reason = "the entry's index, copy, key and challenge state, kept together on one cold path"
    )]
    fn answer_solicited(
        &mut self,
        index: usize,
        slot: &Slot,
        key: BindingKey,
        answer: &SetupAnswer,
        (boot_id, nonce, created_at, over, from): (
            [u64; 2],
            [u64; 2],
            u64,
            bool,
            Option<EndpointId>,
        ),
        now: u64,
        reserve: impl FnOnce() -> bool,
        lost: impl FnMut(SlotRef, usize, super::paths::PathKey),
    ) -> AnswerOutcome {
        // The caller builds the key from the answer's alias.
        debug_assert_eq!(answer.alias, key.alias);
        if answer.challenge.receiver_boot_id != boot_id || answer.challenge.nonce != nonce {
            return AnswerOutcome::Dropped(self.ignore(Ignored::Mismatch));
        }
        if over {
            return AnswerOutcome::Dropped(self.ignore(Ignored::Expired));
        }
        let single = matches!(slot.state, State::Solicited { single: true, .. });
        let identity = answer.identity;
        let consumed = |table: &mut Self, reason| {
            if let Some(entry) = table.slots.get_mut(index) {
                entry.state = State::Free;
            }
            table.hold_off(key, now);
            AnswerOutcome::Dropped(table.ignore(reason))
        };
        if self.quarantined(&identity, now) {
            return consumed(self, Ignored::Quarantined);
        }
        if self.pending_elsewhere(&identity, &key) {
            return consumed(self, Ignored::DuplicateIdentity);
        }
        if let Some(image) = self.active_elsewhere(&identity, &key) {
            let same = self.get(image).is_some_and(
                |held| matches!(held.state, State::Active { key: held, .. } if held.alias == key.alias),
            ) && self.paths.image(image).is_some_and(|(held, term, lanes, _)| {
                held == identity && term == answer.term && lanes == answer.joins.count()
            });
            if !same {
                return consumed(self, Ignored::DuplicateIdentity);
            }
            if single || self.has_one_path(image) {
                return consumed(self, Ignored::SinglePath);
            }
            let outcome = self.answer_path(index, image, key, answer, now, lost);
            match outcome {
                AnswerOutcome::PathBound { .. } => {
                    self.counters.bump(|c| &mut c.solicits_answered);
                }
                _ => self.hold_off(key, now),
            }
            return outcome;
        }
        if !reserve() {
            // The publisher answers a SOLICIT once: keeping the entry would
            // wait for its expiry and a holdoff. It goes, with no holdoff,
            // and the next DATA asks again under the limits.
            if let Some(entry) = self.slots.get_mut(index) {
                entry.state = State::Free;
            }
            self.counters.bump(|c| &mut c.solicits_withdrawn);
            return AnswerOutcome::Dropped(self.ignore(Ignored::NoCommandCredit));
        }
        let Some(slot_ref) = Self::slot_ref(index, slot) else {
            return AnswerOutcome::Dropped(self.ignore(Ignored::TableFull));
        };
        if let Some(entry) = self.slots.get_mut(index) {
            entry.state = State::Challenged {
                key,
                identity,
                term: answer.term,
                lane_count: answer.joins.count(),
                boot_id,
                nonce,
                single,
                created_at,
                last_sent: created_at,
                answered: true,
                path_of: None,
                joins: Some(answer.joins),
                solicited: true,
                from,
            };
        }
        self.counters.bump(|c| &mut c.solicits_answered);
        AnswerOutcome::CreateImage {
            slot: slot_ref,
            identity,
            term: answer.term,
            joins: answer.joins,
            boot_id,
            nonce,
        }
    }

    /// A later path's checked answer (RP-1): the image must still be
    /// active under another key; the path is bound with its joins recorded,
    /// never applied, and no image is created, so no conductor chain is
    /// reserved. A path still bound is renewed in its place instead; one
    /// that ended since its challenge is bound as any other. The challenge is
    /// consumed either way.
    fn answer_path(
        &mut self,
        index: usize,
        image: SlotRef,
        key: BindingKey,
        answer: &SetupAnswer,
        now: u64,
        lost: impl FnMut(SlotRef, usize, super::paths::PathKey),
    ) -> AnswerOutcome {
        if let Some(path) = self.paths.renew(image, key, answer.joins, now) {
            if let Some(entry) = self.slots.get_mut(index) {
                entry.state = State::Free;
            }
            return AnswerOutcome::PathRenewed { image, path };
        }
        if self.active_elsewhere(&answer.identity, &key) != Some(image) {
            if let Some(entry) = self.slots.get_mut(index) {
                entry.state = State::Free;
            }
            return AnswerOutcome::Dropped(self.ignore(Ignored::DuplicateIdentity));
        }
        let bound = self.paths.offer_later_with(
            image,
            key,
            answer.identity,
            answer.term,
            answer.joins,
            now,
            lost,
        );
        if let Some(entry) = self.slots.get_mut(index) {
            entry.state = State::Free;
        }
        match bound {
            Ok(path) => {
                self.counters.bump(|c| &mut c.paths_bound);
                AnswerOutcome::PathBound { image, path }
            }
            Err(_) => AnswerOutcome::Dropped(self.ignore(Ignored::PathRefused)),
        }
    }

    /// The conductor's `ImageReady` for `slot` at `now`: installs the
    /// image if its challenge is still answered, within its timeout, its
    /// identity not quarantined and not bound under another key.
    ///
    /// `slot` carries the challenge's generation, as `CreateImage` did; on
    /// installation the generation moves, and [`ReadyOutcome::Installed`]
    /// carries the new one, which `ImageInstalled`, `RetireImage` and
    /// `StorageReclaimed` must carry from then on.
    pub fn image_ready(&mut self, slot: SlotRef, now: u64) -> ReadyOutcome {
        let timeout = self.config.setup_challenge_timeout;
        let Some(entry) = self.get(slot).copied() else {
            self.counters.bump(|c| &mut c.stale_commands);
            return ReadyOutcome::Release(slot);
        };
        let State::Challenged {
            key,
            identity,
            term,
            boot_id,
            nonce,
            single,
            created_at,
            answered: true,
            joins,
            solicited,
            ..
        } = entry.state
        else {
            self.counters.bump(|c| &mut c.stale_commands);
            return ReadyOutcome::Release(slot);
        };
        let refused = age_ns(now, created_at) >= timeout
            || self.quarantined(&identity, now)
            || self.elsewhere(&identity, &key);
        let Some(entry) = self.get_mut(slot) else {
            return ReadyOutcome::Release(slot);
        };
        if refused {
            entry.state = State::Free;
            self.counters.bump(|c| &mut c.released);
            // A solicit entry ended without a binding.
            if solicited {
                self.hold_off(key, now);
            }
            return ReadyOutcome::Release(slot);
        }
        // The slot's generation moves with every installed image; an
        // exhausted one is never reused.
        let Some(generation) = entry.generation.checked_add(1) else {
            entry.state = State::Exhausted;
            self.counters.bump(|c| &mut c.slots_exhausted);
            self.counters.bump(|c| &mut c.released);
            return ReadyOutcome::Release(slot);
        };
        entry.generation = generation;
        entry.state = State::Active {
            key,
            identity,
            boot_id,
            nonce,
            single,
        };
        self.counters.bump(|c| &mut c.installed);
        let installed = SlotRef {
            slot: slot.slot,
            generation,
        };
        // The first path, at the image's own joins, keyed by the installed
        // generation. Without a row (a slot beyond the path table, or no
        // recorded joins: a broken invariant, counted) the image is still
        // installed and its own liveness is unchanged, but it has no live
        // path binding, so no later path can join it.
        let bound = joins.is_some_and(|joins| {
            self.paths
                .bind_first(installed, identity, term, key, joins, now)
                .is_ok()
        });
        if !bound {
            self.counters.bump(|c| &mut c.path_bind_failed);
        }
        ReadyOutcome::Installed(installed)
    }

    /// The conductor's `ImageRefused`: the challenge goes, its token with
    /// it.
    pub fn image_refused(&mut self, slot: SlotRef) {
        if let Some(entry) = self.get_mut(slot)
            && matches!(entry.state, State::Challenged { answered: true, .. })
        {
            entry.state = State::Free;
            self.counters.bump(|c| &mut c.released);
        } else {
            self.counters.bump(|c| &mut c.stale_commands);
        }
    }

    /// Retires an active image at `now`: the binding goes at once and the
    /// identity is quarantined. Returns `false` if `slot` is not active.
    pub fn retire(&mut self, slot: SlotRef, now: u64) -> bool {
        let Some(entry) = self.get_mut(slot) else {
            return false;
        };
        let State::Active { key, identity, .. } = entry.state else {
            return false;
        };
        entry.state = State::Retired {
            alias: key.alias,
            identity,
            retired_at: now,
            reclaimed: false,
        };
        self.counters.bump(|c| &mut c.retired);
        self.paths.image_retired(slot);
        true
    }

    /// The conductor's `StorageReclaimed` for the installed generation of
    /// `slot`: the tombstone may go once its quarantine has passed. A
    /// reply for another generation is ignored and counted
    /// (`stale_commands`).
    pub fn storage_reclaimed(&mut self, slot: SlotRef) {
        if let Some(entry) = self.get_mut(slot)
            && let State::Retired { reclaimed, .. } = &mut entry.state
        {
            *reclaimed = true;
        } else {
            self.counters.bump(|c| &mut c.stale_commands);
        }
    }
}

/// The address a source counts under: an IPv4-mapped IPv6 address is the
/// IPv4 address, so one host cannot double its per-source budget.
fn source_ip(source: SocketAddr) -> std::net::IpAddr {
    super::rate::normalized(source).ip()
}

#[cfg(test)]
mod tests;
