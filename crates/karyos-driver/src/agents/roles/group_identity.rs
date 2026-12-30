// SPDX-License-Identifier: Apache-2.0

//! What a receiver keeps of each authenticated multicast publication it
//! joined (ADR-0118, ADR-0129): the boot id it joined with and the one
//! sealer of its controls. Every image of the publication, on any path,
//! seals with it, and a later image goes on where the last one stopped.
//! Before its first image only the boot id is kept, in a table of its own,
//! so that what is asked for takes no place of what was joined.
//!
//! The table is bounded. What an image, a queued control or a pending
//! establishment uses is never dropped; of the rest the oldest goes first,
//! and the publication is then joined under a new boot id.

use karyos_protocol::network::{Alias, Identity};

use super::super::control::{ControlSeal, SharedSealer};
use crate::wire_auth::{KeyError, KeySet, Sealer};

/// Which keys and stream a publication is received under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Membership {
    pub(super) alias: Alias,
    /// The sender's `group` key.
    pub(super) group_key: u32,
    pub(super) receiver_id: u64,
    /// The receiver's pairwise key.
    pub(super) pairwise_key: u32,
}

#[derive(Debug)]
struct Kept {
    membership: Membership,
    identity: Identity,
    boot_id: [u64; 2],
    sealer: SharedSealer,
    /// Another publication was seen on the alias since: a request that
    /// names no publication does not use it.
    superseded: bool,
    /// When it was last used, in uses of the table.
    used: u64,
}

/// The boot id a publication was asked for with, before its first image.
#[derive(Debug)]
struct Asked {
    membership: Membership,
    /// `None` until the publication announces itself.
    identity: Option<Identity>,
    boot_id: [u64; 2],
    /// As [`Kept::superseded`].
    superseded: bool,
    /// As [`Kept::used`].
    used: u64,
}

/// The publications kept, one boot id each.
#[derive(Debug)]
pub(super) struct GroupIdentities {
    kept: Vec<Kept>,
    bound: usize,
    asked: Vec<Asked>,
    /// The most of `asked`.
    windows: usize,
    uses: u64,
}

impl GroupIdentities {
    /// A table of at most `bound` publications joined, and `windows` asked
    /// for: at least as many as establishments can be pending.
    pub(super) fn new(bound: usize, windows: usize) -> Self {
        Self {
            kept: Vec::with_capacity(bound),
            bound,
            asked: Vec::with_capacity(windows),
            windows,
            uses: 0,
        }
    }

    /// Whether nothing is kept.
    pub(super) fn is_empty(&self) -> bool {
        self.kept.is_empty() && self.asked.is_empty()
    }

    /// The boot id kept for `membership`: of the publication `identity`,
    /// or if it is not known of the last one on the alias. One it was only
    /// asked for with counts too.
    pub(super) fn boot_id(
        &self,
        membership: &Membership,
        identity: Option<&Identity>,
    ) -> Option<[u64; 2]> {
        let kept = self
            .kept
            .iter()
            .filter(|kept| kept.membership == *membership && kept.sealer.can_seal())
            .filter(|kept| match identity {
                Some(identity) => kept.identity == *identity,
                None => !kept.superseded,
            })
            .max_by_key(|kept| kept.used)
            .map(|kept| (kept.used, kept.boot_id));
        let asked = self
            .asked
            .iter()
            .filter(|asked| asked.membership == *membership)
            .filter(|asked| match (identity, asked.identity) {
                (Some(identity), Some(held)) => held == *identity,
                _ => !asked.superseded,
            })
            .max_by_key(|asked| (identity.is_some() && asked.identity.is_some(), asked.used))
            .map(|asked| (asked.used, asked.boot_id));
        let found = match identity {
            Some(_) => kept.or(asked),
            None => kept.max(asked),
        };
        found.map(|(_, boot_id)| boot_id)
    }

    /// `membership` was asked for with `boot_id`, for the publication
    /// `identity` if it is known: later windows keep it until an image does.
    /// `pending` says whether an establishment uses a boot id. At the bound
    /// the oldest that none uses goes.
    pub(super) fn asked(
        &mut self,
        membership: Membership,
        identity: Option<Identity>,
        boot_id: [u64; 2],
        pending: impl Fn([u64; 2]) -> bool,
    ) {
        if self.kept.iter().any(|kept| kept.boot_id == boot_id) {
            return;
        }
        self.uses = self.uses.saturating_add(1);
        let used = self.uses;
        if let Some(asked) = self.asked.iter_mut().find(|held| held.boot_id == boot_id) {
            asked.identity = identity.or(asked.identity);
            asked.used = used;
            return;
        }
        if self.asked.len() >= self.windows {
            let oldest = self
                .asked
                .iter()
                .enumerate()
                .filter(|(_, asked)| !pending(asked.boot_id))
                .min_by_key(|(_, asked)| asked.used)
                .map(|(at, _)| at);
            let Some(oldest) = oldest else {
                return;
            };
            self.asked.swap_remove(oldest);
        }
        self.asked.push(Asked {
            membership,
            identity,
            boot_id,
            superseded: false,
            used,
        });
    }

    /// Whether `boot_id` may join `identity`: it is kept for no other
    /// publication. If it is, that one no longer answers for its alias.
    pub(super) fn fits(&mut self, boot_id: [u64; 2], identity: &Identity) -> bool {
        if let Some(kept) = self.kept.iter_mut().find(|kept| kept.boot_id == boot_id) {
            let same = kept.identity == *identity;
            kept.superseded |= !same;
            return same;
        }
        if let Some(asked) = self.asked.iter_mut().find(|held| held.boot_id == boot_id) {
            let same = asked.identity.is_none_or(|held| held == *identity);
            asked.superseded |= !same;
            return same;
        }
        true
    }

    /// The sealer of an image of `identity` joined under `boot_id`: the
    /// one kept, or the one `make` gives, kept from now on. `pending` says
    /// whether an establishment uses a boot id.
    ///
    /// # Errors
    ///
    /// [`KeyError`] if `boot_id` is kept for something else or can no
    /// longer seal, if every place is in use, or from `make`.
    pub(super) fn sealer(
        &mut self,
        membership: Membership,
        identity: Identity,
        boot_id: [u64; 2],
        pending: impl Fn([u64; 2]) -> bool,
        make: impl FnOnce() -> Result<Sealer, KeyError>,
    ) -> Result<SharedSealer, KeyError> {
        self.uses = self.uses.saturating_add(1);
        let used = self.uses;
        if let Some(kept) = self.kept.iter_mut().find(|kept| kept.boot_id == boot_id) {
            if kept.membership != membership || kept.identity != identity {
                return Err(KeyError::Scope);
            }
            if !kept.sealer.can_seal() {
                return Err(KeyError::NoKey);
            }
            kept.used = used;
            kept.superseded = false;
            return Ok(kept.sealer.clone());
        }
        if self.kept.len() >= self.bound {
            let oldest = self
                .kept
                .iter()
                .enumerate()
                .filter(|(_, kept)| !kept.sealer.is_shared() && !pending(kept.boot_id))
                .min_by_key(|(_, kept)| (kept.sealer.can_seal(), kept.used))
                .map(|(at, _)| at)
                .ok_or(KeyError::NoKey)?;
            self.kept.swap_remove(oldest);
        }
        let sealer = SharedSealer::new(make()?);
        for kept in &mut self.kept {
            if kept.membership == membership {
                kept.superseded = true;
            }
        }
        self.asked.retain(|asked| asked.boot_id != boot_id);
        self.kept.push(Kept {
            membership,
            identity,
            boot_id,
            sealer: sealer.clone(),
            superseded: false,
            used,
        });
        Ok(sealer)
    }

    /// Applies the store's current key set, whether or not an image is
    /// installed.
    pub(super) fn apply_keys(&mut self, keys: &dyn KeySet) {
        for kept in &mut self.kept {
            kept.sealer.apply_keys(keys);
        }
    }

    /// The boot id and the next sequence of each (tests).
    #[cfg(test)]
    pub(super) fn positions(&self) -> Vec<([u64; 2], u64)> {
        let kept = self.kept.iter();
        kept.map(|kept| (kept.boot_id, kept.sealer.next_seq().unwrap()))
            .collect()
    }

    /// Moves every sequence (tests).
    #[cfg(test)]
    pub(super) fn jump_to(&self, party_epoch: u8, seq: u64) {
        for kept in &self.kept {
            kept.sealer.jump_to(party_epoch, seq);
        }
    }

    /// Withdraws and forgets everything: after a change of the machine's
    /// generation nothing kept is used again.
    pub(super) fn clear(&mut self) {
        self.asked.clear();
        for mut kept in self.kept.drain(..) {
            kept.sealer.withdraw();
        }
    }
}

#[cfg(test)]
mod tests;
