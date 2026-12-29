// SPDX-License-Identifier: Apache-2.0

//! Whether the paths of one channel to a group are on interfaces of their own, as
//! their endpoints report them. The check at the add and the one after a reset
//! (karyos#1711) go by the same rules, [`findings`]:
//!
//! - Two endpoints with one interface share it: one physical path counts as two. The
//!   same endpoint given twice is one path.
//! - A path on a given address without an interface cannot be told apart, if the
//!   backend isolates paths.
//! - A path on the unspecified address without an interface is not compared.

use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};

use crate::agents::EndpointId;

/// The most paths of a channel.
pub(crate) const MAX_PATHS: usize = 4;

/// Pairs of paths of one channel, in the order of [`Finding::number`].
const PAIRS: [(usize, usize); 6] = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];

/// What the comparison takes of one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathAt {
    pub(crate) endpoint: EndpointId,
    /// Whether the channel gives it a specified address.
    pub(crate) addressed: bool,
    /// The interface that the endpoint reports.
    pub(crate) interface: Option<u32>,
}

/// Whether `multicast` is a group on a specified address, whose interface the
/// endpoint then has to name.
pub(crate) fn names_address(multicast: Option<MulticastConfig>) -> bool {
    multicast.is_some_and(|config| match config.interface {
        InterfaceSel::Address(address) => !address.is_unspecified(),
        InterfaceSel::Index(index) => index != 0,
        _ => true,
    })
}

/// What is wrong with the paths of a channel, each given by its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finding {
    /// The two paths of [`PAIRS`] at `pair` are on one interface.
    Shared { pair: usize },
    /// The interface of this path is not known.
    Unknown { path: usize },
}

impl Finding {
    /// Every finding there is, by number.
    fn all() -> impl Iterator<Item = Self> {
        (0..PAIRS.len())
            .map(|pair| Self::Shared { pair })
            .chain((0..MAX_PATHS).map(|path| Self::Unknown { path }))
    }

    /// Its number, below 10: the pairs first.
    pub(crate) const fn number(self) -> usize {
        match self {
            Self::Shared { pair } => pair,
            Self::Unknown { path } => PAIRS.len().saturating_add(path),
        }
    }

    const fn bit(self) -> u16 {
        1 << self.number()
    }

    /// The places of its paths: two for a shared interface.
    pub(crate) fn places(self) -> (usize, Option<usize>) {
        match self {
            Self::Shared { pair } => {
                let (one, other) = PAIRS.get(pair).copied().unwrap_or_default();
                (one, Some(other))
            }
            Self::Unknown { path } => (path, None),
        }
    }

    /// Whether `paths` show it; `None` if they cannot say, because a path that it
    /// names is not there or its interface is not known.
    fn holds(self, paths: &[Option<PathAt>], isolates: bool) -> Option<bool> {
        let at = |place: usize| paths.get(place).copied().flatten();
        let (one, other) = self.places();
        let one = at(one)?;
        match other {
            Some(other) => {
                let other = at(other)?;
                if one.endpoint == other.endpoint {
                    return Some(false);
                }
                Some(one.interface? == other.interface?)
            }
            None => Some(one.interface.is_none() && one.addressed && isolates),
        }
    }
}

/// What is wrong with `paths`, at most [`MAX_PATHS`], over a backend that
/// `isolates` paths or not. A path that is `None` is not compared.
pub(crate) fn findings(
    paths: &[Option<PathAt>],
    isolates: bool,
) -> impl Iterator<Item = Finding> + '_ {
    Finding::all().filter(move |finding| finding.holds(paths, isolates) == Some(true))
}

/// What the entry of a channel keeps of the comparison of its paths: two sets of
/// [`Finding`]s by number, and where each pair shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PathWatch {
    /// What holds now.
    now: u16,
    /// What has been reported and not been seen to end.
    reported: u16,
    /// The interface that each of [`PAIRS`] shared last; no interface is 0.
    shared_on: [u32; PAIRS.len()],
}

impl PathWatch {
    /// Compares `paths`, those that are open now. A finding with a path that is not
    /// there does not hold, but it has not ended either: it is not reported again
    /// when the path comes back as it was. A pair on another interface than the last
    /// one that it shared is new.
    pub(crate) fn compare(&mut self, paths: &[Option<PathAt>; MAX_PATHS], isolates: bool) {
        self.now = 0;
        for finding in Finding::all() {
            match finding.holds(paths, isolates) {
                Some(true) => {
                    self.now |= finding.bit();
                    if self.moved(finding, paths) {
                        self.reported &= !finding.bit();
                    }
                }
                Some(false) => self.reported &= !finding.bit(),
                None => {}
            }
        }
    }

    /// Notes the interface that a shared pair is on; whether it is another one than
    /// before.
    fn moved(&mut self, finding: Finding, paths: &[Option<PathAt>; MAX_PATHS]) -> bool {
        let Finding::Shared { pair } = finding else {
            return false;
        };
        let (one, _) = finding.places();
        let path = paths.get(one).copied().flatten();
        let Some((on, interface)) = self
            .shared_on
            .get_mut(pair)
            .zip(path.and_then(|path| path.interface))
        else {
            return false;
        };
        std::mem::replace(on, interface) != interface
    }

    /// Nothing holds: the channel sends and receives nothing, or has one path.
    pub(crate) const fn clear(&mut self) {
        self.now = 0;
    }

    /// Whether anything holds now.
    pub(crate) const fn affected(self) -> bool {
        self.now != 0
    }

    /// The next finding that holds and has not been reported; it has been then.
    pub(crate) fn report(&mut self) -> Option<Finding> {
        let new = self.now & !self.reported;
        let finding = Finding::all().find(|finding| new & finding.bit() != 0)?;
        self.reported |= finding.bit();
        Some(finding)
    }
}

#[cfg(test)]
mod tests;
