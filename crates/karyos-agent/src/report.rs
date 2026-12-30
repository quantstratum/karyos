// SPDX-License-Identifier: Apache-2.0

//! The one shape of the state requests `cluster-state` and `archive-state`
//! (karyos#1767, karyos#1768; quantstratum-docs:
//! karyos/design/agent-api-v1.md).
//!
//! Each group of data is a [`Report`]: reported, or unavailable with a
//! reason. Inside a reported group a value that its source does not know is
//! `None`, `null` on the wire. So a client tells three things apart: the
//! source says nothing of the group, the source does not know the value, and
//! the value is 0. The agent adds no verdict of its own and computes no
//! missing value.

/// A group of data, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Report<T> {
    /// What the source reported (`"reported"`).
    Reported(T),
    /// Nothing, for this reason (`"unavailable"`).
    Unavailable(Unreported),
}

impl<T> Default for Report<T> {
    fn default() -> Self {
        Self::Unavailable(Unreported::NotReported)
    }
}

impl<T> Report<T> {
    /// The group, when it is reported.
    #[must_use]
    pub const fn reported(&self) -> Option<&T> {
        match self {
            Self::Reported(group) => Some(group),
            Self::Unavailable(_) => None,
        }
    }

    /// Keeps a reported group only if `fits` says so; one that does not is
    /// unavailable, [`Unreported::OutOfBounds`].
    pub(crate) fn keep_if(&mut self, fits: impl FnOnce(&T) -> bool) {
        if self.reported().is_some_and(|group| !fits(group)) {
            *self = Self::Unavailable(Unreported::OutOfBounds);
        }
    }
}

/// Why a group is not reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unreported {
    /// The source says nothing of it (`"not_reported"`).
    NotReported,
    /// The deployment does not have it: a node that is no standby, an
    /// Archive without a retention state stream (`"not_configured"`).
    NotConfigured,
    /// The Archive control protocol, by which the agent reaches this
    /// Archive, does not carry it (`"not_carried"`).
    NotCarried,
    /// The source should have it and the last read failed
    /// (`"unreadable"`).
    Unreadable,
    /// What the source gave is past a bound of the group, or is not of its
    /// form (`"out_of_bounds"`): the agent shows none of it rather than a part
    /// that looks whole.
    OutOfBounds,
}

impl Unreported {
    /// Its name in API v1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotReported => "not_reported",
            Self::NotConfigured => "not_configured",
            Self::NotCarried => "not_carried",
            Self::Unreadable => "unreadable",
            Self::OutOfBounds => "out_of_bounds",
        }
    }
}

/// The most rows one answer holds, in all its groups together.
pub const MAX_ROWS: usize = 16_000;

/// Rows of a group, at most [`MAX_ROWS`], and how many were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rows<T> {
    rows: Vec<T>,
    left_out: u64,
}

impl<T> Default for Rows<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            left_out: 0,
        }
    }
}

impl<T> Rows<T> {
    /// The first [`MAX_ROWS`] of `rows`; the rest is counted.
    #[must_use]
    pub fn new(mut rows: Vec<T>) -> Self {
        let left_out = rows.len().saturating_sub(MAX_ROWS);
        rows.truncate(MAX_ROWS);
        Self {
            rows,
            left_out: u64::try_from(left_out).unwrap_or(u64::MAX),
        }
    }

    /// With `more` rows its source had left out already.
    #[must_use]
    pub const fn with_left_out(mut self, more: u64) -> Self {
        // Saturating: a count at its end keeps its value.
        self.left_out = self.left_out.saturating_add(more);
        self
    }

    /// Only the first `most` rows; the others are counted.
    pub(crate) fn keep(&mut self, most: usize) {
        let more = self.rows.len().saturating_sub(most);
        self.rows.truncate(most);
        // Saturating: a count at its end keeps its value.
        self.left_out = self
            .left_out
            .saturating_add(u64::try_from(more).unwrap_or(u64::MAX));
    }

    /// The rows kept.
    #[must_use]
    pub fn rows(&self) -> &[T] {
        &self.rows
    }

    /// The rows left out.
    #[must_use]
    pub const fn left_out(&self) -> u64 {
        self.left_out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_nobody_set_is_not_reported() {
        let group = Report::<u64>::default();
        assert_eq!(group, Report::Unavailable(Unreported::NotReported));
        assert_eq!(group.reported(), None);
        assert_eq!(Report::Reported(0u64).reported(), Some(&0));
    }

    #[test]
    fn rows_past_the_bound_are_counted_not_kept() {
        let rows = Rows::new(vec![0u8; MAX_ROWS + 3]).with_left_out(2);
        assert_eq!((rows.rows().len(), rows.left_out()), (MAX_ROWS, 5));
        assert_eq!(Rows::new(vec![1u8]).left_out(), 0);
    }
}
