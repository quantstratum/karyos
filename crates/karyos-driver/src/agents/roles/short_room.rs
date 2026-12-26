// SPDX-License-Identifier: Apache-2.0

//! A place for the PATH_HBs and SESSION_ABORTs that found no room
//! (karyos#1624).
//!
//! Both leave at the end of a cycle, behind the repairs and the first sends.
//! While those keep the send buffer of an endpoint full, nothing is left there.
//! So an endpoint where one of the two found no room is noted, and the next
//! cycle begins with one PATH_HB and one SESSION_ABORT for it, before the
//! repairs and the first sends.
//!
//! That cannot stop the others: an endpoint is noted only in a cycle in which
//! repairs or first sends did leave, so they get the room at least once between
//! two such places. Where nothing found the buffer full nothing is noted, and
//! the order stays as it was.

use super::super::EndpointId;

/// The control that asks for a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    PathHeartbeat,
    Abort,
}

/// When in a cycle the controls leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pass {
    /// Before the repairs and the first sends: only what is noted.
    First,
    /// Behind them: everything that is due.
    Last,
}

/// The endpoints whose send buffer had no room for a control.
#[derive(Debug)]
pub(super) struct ShortRoom {
    /// Where a control has a place in the next first pass, and which one
    /// (allocated at creation).
    noted: Vec<(Kind, EndpointId)>,
    /// The endpoints that this pass found full (allocated at creation).
    full: Vec<EndpointId>,
    pass: Pass,
}

impl ShortRoom {
    /// For at most `endpoints` endpoints.
    pub(super) fn new(endpoints: usize) -> Self {
        Self {
            noted: Vec::with_capacity(endpoints.saturating_mul(2)),
            full: Vec::with_capacity(endpoints),
            pass: Pass::Last,
        }
    }

    /// Forgets the endpoints that the agent no longer holds.
    pub(super) fn retain(&mut self, held: impl Fn(EndpointId) -> bool) {
        self.noted.retain(|(_, endpoint)| held(*endpoint));
    }

    /// Begins a pass. Returns whether anything can leave in it.
    pub(super) fn begin(&mut self, pass: Pass) -> bool {
        self.pass = pass;
        self.full.clear();
        pass == Pass::Last || !self.noted.is_empty()
    }

    /// Whether a due control of `kind` is tried on `endpoint` now. One
    /// that the buffer of `endpoint` has no room for is noted if `others`,
    /// repairs or first sends, left there in this cycle.
    pub(super) fn admits(&mut self, kind: Kind, endpoint: EndpointId, others: bool) -> bool {
        if self.full.contains(&endpoint) {
            self.note(kind, endpoint, others);
            return false;
        }
        self.pass == Pass::Last || self.noted.contains(&(kind, endpoint))
    }

    /// A control of `kind` left on `endpoint`: its place is used.
    pub(super) fn left(&mut self, kind: Kind, endpoint: EndpointId) {
        self.noted.retain(|noted| *noted != (kind, endpoint));
    }

    /// The buffer of `endpoint` had no room for a control of `kind`.
    /// Nothing more is tried there in this pass.
    pub(super) fn found_full(&mut self, kind: Kind, endpoint: EndpointId, others: bool) {
        // Never past the capacity: the agent holds no more endpoints.
        if self.full.len() < self.full.capacity() {
            self.full.push(endpoint);
        }
        self.note(kind, endpoint, others);
    }

    fn note(&mut self, kind: Kind, endpoint: EndpointId, others: bool) {
        if self.pass == Pass::Last
            && others
            && !self.noted.contains(&(kind, endpoint))
            && self.noted.len() < self.noted.capacity()
        {
            self.noted.push((kind, endpoint));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: EndpointId = EndpointId(1);

    /// With room in every buffer there is no first pass, and the last one
    /// admits everything.
    #[test]
    fn nothing_is_noted_while_there_is_room() {
        let mut room = ShortRoom::new(2);
        for _ in 0..3 {
            assert!(!room.begin(Pass::First));
            assert!(room.begin(Pass::Last));
            assert!(room.admits(Kind::Abort, ENDPOINT, true));
            room.left(Kind::Abort, ENDPOINT);
        }
        // Full, but nothing else left there.
        room.found_full(Kind::Abort, ENDPOINT, false);
        assert!(!room.begin(Pass::First));
    }

    /// Each kind has one place on the endpoint that was full, and none on
    /// another; a place that finds no room again stays.
    #[test]
    fn a_noted_endpoint_has_one_place_for_each_kind() {
        let mut room = ShortRoom::new(2);
        assert!(room.begin(Pass::Last));
        room.found_full(Kind::PathHeartbeat, ENDPOINT, true);
        assert!(!room.admits(Kind::Abort, ENDPOINT, true));
        assert!(room.admits(Kind::Abort, EndpointId(2), true));

        assert!(room.begin(Pass::First));
        assert!(!room.admits(Kind::Abort, EndpointId(2), false));
        room.found_full(Kind::PathHeartbeat, ENDPOINT, false);
        assert!(!room.admits(Kind::Abort, ENDPOINT, false), "full");
        assert!(room.begin(Pass::First));
        for kind in [Kind::PathHeartbeat, Kind::Abort] {
            assert!(room.admits(kind, ENDPOINT, false));
            room.left(kind, ENDPOINT);
            assert!(!room.admits(kind, ENDPOINT, false));
        }
        assert!(!room.begin(Pass::First));
    }

    /// An endpoint that is gone takes its places with it.
    #[test]
    fn an_endpoint_that_is_gone_is_forgotten() {
        let mut room = ShortRoom::new(1);
        assert!(room.begin(Pass::Last));
        room.found_full(Kind::Abort, ENDPOINT, true);
        room.retain(|endpoint| endpoint != ENDPOINT);
        assert!(!room.begin(Pass::First));
    }
}
