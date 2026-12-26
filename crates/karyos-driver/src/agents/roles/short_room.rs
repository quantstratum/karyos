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
//! That cannot stop the others. An endpoint is noted only in a cycle in which
//! something else left there: a repair, a first send, or the heartbeat of an
//! idle lane. Nor is it noted in a cycle that began with a place there. So the
//! others have the whole room at least in every third cycle with room. That is no
//! promise for the data alone: the heartbeats of idle lanes are among the
//! others. Where nothing found the buffer full nothing is noted, and the order stays as it
//! was.
//!
//! A place lasts one cycle, or longer while its endpoint stays full: a control
//! that is no longer due leaves none behind.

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
    /// The endpoints where a repair or a lane's heartbeat left in this cycle
    /// (allocated at creation).
    others: Vec<EndpointId>,
    /// The endpoints where a place was used in this cycle (allocated at
    /// creation).
    used: Vec<EndpointId>,
    pass: Pass,
}

/// Adds `endpoint` once, never past the capacity: the agent holds no more
/// endpoints.
fn add(endpoints: &mut Vec<EndpointId>, endpoint: EndpointId) {
    if !endpoints.contains(&endpoint) && endpoints.len() < endpoints.capacity() {
        endpoints.push(endpoint);
    }
}

impl ShortRoom {
    /// For at most `endpoints` endpoints.
    pub(super) fn new(endpoints: usize) -> Self {
        Self {
            noted: Vec::with_capacity(endpoints.saturating_mul(2)),
            full: Vec::with_capacity(endpoints),
            others: Vec::with_capacity(endpoints),
            used: Vec::with_capacity(endpoints),
            pass: Pass::Last,
        }
    }

    /// Whether a control has a place on `endpoint` (tests).
    #[cfg(test)]
    pub(super) fn has_place(&self, endpoint: EndpointId) -> bool {
        self.noted.iter().any(|(_, noted)| *noted == endpoint)
    }

    /// Forgets the endpoints that the agent no longer holds.
    pub(super) fn retain(&mut self, held: impl Fn(EndpointId) -> bool) {
        self.noted.retain(|(_, endpoint)| held(*endpoint));
    }

    /// Begins a pass, the first one with a new cycle. Returns whether anything
    /// can leave in it.
    pub(super) fn begin(&mut self, pass: Pass) -> bool {
        match pass {
            Pass::First => {
                self.others.clear();
                self.used.clear();
            }
            // The other places were used, or had no use.
            Pass::Last => self
                .noted
                .retain(|(_, endpoint)| self.full.contains(endpoint)),
        }
        self.pass = pass;
        self.full.clear();
        pass == Pass::Last || !self.noted.is_empty()
    }

    /// A repair or a lane's heartbeat left on `endpoint`.
    pub(super) fn other(&mut self, endpoint: EndpointId) {
        add(&mut self.others, endpoint);
    }

    /// Whether one of them left on `endpoint` in this cycle.
    pub(super) fn other_left(&self, endpoint: EndpointId) -> bool {
        self.others.contains(&endpoint)
    }

    /// Whether a due control of `kind` is tried on `endpoint` now. One
    /// that the buffer of `endpoint` has no room for is noted if `others`
    /// left there in this cycle.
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
        if self.pass == Pass::First {
            add(&mut self.used, endpoint);
        }
    }

    /// The buffer of `endpoint` had no room for a control of `kind`.
    /// Nothing more is tried there in this pass.
    pub(super) fn found_full(&mut self, kind: Kind, endpoint: EndpointId, others: bool) {
        add(&mut self.full, endpoint);
        self.note(kind, endpoint, others);
    }

    /// Asks for a place for a control of `kind` that found no room on
    /// `endpoint`.
    pub(super) fn note(&mut self, kind: Kind, endpoint: EndpointId, others: bool) {
        if self.pass == Pass::Last
            && others
            && !self.used.contains(&endpoint)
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
        assert!(room.begin(Pass::Last));
        assert!(room.begin(Pass::First));
        for kind in [Kind::PathHeartbeat, Kind::Abort] {
            assert!(room.admits(kind, ENDPOINT, false));
            room.left(kind, ENDPOINT);
            assert!(!room.admits(kind, ENDPOINT, false));
        }
        assert!(!room.begin(Pass::First));
    }

    /// A place that had no use in the first pass is gone, and what found no
    /// room in that pass has no new one.
    #[test]
    fn a_place_without_use_is_gone() {
        let mut room = ShortRoom::new(2);
        assert!(room.begin(Pass::Last));
        room.found_full(Kind::Abort, ENDPOINT, true);
        assert!(room.begin(Pass::First));
        room.note(Kind::PathHeartbeat, ENDPOINT, true);
        assert_eq!(room.noted, [(Kind::Abort, ENDPOINT)]);
        assert!(room.begin(Pass::Last));
        assert!(!room.begin(Pass::First));
    }

    /// After a cycle that began with a place on an endpoint comes one that
    /// does not, so the others find the whole room there.
    #[test]
    fn a_cycle_with_a_place_asks_for_no_other() {
        let mut room = ShortRoom::new(2);
        assert!(room.begin(Pass::Last));
        room.found_full(Kind::Abort, ENDPOINT, true);
        for _ in 0..3 {
            assert!(room.begin(Pass::First));
            room.left(Kind::Abort, ENDPOINT);
            assert!(room.begin(Pass::Last));
            room.found_full(Kind::Abort, ENDPOINT, true);
            room.note(Kind::PathHeartbeat, EndpointId(2), true);
            assert_eq!(room.noted, [(Kind::PathHeartbeat, EndpointId(2))]);
            assert!(room.begin(Pass::First));
            assert!(room.begin(Pass::Last));
            room.found_full(Kind::Abort, ENDPOINT, true);
        }
    }

    /// What left on an endpoint counts there alone, and for one cycle.
    #[test]
    fn what_else_left_counts_for_its_endpoint_and_cycle() {
        let mut room = ShortRoom::new(2);
        let _ = room.begin(Pass::First);
        room.other(ENDPOINT);
        let _ = room.begin(Pass::Last);
        assert!(room.other_left(ENDPOINT) && !room.other_left(EndpointId(2)));
        let _ = room.begin(Pass::First);
        assert!(!room.other_left(ENDPOINT));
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
