// SPDX-License-Identifier: Apache-2.0

//! Where an image's SMs, its NAKs to the publisher and its RTTM REQUESTs leave
//! from (ADR-0154, ADR-0158).
//!
//! An image that a CHALLENGE or SOLICIT from the driver's control endpoint
//! established sends the three from that endpoint, on all its paths, until it
//! ends. Two drivers on one host share the port of a group, and a reply to that
//! port reaches one of them; a reply to the control endpoint reaches its driver.
//!
//! - A path of a channel with two or more entries in `paths`, a declared path, has
//!   a control endpoint of its own, on its interface, whatever image it is on. So
//!   one path that loses it leaves the others as they are.
//! - An image that a declared path established has no control endpoint for its other
//!   paths: each one sends from where its own exchange left.
//! - A path of a subscription without a control endpoint sends from its receive
//!   endpoint.
//! - While the driver opens a failed control endpoint again, what leaves from it
//!   waits, and so do the exchanges that would. If it does not come back in time,
//!   the paths that send from it are lost.

use karyos_protocol::network::Identity;

use super::{BindingKey, CloseReason, CopyRoute, EndpointId, Installed, ReceiverRole, SlotRef};
use crate::agents::ControlNews;
use crate::embedded::StreamTerms;

/// Whether a control endpoint works, for an image or one path of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    /// It does, or the image has none.
    Up,
    /// It failed for good, and the driver opens it again.
    Recovering,
    /// It did not come back: the paths that sent from it are lost, and no path
    /// joins the image to send from it.
    Lost,
}

/// What the new exchanges of a subscription do whose control endpoint failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Waiting {
    /// They wait for the next endpoint.
    Next,
    /// They leave from the receive endpoint: no other could be opened.
    Unavailable,
}

/// Where a later path of an image sends from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Route {
    /// The control endpoint of the image, as its founding path; its receive
    /// endpoint if the image has none.
    #[default]
    Image,
    /// Its receive endpoint.
    Receive,
    /// A control endpoint of its own, and whether that works.
    Own(EndpointId, Source),
}

/// The endpoint that the path `key`, at index `path`, of an image sends from:
/// the image's `control` endpoint, the path's own one, or the path's receive
/// endpoint. The founding path is never apart from its image.
pub(super) fn route_of(
    control: Option<EndpointId>,
    later: &[Route],
    founding: &BindingKey,
    key: &BindingKey,
    path: usize,
) -> EndpointId {
    let route = later.get(path).copied().unwrap_or_default();
    match route {
        _ if key == founding => control.unwrap_or(key.endpoint),
        Route::Image => control.unwrap_or(key.endpoint),
        Route::Receive => key.endpoint,
        Route::Own(own, _) => own,
    }
}

impl<T: StreamTerms> Installed<T> {
    /// The endpoint its founding path sends from.
    pub(super) fn founding_route(&self) -> EndpointId {
        self.control.unwrap_or(self.key.endpoint)
    }

    /// The endpoint its path `key`, at index `path`, sends from.
    pub(super) fn route(&self, key: &BindingKey, path: usize) -> EndpointId {
        route_of(self.control, &self.later, &self.key, key, path)
    }

    /// Whether its path `key`, at index `path`, cannot send: its control
    /// endpoint does not work.
    pub(super) fn silent(&self, key: &BindingKey, path: usize) -> bool {
        let of_image = self.control.is_some() && self.source != Source::Up;
        match self.later.get(path).copied().unwrap_or_default() {
            _ if *key == self.key => of_image,
            Route::Image => of_image,
            Route::Receive => false,
            Route::Own(_, source) => source != Source::Up,
        }
    }

    /// Sets the state of the later paths that send from `control` of their own and
    /// are in state `from`. Returns whether there is one.
    fn later_become(&mut self, control: EndpointId, from: Source, to: Route) -> bool {
        let mut any = false;
        for route in &mut self.later {
            if *route == Route::Own(control, from) {
                *route = to;
                any = true;
            }
        }
        any
    }

    /// The NAKs under way are lost with the control endpoint, that of the
    /// founding path too: no reply to them counts, and no report of one that is
    /// still to come makes it count. What is missing is asked for again.
    fn forget_naks(&mut self) {
        for report in &mut self.naks {
            report.pending = None;
        }
        self.uncertain_at = Default::default();
        self.loss.submissions_lost();
    }

    /// The same for the reports of the copies on its path `path`.
    fn forget_copies(&mut self, path: usize) {
        let paths = self.routes.len();
        for copy in self.copies.iter_mut().skip(path).step_by(paths.max(1)) {
            copy.pending = None;
        }
    }
}

impl<T: StreamTerms> ReceiverRole<T> {
    /// Whether the channel of `key`'s subscription has two or more entries in
    /// `paths`.
    fn declares_paths(&self, key: &BindingKey) -> bool {
        self.is_declared((key.endpoint, key.alias.stream_id))
    }

    /// Whether `key`'s subscription holds a control endpoint.
    fn holds_control(&self, key: &BindingKey) -> bool {
        self.solicit_from
            .iter()
            .any(|(held, stream, _)| (*held, *stream) == (key.endpoint, key.alias.stream_id))
    }

    /// Notes that `key`, whose exchange left `from` there, is the path at index
    /// `path` of the image at `slot` from now on, and where it sends from:
    ///
    /// - A declared path, and any path of an image that one established, sends from
    ///   where its exchange left: its publisher knows it by that source.
    /// - Any other one sends as its image does (ADR-0154), or from its receive
    ///   endpoint without a control endpoint.
    /// - A founding path that was lost and comes back takes the image's place again.
    pub(super) fn path_routed(
        &mut self,
        key: &BindingKey,
        from: Option<EndpointId>,
        (slot, path): (SlotRef, usize),
    ) {
        let declares = self.declares_paths(key);
        let holds = self.holds_control(key);
        let from = from.filter(|from| *from != key.endpoint);
        let source = self.source_of(from, false);
        let Some(image) = self.images.iter_mut().find(|image| image.slot == slot) else {
            return;
        };
        let apart = declares || image.declared;
        if apart && *key == image.key {
            // Another endpoint, or the same one: no NAK under way is the new
            // binding's.
            if image.control != from || image.source != source {
                image.control = from;
                image.source = source;
                image.forget_naks();
                image.loss.uncertain_resolved();
                image.reset_requested = None;
            }
            return;
        }
        let route = match from {
            _ if !apart && holds => Route::Image,
            Some(from) if apart => Route::Own(from, source),
            _ => Route::Receive,
        };
        if let Some(held) = image.later.get_mut(path) {
            *held = route;
        }
    }

    /// The control endpoint of the image that `key` establishes with an exchange
    /// that left `from` there, none if that was the receive endpoint; and whether
    /// `key` is a declared path, whose image has no control endpoint for the others.
    pub(super) fn established_control(
        &self,
        key: &BindingKey,
        from: Option<EndpointId>,
    ) -> (Option<EndpointId>, bool) {
        let control = from.filter(|from| *from != key.endpoint);
        (control, self.declares_paths(key))
    }

    /// Whether the control endpoint of a new image works; `lost` if it was lost
    /// since the exchange.
    pub(super) fn source_of(&self, control: Option<EndpointId>, lost: bool) -> Source {
        let Some(control) = control else {
            return Source::Up;
        };
        if lost {
            return Source::Lost;
        }
        if self.failed_controls.iter().any(|(at, _)| *at == control) {
            return Source::Recovering;
        }
        Source::Up
    }

    /// Whether a path of the image at `index` can send an SM.
    pub(super) fn sends(&self, index: usize) -> bool {
        self.images.get(index).is_some_and(|image| {
            image.source == Source::Up
                || (0..image.later.len()).any(|path| {
                    let key = self.sessions.paths().key(image.slot, path);
                    key.is_some_and(|key| !image.silent(&key, path))
                })
        })
    }

    /// Whether `key` would join the image `identity` to send from its control
    /// endpoint, which is lost: refused then, and counted.
    pub(super) fn joins_a_lost_control(&mut self, key: &BindingKey, identity: &Identity) -> bool {
        let lost = self.images.iter().any(|image| {
            image.source == Source::Lost
                && !image.declared
                && image.key.alias == key.alias
                && image.identity == *identity
        }) && !self.declares_paths(key)
            && self.holds_control(key);
        if lost {
            self.count(|c| &mut c.setups_control_lost);
        }
        lost
    }

    /// Whether `key` starts no exchange now, counted: its control endpoint is
    /// being opened again, it is a declared path that has to have one and does not, or the trigger names the publication `identity` and
    /// [`Self::joins_a_lost_control`]. DATA names none, and another publisher can
    /// use the alias: there the ANSWER to the SOLICIT decides.
    pub(super) fn holds_back(&mut self, key: &BindingKey, identity: Option<&Identity>) -> bool {
        if identity.is_some_and(|identity| self.joins_a_lost_control(key, identity)) {
            return true;
        }
        let of = (key.endpoint, key.alias.stream_id);
        let waits = self.solicit_from.iter().any(|(held, stream, from)| {
            (*held, *stream) == of && self.failed_controls.contains(&(*from, Waiting::Next))
        }) || self.declared.iter().any(|held| held.of == of && held.waits);
        if waits {
            self.count(|c| &mut c.setups_deferred);
        }
        waits
    }

    /// Takes the `news` of the control endpoint `failed` (ADR-0154 decisions 4,
    /// 6 and 7). Returns how many images end, for [`ControlNews::Lost`].
    pub(in crate::agents) fn control_endpoint(
        &mut self,
        failed: EndpointId,
        news: ControlNews,
    ) -> Option<u32> {
        match news {
            ControlNews::Failed => self.control_failed(failed),
            ControlNews::Replaced(new) => self.control_replaced(failed, new),
            ControlNews::Lost => return Some(self.control_lost(failed)),
            ControlNews::Unavailable => {
                for (at, waiting) in &mut self.failed_controls {
                    if *at == failed {
                        *waiting = Waiting::Unavailable;
                    }
                }
            }
        }
        None
    }

    /// No subscription names it if they all went in the meantime: then its
    /// images went too, or [`Self::forget_controls`] took them off it.
    fn control_failed(&mut self, failed: EndpointId) {
        let named = self.solicit_from.iter().any(|(.., from)| *from == failed);
        if !named || self.failed_controls.iter().any(|(at, _)| *at == failed) {
            return;
        }
        self.failed_controls.push((failed, Waiting::Next));
        let _ = self.sessions.cancel_exchanges(|_, from, _| from == failed);
        let Self {
            images, sessions, ..
        } = self;
        for image in images.iter_mut() {
            let founding = image.control == Some(failed) && image.source == Source::Up;
            if founding {
                image.source = Source::Recovering;
                image.founding_gone = true;
            }
            let own = Route::Own(failed, Source::Recovering);
            if !image.later_become(failed, Source::Up, own) && !founding {
                continue;
            }
            let mut others = false;
            for path in 0..image.later.len() {
                let Some(key) = sessions.paths().key(image.slot, path) else {
                    continue;
                };
                if !image.silent(&key, path) {
                    others = true;
                } else if image.route(&key, path) == failed {
                    image.rtt.probe_lost(path);
                    image.forget_copies(path);
                }
            }
            // Those of the founding path, or all that there are.
            if founding || !others {
                image.forget_naks();
            }
        }
    }

    /// The images that wait go on from `new`, each with an SM at once. Its
    /// uncertain NAKs were the failed endpoint's.
    fn control_replaced(&mut self, failed: EndpointId, new: EndpointId) {
        self.failed_controls.retain(|(at, _)| *at != failed);
        self.probe_turns.replaced(failed, new);
        for (.., from) in &mut self.solicit_from {
            if *from == failed {
                *from = new;
            }
        }
        for chain in &mut self.chains {
            if chain.from == Some(failed) && !chain.lost {
                chain.from = Some(new);
            }
        }
        let Self {
            images, sessions, ..
        } = self;
        for image in images.iter_mut() {
            let founding = image.control == Some(failed) && image.source == Source::Recovering;
            if founding {
                image.control = Some(new);
                image.source = Source::Up;
                image.loss.uncertain_resolved();
                image.reset_requested = None;
            }
            let own = Route::Own(new, Source::Up);
            if !image.later_become(failed, Source::Recovering, own) && !founding {
                continue;
            }
            image.schedule.hurry();
            for path in 0..image.routes.len() {
                let key = sessions.paths().key(image.slot, path);
                let on_it = key.is_some_and(|key| image.route(&key, path) == new);
                if on_it && let Some(route) = image.routes.get_mut(path) {
                    *route = CopyRoute::default();
                }
            }
        }
    }

    /// The paths that send from `failed` are lost. An image that has no other
    /// ends; one that is being created ends once it is there. Returns how many
    /// images end now.
    fn control_lost(&mut self, failed: EndpointId) -> u32 {
        for chain in &mut self.chains {
            chain.lost |= chain.from == Some(failed);
        }
        let mut ended = 0u32;
        for index in 0..self.images.len() {
            let Some(image) = self.images.get_mut(index) else {
                break;
            };
            // The paths that send from it, before they are marked.
            let founding = image.control == Some(failed) && image.source != Source::Lost;
            let own = |route: &Route| match *route {
                Route::Own(own, source) => own == failed && source != Source::Lost,
                Route::Image | Route::Receive => false,
            };
            if !founding && !image.later.iter().any(own) {
                continue;
            }
            image.path_lost = true;
            let worked = founding && image.source == Source::Up;
            if founding {
                image.source = Source::Lost;
                image.founding_gone = true;
                if worked {
                    image.forget_naks();
                }
            }
            for route in &mut image.later {
                if own(&*route) {
                    *route = Route::Own(failed, Source::Lost);
                }
            }
            let (slot, paths) = (image.slot, image.later.len());
            for path in 0..paths {
                let key = self.sessions.paths().key(slot, path);
                let Some((image, key)) = self.images.get_mut(index).zip(key) else {
                    continue;
                };
                if image.route(&key, path) != failed {
                    continue;
                }
                image.forget_copies(path);
                if self.sessions.paths_mut().lose(slot, path) {
                    Self::mark_path_lost(&mut self.images, slot, path);
                }
            }
            ended = ended.saturating_add(u32::from(self.end_without_path(index)));
        }
        ended
    }

    /// The declared path `of`, its receive endpoint and stream, has the control endpoint
    /// `control` from its next exchange on, or none (ADR-0158 decisions 4 and 5). With
    /// `ends` it is lost as it is, and an image without another path ends. With `waits`
    /// it begins no exchange until the next of these commands.
    pub(super) fn path_control(
        &mut self,
        of: (EndpointId, i32),
        control: Option<EndpointId>,
        (ends, waits): (bool, bool),
    ) {
        let Some(declared) = self.declared.iter_mut().find(|held| held.of == of) else {
            // Unsubscribed in the meantime.
            return;
        };
        declared.waits = waits;
        self.solicit_from
            .retain(|(held, stream, _)| (*held, *stream) != of);
        if let Some(control) = control {
            self.solicit_from.push((of.0, of.1, control));
        }
        // A path can leave one that did not come back.
        let named = &self.solicit_from;
        self.failed_controls
            .retain(|(at, _)| named.iter().any(|(.., from)| from == at));
        if !ends {
            return;
        }
        #[cfg(test)]
        {
            self.paths_moved += 1;
        }
        let on_it = |key: &BindingKey| (key.endpoint, key.alias.stream_id) == of;
        let _ = self.sessions.cancel_exchanges(|key, _, _| on_it(key));
        // An image that is being created here ends once it is there.
        for chain in &mut self.chains {
            let key = self.sessions.answered_key(chain.slot);
            chain.lost |= key.is_some_and(|key| on_it(&key));
        }
        for index in 0..self.images.len() {
            let Some(image) = self.images.get_mut(index) else {
                break;
            };
            if on_it(&image.key) && image.control.is_some() && image.source != Source::Lost {
                image.source = Source::Lost;
                image.founding_gone = true;
                image.forget_naks();
            }
            let (slot, paths) = (image.slot, image.later.len());
            for path in 0..paths {
                if !self
                    .sessions
                    .paths()
                    .key(slot, path)
                    .is_some_and(|key| on_it(&key))
                {
                    continue;
                }
                if let Some(image) = self.images.get_mut(index) {
                    image.path_lost = true;
                    image.forget_copies(path);
                }
                if self.sessions.paths_mut().lose(slot, path) {
                    Self::mark_path_lost(&mut self.images, slot, path);
                }
            }
            let _ = self.end_without_path(index);
        }
        self.forget_controls();
    }

    /// Ends the image at `index` if a path of it lost its control endpoint and no path
    /// that a subscription still holds is left. Returns whether it ends now. Asked when
    /// the control endpoint is lost, and by the image timers after a path expired
    /// or a subscription went.
    pub(super) fn end_without_path(&mut self, index: usize) -> bool {
        let Some(image) = self.images.get_mut(index) else {
            return false;
        };
        if !image.path_lost || image.closing.is_some() {
            return false;
        }
        #[cfg(test)]
        {
            self.path_checks += 1;
        }
        let paths = self.sessions.paths();
        let held = (0..image.later.len()).any(|path| {
            paths.key(image.slot, path).is_some_and(|key| {
                let of = (key.endpoint, key.alias.stream_id);
                let mut subscribed = self.subscriptions.iter();
                subscribed.any(|(endpoint, stream, ..)| (*endpoint, *stream) == of)
            })
        });
        if !held {
            image.closing = Some(CloseReason::ControlLost);
        }
        !held
    }

    /// After a subscription went: a control endpoint that no other names is
    /// released with it, so nothing leaves from there any more.
    pub(super) fn forget_controls(&mut self) {
        let Self {
            failed_controls,
            solicit_from,
            ..
        } = self;
        failed_controls.retain(|(at, _)| solicit_from.iter().any(|(.., from)| from == at));
        for index in 0..self.images.len() {
            // Each one that goes is marked, so this ends.
            while let Some(control) = self.images.get(index).and_then(|image| {
                let founding = image.control.filter(|_| image.source != Source::Lost);
                let own = image.later.iter().filter_map(|route| match *route {
                    Route::Own(own, source) if source != Source::Lost => Some(own),
                    _ => None,
                });
                founding
                    .into_iter()
                    .chain(own)
                    .find(|control| !self.solicit_from.iter().any(|(.., from)| from == control))
            }) {
                let _ = self.control_lost(control);
            }
        }
    }
}
