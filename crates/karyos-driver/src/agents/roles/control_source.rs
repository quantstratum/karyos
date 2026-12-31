// SPDX-License-Identifier: Apache-2.0

//! Where an image's SMs, its NAKs to the publisher and its RTTM REQUESTs leave
//! from (ADR-0154).
//!
//! An image that a CHALLENGE or SOLICIT from the driver's control endpoint
//! established sends the three from that endpoint, on all its paths, until it
//! ends. Two drivers on one host share the port of a group, and a reply to that
//! port reaches one of them; a reply to the control endpoint reaches its driver.
//!
//! - A path of a channel with two or more entries in `paths` sends from its
//!   receive endpoint, whatever image it is on, and an image that such a channel
//!   established has no control endpoint.
//! - So does a path of a subscription without a control endpoint.
//! - While the driver opens a failed control endpoint again, what leaves from it
//!   waits, and so do the exchanges that would. If it does not come back in time,
//!   the paths that send from it are lost.

use karyos_protocol::network::Identity;

use super::{BindingKey, CloseReason, CopyRoute, EndpointId, Installed, ReceiverRole};
use crate::agents::ControlNews;
use crate::embedded::StreamTerms;

/// Whether the control endpoint of an image works.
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

/// The endpoint that the path `key`, at index `path`, of an image sends from:
/// the image's `control` endpoint, or the path's receive endpoint. The founding
/// path is never apart from its image.
pub(super) fn route_of(
    control: Option<EndpointId>,
    own_route: &[bool],
    founding: &BindingKey,
    key: &BindingKey,
    path: usize,
) -> EndpointId {
    let own = key != founding && own_route.get(path).copied().unwrap_or(false);
    control.filter(|_| !own).unwrap_or(key.endpoint)
}

impl<T: StreamTerms> Installed<T> {
    /// The endpoint its founding path sends from.
    pub(super) fn founding_route(&self) -> EndpointId {
        self.control.unwrap_or(self.key.endpoint)
    }

    /// The endpoint its path `key`, at index `path`, sends from.
    pub(super) fn route(&self, key: &BindingKey, path: usize) -> EndpointId {
        route_of(self.control, &self.own_route, &self.key, key, path)
    }

    /// Whether its path `key`, at index `path`, cannot send: its control
    /// endpoint does not work.
    pub(super) fn silent(&self, key: &BindingKey, path: usize) -> bool {
        self.source != Source::Up && self.control == Some(self.route(key, path))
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
        self.declared.contains(&(key.endpoint, key.alias.stream_id))
    }

    /// Whether a later path `key` sends from its receive endpoint, whatever its
    /// image does: its channel declares paths, or its subscription holds no
    /// control endpoint.
    pub(super) fn sends_from_receive_endpoint(&self, key: &BindingKey) -> bool {
        self.declares_paths(key)
            || !self
                .solicit_from
                .iter()
                .any(|(held, stream, _)| (*held, *stream) == (key.endpoint, key.alias.stream_id))
    }

    /// The control endpoint of the image that `key` establishes with an exchange
    /// that left `from` there: none if that was the receive endpoint, or if the
    /// channel declares paths.
    pub(super) fn established_control(
        &self,
        key: &BindingKey,
        from: Option<EndpointId>,
    ) -> Option<EndpointId> {
        from.filter(|from| *from != key.endpoint && !self.declares_paths(key))
    }

    /// Whether `key` is a declared path that would join an image with a control
    /// endpoint. Its exchange leaves from its receive endpoint, so that the
    /// publisher has a binding of its own for it, and not an adopted source that
    /// goes with the binding of the other paths.
    pub(super) fn joins_apart(&self, key: &BindingKey) -> bool {
        self.declares_paths(key)
            && self
                .images
                .iter()
                .any(|image| image.control.is_some() && image.key.alias == key.alias)
    }

    /// Cancels the exchanges of declared paths for the image `identity` that
    /// `founding` establishes with a control endpoint, where they left from
    /// another endpoint than their own: the next trigger starts one from there.
    pub(super) fn cancel_declared(&mut self, founding: &BindingKey, identity: &Identity) {
        let Self {
            sessions, declared, ..
        } = self;
        let _ = sessions.cancel_exchanges(|key, from, named| {
            key.alias == founding.alias
                && from != key.endpoint
                && named.is_none_or(|named| named == identity)
                && declared.contains(&(key.endpoint, key.alias.stream_id))
        });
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
                || (0..image.own_route.len()).any(|path| {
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
                && image.key.alias == key.alias
                && image.identity == *identity
        }) && !self.sends_from_receive_endpoint(key);
        if lost {
            self.count(|c| &mut c.setups_control_lost);
        }
        lost
    }

    /// Whether `key` starts no exchange now, counted: its control endpoint is
    /// being opened again, or the trigger names the publication `identity` and
    /// [`Self::joins_a_lost_control`]. DATA names none, and another publisher can
    /// use the alias: there the ANSWER to the SOLICIT decides.
    pub(super) fn holds_back(&mut self, key: &BindingKey, identity: Option<&Identity>) -> bool {
        if identity.is_some_and(|identity| self.joins_a_lost_control(key, identity)) {
            return true;
        }
        let waits = !self.joins_apart(key)
            && self.solicit_from.iter().any(|(held, stream, from)| {
                (*held, *stream) == (key.endpoint, key.alias.stream_id)
                    && self.failed_controls.contains(&(*from, Waiting::Next))
            });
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
            if image.control != Some(failed) || image.source != Source::Up {
                continue;
            }
            image.source = Source::Recovering;
            image.founding_gone = true;
            for path in 0..image.own_route.len() {
                let key = sessions.paths().key(image.slot, path);
                if key.is_some_and(|key| image.silent(&key, path)) {
                    image.rtt.probe_lost(path);
                    image.forget_copies(path);
                }
            }
            image.forget_naks();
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
            if image.control != Some(failed) || image.source != Source::Recovering {
                continue;
            }
            image.control = Some(new);
            image.source = Source::Up;
            image.schedule.hurry();
            image.loss.uncertain_resolved();
            image.reset_requested = None;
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
            if image.control != Some(failed) || image.source == Source::Lost {
                continue;
            }
            let worked = image.source == Source::Up;
            image.source = Source::Lost;
            image.founding_gone = true;
            if worked {
                image.forget_naks();
            }
            let (slot, paths) = (image.slot, image.own_route.len());
            for path in 0..paths {
                let key = self.sessions.paths().key(slot, path);
                let on_it = self
                    .images
                    .get(index)
                    .zip(key)
                    .is_some_and(|(image, key)| image.silent(&key, path));
                if on_it
                    && worked
                    && let Some(image) = self.images.get_mut(index)
                {
                    image.forget_copies(path);
                }
                if on_it && self.sessions.paths_mut().lose(slot, path) {
                    Self::mark_path_lost(&mut self.images, slot, path);
                }
            }
            ended = ended.saturating_add(u32::from(self.end_without_path(index)));
        }
        ended
    }

    /// Ends the image at `index` if its control endpoint is lost and no path that
    /// a subscription still holds is left. Returns whether it ends now. Asked when
    /// the control endpoint is lost, and by the image timers after a path expired
    /// or a subscription went.
    pub(super) fn end_without_path(&mut self, index: usize) -> bool {
        let Some(image) = self.images.get_mut(index) else {
            return false;
        };
        if image.source != Source::Lost || image.closing.is_some() {
            return false;
        }
        #[cfg(test)]
        {
            self.path_checks += 1;
        }
        let paths = self.sessions.paths();
        let held = (0..image.own_route.len()).any(|path| {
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
            let control = self
                .images
                .get(index)
                .and_then(|image| image.control.filter(|_| image.source != Source::Lost));
            if let Some(control) = control
                && !self.solicit_from.iter().any(|(.., from)| *from == control)
            {
                let _ = self.control_lost(control);
            }
        }
    }
}
