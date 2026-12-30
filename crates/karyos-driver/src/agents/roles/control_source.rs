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

use karyos_protocol::network::Identity;

use super::{BindingKey, EndpointId, Installed, ReceiverRole};
use crate::embedded::StreamTerms;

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
}
