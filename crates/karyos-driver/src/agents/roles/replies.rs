// SPDX-License-Identifier: Apache-2.0

//! Where a publisher's reply to a receiver belongs (karyos#1728).
//!
//! An ERR `NAK_REPLY` and an RTTM `REPLY` come by unicast to the port of a
//! multicast data endpoint. The driver can have more endpoints on that port,
//! one per group and per path, and the system hands the datagram to one of
//! them, whichever asked. So a reply is taken for the image it names, on the
//! path that asked, and not only for a binding of the endpoint it came to:
//!
//! - Only between multicast data endpoints of one local port and one address
//!   family, and only to a path that is bound now with that source.
//! - A path that sends from the driver's control endpoint has its replies there
//!   and nowhere else (ADR-0154): one that comes to another endpoint is refused.
//! - An RTTM `REPLY` belongs to the path whose probe it answers, an ERR
//!   `NAK_REPLY` to the image.
//! - One target or none: where two fit, the reply is dropped.
//! - The protection of a reply is that of the image it names.
//!
//! A reply makes no binding and keeps no path alive, whatever endpoint it
//! comes to.

use std::net::SocketAddr;

use karyos_protocol::network::{
    Alias, Control, Datagram, Identity, NakReply, Receiver, RttmKind, classify,
};

use super::{
    EndpointId, Intake, ReceiverRole, SlotRef, observe_hole, receive_auth, sender_frame_alias,
};
use crate::embedded::StreamTerms;
use crate::rtt::TwoProbes;

/// The image a reply belongs to, by index, and the endpoint of the path it
/// is handled on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReplyTarget {
    pub(super) image: usize,
    pub(super) endpoint: EndpointId,
}

/// What the images say of a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Named {
    /// It belongs here.
    One(ReplyTarget),
    /// No image and path of these endpoints fit, or it is no reply: it goes the
    /// way of any datagram of its endpoint.
    Nothing,
    /// More than one fits, or it came to another endpoint than the one that
    /// asked: it is not taken.
    Refused,
}

/// What a reply says of the request it answers.
struct Asked {
    alias: Alias,
    identity: Identity,
    receiver: Receiver,
    /// The probe of an RTTM `REPLY`; `None` for a `NAK_REPLY`.
    probe: Option<u64>,
}

impl Asked {
    /// `None` for a control that is no reply to a receiver.
    fn of(control: &Control) -> Option<Self> {
        match control {
            Control::NakReply(reply) => Some(Self {
                alias: reply.alias,
                identity: reply.identity,
                receiver: reply.receiver,
                probe: None,
            }),
            Control::Rttm(rttm) if matches!(rttm.kind, RttmKind::Reply { .. }) => Some(Self {
                alias: rttm.alias,
                identity: rttm.identity,
                receiver: rttm.receiver,
                probe: Some(rttm.probe_id),
            }),
            _ => None,
        }
    }
}

impl<T: StreamTerms> ReceiverRole<T> {
    /// The local port and address family of `endpoint` if it receives the
    /// data of a group: what two endpoints have in common when either can get
    /// the replies to the other.
    fn group_port(&self, endpoint: EndpointId) -> Option<(u16, bool)> {
        self.subscriptions
            .iter()
            .any(|(held, .., multicast)| *held == endpoint && *multicast)
            .then_some(())?;
        self.rx_epochs
            .iter()
            .find(|(held, ..)| *held == endpoint)
            .map(|(.., local)| (local.port(), local.is_ipv4()))
    }
}

impl<T: StreamTerms> Intake<'_, T> {
    /// The image and path the reply `control` from `source` belongs to. Reads
    /// only, passes over the images once and allocates nothing.
    pub(super) fn named_by(&self, source: SocketAddr, control: &Control) -> Named {
        let Some(asked) = Asked::of(control) else {
            return Named::Nothing;
        };
        let port = self.role.group_port(self.endpoint);
        let mut found = Named::Nothing;
        for index in 0..self.role.images.len() {
            match (self.named_in(index, source, &asked, port), found) {
                (Named::Nothing, _) => {}
                (one @ Named::One(_), Named::Nothing) => found = one,
                _ => return Named::Refused,
            }
        }
        found
    }

    /// [`Self::named_by`] for the image at `index` alone.
    pub(super) fn named_by_in(&self, index: usize, source: SocketAddr, control: &Control) -> Named {
        Asked::of(control).map_or(Named::Nothing, |asked| {
            self.named_in(index, source, &asked, self.role.group_port(self.endpoint))
        })
    }

    /// The path of the image at `index` that the reply to `asked` from
    /// `source` is handled on: one of this endpoint, or of another with the
    /// same `port`. A `NAK_REPLY` prefers this endpoint.
    fn named_in(
        &self,
        index: usize,
        source: SocketAddr,
        asked: &Asked,
        port: Option<(u16, bool)>,
    ) -> Named {
        let receiver_boot_id = self.role.sessions.boot_id();
        let Some(image) = self.role.images.get(index).filter(|image| {
            let receiver = Receiver {
                receiver_boot_id,
                receiver_id: image.receiver_id,
            };
            image.identity == asked.identity && receiver == asked.receiver
        }) else {
            return Named::Nothing;
        };
        let paths = self.role.sessions.paths();
        let fits = |path: usize| {
            let key = paths.key(image.slot, path)?;
            let route = image.route(&key, path);
            if route != key.endpoint {
                // It asked from the control endpoint, which no other driver has.
                return (key.source == source
                    && key.alias == asked.alias
                    && route == self.endpoint)
                    .then_some(key.endpoint);
            }
            let near = key.endpoint == self.endpoint
                || (port.is_some()
                    && self.role.group_port(key.endpoint) == port
                    && self
                        .role
                        .enc
                        .subscription(key.endpoint, asked.alias.stream_id)
                        .is_none());
            (key.source == source && key.alias == asked.alias && near).then_some(key.endpoint)
        };
        let mut bound = (0..usize::from(self.role.path_config.max_paths)).filter_map(fits);
        let endpoint = match asked.probe {
            Some(probe_id) => match image.rtt.probing(probe_id) {
                Ok(path) => path.and_then(fits),
                Err(TwoProbes) if bound.next().is_some() => return Named::Refused,
                Err(TwoProbes) => None,
            },
            None => bound.next().map(|first| {
                bound
                    .find(|endpoint| *endpoint == self.endpoint)
                    .unwrap_or(first)
            }),
        };
        if let Some(endpoint) = endpoint {
            return Named::One(ReplyTarget {
                image: index,
                endpoint,
            });
        }
        // Bound here, but it asks from the control endpoint: refused, and not
        // taken as a datagram of this endpoint.
        let misplaced = (0..usize::from(self.role.path_config.max_paths)).any(|path| {
            paths.key(image.slot, path).is_some_and(|key| {
                (key.endpoint, key.source, key.alias) == (self.endpoint, source, asked.alias)
                    && image.route(&key, path) != self.endpoint
            })
        });
        if misplaced {
            Named::Refused
        } else {
            Named::Nothing
        }
    }

    /// The authenticated image, by index, that the reply in the envelope
    /// `bytes` names: the one whose key is to check it. `None` for anything
    /// but a reply, without a look at the images.
    pub(super) fn sealed_reply_image(
        &self,
        source: SocketAddr,
        alias: Alias,
        bytes: &[u8],
    ) -> Option<usize> {
        let Ok(Datagram::Control(control)) = classify(receive_auth::envelope_reply(bytes)?) else {
            return None;
        };
        if sender_frame_alias(&control) != Some(alias) {
            return None;
        }
        match self.named_by(source, &control) {
            Named::One(target) if self.target_authenticated(target) => Some(target.image),
            _ => None,
        }
    }

    /// Whether the image of `target` is authenticated.
    pub(super) fn target_authenticated(&self, target: ReplyTarget) -> bool {
        self.role
            .images
            .get(target.image)
            .is_some_and(|image| image.auth.is_some())
    }

    /// Delivers the DATA queued on every path of the image at `slot`, any of
    /// which can hold the repair that a `NAK_REPLY` must not overtake.
    pub(super) fn drain_paths(&mut self, slot: SlotRef) {
        let arrival = self.endpoint;
        for path in 0..usize::from(self.role.path_config.max_paths) {
            if let Some(key) = self.role.sessions.paths().key(slot, path) {
                self.endpoint = key.endpoint;
                self.drain_own_queue();
            }
        }
        self.endpoint = arrival;
    }

    /// Tells the image at `slot` which hole is open now, after the DATA that
    /// came before `reply`, if `reply` answers its outstanding request: that
    /// request can be repaired by now, in whole or in part.
    pub(super) fn look_again(&mut self, slot: SlotRef, reply: &NakReply) {
        let ReceiverRole {
            images,
            counters,
            trace,
            ..
        } = &mut *self.role;
        if let Some(image) = images
            .iter_mut()
            .find(|image| image.slot == slot)
            .filter(|image| image.reliable && image.loss.answers(reply))
        {
            observe_hole(image, counters, trace, reply.range.lane, self.now);
        }
    }

    /// Handles `control` on the path it is `named` for, or on this endpoint
    /// without one. The DATA queued before it goes first, so a reply never
    /// overtakes it: that of the path, and for a `NAK_REPLY` that of every
    /// path of the image, any of which can hold the repair.
    pub(super) fn control_at(&mut self, source: SocketAddr, control: Control, named: Named) {
        let arrival = self.endpoint;
        let target = match named {
            Named::One(target) => target,
            Named::Nothing => {
                self.drain_own_queue();
                self.control(source, control);
                return;
            }
            Named::Refused => {
                self.role.count(match control {
                    Control::NakReply(_) => |c| &mut c.nak_replies_unbound,
                    _ => |c| &mut c.rttm_replies_ignored,
                });
                return;
            }
        };
        if let Control::NakReply(reply) = &control
            && let Some(slot) = self.role.images.get(target.image).map(|image| image.slot)
        {
            self.drain_paths(slot);
            self.look_again(slot, reply);
        }
        self.endpoint = target.endpoint;
        self.drain_own_queue();
        self.control(source, control);
        self.endpoint = arrival;
    }
}
