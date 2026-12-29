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
//! - An RTTM `REPLY` belongs to the path whose probe it answers, an ERR
//!   `NAK_REPLY` to the image.
//! - One target or none: with two that fit, the reply goes the way of any
//!   other datagram of its endpoint.
//!
//! A reply makes no binding and keeps no path alive, whatever endpoint it
//! comes to.

use std::net::SocketAddr;

use karyos_protocol::frame::Lane;
use karyos_protocol::network::{Alias, Control, Datagram, Identity, Receiver, RttmKind, classify};

use super::{
    EndpointId, Installed, Intake, ReceiverRole, observe_hole, receive_auth, sender_frame_alias,
};
use crate::embedded::StreamTerms;

/// The image a reply belongs to, by index, and the endpoint of the path it
/// is handled on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReplyTarget {
    pub(super) image: usize,
    pub(super) endpoint: EndpointId,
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
    /// The image and path the reply `control` from `source` belongs to,
    /// among all images or in `only` that one. Reads only, scans the images
    /// once and allocates nothing.
    pub(super) fn reply_target(
        &self,
        source: SocketAddr,
        control: &Control,
        only: Option<usize>,
    ) -> Option<ReplyTarget> {
        let asked = Asked::of(control)?;
        let boot_id = self.role.sessions.boot_id();
        if asked.receiver.receiver_boot_id != boot_id {
            return None;
        }
        let port = self.role.group_port(self.endpoint);
        let mut found = None;
        for (index, image) in self.role.images.iter().enumerate() {
            if only.is_some_and(|only| only != index)
                || image.identity != asked.identity
                || image.receiver_id != asked.receiver.receiver_id
            {
                continue;
            }
            let Some(endpoint) = self.reply_endpoint(image, source, &asked, port) else {
                continue;
            };
            let target = ReplyTarget {
                image: index,
                endpoint,
            };
            if found.replace(target).is_some() {
                return None;
            }
        }
        found
    }

    /// The endpoint of the path of `image` that a reply from `source` is
    /// handled on: the one it came to when `image` has a path there that
    /// fits, else one with the same `port`.
    fn reply_endpoint(
        &self,
        image: &Installed<T>,
        source: SocketAddr,
        asked: &Asked,
        port: Option<(u16, bool)>,
    ) -> Option<EndpointId> {
        let paths = self.role.sessions.paths();
        let fits = |path: usize| {
            let key = paths.key(image.slot, path)?;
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
        if let Some(probe_id) = asked.probe {
            return image.rtt.probing(probe_id).and_then(fits);
        }
        let mut bound = (0..usize::from(self.role.path_config.max_paths)).filter_map(fits);
        let first = bound.next()?;
        Some(if first == self.endpoint {
            first
        } else {
            bound
                .find(|endpoint| *endpoint == self.endpoint)
                .unwrap_or(first)
        })
    }

    /// The authenticated image and path that the reply in the envelope
    /// `bytes` names, for an envelope whose binding is not on this endpoint.
    /// The frames are read before their tag only to choose the one image
    /// whose key then checks them; `None` for anything but a reply.
    pub(super) fn sealed_reply_target(
        &self,
        source: SocketAddr,
        alias: Alias,
        bytes: &[u8],
    ) -> Option<ReplyTarget> {
        let Ok(Datagram::Control(control)) = classify(receive_auth::envelope_control(bytes)?)
        else {
            return None;
        };
        if sender_frame_alias(&control) != Some(alias) {
            return None;
        }
        self.reply_target(source, &control, None)
            .filter(|target| self.target_authenticated(*target))
    }

    /// Whether the image of `target` is authenticated.
    pub(super) fn target_authenticated(&self, target: ReplyTarget) -> bool {
        self.role
            .images
            .get(target.image)
            .is_some_and(|image| image.auth.is_some())
    }

    /// Tells the image of `target` which hole of `lane` is open now, after the
    /// DATA that came before a reply: the reply counts only if its range still
    /// is.
    fn look_again(&mut self, target: ReplyTarget, lane: Lane) {
        let ReceiverRole {
            images,
            counters,
            trace,
            ..
        } = &mut *self.role;
        if let Some(image) = images.get_mut(target.image).filter(|image| image.reliable) {
            observe_hole(image, counters, trace, lane, self.now);
        }
    }

    /// Handles `control` on the path of its `target`, or on this endpoint
    /// without one. The DATA queued before it goes first, so a reply never
    /// overtakes it: that of the path, and for a `NAK_REPLY` that of every
    /// path of the image from `source`, any of which can hold the repair.
    pub(super) fn control_at(
        &mut self,
        source: SocketAddr,
        control: Control,
        target: Option<ReplyTarget>,
    ) {
        let arrival = self.endpoint;
        if let Some(target) = target {
            if matches!(control, Control::NakReply(_))
                && let Some(slot) = self.role.images.get(target.image).map(|image| image.slot)
            {
                for path in 0..usize::from(self.role.path_config.max_paths) {
                    let key = self.role.sessions.paths().key(slot, path);
                    if let Some(key) = key.filter(|key| key.source == source) {
                        self.endpoint = key.endpoint;
                        self.drain_own_queue();
                    }
                }
            }
            self.endpoint = target.endpoint;
        }
        self.drain_own_queue();
        if let (Some(target), Control::NakReply(reply)) = (target, &control) {
            self.look_again(target, reply.range.lane);
        }
        self.control(source, control);
        self.endpoint = arrival;
    }
}
