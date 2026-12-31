// SPDX-License-Identifier: Apache-2.0

//! Network subscriptions of the embedded driver (wiring note W-e, W3;
//! coordinator ACS 15937): a stream subscribed on a UDP channel, whose
//! images become streams of this driver.
//!
//! - **Per-source images (D2).** Each installed image is exposed as one
//!   aggregate named by its registration, with its source
//!   (`quantstratum-docs: karyos/design/per-source-images.md`): images of
//!   one alias from several sources are each exposed and announced. A
//!   client attaches to one by its registration (`AddImageSubscription`);
//!   its alias, `StreamKey { stream_id, session_id }`, reaches the oldest
//!   live image of it. An image whose alias is a local stream's key, or
//!   one the stream table has no room for, is installed and fed but not
//!   exposed, and counted.
//! - **Retirement.** A retiring image's streams are sealed with
//!   [`SealReason::ImageRetired`](karyos_sys::log_buffer::SealReason) and
//!   retired; they free once no lease holds them, and only then does the
//!   image table reclaim the image. An image whose every lane reached the
//!   terminal bound its EOS named, through a complete prefix, is sealed
//!   with `SealReason::EndOfStream` instead: its clean end. A lane that
//!   dropped a frame past its bound does not end clean; that image is
//!   sealed with `ImageRetired`.
//! - **EOS on the wire.** EOS reaches a receiver as the application's
//!   per-message EOS flag, or as the EOS heartbeat a removed publication's
//!   sender sends at each lane's seal once the lane drained to it, repeated
//!   through `publication_linger` (driver-network-agents.md §7). A removal
//!   therefore ends its receivers' images cleanly, every lane at its seal,
//!   an unused lane included, once each lane's complete prefix reaches it.
//!   No EOS is sent, so the images end unclean at their liveness timeout,
//!   for a lane not drained within the linger's drain bound, a lane whose
//!   guard closed, a driver stop or a sender failure, and, until the routed
//!   sender's follow-up, every lane of a routed (redundant paths)
//!   publication.
//! - **Scope.** Unicast (the channel's `endpoint` is the local receive
//!   address), IPv4 multicast (the group's port, joined on `interface`
//!   or any) and paired unicast paths (path `i` received at its endpoint,
//!   karyos#1043); interface names and IPv6 groups are refused.
//! - **Backings (network-shared-terms n3).** An image is exposed on either
//!   backing: on an IPC driver its lanes are shared regions, so in-process
//!   subscribers read it as any stream of the driver and remote clients
//!   subscribe to its stream key and fetch its regions. The calls here
//!   serve either backing (n4).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use karyos_io::backend::driver::Backend;
use karyos_io::sockets::endpoint::{DEFAULT_MULTICAST_TTL, InterfaceSel, MulticastConfig};
use karyos_protocol::channel::{ControlMode, Destination, Interface, UdpConfig};

use super::{LATER_PATHS, LaterRoute, NetworkSubscription};
use crate::agents::images::DEFAULT_MAX_IMAGE_TERM_LENGTH;
use crate::embedded::{AggregateHandle, EmbeddedDriver, StreamTerms};
use crate::error::DriverError;
use crate::membership::ReceiverIdentity;
use karyos_sys::log_buffer::Role;

/// The local address and multicast group of each later path of a
/// channel with `paths` (redundant-paths.md): multicast IPv4 only, each
/// path joining the channel's group on its interface address, the first
/// path being the route of [`receive_route`]. Unicast paths are paired
/// instead (owner item 11), [`later_routes`].
/// Redundant paths on distinct interfaces (karyos#624, Codex review of
/// #1218): two path addresses that resolve to one interface, such as the
/// unspecified address and the explicit address of the interface the group
/// routes through, would hold two memberships on that interface, so each
/// socket receives every datagram even with `IP_MULTICAST_ALL` off and one
/// physical path looks like two. Such a channel is refused, as is one whose
/// path cannot be resolved where the isolation is real (Linux). A path is on the
/// interface that has its address, and with the unspecified address on that of the
/// route to the group. If several have the address, it is the one that the sockets
/// take now, by the same lookup; what they took is compared once they are open
/// ([`crate::agents::endpoints::Endpoints::paths_apart`]). The same address
/// given twice shares one endpoint and is skipped as before.
/// The caller has refused a channel with `paths` over a backend that does not
/// isolate them, by the answer that the driver keeps.
/// Runs on the control path, so it may allocate.
pub(super) fn paths_on_distinct_interfaces(
    channel: &UdpConfig,
    backend: &impl karyos_io::backend::driver::Backend,
) -> Result<(), DriverError> {
    paths_on_distinct_interfaces_with(
        channel,
        |address| backend.interface_index(address),
        |target| backend.route_interface(target),
    )
}

/// [`paths_on_distinct_interfaces`] with the two lookups given (tests): the
/// interface that has an address, and the one over which a datagram leaves.
pub(super) fn paths_on_distinct_interfaces_with(
    channel: &UdpConfig,
    interface_index: impl Fn(IpAddr) -> Option<u32>,
    route_interface: impl Fn(IpAddr) -> Option<u32>,
) -> Result<(), DriverError> {
    if channel.paths.len() < 2 {
        return Ok(());
    }
    // Another destination, or an IPv6 group, is refused by the routes.
    let Destination::Multicast { group, .. } = &channel.destination else {
        return Ok(());
    };
    let group = group.ip();
    if !group.is_ipv4() {
        return Ok(());
    }
    let mut seen: Vec<(IpAddr, u32)> = Vec::with_capacity(channel.paths.len());
    for path in &channel.paths {
        let Interface::Address(address @ IpAddr::V4(_)) = path else {
            return Ok(());
        };
        if seen.iter().any(|(held, _)| held == address) {
            continue;
        }
        let resolved = if address.is_unspecified() {
            route_interface(group)
        } else {
            interface_index(*address)
        };
        let interface = match resolved {
            Some(interface) => interface,
            None if cfg!(target_os = "linux") => return Err(DriverError::UnsupportedChannel),
            None => continue,
        };
        if seen.iter().any(|(_, held)| *held == interface) {
            return Err(DriverError::UnsupportedChannel);
        }
        seen.push((*address, interface));
    }
    Ok(())
}

/// The answer for a `channel` whose paths the backend refused with
/// `error`. A backend other than the default one can have an interface that
/// its address table does not know, so its caller is told of the first
/// path address that no interface of the backend owns. The default one keeps
/// `error`.
pub(super) fn path_refusal<B: Backend>(
    channel: &UdpConfig,
    backend: &B,
    error: DriverError,
) -> DriverError {
    use std::any::TypeId;

    if TypeId::of::<B>() == TypeId::of::<super::DefaultBackend>() {
        return error;
    }
    let unknown = channel.paths.iter().find_map(|path| match path {
        Interface::Address(address)
            if !address.is_unspecified() && !backend.owns_address(*address) =>
        {
            Some(*address)
        }
        _ => None,
    });
    unknown.map_or(error, |interface| DriverError::UnknownInterface {
        interface,
    })
}

/// A paired unicast paths publication (owner item 11, karyos#1043) whose
/// paths really leave through distinct interfaces. Binding a source
/// address does not pin a datagram's egress on sockets: the route to the
/// destination does. So for each path `i` the egress interface of the
/// route to `endpoints[i]` must be the interface that has path `i`'s
/// address, and the egress interfaces must differ pairwise; otherwise both
/// paths could leave through one NIC and one physical path would count
/// twice. A path that cannot be resolved is refused on Linux; outside Linux
/// unresolved paths or IPv6 paired paths are skipped, while resolved equal
/// or mismatched interfaces are still refused. The caller has refused the channel
/// over a backend that does not isolate paths. Runs on the control path, so it may allocate.
pub(super) fn paired_paths_on_distinct_interfaces(
    channel: &UdpConfig,
    backend: &impl karyos_io::backend::driver::Backend,
) -> Result<(), DriverError> {
    paired_paths_on_distinct_interfaces_with(
        channel,
        |address| backend.interface_index(address),
        |target| backend.route_interface(target),
    )
}

/// [`paired_paths_on_distinct_interfaces`] with the two lookups given (tests), as
/// in [`paths_on_distinct_interfaces_with`].
pub(super) fn paired_paths_on_distinct_interfaces_with(
    channel: &UdpConfig,
    interface_index: impl Fn(IpAddr) -> Option<u32>,
    route_interface: impl Fn(IpAddr) -> Option<u32>,
) -> Result<(), DriverError> {
    let Destination::PairedPaths { endpoints } = &channel.destination else {
        return Ok(());
    };
    let mut egresses: Vec<u32> = Vec::with_capacity(channel.paths.len());
    for (path, endpoint) in channel.paths.iter().zip(endpoints) {
        let (Interface::Address(address @ IpAddr::V4(_)), to @ IpAddr::V4(_)) =
            (path, endpoint.ip())
        else {
            // An IPv6 path has no route lookup here to verify its egress;
            // a name or a family mismatch is refused by the routes too.
            if cfg!(target_os = "linux") {
                return Err(DriverError::UnsupportedChannel);
            }
            continue;
        };
        let egress = match route_interface(to) {
            Some(egress) => egress,
            None if cfg!(target_os = "linux") => return Err(DriverError::UnsupportedChannel),
            None => continue,
        };
        let source = if address.is_unspecified() {
            Some(egress)
        } else {
            let resolved = interface_index(*address);
            if resolved.is_none() && cfg!(target_os = "linux") {
                return Err(DriverError::UnsupportedChannel);
            }
            resolved
        };
        if source.is_some_and(|source| source != egress) || egresses.contains(&egress) {
            return Err(DriverError::UnsupportedChannel);
        }
        egresses.push(egress);
    }
    Ok(())
}

/// A paired unicast paths channel (owner item 11, karyos#1043) receives
/// path `i` at its own endpoint `endpoints[i]`, joining no group: these
/// are the later paths' binds, the first path being [`receive_route`]'s.
/// The interface before each `@` is the sender's, so the receiver binds
/// only the endpoints, and none of them is a group. Runs on the control path, so it may allocate.
fn later_routes(channel: &UdpConfig) -> Result<Vec<LaterRoute>, DriverError> {
    if let Destination::PairedPaths { endpoints } = &channel.destination {
        if endpoints.len() != channel.paths.len()
            || endpoints.len() > LATER_PATHS + 1
            || endpoints.iter().any(|at| at.ip().is_multicast())
        {
            return Err(DriverError::UnsupportedChannel);
        }
        return Ok(endpoints
            .iter()
            .skip(1)
            .map(|endpoint| (*endpoint, None))
            .collect());
    }
    let Some((_, later)) = channel.paths.split_first() else {
        return Ok(Vec::new());
    };
    // Unpaired `paths` are multicast only: a unicast destination names
    // one endpoint, and paired paths name one per path.
    let Destination::Multicast { group, .. } = &channel.destination else {
        return Err(DriverError::UnsupportedChannel);
    };
    if later.len() > LATER_PATHS {
        return Err(DriverError::UnsupportedChannel);
    }
    let mut routes = Vec::with_capacity(later.len());
    for path in later {
        let Interface::Address(IpAddr::V4(address)) = path else {
            return Err(DriverError::UnsupportedChannel);
        };
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), group.port());
        routes.push((
            bind,
            Some(MulticastConfig::new(
                group.ip(),
                InterfaceSel::Address(*address),
            )),
        ));
    }
    Ok(routes)
}

/// The local address a subscription binds, and its multicast group: with
/// `paths`, those of the first path. A `control-mode=dynamic` channel is
/// served only when `dynamic` (karyos#644): it binds `interface`, else the
/// unspecified address of `control`'s family, on a port the kernel picks,
/// and registers at `control` (design 3.2).
fn receive_route(
    channel: &UdpConfig,
    dynamic: bool,
) -> Result<(SocketAddr, Option<MulticastConfig>), DriverError> {
    // Paired unicast paths: the first path receives at its endpoint
    // (karyos#1043); each interface before an `@` is the sender's, a name
    // included, so the receiver reads none of them.
    if let Destination::PairedPaths { endpoints } = &channel.destination {
        return endpoints
            .first()
            .filter(|endpoint| !endpoint.ip().is_multicast())
            .map(|endpoint| (*endpoint, None))
            .ok_or(DriverError::UnsupportedChannel);
    }
    let first_path = channel.paths.first().cloned();
    let interface = match first_path.as_ref().or(channel.interface.as_ref()) {
        None => None,
        Some(Interface::Address(ip)) => Some(*ip),
        // A name, or an interface form a later protocol version parses.
        Some(_) => return Err(DriverError::UnsupportedChannel),
    };
    match &channel.destination {
        // A bind to a group's address joins nothing: `group` names a group.
        Destination::Unicast(address) if address.ip().is_multicast() => {
            Err(DriverError::UnsupportedChannel)
        }
        Destination::Unicast(address) => Ok((*address, None)),
        Destination::Multicast { group, .. } => {
            let IpAddr::V4(_) = group.ip() else {
                return Err(DriverError::UnsupportedChannel);
            };
            let selected = match interface {
                Some(IpAddr::V4(address)) => address,
                None => Ipv4Addr::UNSPECIFIED,
                Some(IpAddr::V6(_)) => return Err(DriverError::UnsupportedChannel),
            };
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), group.port());
            Ok((
                bind,
                Some(MulticastConfig::new(
                    group.ip(),
                    InterfaceSel::Address(selected),
                )),
            ))
        }
        // Dynamic registration with no listed destination and no
        // redundant path, as its publication (design 3.2), only through
        // the crate-internal call that carries the receiver's identity:
        // every public call refuses dynamic mode until the registration
        // defects found after karyos#939 are fixed (karyos#644, reopened:
        // https://github.com/quantstratum/karyos/issues/644#issuecomment-6826655946).
        Destination::MultiDestination {
            destinations,
            control: Some(control),
            mode: ControlMode::Dynamic,
        } if dynamic => {
            // It sends its REGISTERs to `control`, from an endpoint that was not
            // opened to send to groups.
            if !destinations.is_empty() || !channel.paths.is_empty() || control.ip().is_multicast()
            {
                return Err(DriverError::UnsupportedChannel);
            }
            let ip = match interface {
                Some(ip) if ip.is_ipv4() == control.is_ipv4() => ip,
                Some(_) => return Err(DriverError::UnsupportedChannel),
                None if control.is_ipv4() => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                None => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            };
            Ok((SocketAddr::new(ip, 0), None))
        }
        Destination::MultiDestination {
            mode: ControlMode::Dynamic,
            ..
        } => Err(DriverError::DynamicRegistrationUnsupported),
        // Manual multi-destination, or a destination a later protocol
        // version parses: not served.
        _ => Err(DriverError::UnsupportedChannel),
    }
}

/// The `control` address a subscription of `channel` registers at: that
/// of a `control-mode=dynamic` channel, else none.
fn register_at(channel: &UdpConfig) -> Option<SocketAddr> {
    match &channel.destination {
        Destination::MultiDestination {
            control,
            mode: ControlMode::Dynamic,
            ..
        } => *control,
        _ => None,
    }
}

impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// Subscribes `stream_id` on `channel` (control path): its images,
    /// once installed, are streams of this driver
    /// ([`EmbeddedDriver::network_image`]).
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkUnavailable`] without a network,
    /// [`DriverError::UnsupportedChannel`] (a multicast address in
    /// `endpoint` or in a paired path included),
    /// [`DriverError::NetworkEndpoint`], [`DriverError::NetworkBusy`],
    /// [`DriverError::ReliabilityMismatch`] for a stream already subscribed
    /// on the endpoint with another reliability, and
    /// [`DriverError::MulticastTtlMismatch`] for one that has a NAK control
    /// group and is already subscribed with another `ttl`. A NAK control
    /// endpoint that does not open fails no add:
    /// [`EmbeddedDriver::network_control_join_failures`] counts it.
    pub fn add_network_subscription(
        &mut self,
        stream_id: i32,
        channel: &UdpConfig,
    ) -> Result<NetworkSubscription, DriverError> {
        self.subscribe_network(stream_id, channel, (None, None), false, false)
    }

    /// [`EmbeddedDriver::add_network_subscription`] whose images name the
    /// configured receiver `identity` (MC-1, MC-2): its `receiver_id` in
    /// every RB block and its `group_tag` in their SMs (owner decisions of
    /// 2026-10-21, item 7): what a publication's required `receiver_id`s
    /// and `tagged` group name.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_subscription`], and
    /// [`DriverError::ReceiverIdentityMismatch`] for a stream already
    /// subscribed on the endpoint with another identity, or with none.
    pub fn add_network_subscription_as(
        &mut self,
        stream_id: i32,
        channel: &UdpConfig,
        identity: ReceiverIdentity,
    ) -> Result<NetworkSubscription, DriverError> {
        self.subscribe_network(stream_id, channel, (Some(identity), None), false, false)
    }

    /// [`EmbeddedDriver::add_network_subscription`] with a conflated view
    /// of `lane` of its images, a table of `config` (conflated-network-images.md
    /// (a)): the receiver gates that lane's seals through the view's barrier
    /// mailbox, and the conductor feeds the view of each exposed image
    /// (owner decisions of 2026-10-21, item 7: "receiver-side conflated
    /// subscriptions"; karyos#637). Read a view with
    /// [`EmbeddedDriver::subscribe_conflated`] on the image's lane stream
    /// (`AggregateHandle::lane` of [`EmbeddedDriver::network_image`]): each
    /// value comes with its freshness. A view its terminal cell closed is
    /// recreated with [`EmbeddedDriver::recreate_network_view`]. This is the
    /// in-process way in, as for IPC views; a client of a driver in another
    /// process is refused a network view (`Client::add_conflated_subscription`,
    /// `UnsupportedChannel`): its table is on the driver's heap
    /// (`quantstratum-docs: karyos/design/conflated-network-images.md`, (c)).
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_subscription`],
    /// [`DriverError::ConflationMismatch`] for a stream already subscribed
    /// on the endpoint with another conflated lane, or with none, and
    /// [`DriverError::BarrierAckTimeout`] for an unreliable channel whose
    /// `barrier_ack_timeout` plus seal deadline reaches the far-window
    /// timeout (karyos#658).
    pub fn add_network_subscription_conflated(
        &mut self,
        stream_id: i32,
        channel: &UdpConfig,
        lane: karyos_sys::frame::Lane,
        config: karyos_sys::conflation::ConflationConfig,
    ) -> Result<NetworkSubscription, DriverError> {
        self.subscribe_network(
            stream_id,
            channel,
            (None, Some((lane, config))),
            false,
            false,
        )
    }

    /// Gives back one handle of `subscription`. Handles are counted: each add
    /// of the same stream on the same address gives an equal one, and takes one
    /// removal. The last removal stops the subscription: its images retire,
    /// which seals their streams with `ImageRetired`. `false` when this API
    /// holds no handle of it, also once its last one was given back: nothing
    /// changes then, and a client's handle on the same key keeps its subscription.
    ///
    /// What [`EmbeddedDriver::await_network_images`] asked for ends with the last
    /// handle that this API gave, and not before.
    ///
    /// With `true` for the last handle the driver ends the removal. The command
    /// ring of the receiver may have taken only a part of it, for a
    /// channel with `paths`: [`EmbeddedDriver::do_work`] then posts the rest as
    /// there is room, and until that is done an add of the same stream on an
    /// address that it still has is refused with [`DriverError::NetworkBusy`], which passes.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when the ring takes nothing of it; nothing
    /// changes then, and the subscription goes on.
    pub fn remove_network_subscription(
        &mut self,
        subscription: NetworkSubscription,
    ) -> Result<bool, DriverError> {
        // The count is the key's, a client's handles included: a spent handle
        // may not lower it.
        if !self.holds_in_process(subscription) {
            return Ok(false);
        }
        let removed = self.unsubscribe_network(subscription)?;
        // The awaiting entry is the key's, and goes with its last handle here
        // (ADR-0100 decision 5, karyos#1788): a cell registered for it and not
        // placed yet ends at `Installed`, and one placed is withdrawn now.
        if self.holds_in_process(subscription) {
            return Ok(removed);
        }
        if let Some(index) = self
            .embedded_awaiting
            .iter()
            .position(|(awaiting, _)| *awaiting == subscription)
        {
            let (_, entry) = self.embedded_awaiting.swap_remove(index);
            self.withdraw_awaiting(|awaiting| awaiting.parent == entry.parent);
            self.refresh_awaiting();
        }
        Ok(removed)
    }

    /// Whether a handle of `subscription` that this API gave is still held. A
    /// client of the driver can hold the same key: its handles have awaiting
    /// entries of their own.
    fn holds_in_process(&self, subscription: NetworkSubscription) -> bool {
        let clients = self
            .net_owned
            .iter()
            .filter(|owned| {
                matches!(owned.owned, super::client::Owned::Subscription { handle, .. }
                    if handle == subscription)
            })
            .count();
        self.net
            .as_ref()
            .is_some_and(|net| net.subscription_handles(subscription) > clients)
    }

    /// Makes `subscription` await its images as `role` (ADR-0100 decisions
    /// 1 to 3, for an in-process subscription of the embedded API): each
    /// image of its key built from now on gets a reader cell of `role` at
    /// its join on every lane, which [`EmbeddedDriver::subscribe_image_of`]
    /// adopts, so the reader starts at the image's first position whatever
    /// the image received before. A required cell bounds the image's
    /// consumption at the join until it is adopted, the last handle is
    /// removed, or `image_join_deadline` passes.
    ///
    /// One call covers every handle of the same stream on the same address that
    /// this API gave, as they are equal, and holds until
    /// [`EmbeddedDriver::remove_network_subscription`] took the last of them.
    /// Calling it again for one of them changes nothing, the role included.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkUnavailable`] for a driver without a network, and
    /// [`DriverError::UnknownNetworkSubscription`] for a subscription whose last
    /// handle that this API gave was removed: nothing is kept for it.
    pub fn await_network_images(
        &mut self,
        subscription: NetworkSubscription,
        role: Role,
    ) -> Result<(), DriverError> {
        if self.net.is_none() {
            return Err(DriverError::NetworkUnavailable);
        }
        if !self.holds_in_process(subscription) {
            return Err(DriverError::UnknownNetworkSubscription);
        }
        if self
            .embedded_awaiting
            .iter()
            .any(|(awaiting, _)| *awaiting == subscription)
        {
            return Ok(());
        }
        let parent = crate::embedded::EMBEDDED_AWAITING_PARENT | self.next_embedded_parent;
        self.next_embedded_parent = self.next_embedded_parent.saturating_add(1);
        self.embedded_awaiting.push((
            subscription,
            crate::agents::images::AwaitingEntry {
                endpoint: subscription.endpoint(),
                stream_id: subscription.stream_id(),
                parent,
                client: crate::embedded::EMBEDDED_AWAITING_CLIENT,
                role,
            },
        ));
        self.refresh_awaiting();
        Ok(())
    }

    /// The aggregate exposing the image of `stream_id` and `session_id`,
    /// if one is installed and exposed. Images of one alias from several
    /// sources are each exposed (`quantstratum-docs:
    /// karyos/design/per-source-images.md`, D2-2); this returns the oldest
    /// that is not retiring.
    ///
    /// On an authenticated multicast channel a session id is its sender's
    /// claim, not its identity: attribute an image's data by
    /// [`EmbeddedDriver::network_image_sender`], the publisher its key
    /// names. Before a sender's first verified SETUP reaches this receiver,
    /// another authorised sender can hold that session here; its data is
    /// still attributed to itself (ADR-0129; owner decision D65).
    #[must_use]
    pub fn network_image(&self, stream_id: i32, session_id: i32) -> Option<AggregateHandle> {
        self.exposed_network_image(stream_id, session_id)
    }

    /// The sender of the network image `aggregate` exposes on an
    /// authenticated multicast channel: the `publisher_id` its `group` key
    /// names (ADR-0129 decision 2). This, not the source address or the
    /// session id the image claims, is who sent its data: a session or
    /// address is the sender's claim, its key is verified. `None` for any
    /// other image, and for an aggregate that exposes no image.
    #[must_use]
    pub fn network_image_sender(&self, aggregate: &AggregateHandle) -> Option<u64> {
        self.streams
            .iter()
            .find(|stream| stream.aggregate.registration == aggregate.registration())
            .and_then(|stream| stream.source.as_ref()?.sender)
    }

    /// The newest exposed image of `subscription`'s stream, arrived on
    /// its endpoint, whose datagrams come from `source`'s address, any
    /// port: its session and the aggregate exposing it (karyos#1113). A
    /// replica follows only the newest incarnation of its authorized
    /// source (ADR-0102 decision 3); an image of the same source and
    /// stream on another endpoint is not its. Allocates nothing.
    #[must_use]
    pub fn network_image_from(
        &self,
        subscription: NetworkSubscription,
        source: std::net::IpAddr,
    ) -> Option<(i32, AggregateHandle)> {
        let stream_id = subscription.stream_id();
        self.net
            .as_ref()?
            .exposed_images_with_source()
            .rev()
            .filter(|(endpoint, from, _)| {
                *endpoint == subscription.endpoint() && from.ip() == source
            })
            .find_map(|(_, _, handle)| {
                self.streams
                    .iter()
                    .find(|stream| {
                        stream.aggregate.registration == handle.registration()
                            && !stream.retiring
                            && stream.stream_id == stream_id
                    })
                    .map(|stream| (stream.session_id, handle))
            })
    }

    /// How far the registration of `subscription`, a
    /// `control-mode=dynamic` one, has got (karyos#941 item 3): whether
    /// its publisher answered, refused it with ERR REGISTRATION, or bound
    /// it, or nothing has come back from `control` yet. `None` for a
    /// subscription that does not register, or one removed.
    ///
    /// Every public path refuses `control-mode=dynamic` until karyos#944
    /// lifts that refusal, so through the public API this returns `None`
    /// for now.
    #[must_use]
    pub fn network_registration_state(
        &self,
        subscription: NetworkSubscription,
    ) -> Option<crate::sessions::register::RegistrationState> {
        self.net.as_ref()?.registration_state(subscription)
    }

    /// Network subscriptions the receiver refused although the conductor's
    /// mirror of its table had room: a drift between the two, never
    /// expected (ACS 16077).
    #[must_use]
    pub fn network_subscription_refusals(&self) -> u64 {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::subscription_refusals)
    }

    /// The entries of the driver's NAK control group table in use: the
    /// configured ones, and those channels' `nak-control` keys added while
    /// a channel holds them (karyos#1086). At most
    /// [`MAX_CONTROL_GROUPS`](crate::net::MAX_CONTROL_GROUPS).
    #[must_use]
    pub fn network_control_groups_in_use(&self) -> usize {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::control_groups_in_use)
    }

    /// NAK control group joins that failed (RC-15): those subscriptions
    /// run without peer suppression input. One that failed at the add is not
    /// tried again. One that found the address in use by another endpoint of the
    /// driver for a moment is, for about 5 s: it counts here once, if another
    /// cause ends the tries or none succeeds (karyos#1606). Where the endpoint
    /// failed for good later the driver opens another, and each try that fails
    /// counts here, but not one that finds the address in use in that way
    /// (karyos#1695).
    #[must_use]
    pub fn network_control_join_failures(&self) -> u64 {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::control_join_failures)
    }

    /// The driver's unicast control endpoints that send SOLICITs, one per
    /// address family with a multicast subscription (network-control-
    /// schemas.md §6.3, plan 164): their bound addresses, port and family.
    #[must_use]
    pub fn network_solicit_endpoints(&self) -> Vec<std::net::SocketAddr> {
        self.net
            .as_ref()
            .map(|net| net.solicit_endpoints().collect())
            .unwrap_or_default()
    }

    /// Unicast control endpoints for SOLICITs that could not open: those
    /// subscriptions send theirs from their own endpoint (plan 164).
    #[must_use]
    pub fn network_solicit_endpoint_failures(&self) -> u64 {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::solicit_endpoint_failures)
    }

    /// What became of the unicast control endpoints that failed for good: the
    /// driver opens one again at its address, and the images that send from it
    /// end if that does not succeed within half of
    /// [`image_liveness_timeout`](crate::agents::AgentConfig::image_liveness_timeout)
    /// (ADR-0154).
    #[must_use]
    pub fn network_control_recoveries(&self) -> crate::net::ControlRecoveries {
        self.net
            .as_ref()
            .map(crate::net::Network::control_recoveries)
            .unwrap_or_default()
    }

    /// The state of each path of `subscription`, in the order of its `paths`: where its
    /// controls leave from, with the reason if that is no socket on its interface, and
    /// whether its RTTM REQUESTs have replies (ADR-0158). Read it after the add to see
    /// which paths have a fallback. Empty for a channel without two or more paths to a
    /// group. The replies are up to 100 ms old.
    #[must_use]
    pub fn network_path_states(
        &self,
        subscription: &NetworkSubscription,
    ) -> Vec<crate::net::NetworkPathState> {
        self.net
            .as_ref()
            .map(|net| net.path_states(subscription).collect())
            .unwrap_or_default()
    }

    /// Channels with `paths` refused because their sockets cannot be
    /// isolated (owner item 12), and later paths of subscriptions that
    /// could not be held. A later path that found its address in use by another
    /// endpoint of the driver for a moment is tried again for about 5 s, and
    /// counts once if another cause ends the tries or none succeeds
    /// (karyos#1606).
    #[must_use]
    pub fn network_path_counters(&self) -> (u64, u64) {
        self.net
            .as_ref()
            .map_or((0, 0), crate::net::Network::path_counters)
    }

    /// Endpoints the network holds (tests).
    #[cfg(test)]
    pub(crate) fn network_held_endpoints(&self) -> usize {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::held_endpoints)
    }

    /// Network publications and subscriptions refused by channel URI
    /// because their client owned `NetworkConfig::max_owned_per_client`.
    #[must_use]
    pub fn network_owned_refusals(&self) -> u64 {
        self.owned_refusals
    }

    /// Images installed but not exposed so far: their alias was in use.
    #[must_use]
    pub fn network_images_unexposed(&self) -> u64 {
        self.net
            .as_ref()
            .map_or(0, crate::net::Network::images_unexposed)
    }
}

/// The driver's own network subscription calls, which the public ones
/// above and the client's URI path go through.
impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// Tests only, not part of the API: the address the endpoint of
    /// `stream_id`'s network subscription is bound to, so a test can
    /// subscribe on port 0 and publish to the port the kernel chose,
    /// instead of picking a free port that another process may take
    /// before the bind. `None` without such a subscription.
    #[doc(hidden)]
    #[must_use]
    pub fn network_subscription_address(&self, stream_id: i32) -> Option<std::net::SocketAddr> {
        self.net.as_ref()?.subscription_address(stream_id)
    }

    /// The bound address `subscription` on `channel` reports in
    /// `NetworkSubscriptionReady` (decision row 26): its first path's
    /// endpoint address as the socket reports it, or for a multicast
    /// subscription the group address with the bound port, not the
    /// interface. `None` without such an endpoint.
    pub(crate) fn network_subscription_bound(
        &self,
        subscription: &NetworkSubscription,
        channel: &UdpConfig,
    ) -> Option<SocketAddr> {
        let local = self
            .net
            .as_ref()?
            .endpoint_address(subscription.endpoint())?;
        Some(match &channel.destination {
            Destination::Multicast { group, .. } => SocketAddr::new(group.ip(), local.port()),
            Destination::Unicast(_) | Destination::MultiDestination { .. } => local,
            // A form a later protocol version parses is refused before a
            // subscription exists (`receive_route`); the socket's own
            // address stands.
            _ => local,
        })
    }

    /// [`EmbeddedDriver::add_network_subscription_as`] on a
    /// `control-mode=dynamic` multi-destination channel
    /// (`karyos:udp?control=<address>|control-mode=dynamic`; ADR-0056,
    /// ADR-0082; `quantstratum-docs:
    /// karyos/design/multi-destination-unicast.md` 3.2; karyos#644): the
    /// subscription binds `interface`, else the unspecified address of
    /// `control`'s family, on a port the kernel picks. Every dynamic
    /// subscription of a driver with the same bind address shares that one
    /// endpoint and port (karyos#941 item 6): a publisher sees them as one
    /// source, so its per-source bounds (`registration_pending_per_source`,
    /// 2, and the per-address REGISTER rate) are shared by all of them,
    /// and at most two of them are pending at one publisher at once. It
    /// registers at the channel's `control` address until an image of the
    /// stream from there is bound, and again once that image is gone.
    /// REGISTERs start every `setup_interval` and back off, doubling to
    /// sixteen times it while nothing binds; an ANNOUNCE from `control`
    /// starts the backoff over. They draw on their own bucket per
    /// `control` address, so they never spend the RSP_SETUP limits the
    /// CHALLENGE answering that ANNOUNCE needs (karyos#941 item 1). Only
    /// `control`, port included, may set up its image: an ANNOUNCE or
    /// ANSWER of the stream from anywhere else is dropped and counted
    /// (karyos#941 item 5). How far it got, and an ERR REGISTRATION from
    /// `control` (a full destination table), is shown by
    /// [`EmbeddedDriver::network_registration_state`] and by the CnC cells
    /// `registers sent`, `registers unsent` and `registration refusals
    /// received` (karyos#941 item 3); the subscription keeps registering.
    ///
    /// A dynamic subscription names its configured `identity` in every
    /// REGISTER and status message: the publisher looks a registrant up by
    /// its `receiver_id`, which must be stable across restarts, and names
    /// its required receivers by it (design 2.3; multicast-flow-control.md
    /// M1). One receiving driver is at most one destination of a
    /// publication.
    ///
    /// The one call that subscribes in dynamic mode: the other
    /// subscription calls carry no registration and refuse it with
    /// [`DriverError::DynamicRegistrationUnsupported`] (karyos#644).
    ///
    /// **Publisher silence and reset**: a dynamic publication binds `control`
    /// itself as a fixed port (port 0 and `interface` are refused with
    /// [`DriverError::UnsupportedChannel`]), so it does not move ports on
    /// reset. If another socket holds that fixed port at reset, the driver
    /// retries for `REOPEN_BOUND` (1 s) and then the endpoint fails;
    /// registering again does not help. When the publisher stops sending
    /// (including heartbeats; an idle publisher still sends heartbeats and
    /// a shorter silence loses no image), the receiver's image ends after
    /// `image_liveness_timeout` (10 s by default), and the same publication
    /// is taken again only after `alias_quarantine` more (10 s by default),
    /// so about 20 s with the defaults plus up to one REGISTER interval
    /// (karyos#1598).
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_subscription_as`];
    /// [`DriverError::UnsupportedChannel`] for a channel that is not
    /// `control-mode=dynamic` with a `control` address, that lists
    /// destinations or names redundant paths, whose `interface` is of
    /// another family than `control`, or for a stream already subscribed
    /// on the endpoint registering at another address;
    /// [`DriverError::InvalidRegistrationControl`] for a `control` with a
    /// zero port or an unspecified, multicast or broadcast address.
    pub fn add_dynamic_network_subscription(
        &mut self,
        stream_id: i32,
        channel: &UdpConfig,
        identity: ReceiverIdentity,
    ) -> Result<NetworkSubscription, DriverError> {
        let Some(control) = register_at(channel) else {
            return Err(DriverError::UnsupportedChannel);
        };
        // A hand-built channel skips the URI parser: a `control` no
        // REGISTER can reach would count every one unsent for ever
        // (karyos#941 item 7).
        if !crate::agents::roles::answerable(control) {
            return Err(DriverError::InvalidRegistrationControl { control });
        }
        self.subscribe_network(stream_id, channel, (Some(identity), None), true, false)
    }

    pub(crate) fn subscribe_network(
        &mut self,
        stream_id: i32,
        channel: &UdpConfig,
        options: (
            Option<ReceiverIdentity>,
            Option<(
                karyos_sys::frame::Lane,
                karyos_sys::conflation::ConflationConfig,
            )>,
        ),
        dynamic: bool,
        own_port: bool,
    ) -> Result<NetworkSubscription, DriverError> {
        let net = self.net.as_mut().ok_or(DriverError::NetworkUnavailable)?;
        // An authenticated channel asks for nothing the class does not
        // support, refused typed before any other check (fail closed;
        // ADR-0035, ADR-0076).
        if super::wire::protected(channel.security)?.is_some()
            && let Some(operation) = super::wire::unsupported(
                channel,
                dynamic || register_at(channel).is_some(),
                // A subscription is one receiver: a multi-destination
                // list is the publisher's (karyos#649).
                matches!(
                    channel.destination,
                    karyos_protocol::channel::Destination::MultiDestination {
                        mode: karyos_protocol::channel::ControlMode::Manual,
                        ..
                    }
                )
                .then_some(crate::error::AuthUnsupported::MultiDestination),
            )
        {
            if operation == crate::error::AuthUnsupported::Etf
                && let Some(wire) = net.wire_keys_mut()
            {
                wire.count_etf_refused();
            }
            return Err(DriverError::AuthenticatedRefused {
                reason: crate::error::AuthRefusal::Unsupported { operation },
            });
        }
        if super::wire::protected(channel.security)?.is_some() {
            net.check_auth_challenge_ceilings()?;
        }
        // Redundant paths need sockets isolated per interface; without
        // that every datagram would count on every path (owner item 12).
        if !channel.paths.is_empty() && !net.paths_isolated() {
            net.count_paths_refused();
            return Err(DriverError::UnsupportedChannel);
        }
        if let Err(error) = paths_on_distinct_interfaces(channel, net.backend()) {
            net.count_paths_refused();
            return Err(path_refusal(channel, net.backend(), error));
        }
        // A conflated view of an unreliable channel needs its fail-safe to
        // close the view before the far-window close ends the image
        // (karyos#658).
        // The channel's `path-skew` (owner item 17), validated once here,
        // at channel admission (karyos#1056).
        let path_skew = super::publish::skew_ns(channel)?;
        if options.1.is_some() && !channel.reliable {
            net.unreliable_view_bound(path_skew)
                .map_err(DriverError::BarrierAckTimeout)?;
        }
        let route = receive_route(channel, dynamic)?;
        let later = later_routes(channel)?;
        // An authenticated channel binds its keys, its one unicast
        // publisher-to-receiver pair (the receiver identity is the pairwise
        // key's `receiver_id`) and its abort and guard authority now, its
        // authority's control budget reserved; anything else is refused
        // before the receiver learns of the key (karyos#648).
        let mut identity = options.0;
        let auth = match super::wire::protected(channel.security)? {
            None => None,
            Some(auth) => {
                // Its one receiver is the configured one (the unsupported
                // operations were refused above).
                let single =
                    identity.is_none_or(|held| held.receiver_id.get() == auth.receiver_id());
                let receiver_id = core::num::NonZeroU64::new(auth.receiver_id()).filter(|_| single);
                let Some(receiver_id) = receiver_id else {
                    return Err(DriverError::AuthenticatedRefused {
                        reason: crate::error::AuthRefusal::Ambiguous,
                    });
                };
                identity = Some(crate::membership::ReceiverIdentity {
                    receiver_id,
                    group_tag: identity.map_or(0, |held| held.group_tag),
                });
                let wire = net
                    .wire_keys_mut()
                    .ok_or(DriverError::AuthenticatedRefused {
                        reason: crate::error::AuthRefusal::NoKeyStore,
                    })?;
                Some(match auth {
                    super::wire::Protected::Auth(auth) => super::wire::SubscriptionGrant::Auth(
                        auth,
                        wire.subscription(&auth, stream_id)?,
                    ),
                    super::wire::Protected::Enc(enc) => super::wire::SubscriptionGrant::Enc(
                        enc,
                        wire.enc_subscription(&enc, stream_id)?,
                    ),
                })
            }
        };
        let peer = auth
            .as_ref()
            .and_then(|grant| grant.channel().authority())
            .map(|authority| authority.control);
        // The channel's NAK control groups join the driver's one table
        // first, so the subscription's join finds them (karyos#654).
        let held = match net.map_nak_control(channel) {
            Ok(held) => held,
            Err(error) => {
                if let (Some(peer), Some(wire)) = (peer, net.wire_keys_mut()) {
                    wire.release(peer);
                }
                return Err(error);
            }
        };
        let added = net.add_subscription(
            stream_id,
            route,
            &later,
            DEFAULT_MAX_IMAGE_TERM_LENGTH,
            (channel.reliable, own_port, !channel.nak_control.is_empty()),
            (
                identity,
                options.1,
                register_at(channel),
                path_skew,
                super::publish::group_ttl(channel).unwrap_or(DEFAULT_MULTICAST_TTL),
            ),
            auth,
        );
        // The channel's entries stay counted while its key lives, beside
        // those its paths select, and are released when it ends or the add
        // fails (karyos#1086).
        match added {
            Ok(subscription) => {
                net.keep_control_groups(subscription, held);
                Ok(subscription)
            }
            Err(error) => {
                net.release_control_groups(&held);
                if let (Some(peer), Some(wire)) = (peer, net.wire_keys_mut()) {
                    wire.release(peer);
                }
                Err(error)
            }
        }
    }

    /// Gives back one handle of `subscription`, as
    /// [`EmbeddedDriver::remove_network_subscription`]: with `true` for the last
    /// one the driver ends the removal.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkBusy`] when the receiver's ring takes nothing of
    /// it; nothing changes then.
    pub(crate) fn unsubscribe_network(
        &mut self,
        subscription: NetworkSubscription,
    ) -> Result<bool, DriverError> {
        match &mut self.net {
            Some(net) => net.remove_subscription(subscription),
            None => Ok(false),
        }
    }

    /// The aggregate exposing the image of `stream_id` and `session_id`,
    /// as [`EmbeddedDriver::network_image`].
    /// Every exposed, non-retiring image of `stream_id`, the oldest first,
    /// with its source (tests; a public form is the owner's, item 7).
    #[cfg(test)]
    pub(crate) fn network_images(
        &self,
        stream_id: i32,
    ) -> Vec<(AggregateHandle, std::net::SocketAddr)> {
        self.net.as_ref().map_or_else(Vec::new, |net| {
            net.exposed_images()
                .filter_map(|handle| {
                    // The image's source is its stream's (D2-1).
                    self.streams
                        .iter()
                        .find(|stream| {
                            stream.id == handle.registration()
                                && !stream.retiring
                                && stream.stream_id == stream_id
                        })
                        .and_then(|stream| Some((handle, stream.source?.source)))
                })
                .collect()
        })
    }

    pub(crate) fn exposed_network_image(
        &self,
        stream_id: i32,
        session_id: i32,
    ) -> Option<AggregateHandle> {
        self.net.as_ref()?.exposed_image(|handle| {
            self.streams.iter().any(|stream| {
                stream.aggregate.registration == handle.registration()
                    && !stream.retiring
                    && (stream.stream_id, stream.session_id) == (stream_id, session_id)
            })
        })
    }
}

#[cfg(test)]
pub(super) mod tests;
