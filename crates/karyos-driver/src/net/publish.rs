// SPDX-License-Identifier: Apache-2.0

//! Network publications of the embedded driver (wiring note W-d, W2;
//! coordinator ACS 15884): an aggregate publication whose local log the
//! sender agent reads and sends over a UDP channel.
//!
//! - **Interim (W5).** The channel is given to the driver call; the SPEC
//!   client API, a channel URI in the client's `AddPublication`, calls the
//!   same function later.
//! - **Scope.** Unicast and multicast destinations on the trusted
//!   profile, a local bind by address or the default route. Multi-
//!   destination channels and interface names are refused
//!   ([`DriverError::UnsupportedChannel`]). Either backing
//!   (network-shared-terms n4): on an IPC driver the lanes are regions.
//! - **Redundant paths** (redundant-paths.md, rp-w4b2c). A multicast IPv4
//!   channel with `paths` sends on one endpoint per path, bound to that
//!   path's interface address, every path toward the channel's group: one
//!   routed publication. Refused while the sockets cannot be isolated per
//!   path ([`Backend::isolates_paths`], owner item 12), as subscriptions
//!   are. Unicast paths are paired (owner item 11, karyos#1043): path `i`
//!   binds the address of its interface and sends to its own endpoint.
//!   Item 12 also covers the sending side: each path's socket must pick its
//!   multicast interface (`IP_MULTICAST_IF`), not only bind its address.
//! - **Readers.** Each lane's sender reader is a required participant of
//!   its log with an L_send reservation (S2 2.1), so a publisher never
//!   overruns what the sender has not sent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use crate::embedded::StreamTerms;
use karyos_io::backend::driver::Backend;
use karyos_protocol::channel::{ControlMode, Destination, FlowControl, Interface, UdpConfig};
use karyos_protocol::network::{Alias, Identity, Lanes, TermParams};
use karyos_sys::applied_epoch::{AppliedEpoch, Memberships};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{DEFAULT_CORRUPT_RETRIES, Role, SenderRead};
use karyos_sys::submission_frontier::SubmissionFrontier;

use super::{NetworkPublicationState, SenderChannel};
use karyos_io::lanes::routes::MAX_ROUTES;
use karyos_io::sockets::endpoint::DEFAULT_MULTICAST_TTL;

use crate::agents::EndpointId;
use crate::agents::data::{DestinationTable, GuardSpec, Outbound};
use crate::embedded::{AggregateConfig, AggregateHandle, EmbeddedDriver, FIRST_INCARNATION};
use crate::error::DriverError;
use crate::guards::{GuardHandle, GuardRate};
use crate::membership::{PublicationRoles, Strategy};
use crate::sessions::send::Publication;

/// `channel`'s `path-skew` in ns, at most
/// [`MAX_SKEW_WINDOW`](crate::paths::MAX_SKEW_WINDOW); `None` without one.
///
/// # Errors
///
/// [`DriverError::InvalidConfig`] above the bound.
pub(crate) fn skew_ns(channel: &UdpConfig) -> Result<Option<u64>, DriverError> {
    channel
        .path_skew
        .map(|skew| {
            u64::try_from(skew.as_nanos())
                .ok()
                .filter(|&ns| ns <= crate::paths::MAX_SKEW_WINDOW)
                .ok_or(DriverError::InvalidConfig)
        })
        .transpose()
}

/// Where a channel sends, and the local address each path's endpoint
/// binds with where that path sends: one per path for a channel with
/// `paths`, the founding path first (control path, may allocate). Every
/// path of a multicast channel sends to its group; path `i` of a paired
/// unicast paths channel sends to its own `endpoints[i]` (karyos#1043). A
/// `control-mode=dynamic` channel is served only when `dynamic` (its
/// publication carries an allowlist): its endpoint binds `control`, where
/// receivers register, and it has no destination until one joins.
///
/// A multicast address is served in `group` only: anywhere else the endpoint
/// would not be opened to send to groups (ADR-0150).
///
/// The scope ID of an IPv6 group names the interface, so it goes into the
/// address to bind, which an `interface` parameter cannot give one: a
/// link-local `interface` needs it.
fn route(channel: &UdpConfig, dynamic: bool) -> Result<(SocketAddr, Vec<Path>), DriverError> {
    if let Destination::PairedPaths { endpoints } = &channel.destination {
        return paired_route(channel, endpoints);
    }
    let destination = match &channel.destination {
        // Port 0 asks a subscription for an ephemeral port; a publication
        // cannot send to it (karyos#656).
        Destination::Unicast(address) if address.port() == 0 || address.ip().is_multicast() => {
            return Err(DriverError::UnsupportedChannel);
        }
        Destination::Unicast(address) => *address,
        Destination::Multicast { group, .. } => *group,
        // A manual destination set sends from one endpoint (design 2.1),
        // bound as for unicast; its first destination stands for the
        // address family. `control` has no meaning in manual mode (design
        // 11.1) and redundant paths are not combined with destinations
        // (ADR-0056).
        Destination::MultiDestination {
            destinations,
            control: None,
            mode: ControlMode::Manual,
        } if channel.paths.is_empty()
            && !destinations
                .iter()
                .any(|destination| destination.ip().is_multicast()) =>
        {
            *destinations
                .first()
                .ok_or(DriverError::UnsupportedChannel)?
        }
        // Dynamic registration: only with an allowlist (ADR-0082, decision
        // 1), with no listed destination, no redundant path and no
        // interface other than `control`'s (design 3.2; karyos#644). Only
        // `add_dynamic_network_publication` carries an allowlist; every
        // other call refuses dynamic mode.
        Destination::MultiDestination {
            destinations,
            control: Some(control),
            mode: ControlMode::Dynamic,
        } if dynamic => {
            if control.port() == 0
                || control.ip().is_multicast()
                || !destinations.is_empty()
                || !channel.paths.is_empty()
                || channel.interface.is_some()
            {
                return Err(DriverError::UnsupportedChannel);
            }
            return Ok((*control, vec![(*control, *control)]));
        }
        Destination::MultiDestination {
            mode: ControlMode::Dynamic,
            ..
        } => return Err(DriverError::DynamicRegistrationUnsupported),
        Destination::MultiDestination { .. } => return Err(DriverError::UnsupportedChannel),
        // A destination a later protocol version parses: not served.
        _ => return Err(DriverError::UnsupportedChannel),
    };
    if !channel.paths.is_empty() {
        // Multicast IPv4 only: unicast paths need a destination each.
        let (Destination::Multicast { .. }, true) = (
            &channel.destination,
            destination.is_ipv4() && channel.paths.len() <= MAX_ROUTES,
        ) else {
            return Err(DriverError::UnsupportedChannel);
        };
        let mut binds = Vec::with_capacity(channel.paths.len());
        for path in &channel.paths {
            let Interface::Address(ip @ IpAddr::V4(_)) = path else {
                return Err(DriverError::UnsupportedChannel);
            };
            binds.push((SocketAddr::new(*ip, 0), destination));
        }
        return Ok((destination, binds));
    }
    let ip = match &channel.interface {
        Some(Interface::Address(ip)) => *ip,
        // A name, or an interface form a later protocol version parses.
        Some(_) => return Err(DriverError::UnsupportedChannel),
        None if destination.is_ipv4() => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let bind = match (ip, destination) {
        (IpAddr::V6(ip), SocketAddr::V6(group)) if group.ip().is_multicast() => {
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, group.scope_id()))
        }
        _ => SocketAddr::new(ip, 0),
    };
    Ok((destination, vec![(bind, destination)]))
}

/// The TTL of what a publication on `channel` sends to its multicast group:
/// its `ttl`, else 1 (karyos#1709). `None` for a channel without a group.
pub(super) const fn group_ttl(channel: &UdpConfig) -> Option<u8> {
    match channel.destination {
        Destination::Multicast { ttl: Some(ttl), .. } => Some(ttl),
        Destination::Multicast { ttl: None, .. } => Some(DEFAULT_MULTICAST_TTL),
        _ => None,
    }
}

/// Each paired path's source address belongs to an interface of this host
/// (karyos#1043): probed by binding a throwaway UDP socket to it, which
/// fails with `EADDRNOTAVAIL` for an address no interface has, refused as
/// [`DriverError::UnknownInterface`]. The unspecified address and a
/// channel without paired paths pass. Control path.
fn paired_sources_owned(
    channel: &UdpConfig,
    backend: &impl karyos_io::backend::driver::Backend,
) -> Result<(), DriverError> {
    if !matches!(channel.destination, Destination::PairedPaths { .. }) {
        return Ok(());
    }
    for path in &channel.paths {
        let Interface::Address(ip) = path else {
            continue;
        };
        if ip.is_unspecified() {
            continue;
        }
        if !backend.owns_address(*ip) {
            return Err(DriverError::UnknownInterface { interface: *ip });
        }
    }
    Ok(())
}

/// A path of a publication: the local address its endpoint binds, and
/// where it sends.
pub(crate) type Path = (SocketAddr, SocketAddr);

/// The paths of a paired unicast paths channel (owner item 11,
/// karyos#1043): path `i` binds the address of its interface
/// `paths[i]` on a port the kernel picks and sends to `endpoints[i]`, one
/// logical receiver over each; the founding path's endpoint is the
/// channel's destination. An interface named by name is refused (a name
/// would need the interface's own address, which this driver does not
/// look up), as is an address of another family than its endpoint, or a
/// count that is not one endpoint per path (a hand-built channel).
fn paired_route(
    channel: &UdpConfig,
    endpoints: &[SocketAddr],
) -> Result<(SocketAddr, Vec<Path>), DriverError> {
    if endpoints.is_empty()
        || endpoints.len() != channel.paths.len()
        || endpoints.len() > MAX_ROUTES
    {
        return Err(DriverError::UnsupportedChannel);
    }
    let mut paths = Vec::with_capacity(endpoints.len());
    for (interface, endpoint) in channel.paths.iter().zip(endpoints) {
        let Interface::Address(ip) = interface else {
            return Err(DriverError::UnsupportedChannel);
        };
        if ip.is_ipv4() != endpoint.is_ipv4() || endpoint.ip().is_multicast() {
            return Err(DriverError::UnsupportedChannel);
        }
        paths.push((SocketAddr::new(*ip, 0), *endpoint));
    }
    let destination = *endpoints.first().ok_or(DriverError::UnsupportedChannel)?;
    Ok((destination, paths))
}

/// The destinations of a multi-destination channel and its required ones
/// (design 2.1, 3.5; MD-6, MD-11, MD-17): none for another channel, which
/// names no required destination. At most `max_destinations`, the
/// destinations distinct, of one address family, and the required ones
/// among them.
///
/// # Errors
///
/// [`DriverError::InvalidConfig`] for required destinations on another
/// channel or that are not destinations; [`DriverError::UnsupportedChannel`]
/// for too many destinations, one named twice or mixed families.
fn destinations_of(
    channel: &UdpConfig,
    required: &[SocketAddr],
    receivers: &[karyos_protocol::channel::ChannelReceiver],
    max_destinations: usize,
) -> Result<Option<DestinationTable>, DriverError> {
    let Destination::MultiDestination {
        destinations, mode, ..
    } = &channel.destination
    else {
        return if required.is_empty() {
            Ok(None)
        } else {
            Err(DriverError::InvalidConfig)
        };
    };
    // A dynamic channel lists none: its registrants join (design 3.2), and
    // it names no required destination endpoint: its required receivers
    // are the receiver ids of its roles (design 3.5; MD-17), checked with
    // its registration policy.
    if *mode == ControlMode::Dynamic {
        return if required.is_empty() {
            Ok(None)
        } else {
            Err(DriverError::InvalidConfig)
        };
    }
    let family = destinations.first().map(SocketAddr::is_ipv4);
    let distinct = destinations.iter().enumerate().all(|(at, address)| {
        !destinations
            .iter()
            .skip(at + 1)
            .any(|other| other == address)
    });
    if destinations.is_empty()
        || destinations.len() > max_destinations
        || !distinct
        || destinations
            .iter()
            .any(|address| Some(address.is_ipv4()) != family)
    {
        return Err(DriverError::UnsupportedChannel);
    }
    let required_distinct = required
        .iter()
        .enumerate()
        .all(|(at, address)| !required.iter().skip(at + 1).any(|other| other == address));
    if !required_distinct
        || required
            .iter()
            .any(|address| !destinations.contains(address))
    {
        return Err(DriverError::InvalidConfig);
    }
    Ok(Some(DestinationTable::listed(
        destinations,
        required,
        receivers.iter().map(|receiver| receiver.receiver_id),
    )))
}

/// The guard of a guarded network publication: every lane stream is
/// guarded by `guard` with an outcome ring of `messages` records and, with
/// `rate`, the publication's rate limit, as
/// [`EmbeddedDriver::guard_stream`] guards a local stream; the sender agent
/// runs its gate (local close only on sockets, O-11 and GC-6).
#[derive(Debug, Clone, Copy)]
pub struct NetworkGuard {
    /// The guard.
    pub guard: GuardHandle,
    /// Outcome records per lane stream (`C_m`).
    pub messages: u64,
    /// The publication's rate limit (GC-5: a channel's lanes are one
    /// publication).
    pub rate: Option<GuardRate>,
}

/// The strategy a network publication of `channel` runs: its `fc`, `min`
/// without one (owner item 7, karyos#637).
///
/// # Errors
///
/// [`DriverError::UnsupportedChannel`] for `fc=tagged:0`, which names no
/// group, or a flow control a later protocol version parses.
pub(crate) fn strategy_of(channel: &UdpConfig) -> Result<Strategy, DriverError> {
    match channel.flow_control {
        None | Some(FlowControl::Min) => Ok(Strategy::Min),
        Some(FlowControl::Max) => Ok(Strategy::Max),
        Some(FlowControl::Tagged(group)) if group != 0 => Ok(Strategy::Tagged(group)),
        Some(_) => Err(DriverError::UnsupportedChannel),
    }
}

impl<T: StreamTerms, B: Backend> EmbeddedDriver<T, B> {
    /// Creates an aggregate publication, as [`EmbeddedDriver::add_aggregate`]
    /// does, whose lanes the sender agent sends over `channel` (control
    /// path). The publication is posted to the agents; its state is
    /// [`EmbeddedDriver::network_publication_state`]. Removing the
    /// aggregate stops it.
    ///
    /// On a manual multi-destination channel (`control-mode=manual`), each
    /// destination must be a distinct receiver driver (karyos#1607): an
    /// optional second destination at the same receiver driver adds no
    /// second receiver (only a second copy of each message to the same
    /// image) and increments `network duplicate receiver`; a required
    /// second destination at the same receiver driver is refused and never
    /// joins.
    ///
    /// It takes no [`NetworkGuard`], and none can be given to it later:
    /// [`EmbeddedDriver::add_guarded_network_publication`] adds one that is
    /// guarded.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkUnavailable`] without a network,
    /// [`DriverError::UnsupportedChannel`] (`fc=tagged:0` included: a
    /// tagged group is never 0, and a multicast address anywhere but in
    /// `group`), [`DriverError::GroupTxUnsupported`] for a channel to a
    /// group if the backend cannot send as it asks, if no interface has the
    /// address of `interface`, or if the group's scope ID names another one,
    /// [`DriverError::GroupTxConflict`] if its send endpoint has a fixed port
    /// where one with other multicast settings is open,
    /// [`DriverError::NetworkEndpoint`],
    /// [`DriverError::NetworkBusy`], [`DriverError::ExportIdsExhausted`] and
    /// the errors of [`EmbeddedDriver::add_aggregate`]. Nothing is left
    /// configured on error. The key of a removed network publication stays
    /// in use while its removal lingers
    /// ([`NetworkStreamDefaults::publication_linger`](crate::net::NetworkStreamDefaults)):
    /// [`DriverError::DuplicateStream`] until the removal ends, at worst
    /// `max(publication_linger, path_heartbeat_interval) +
    /// publication_linger` after it started (about 10 s at the defaults),
    /// and a retry after it succeeds.
    pub fn add_network_publication(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(config, channel, None, None, None, (&[], None))
    }

    /// [`EmbeddedDriver::add_network_publication`] whose receivers have the
    /// configured `roles`: the required `receiver_id`s and the receivers'
    /// tags (MC-1; owner decisions of 2026-10-21, item 7). The channel's
    /// `fc` stays the one source of the strategy (`min` without one), so
    /// `roles.strategy` must name the same strategy.
    ///
    /// It takes no [`NetworkGuard`]:
    /// [`EmbeddedDriver::add_guarded_network_publication_with_roles`] does.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_publication`],
    /// [`DriverError::InvalidRoles`] for roles a membership cannot hold
    /// ([`crate::membership::check_roles`]), and
    /// [`DriverError::StrategyConflict`] for roles whose strategy is not
    /// the channel's `fc`.
    pub fn add_network_publication_with_roles(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        roles: PublicationRoles,
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(
            config,
            channel,
            None,
            Some(Box::new(roles)),
            None,
            (&[], None),
        )
    }

    /// [`EmbeddedDriver::add_network_publication_with_roles`] on a
    /// multi-destination channel (`control-mode=manual`) whose
    /// `required` destinations, named by endpoint, are required: they
    /// bound the sender and are never removed, and the others are optional
    /// (ADR-0056, ADR-0082; design MD-11, MD-17; karyos#630). `roles`
    /// gives the strategy and any required or tagged receiver ids.
    ///
    /// Each destination must be a distinct receiver driver (karyos#1607).
    /// If two destinations (or a required destination after another) belong
    /// to the same receiver driver, a required second destination is
    /// refused, `network duplicate receiver` grows, and the publication
    /// stays `NotJoined`; an optional second destination is served as a
    /// duplicate copy to the same image and also increments `network
    /// duplicate receiver`. `network duplicate receiver` counts once for an
    /// optional destination when it binds and once per message for a refused
    /// required one. Order matters: if the optional destination joins
    /// first, the required one at the same receiver is refused and the
    /// publication never opens.
    ///
    /// It takes no [`NetworkGuard`], and no other call adds a guarded
    /// publication to several destinations (karyos#1702). Until one does, a host
    /// adds one guarded publication for each receiver, each on a stream of its own,
    /// with [`EmbeddedDriver::add_guarded_network_publication`] and the same
    /// guard. Each one then has its own positions and outcome records, and the
    /// close is acknowledged by each sender.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_publication`]; also
    /// [`DriverError::InvalidConfig`] for a required destination that is
    /// not one of the channel's.
    pub fn add_network_publication_with_destinations(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        roles: Option<PublicationRoles>,
        required: &[SocketAddr],
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(
            config,
            channel,
            None,
            roles.map(Box::new),
            None,
            (required, None),
        )
    }

    /// [`EmbeddedDriver::add_timed_network_publication`] with `roles`
    /// (tests: a required receiver holds its registered position).
    #[cfg(test)]
    pub(crate) fn add_timed_network_publication_with_roles(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        roles: PublicationRoles,
        schedule: karyos_client::schedule::ScheduleOptions,
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(
            config,
            channel,
            None,
            Some(Box::new(roles)),
            Some((schedule, None)),
            (&[], None),
        )
    }

    /// [`EmbeddedDriver::add_network_publication`] on a
    /// `control-mode=dynamic` multi-destination channel
    /// (`karyos:udp?control=<address>|control-mode=dynamic`): its endpoint
    /// binds `control`, where receivers register, and it has no
    /// destination until one joins (ADR-0056, ADR-0082; `quantstratum-docs:
    /// karyos/design/multi-destination-unicast.md` 3.2; karyos#644).
    ///
    /// The one call that publishes in dynamic mode: the other publication
    /// calls carry no allowlist and refuse it with
    /// [`DriverError::DynamicRegistrationUnsupported`] (karyos#644).
    ///
    /// A REGISTER is admitted only from a source `allowlist` names. The
    /// allowlist is explicit and never empty: a deployment that means to
    /// admit any source names that broad range (`0.0.0.0/0`, `::/0`). It
    /// restricts admission and supplies no authentication: challenge and
    /// response, the driver's registration rates and pending bounds
    /// ([`AgentConfig::registration`](crate::agents::AgentConfig::registration))
    /// and the source checks apply to every registrant. A registrant takes
    /// a destination slot at its first valid status message; with the
    /// slots taken it is answered one ERR REGISTRATION `DESTINATIONS_FULL`,
    /// and the destinations already there are unaffected.
    ///
    /// `roles` gives the strategy and any required or tagged receiver
    /// ids. Each required receiver id has a reserved destination slot and
    /// reserved pending registrations, so optional registrants can never
    /// fill the table ahead of it (MD-17); it is never restarted nor moved,
    /// and admission opens once every one has joined. Optional registrants
    /// share the remaining `max_destinations` minus required count slots.
    /// One control endpoint holds at most one dynamic publication of a
    /// stream.
    ///
    /// It takes no [`NetworkGuard`], and no other call adds a guarded
    /// publication with an allowlist (karyos#1702). For receivers that are known, see
    /// [`EmbeddedDriver::add_network_publication_with_destinations`].
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_publication`];
    /// [`DriverError::UnsupportedChannel`] for a channel that is not
    /// `control-mode=dynamic` with a `control` address, or that also lists
    /// destinations, names an interface or redundant paths;
    /// [`DriverError::Registration`] naming the field at fault for more
    /// required receiver ids than `max_destinations`
    /// ([`crate::sessions::register::RegistrationConfigError::TooManyRequired`]), a zero or repeated
    /// one, or an allowlist with no range of `control`'s address family
    /// ([`crate::sessions::register::RegistrationConfigError::AllowlistFamily`]);
    /// [`DriverError::ReceiverBindings`] when the driver's dynamic
    /// publications would take more destinations, `max_destinations`
    /// each, than `receiver_bindings` (karyos#941 item 2); and
    /// [`DriverError::DynamicPublicationExists`]
    /// for a second dynamic publication of the stream on that control
    /// endpoint. `control` with port 0, listed destinations, redundant paths,
    /// `interface`, guards and timed lanes are refused with
    /// [`DriverError::UnsupportedChannel`].
    pub fn add_dynamic_network_publication(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        allowlist: crate::sessions::register::RegistrationAllowlist,
        roles: Option<PublicationRoles>,
    ) -> Result<AggregateHandle, DriverError> {
        if !matches!(
            channel.destination,
            Destination::MultiDestination {
                control: Some(_),
                mode: ControlMode::Dynamic,
                ..
            }
        ) {
            return Err(DriverError::UnsupportedChannel);
        }
        self.add_network(
            config,
            channel,
            None,
            roles.map(Box::new),
            None,
            (&[], Some(allowlist)),
        )
    }

    /// [`EmbeddedDriver::add_network_publication`], guarded by `guard`:
    /// every lane stream is guarded before the sender exists, and the
    /// sender runs the guard's gate from its first send. A close is local
    /// on sockets (O-11, GC-6).
    ///
    /// Each lane's outcome records follow the gate's submissions
    /// (`crate::guard_streams`): a message's reservation is released when a
    /// backend takes it, not at commit, so the publisher holds at most
    /// `guard.messages` (`C_m`) messages committed and not yet sent, and
    /// the lane's effective window is the smaller of its receivers' and
    /// `C_m` messages.
    ///
    /// Its receivers have no roles:
    /// [`EmbeddedDriver::add_guarded_network_publication_with_roles`] gives
    /// them some. A channel with several destinations is refused
    /// ([`EmbeddedDriver::add_network_publication_with_destinations`] says
    /// what to do instead).
    ///
    /// # Errors
    ///
    /// [`DriverError::ManagedRouteUnsupported`] for a managed guard over a
    /// backend that does not bound its handoffs
    /// ([`Backend::supports_managed_guards`]), and over any backend on a host
    /// that is not Linux, and
    /// those of [`EmbeddedDriver::add_network_publication`], of
    /// [`EmbeddedDriver::guard_stream`] and of
    /// [`EmbeddedDriver::register_guard_sender`]. Nothing is left
    /// configured on error.
    pub fn add_guarded_network_publication(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        guard: NetworkGuard,
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(config, channel, Some(guard), None, None, (&[], None))
    }

    /// [`EmbeddedDriver::add_guarded_network_publication`] whose receivers
    /// have the configured `roles`, as
    /// [`EmbeddedDriver::add_network_publication_with_roles`]
    /// (karyos#1702).
    ///
    /// The roles change nothing in what the guard promises. Once its sender has
    /// applied a close it permits no new submission: no DATA, repair, EOS or
    /// SETUP, whichever receivers have joined. What a backend took before can
    /// still be in flight, and the close is effective when that work has
    /// drained ([`EmbeddedDriver::close_guard_ack`]). A message that still
    /// waits for its first submission ends as `Aborted`; while a required
    /// receiver is missing or lost, every new message waits so. The next
    /// incarnation, after a reopen, has the same roles and waits for its
    /// required receivers again.
    ///
    /// `Submitted` says that a backend took the message under the open
    /// guard. It never says that a required receiver got it.
    ///
    /// With a `schedule_capacity` other than 0 in `config` its lanes are timed
    /// with the default settings, as those of
    /// [`EmbeddedDriver::add_network_publication`] are;
    /// [`EmbeddedDriver::add_timed_network_publication`], which takes other
    /// settings, takes no roles.
    ///
    /// # Errors
    ///
    /// Those of [`EmbeddedDriver::add_guarded_network_publication`] and of
    /// [`EmbeddedDriver::add_network_publication_with_roles`]. A protected
    /// channel (`security` other than `trusted`) is refused with
    /// [`DriverError::AuthenticatedRefused`]: for its roles
    /// ([`AuthUnsupported::Roles`](crate::error::AuthUnsupported::Roles)), or
    /// for what else its class does not support. For a trusted channel that is
    /// valid otherwise, [`DriverError::UnsupportedChannel`] with a manual
    /// destination list and [`DriverError::DynamicRegistrationUnsupported`]
    /// with `control-mode=dynamic`. Nothing is left configured on error.
    pub fn add_guarded_network_publication_with_roles(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        guard: NetworkGuard,
        roles: PublicationRoles,
    ) -> Result<AggregateHandle, DriverError> {
        self.add_network(
            config,
            channel,
            Some(guard),
            Some(Box::new(roles)),
            None,
            (&[], None),
        )
    }

    /// [`EmbeddedDriver::add_network_publication`] whose lanes are timed
    /// (`quantstratum-docs: karyos/design/timed-tx.md`; P2.11, the software
    /// route): every lane of `config` has a schedule ring
    /// (`schedule_capacity`), takes `schedule` as its settings
    /// ([`EmbeddedDriver::schedule_stream`], fixed from the add on), and
    /// its sender holds each message until its requested time, one message
    /// per datagram, then sends it. A plain network publication whose lanes
    /// have a ring is timed with the default settings. Guarded by `guard`,
    /// if any, as [`EmbeddedDriver::add_guarded_network_publication`]. It
    /// takes no roles.
    ///
    /// The sender times heads on the network clock, the host monotonic
    /// clock, as `ClockDomain::Monotonic` offers are timed; no time
    /// namespace is checked, as on the local route.
    ///
    /// On a reliable channel a message's schedule entry is held until the
    /// receivers acknowledge it (the lane's registered position passes
    /// it), so a reset can read it again: `schedule_capacity` must cover
    /// the unacknowledged window, or offers are back-pressured until the
    /// receivers consume. A message read again after a reset is resent at
    /// once, outside the late policy, and counted as rewound, not late.
    /// NAK repairs go through the repair path, never the timed gate.
    ///
    /// Under cancel-on-deadline (G7, ADR-0109 point 8) a head whose time
    /// plus its tolerance passes before it is exposed, or on the `etf`
    /// route a datagram the qdisc dropped, aborts the lane's incarnation. So
    /// does a datagram that is due while the backend waits for its link or
    /// has not resolved the next hop, which can be the first one to a new
    /// destination; the sockets backend does neither. The sender
    /// sends nothing more of it and reports it, and the conductor seals it
    /// with `SealReason::DeadlineMissed`. A drop whose report the kernel lost
    /// is not seen, so it is repaired or a gap, not an abort.
    ///
    /// # Errors
    ///
    /// [`DriverError::TimedNetworkUnsupported`] for a channel with paths,
    /// the `Tai` domain, the etf route's refusals, or a `max_horizon` that, with
    /// one `sender_heartbeat_interval`, reaches
    /// `image_liveness_timeout`;
    /// [`DriverError::InvalidConfig`] for lanes with no schedule ring; the
    /// errors of [`EmbeddedDriver::add_network_publication`] and of
    /// [`EmbeddedDriver::schedule_stream`]. Nothing is left configured on
    /// error.
    pub fn add_timed_network_publication(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        guard: Option<NetworkGuard>,
        schedule: karyos_client::schedule::ScheduleOptions,
    ) -> Result<AggregateHandle, DriverError> {
        if config.stream.buffer.schedule_capacity == 0 {
            return Err(DriverError::InvalidConfig);
        }
        self.add_network(
            config,
            channel,
            guard,
            None,
            Some((schedule, None)),
            (&[], None),
        )
    }

    /// Undoes an add refused before its handle was returned
    /// (karyos#859): its lanes are removed and freed at once, as no client,
    /// lease or sender holds them, so the same key can be added again in
    /// this cycle; a retry after `ResourcesUnavailable` never meets
    /// `DuplicateStream`.
    fn discard_refused(&mut self, handle: &AggregateHandle) {
        let _ = self.remove_aggregate(handle);
        self.free_retired_streams();
    }

    /// [`EmbeddedDriver::add_timed_network_publication`] whose lanes check
    /// offers against `clock`, as
    /// [`EmbeddedDriver::schedule_stream_with_clock`] does for a stream: a
    /// network lane takes its settings and its clock at creation, both
    /// fixed for the publication's life. The sender still times heads on
    /// the network clock.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_timed_network_publication`], which also says
    /// how it takes its guard.
    pub fn add_timed_network_publication_with_clock(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        guard: Option<NetworkGuard>,
        schedule: karyos_client::schedule::ScheduleOptions,
        clock: karyos_client::schedule::ScheduleClock,
    ) -> Result<AggregateHandle, DriverError> {
        if config.stream.buffer.schedule_capacity == 0 {
            return Err(DriverError::InvalidConfig);
        }
        self.add_network(
            config,
            channel,
            guard,
            None,
            Some((schedule, Some(clock))),
            (&[], None),
        )
    }

    pub(crate) fn add_network(
        &mut self,
        config: AggregateConfig,
        channel: &UdpConfig,
        guard: Option<NetworkGuard>,
        roles: Option<Box<PublicationRoles>>,
        schedule: Option<(
            karyos_client::schedule::ScheduleOptions,
            Option<karyos_client::schedule::ScheduleClock>,
        )>,
        (required_destinations, allowlist): (
            &[SocketAddr],
            Option<crate::sessions::register::RegistrationAllowlist>,
        ),
    ) -> Result<AggregateHandle, DriverError> {
        let Some(net) = self.net.as_mut() else {
            return Err(DriverError::NetworkUnavailable);
        };
        // A managed guard needs a backend that bounds its handoffs (design §4,
        // ADR-0149), and a host clock for the gate: refused before a lane exists.
        if guard.is_some_and(|guard| self.guards.lease(guard.guard).is_some())
            && !net.carries_managed_guards()
        {
            return Err(DriverError::ManagedRouteUnsupported);
        }
        // An authenticated or encrypted channel serves one unicast
        // receiver with its keys valid now; anything else is refused
        // before anything exists (karyos#648; ADR-0086 open point 6,
        // ADR-0076 clause 4, ADR-0114 section 11).
        let auth = super::wire::protected(channel.security)?;
        if let Some(auth) = &auth {
            // Every operation the class does not support is refused,
            // typed, before anything exists (fail closed; ADR-0035,
            // ADR-0076).
            use crate::error::AuthUnsupported;
            // Required destinations belong to a manual list, each keyed
            // to its receiver (karyos#649); elsewhere they are refused.
            let listed = matches!(
                channel.destination,
                karyos_protocol::channel::Destination::MultiDestination { .. }
            );
            let extra = if !required_destinations.is_empty() && !listed {
                Some(AuthUnsupported::MultiDestination)
            } else {
                // A dynamic publication's required receiver ids are on its
                // roster (ADR-0130 decision 1): its roles are served.
                (roles.is_some() && allowlist.is_none()).then_some(AuthUnsupported::Roles)
            };
            if let Some(operation) = super::wire::unsupported(channel, allowlist.is_some(), extra) {
                if operation == AuthUnsupported::Etf
                    && let Some(wire) = net.wire_keys_mut()
                {
                    wire.count_etf_refused();
                }
                return Err(DriverError::AuthenticatedRefused {
                    reason: crate::error::AuthRefusal::Unsupported { operation },
                });
            }
            net.check_auth_challenge_ceilings()?;
            let wire = net
                .wire_keys_mut()
                .ok_or(DriverError::AuthenticatedRefused {
                    reason: crate::error::AuthRefusal::NoKeyStore,
                })?;
            let checked = match auth {
                super::wire::Protected::Auth(auth) => wire
                    .publication(auth, config.stream.buffer.stream_id)
                    .map(|_| ()),
                super::wire::Protected::Enc(enc) => wire
                    .enc_publication(enc, Some(config.stream.buffer.stream_id))
                    .map(|_| ()),
            };
            if let Err(error) = checked {
                if error
                    == (DriverError::AuthenticatedRefused {
                        reason: crate::error::AuthRefusal::GenerationChange,
                    })
                {
                    wire.count_generation_refused();
                }
                return Err(error);
            }
        }
        // The channel's `fc` is the strategy (owner item 7, karyos#637):
        // typed roles name the same one, and `max` or `tagged:<group>`
        // without roles runs on a membership with no required or tagged
        // receiver. A tagged group of 0 is no group: refused, not run as
        // `min`.
        let strategy = strategy_of(channel)?;
        if let Some(roles) = &roles {
            crate::membership::check_roles(
                &roles.roles(),
                crate::membership::DEFAULT_MAX_RECEIVERS,
            )
            .map_err(|_| DriverError::InvalidRoles)?;
        }
        let roles = match roles {
            Some(roles) if roles.strategy != strategy => {
                return Err(DriverError::StrategyConflict);
            }
            None if strategy != Strategy::Min => Some(Box::new(PublicationRoles {
                strategy,
                required: Vec::new(),
                tags: Vec::new(),
            })),
            roles => roles,
        };
        // Timed lanes (a schedule ring on every lane): what the software
        // route does not support yet is refused before anything exists.
        let (options, clock) = schedule.unwrap_or_default();
        let timed = (config.stream.buffer.schedule_capacity > 0).then_some(options);
        // An etf declaration serves the etf route only (ADR-0109 point 2).
        if channel.etf.is_some() && !timed.is_some_and(|options| options.route.etf_advance() > 0) {
            return Err(DriverError::TimedNetworkUnsupported {
                reason: crate::error::TimedNetworkUnsupported::EtfWithoutRoute,
            });
        }
        // The etf queue is looked up here alone: a second answer could be none,
        // and the frames would then leave without their time.
        let etf = match timed {
            Some(options) => {
                let liveness = self.config.network.map(|network| {
                    (
                        network.agents.image_liveness_timeout,
                        network.agents.sender_heartbeat_interval,
                    )
                });
                timed_supported(channel, options, liveness, net.backend())?
            }
            None => None,
        };
        // Redundant paths need sockets isolated per interface; without it
        // they are refused and counted, as for subscriptions.
        if !channel.paths.is_empty() && !net.paths_isolated() {
            net.count_paths_refused();
            return Err(DriverError::UnsupportedChannel);
        }
        // A paired path's source address must be this host's before its
        // route is checked, so an unassigned one is named as such
        // (karyos#1043, Codex review of #1230).
        paired_sources_owned(channel, net.backend())?;
        if let Err(error) = super::subscribe::paths_on_distinct_interfaces(channel, net.backend())
            .and_then(|()| {
                super::subscribe::paired_paths_on_distinct_interfaces(channel, net.backend())
            })
        {
            net.count_paths_refused();
            return Err(super::subscribe::path_refusal(
                channel,
                net.backend(),
                error,
            ));
        }
        let (destination, binds) = route(channel, allowlist.is_some())?;
        let max_destinations = net.max_destinations();
        // An allowlist belongs to a dynamic channel only. Its required
        // receiver ids each reserve a destination slot and pending entries
        // (design 3.5; MD-17), so there are at most `max_destinations`.
        let registration = match (&channel.destination, allowlist) {
            (
                Destination::MultiDestination {
                    mode: ControlMode::Dynamic,
                    ..
                },
                Some(allowlist),
            ) => {
                let required = roles
                    .as_ref()
                    .map_or(&[][..], |roles| roles.required.as_slice());
                use crate::sessions::register::{RegistrationConfigError, RegistrationPolicy};
                if required.len() > max_destinations {
                    return Err(DriverError::Registration(
                        RegistrationConfigError::TooManyRequired {
                            required: required.len(),
                            max_destinations,
                        },
                    ));
                }
                // A REGISTER of the other family is dropped at step 1, so
                // an allowlist with no range of `control`'s family admits
                // nobody: refused, not accepted silently (karyos#941 item 7).
                let family = allowlist
                    .ranges()
                    .iter()
                    .any(|range| range.network().is_ipv4() == destination.is_ipv4());
                if !family {
                    return Err(DriverError::Registration(
                        RegistrationConfigError::AllowlistFamily {
                            control: destination,
                        },
                    ));
                }
                let policy = RegistrationPolicy::new(allowlist, destination.is_ipv4())
                    .with_required(required)
                    .map_err(DriverError::Registration)?;
                Some(policy)
            }
            (_, Some(_)) => return Err(DriverError::InvalidConfig),
            (_, None) => None,
        };
        // Each destination of a protected list is bound to its receiver, in
        // order (karyos#649).
        let receivers = match &auth {
            Some(super::wire::Protected::Auth(auth)) => auth.receivers.as_slice(),
            Some(super::wire::Protected::Enc(enc)) => enc.receivers.as_slice(),
            None => &[],
        };
        let destinations =
            destinations_of(channel, required_destinations, receivers, max_destinations)?;
        // Guards and timed lanes are not combined with destinations yet
        // (karyos#630).
        #[cfg(not(test))]
        let guarded_list = false;
        #[cfg(test)]
        let guarded_list = self.guarded_destinations && registration.is_none();
        if (destinations.is_some() || registration.is_some())
            && (guard.is_some() && !guarded_list || timed.is_some())
        {
            return Err(DriverError::UnsupportedChannel);
        }
        let quanta = Lanes::new(&config.quanta).map_err(|_| DriverError::InvalidConfig)?;
        // The channel's `retransmit-window` (owner item 63), fixed here, at
        // channel creation: at most half the term. Its other bounds, nonzero
        // and a multiple of 32, are the URI's.
        // The channel's `path-skew` (owner item 17), validated once here,
        // at channel admission: the URI bounds it to 1 s, and a value built
        // without the URI is held to the driver's own bound.
        let path_skew = skew_ns(channel)?;
        if let Some(window) = channel.retransmit_window {
            let term_length = config.stream.buffer.term_length.get();
            if window > term_length / 2 {
                return Err(DriverError::RetransmitWindowAboveHalfTerm {
                    window,
                    term_length,
                });
            }
        }
        // The channel's `linger` (owner item 16), validated once here, at
        // channel admission; the URI bounds it to 60 s, and a value built
        // without the URI is held to the network's own bound.
        let linger = channel
            .linger
            .map(|linger| {
                u64::try_from(linger.as_nanos())
                    .ok()
                    .filter(|&ns| ns <= crate::net::MAX_PUBLICATION_LINGER)
                    .ok_or(DriverError::InvalidConfig)
            })
            .transpose()?;
        // The incarnation's first term id, drawn on the control path before
        // the publication and its SETUP exist (SPEC §4, initial state; §5),
        // shared by every lane; a failed draw refuses the add.
        let forced = self
            .config
            .network
            .and_then(|network| network.stream_defaults.initial_term_id);
        let mut config = config;
        // A protected datagram is its frames plus its class's envelope
        // (ADR-0086 section 5, ADR-0114 section 11): the log keeps the
        // inner budget, the channel MTU less the envelope, so its frames
        // and fragments fit a datagram of at most the channel MTU. SETUP
        // advertises the channel (wire) MTU, the whole datagram; each side
        // derives its log budget from it locally (H8-13).
        if let Some(protected) = auth {
            config.stream.buffer.mtu = inner_mtu(protected, config.stream.buffer.mtu)?;
        }
        config.stream.buffer.initial_term_id = self.draw_initial_term_id(forced)?;
        let handle = self.add_aggregate_drawn(config)?;
        if let Some(options) = timed
            && let Err(error) = self.time_lanes(&handle, options, clock)
        {
            self.discard_refused(&handle);
            return Err(error);
        }
        let channel = SenderChannel {
            destination,
            destinations,
            binds,
            group_ttl: group_ttl(channel),
            paired: matches!(channel.destination, Destination::PairedPaths { .. }),
            reliable: channel.reliable,
            quanta,
            guard,
            roles,
            retransmit_window: channel.retransmit_window,
            linger,
            path_skew,
            registration,
            auth,
            etf,
        };
        let added = self.attach_sender(&handle, channel, FIRST_INCARNATION, false);
        if let Err(error) = added {
            self.discard_refused(&handle);
            return Err(error);
        }
        Ok(handle)
    }

    /// Applies `options` to every lane of `handle` and allocates its timed
    /// counters, before the sender exists; the settings are fixed from
    /// then on, as once a handle is issued.
    fn time_lanes(
        &mut self,
        handle: &AggregateHandle,
        options: karyos_client::schedule::ScheduleOptions,
        clock: Option<karyos_client::schedule::ScheduleClock>,
    ) -> Result<(), DriverError> {
        for stream in handle.streams() {
            match &clock {
                Some(clock) => {
                    self.schedule_network_stream_with_clock(stream, options, clock.clone())?;
                }
                None => self.schedule_network_stream(stream, options)?,
            }
            self.ensure_timed_counters(stream)?;
            self.stream(stream)?.fix_schedule()?;
        }
        Ok(())
    }

    /// The state of the network publication `aggregate`; `None` when it
    /// is not one, or once it was removed.
    /// [`NetworkPublicationState::Reincarnating`] while it is between
    /// incarnations after a guard reopen.
    #[must_use]
    pub fn network_publication_state(
        &self,
        aggregate: &AggregateHandle,
    ) -> Option<NetworkPublicationState> {
        self.net
            .as_ref()?
            .publication_state(aggregate.registration())
    }

    /// The admission state of the network publication `aggregate`, as its
    /// sender last observed it (owner item 7, karyos#637): `Open`,
    /// `NotJoined` while a configured required receiver has not joined,
    /// `LostRequired` once one is lost, or `EndpointFailed` once every
    /// path's endpoint has failed for good (karyos#1571). `None` before
    /// the sender's first cycle, and for an aggregate that is not a network
    /// publication. It is the last state observed, not a list of transitions:
    /// the membership counters count those. Offers keep the existing outcome
    /// mapping: under `NotJoined` and `LostRequired` the sender stages
    /// nothing, so the publication fills its window and offers answer
    /// `BackPressured`.
    #[must_use]
    pub fn network_publication_admission(
        &self,
        aggregate: &AggregateHandle,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        self.net
            .as_ref()?
            .publication_admission(aggregate.registration())
    }

    /// Whether the endpoint of every path of `subscription` has failed for
    /// good (karyos#1571): if so it receives nothing more and must be removed
    /// and added again to recover. `false` for an unknown subscription or
    /// before the receiver's first cycle, and while a later path that could not
    /// open yet is tried again (karyos#1606). The check runs on the control path.
    #[must_use]
    pub fn network_subscription_endpoint_failed(
        &self,
        subscription: &crate::net::NetworkSubscription,
    ) -> bool {
        self.net
            .as_ref()
            .is_some_and(|net| net.subscription_endpoint_failed(subscription))
    }

    /// Adds the optional destination `destination` to the multi-destination
    /// publication `aggregate` at run time (MD-3; ADR-0082; karyos#630):
    /// it is announced to and joins at the sender's position, and a
    /// receiver there NAKs what it missed. An optional destination moves by
    /// [`EmbeddedDriver::remove_network_destination`] and this. The
    /// sender answers through
    /// [`EmbeddedDriver::take_network_destination_changes`]: refused for a
    /// required destination (fixed at creation), one already present, one
    /// removed less than `image_liveness_timeout` ago (MD-14), or a full
    /// set. A removed destination holds its slot until its removal is
    /// reported, in the sender cycle of the removal: a move at
    /// `max_destinations` answers `Full` until then, and a move retried
    /// after the removal shows in
    /// [`EmbeddedDriver::network_removed_destinations`] finds the slot
    /// free.
    ///
    /// An authenticated or encrypted publication takes no addition: its sender
    /// knows a receiver's key by the receiver id, and the address does not name
    /// one. The call is refused at once for any unicast address, and no answer
    /// follows. The receivers of a dynamic publication still join by their
    /// registration.
    ///
    /// Each destination must be a distinct receiver driver (karyos#1607):
    /// an optional destination pointing to an already-joined receiver
    /// driver adds no second receiver (only a duplicate copy of each
    /// message) and increments `network duplicate receiver`.
    ///
    /// # Errors
    ///
    /// [`DriverError::NetworkUnavailable`], [`DriverError::InvalidConfig`]
    /// for no such active network publication,
    /// [`DriverError::UnsupportedChannel`] for a multicast group,
    /// [`DriverError::DestinationReceiverRequired`] for an authenticated or
    /// encrypted publication (nothing changes),
    /// [`DriverError::EndpointCapacity`] when its endpoint cannot hold one
    /// more route with its queues, counting the additions not answered yet
    /// (karyos#859; retryable once room is freed),
    /// [`DriverError::NetworkBusy`] when the sender's ring is full or
    /// `max_destinations` additions wait for their answer (nothing
    /// changes; retry).
    pub fn add_network_destination(
        &mut self,
        aggregate: &AggregateHandle,
        destination: SocketAddr,
    ) -> Result<(), DriverError> {
        self.net
            .as_mut()
            .ok_or(DriverError::NetworkUnavailable)?
            .change_destination(aggregate.registration(), destination, true)
    }

    /// Removes the optional destination `destination` of the
    /// multi-destination publication `aggregate` at run time (MD-3): it is
    /// sent nothing more, reported as removed by command
    /// ([`EmbeddedDriver::network_removed_destinations`]), and quarantined
    /// before it can be added again (MD-14). A required destination is
    /// never removed (ADR-0082). Answered as
    /// [`EmbeddedDriver::add_network_destination`].
    ///
    /// On an authenticated or encrypted list set by hand this is final: the
    /// destination comes back only with a new publication, as does one that the
    /// sender removed because it was slow or its sends kept failing. A receiver
    /// of a dynamic publication can register again after its quarantine.
    ///
    /// # Errors
    ///
    /// As [`EmbeddedDriver::add_network_destination`], without
    /// [`DriverError::DestinationReceiverRequired`].
    pub fn remove_network_destination(
        &mut self,
        aggregate: &AggregateHandle,
        destination: SocketAddr,
    ) -> Result<(), DriverError> {
        self.net
            .as_mut()
            .ok_or(DriverError::NetworkUnavailable)?
            .change_destination(aggregate.registration(), destination, false)
    }

    /// The sender's answers to the destination changes of `aggregate`,
    /// oldest first (the latest `max_destinations`), taken. Those not taken yet
    /// stay over a reopen of its guard. A newer answer overwrites the oldest one
    /// when none was taken in time:
    /// [`EmbeddedDriver::network_destination_changes_overwritten`] counts them.
    pub fn take_network_destination_changes(
        &mut self,
        aggregate: &AggregateHandle,
    ) -> Vec<(SocketAddr, crate::agents::data::DestinationChange)> {
        self.net
            .as_mut()
            .map(|net| net.take_destination_changes(aggregate.registration()))
            .unwrap_or_default()
    }

    /// How many answers to the destination changes of `aggregate` newer ones
    /// overwrote before [`Self::take_network_destination_changes`] took them
    /// (karyos#1753). The count goes on over a reopen of the guard.
    #[must_use]
    pub fn network_destination_changes_overwritten(&self, aggregate: &AggregateHandle) -> u64 {
        self.net
            .as_ref()
            .map_or(0, |net| net.changes_overwritten(aggregate.registration()))
    }

    /// The destinations the multi-destination publication `aggregate` has
    /// removed, the newest `max_destinations` in order, each with its
    /// reason: an optional destination whose queue was full (MD-7), whose
    /// sends kept faulting (MD-12), or removed by command (MD-3)
    /// (karyos#630). Empty for another publication.
    ///
    /// They stay over a reopen of the guard, together with what the sender of
    /// each later incarnation removes, and
    /// [`DestinationRemoval::sender`](crate::agents::data::DestinationRemoval::sender)
    /// tells the incarnations apart. One that the old sender had not reported
    /// when it ended is among them.
    #[must_use]
    pub fn network_removed_destinations(
        &self,
        aggregate: &AggregateHandle,
    ) -> Vec<crate::agents::data::DestinationRemoval> {
        self.net
            .as_ref()
            .map(|net| net.removed_destinations(aggregate.registration()))
            .unwrap_or_default()
    }

    /// How many removals of `aggregate`'s destinations were overwritten in
    /// [`Self::network_removed_destinations`], which keeps the newest
    /// `max_destinations` (karyos#630).
    ///
    /// The count goes on over a reopen of the guard. The counters of the
    /// publication in the `CnC` file (`network frames sent` and the others) are
    /// of one incarnation: the next one has new cells, which start at 0.
    #[must_use]
    pub fn network_removals_overwritten(&self, aggregate: &AggregateHandle) -> u64 {
        self.net
            .as_ref()
            .map_or(0, |net| net.removals_overwritten(aggregate.registration()))
    }

    /// Guards every lane stream of `handle` with `guard`, unless a
    /// reincarnation already did (`guarded`), and registers the
    /// publication's sender gate with the guard's owner: the spec the
    /// sender's gate is built from. The gate writes `cell`, a new one if there
    /// is none. The streams' guard goes with the
    /// aggregate when it is removed.
    fn guard_lanes(
        &mut self,
        handle: &AggregateHandle,
        guard: Option<NetworkGuard>,
        cell: Option<Arc<AppliedEpoch>>,
        guarded: bool,
    ) -> Result<Option<(GuardSpec, crate::guard_ack::GuardSenderId)>, DriverError> {
        let Some(guard) = guard else {
            return Ok(None);
        };
        for (lane, stream) in handle.streams().enumerate().filter(|_| !guarded) {
            #[cfg(test)]
            if self.guard_lane_fault == Some(lane) {
                return Err(DriverError::GuardWalkerUnavailable {
                    stream: self.stream(stream)?.id,
                    reason: crate::WalkerUnavailable::NoSpareCredit,
                });
            }
            #[cfg(not(test))]
            let _ = lane;
            self.guard_stream(stream, guard.guard, guard.messages, guard.rate)?;
        }
        // The gate reads the policy its lanes publish (R-CORE-21): one slot
        // for the publication, kept across its incarnations.
        let slot = handle.streams().next().and_then(|stream| {
            self.stream(stream)
                .ok()?
                .guarded
                .as_ref()?
                .gate_slot()
                .cloned()
        });
        let slot = match slot {
            Some(slot) => slot,
            None => {
                let slot = Arc::new(crate::shared_words::Words::heap(
                    karyos_sys::rate_policy_slot::SLOT_WORDS,
                ));
                // Published once, by the first guarded lane; the others
                // keep the same slot.
                let mut published = false;
                for stream in handle.streams() {
                    if let Some(guarded) = self.stream(stream)?.guarded.as_mut() {
                        if published {
                            guarded.keep_gate_slot(Arc::clone(&slot));
                        } else {
                            guarded.set_gate_slot(Arc::clone(&slot));
                            published = true;
                        }
                    }
                }
                slot
            }
        };
        // The gate starts from the publication's policy in force, a change
        // or a policy given to its rateless lanes included, not the one it
        // was guarded with (R-CORE-21).
        let rate = handle
            .streams()
            .find_map(|stream| self.stream_ref(stream).ok()?.guarded.as_ref()?.rate);
        // The control bucket holds back the largest of the lanes' reserves,
        // rate and burst apart, so it keeps every lane's (R-CORE-21).
        let reserve = handle
            .streams()
            .filter_map(|stream| self.stream_ref(stream).ok()?.guarded.as_ref()?.reserve)
            .reduce(|a, b| karyos_sys::rate_limit::Rate {
                per_second: a.per_second.max(b.per_second),
                burst: a.burst.max(b.burst),
            });
        // The gate reads word 0: the guard's word in the guard words.
        let (words, index) = self.guards.view(guard.guard)?;
        let word = Arc::new(crate::shared_words::WordAt::new(words, index))
            as Arc<dyn karyos_client::SharedWords>;
        let epoch = self.guards.state(guard.guard)?.epoch;
        // Before the frontier is installed: without room for the sender the publication
        // is refused here, and a reincarnation can be tried again.
        let cell = cell.unwrap_or_default();
        let id = self.register_guard_cell(guard.guard, Arc::clone(&cell))?;
        // The walker records each lane's outcomes by its sender gate's
        // submissions, not at commit.
        let frontier = Arc::new(SubmissionFrontier::new());
        let installed = handle
            .streams()
            .enumerate()
            .try_for_each(|(index, stream)| {
                let lane = u8::try_from(index)
                    .ok()
                    .and_then(|index| Lane::try_new(index).ok())
                    .ok_or(DriverError::InvalidConfig)?;
                if let Some(guarded) = self.stream(stream)?.guarded.as_mut() {
                    guarded.submit_through(Arc::clone(&frontier), lane);
                }
                Ok(())
            });
        if let Err(error) = installed {
            self.guard_senders.forget(id);
            return Err(error);
        }
        // A reincarnation's gate starts empty when it began, the time its
        // handles' rings carry too (R-CORE-21); 0, unknown, is now. A
        // network publication's lanes reincarnate together, in one step
        // (`reincarnate_network`), so its first lane's time is every lane's.
        let empty_since = guarded.then(|| {
            handle
                .streams()
                .find_map(|stream| {
                    self.stream_ref(stream)
                        .ok()
                        .map(|found| found.reincarnated_at)
                })
                .filter(|at| *at != 0)
                .unwrap_or_else(karyos_sys::host_clock::host_monotonic_ns)
        });
        let lease = self.guards.lease(guard.guard);
        Ok(Some((
            GuardSpec {
                word,
                cell,
                epoch,
                rate,
                reserve,
                empty_since,
                policy: Some(slot as Arc<dyn karyos_client::SharedWords>),
                frontier,
                lease,
                handoff_bound: self.config.managed_handoff_bound,
            },
            id,
        )))
    }

    /// Builds the sender's data path over the lanes of `handle` for its
    /// `incarnation`, guards its lanes with the channel's guard (unless a
    /// reincarnation already did, `guarded`), and posts it with the
    /// guard's spec and the receivers' roles.
    pub(crate) fn attach_sender(
        &mut self,
        handle: &AggregateHandle,
        channel: SenderChannel,
        incarnation: u64,
        guarded: bool,
    ) -> Result<(), DriverError> {
        let mut guard_sender = None;
        let posted = self.post_sender(handle, channel, (incarnation, guarded), &mut guard_sender);
        // A sender never posted leaves the close acknowledgement at once,
        // and no gate will ever decide its lanes.
        if posted.is_err()
            && let Some((id, frontier)) = guard_sender
        {
            self.guard_senders.forget(id);
            crate::net::supersede(&frontier, handle.lanes());
        }
        posted
    }

    fn post_sender(
        &mut self,
        handle: &AggregateHandle,
        channel: SenderChannel,
        (incarnation, guarded): (u64, bool),
        guard_sender: &mut Option<(crate::guard_ack::GuardSenderId, Arc<SubmissionFrontier>)>,
    ) -> Result<(), DriverError> {
        let kept = channel.clone();
        let SenderChannel {
            destination,
            destinations,
            binds,
            group_ttl,
            paired,
            reliable,
            quanta,
            guard,
            roles,
            retransmit_window,
            linger: _,
            path_skew,
            registration,
            auth,
            etf,
        } = channel;
        let mut readers = Vec::with_capacity(usize::from(handle.lanes()));
        let mut term = None;
        let mut occupant = self.next_export;
        for stream in handle.streams() {
            let next = occupant
                .checked_add(1)
                .ok_or(DriverError::ExportIdsExhausted)?;
            let target = self.stream(stream)?;
            let config = target.config;
            term.get_or_insert((
                config,
                Alias {
                    session_id: target.session_id,
                    stream_id: target.stream_id,
                },
            ));
            let subscription = target
                .conductor
                .subscribe_as(Role::Required, true, occupant)
                .map_err(|_| DriverError::InvalidConfig)?;
            let mut reader = SenderRead::new(subscription, DEFAULT_CORRUPT_RETRIES)
                .map_err(|_| DriverError::InvalidConfig)?;
            // A reliable lane's retention hold, the floor at `sent -
            // retransmit_window` (quantstratum-docs:
            // karyos/design/retention-floor-optional-receivers.md), as its
            // own occupant, from the reader's registered position; an
            // unreliable lane has none. A full registry refuses the
            // publication; the reader frees the hold on drop, and a hold it
            // refused is freed here.
            let next = if reliable {
                let hold = target
                    .conductor
                    .admit_hold(next, reader.sent_position())
                    .map_err(|_| DriverError::RetentionHoldUnavailable { stream: target.id })?;
                if let Err((_, hold)) = reader.with_hold(hold) {
                    let _ = target.conductor.release_hold(hold);
                    return Err(DriverError::InvalidConfig);
                }
                next.checked_add(1).ok_or(DriverError::ExportIdsExhausted)?
            } else {
                next
            };
            // Unconnected until a receiver's status messages are live
            // (SPEC.md §4): before any client is granted the publication.
            let _ = reader.set_receivers_live(false);
            readers.push(reader);
            occupant = next;
        }
        self.next_export = occupant;
        // Guarded after the sender's readers hold their reservations, so a
        // stream short of spare slots for its walker says so
        // (`GuardWalkerUnavailable`).
        // The gate of a list writes the rows of its destinations too, in the
        // cell that is registered.
        let rows = match (&self.net, &guard, &destinations) {
            (Some(net), Some(_), Some(_)) => Some(Memberships::new(
                u8::try_from(net.max_destinations()).map_err(|_| DriverError::InvalidConfig)?,
            )),
            _ => None,
        };
        let cell = rows.as_ref().map(|rows| Arc::clone(rows.cell()));
        let guard = self.guard_lanes(handle, guard, cell, guarded)?;
        *guard_sender = guard
            .as_ref()
            .map(|(spec, id)| (*id, Arc::clone(&spec.frontier)));
        let (config, alias) = term.ok_or(DriverError::InvalidConfig)?;
        let lane_count = u8::try_from(readers.len()).map_err(|_| DriverError::InvalidConfig)?;
        // The datagram MTU: a protected log holds the inner budget, so its
        // datagrams add the envelope back (ADR-0086 section 5, ADR-0114
        // section 11).
        let wire_mtu = match auth {
            Some(protected) => wire_mtu(protected, config.mtu)?,
            None => config.mtu,
        };
        let publication = |endpoint| Publication {
            endpoint,
            alias,
            identity: Identity {
                driver_id: self.driver_id,
                registration_id: handle.registration(),
                incarnation,
            },
            // `mtu` is the whole datagram's (ADR-0086 section 5, ADR-0114
            // section 11), never the protected log's inner budget (H8-13).
            term: TermParams {
                term_length: config.term_length.get(),
                initial_term_id: config.initial_term_id.get().cast_signed(),
                mtu: wire_mtu,
            },
            lane_count,
        };
        // Timed lanes: each one's tolerance and counter cells, for its
        // sender's timed gate.
        let mut timed = None;
        for stream in handle.streams() {
            let cells = self.timed_counters(stream)?;
            let found = self.stream_ref(stream)?;
            if found.buffer.schedule_ring().is_none() {
                continue;
            }
            let (policies, counters) = timed.get_or_insert_with(|| {
                (
                    Vec::with_capacity(usize::from(handle.lanes())),
                    Vec::with_capacity(usize::from(handle.lanes())),
                )
            });
            let options = found.schedule.unwrap_or_default();
            policies.push(crate::timed_gate::LatePolicy {
                tolerance: options.lateness_tolerance,
                cancel_on_deadline: options.cancel_on_deadline,
                max_horizon: options.max_horizon,
                advance: options.route.etf_advance(),
            });
            counters.push(cells);
        }
        let cells = crate::embedded::stream_network_cells(
            &mut self.counters,
            handle.registration(),
            &crate::agents::PUBLICATION_CELLS,
        );
        let net = self.net.as_mut().ok_or(DriverError::NetworkUnavailable)?;
        // One send endpoint per path, all or nothing. A paired unicast
        // path's interface address that this host does not have is
        // refused, typed (karyos#1043).
        let mut held: Vec<(EndpointId, SocketAddr)> = Vec::with_capacity(binds.len());
        // A publication on the etf route sends from an endpoint of its own,
        // which its etf socket joins (ADR-0109 point 5).
        let etf = etf.filter(|_| timed.is_some());
        for &(bind, to) in &binds {
            let opened = if let Some(etf) = etf {
                net.hold_etf_endpoint(bind, etf)
            } else if paired {
                net.hold_path_endpoint(bind)
            } else {
                net.hold_send_endpoint(bind, group_ttl)
            };
            match opened {
                Ok(endpoint) => held.push((endpoint, to)),
                Err(error) => {
                    for (endpoint, _) in held {
                        net.release_send_endpoint(endpoint);
                    }
                    return Err(error);
                }
            }
        }
        // Checked again on what was opened: an address can have moved since the
        // admission, and a shared endpoint is where it was opened. Paired paths
        // have their check of the routes.
        let paths: Vec<(EndpointId, bool)> = held
            .iter()
            .zip(&binds)
            .map(|((endpoint, _), (bind, _))| (*endpoint, !bind.ip().is_unspecified()))
            .collect();
        if paths.len() > 1 && !paired && !net.paths_apart(paths.iter().copied()) {
            for (endpoint, _) in paths {
                net.release_send_endpoint(endpoint);
            }
            net.count_paths_refused();
            return Err(DriverError::UnsupportedChannel);
        }
        for (endpoint, _) in paths {
            // A trusted publisher on port 0 may move to a new port when a
            // reset finds its port taken: its receivers bind the new source
            // through its ANNOUNCE. An authenticated one may not: a receiver's
            // challenge from the new source would rebind its boot id under a
            // new nonce, which the publisher rule refuses (ADR-0086 section 7),
            // so it fails closed as before; its shared endpoint never moves
            // either. An etf socket joins its endpoint's port: never moved.
            if auth.is_none() && etf.is_none() {
                net.allow_endpoint_move(endpoint);
            } else {
                net.pin_endpoint(endpoint);
            }
        }
        let &(endpoint, _) = held.first().ok_or(DriverError::InvalidConfig)?;
        // The family of every destination: the shared endpoint's own. An
        // endpoint of unknown address is not taken for IPv4: its
        // destinations are refused (plan 157, point 6).
        let ipv4 = net
            .endpoint_address(endpoint)
            .map(|address| address.is_ipv4());
        let max_destinations = net.max_destinations();
        let outbound = if held.len() > 1 {
            Outbound::new_routed(&held, alias, readers, &quanta, wire_mtu, reliable)
        } else {
            Outbound::new(
                endpoint,
                alias,
                destination,
                readers,
                &quanta,
                wire_mtu,
                reliable,
            )
            .and_then(|mut outbound| {
                if let Some(policy) = registration {
                    outbound.set_registration(max_destinations, policy)?;
                } else if let Some(table) = &destinations {
                    outbound.set_table(max_destinations, table, ipv4)?;
                    if let Some(rows) = rows {
                        outbound.set_rows(rows);
                    }
                }
                Ok(outbound)
            })
        };
        let posted = outbound
            .and_then(|mut outbound| {
                if let Some((policies, counters)) = timed {
                    let now = karyos_sys::host_clock::host_monotonic_ns();
                    outbound.set_timed(&policies, counters, now)?;
                    if let Some(etf) = etf {
                        let first = policies.first().copied().unwrap_or_default();
                        outbound.set_etf(etf, first.advance, first.cancel_on_deadline);
                    }
                }
                // Its counters' cells (M2b), dropped with the outbound if
                // it is refused (a dropped cell is reused).
                if let Some(cells) = cells {
                    outbound.set_cells(cells);
                }
                outbound.set_ended(|endpoint| net.ended_before(endpoint));
                if let Some((_, id)) = &guard {
                    let end = Arc::new(crate::agents::ended::SenderEnd::default());
                    let endpoints = outbound.route_endpoints();
                    let endpoints = endpoints.map(|endpoint| net.ended_before(endpoint));
                    let proof = crate::guard_ack::Proof {
                        end: Arc::clone(&end),
                        endpoints: endpoints.collect(),
                    };
                    self.guard_senders.prove(*id, proof);
                    outbound.set_guard_end(id.get(), end);
                }
                outbound.set_retransmit_window(retransmit_window);
                outbound.set_path_skew(path_skew);
                Ok(outbound)
            })
            .map_err(|_| DriverError::InvalidConfig)
            .and_then(|mut outbound| {
                // An authenticated incarnation binds its keys now, checked
                // again against the current view, and its sender seals or
                // sends nothing without them (karyos#648).
                let binding = match &auth {
                    None => None,
                    // An encrypted incarnation likewise (ADR-0114): its
                    // sender sends nothing until an establishment installs
                    // its domain 1 sealer.
                    Some(super::wire::Protected::Enc(enc)) => {
                        outbound
                            .require_enc()
                            .map_err(|_| DriverError::AuthenticatedRefused {
                                reason: crate::error::AuthRefusal::Ambiguous,
                            })?;
                        // Each destination of a manual list keeps the
                        // receiver it is bound to (karyos#649).
                        if let Some(table) = &destinations {
                            outbound.key_destinations(&table.keyed());
                        }
                        let wire =
                            net.wire_keys_mut()
                                .ok_or(DriverError::AuthenticatedRefused {
                                    reason: crate::error::AuthRefusal::NoKeyStore,
                                })?;
                        // A dynamic publication's roster (ADR-0130
                        // decision 1), as for the authenticated class.
                        let roster = enc.receivers.as_slice();
                        let dynamic = match outbound.registration() {
                            Some(policy) => {
                                let off_roster = policy.required().iter().any(|required| {
                                    !roster.iter().any(|entry| entry.receiver_id == *required)
                                });
                                if off_roster || roster.len() > max_destinations {
                                    return Err(DriverError::AuthenticatedRefused {
                                        reason: crate::error::AuthRefusal::PairwiseKey,
                                    });
                                }
                                true
                            }
                            None => false,
                        };
                        Some(wire.enc_publication_binding(enc, &publication(endpoint), dynamic)?)
                    }
                    Some(super::wire::Protected::Auth(auth)) => {
                        outbound
                            .require_auth()
                            .map_err(|_| DriverError::AuthenticatedRefused {
                                reason: crate::error::AuthRefusal::Ambiguous,
                            })?;
                        // Each destination of a manual list keeps the
                        // receiver it is bound to (karyos#649).
                        if let Some(table) = &destinations {
                            outbound.key_destinations(&table.keyed());
                        }
                        let wire =
                            net.wire_keys_mut()
                                .ok_or(DriverError::AuthenticatedRefused {
                                    reason: crate::error::AuthRefusal::NoKeyStore,
                                })?;
                        // A dynamic publication's roster (ADR-0130
                        // decision 1): at most `max_destinations` keys, and
                        // every required receiver id on it.
                        let roster = auth.receivers.as_slice();
                        let dynamic = match outbound.registration() {
                            Some(policy) => {
                                let off_roster = policy.required().iter().any(|required| {
                                    !roster.iter().any(|entry| entry.receiver_id == *required)
                                });
                                if off_roster || roster.len() > max_destinations {
                                    return Err(DriverError::AuthenticatedRefused {
                                        reason: crate::error::AuthRefusal::PairwiseKey,
                                    });
                                }
                                true
                            }
                            None => false,
                        };
                        let binding =
                            wire.publication_binding(auth, &publication(endpoint), dynamic)?;
                        // A remotely guarded incarnation is
                        // admission-pending until the followed guard's word
                        // first reads open, and holds no live incarnation
                        // until then (guards-and-abort.md, step 3).
                        if let Some((_, mirror)) = &binding.follow {
                            if guard.is_some() {
                                return Err(DriverError::AuthenticatedRefused {
                                    reason: crate::error::AuthRefusal::GuardState,
                                });
                            }
                            outbound.guard_remote(crate::agents::data::GuardSpec {
                                word: Arc::clone(mirror) as Arc<dyn karyos_client::SharedWords>,
                                cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
                                epoch: 0,
                                rate: None,
                                reserve: None,
                                empty_since: None,
                                policy: None,
                                frontier: Arc::default(),
                                lease: None,
                                handoff_bound: 0,
                            });
                        }
                        Some(binding)
                    }
                };
                net.add_publication(
                    handle.registration(),
                    publication(endpoint),
                    Box::new(outbound),
                    guard,
                    roles,
                    kept,
                    binding,
                )
            });
        if posted.is_err() {
            for (endpoint, _) in &held {
                net.release_send_endpoint(*endpoint);
            }
            return posted;
        }
        // Its sender serves this incarnation of every lane.
        for stream in handle.streams() {
            self.stream(stream)?.network = crate::embedded::NetworkLane::Sending;
        }
        Ok(())
    }
}

/// Refuses what a timed network publication does not support yet (P2.11
/// PR1), and gives the etf queue of one on the `etf` route.
/// `interface_index` names the interface that has an address.
fn timed_supported(
    channel: &UdpConfig,
    options: karyos_client::schedule::ScheduleOptions,
    liveness: Option<(u64, u64)>,
    backend: &impl karyos_io::backend::driver::Backend,
) -> Result<Option<karyos_io::backend::EtfQueue>, DriverError> {
    timed_supported_with(
        channel,
        options,
        liveness,
        backend.etf_supported(),
        |address| backend.interface_index(address),
    )
}

fn timed_supported_with(
    channel: &UdpConfig,
    options: karyos_client::schedule::ScheduleOptions,
    liveness: Option<(u64, u64)>,
    etf_supported: bool,
    interface_index: impl FnOnce(IpAddr) -> Option<u32>,
) -> Result<Option<karyos_io::backend::EtfQueue>, DriverError> {
    use crate::error::TimedNetworkUnsupported as Unsupported;

    let refused = |reason| Err(DriverError::TimedNetworkUnsupported { reason });
    if !channel.paths.is_empty() {
        return refused(Unsupported::Routed);
    }
    let etf =
        etf_admitted_with(channel, options, etf_supported, interface_index).or_else(refused)?;
    if options.domain == karyos_client::schedule::ClockDomain::Tai {
        return refused(Unsupported::TaiDomain);
    }
    if liveness.is_some_and(|(liveness, heartbeat)| {
        // A lane's last heartbeat can come one interval before its held
        // head: the silence is up to the horizon plus that interval.
        options
            .max_horizon
            .checked_add(heartbeat)
            .is_none_or(|silence| silence >= liveness)
    }) {
        return refused(Unsupported::HorizonPastLiveness);
    }
    Ok(etf)
}

#[cfg(test)]
fn etf_admitted(
    channel: &UdpConfig,
    options: karyos_client::schedule::ScheduleOptions,
    backend: &impl karyos_io::backend::driver::Backend,
) -> Result<Option<karyos_io::backend::EtfQueue>, crate::error::TimedNetworkUnsupported> {
    etf_admitted_with(channel, options, backend.etf_supported(), |address| {
        backend.interface_index(address)
    })
}

/// The etf queue for the `etf` route of `options` on `channel`, `None`
/// without that route, or what refuses it (ADR-0109 points 2 and 5): a
/// declaration and the route go together, on a unicast destination of a
/// backend that supports ETF, with the leaf's `delta` at most the declared
/// advance. The priority's isolation is checked against the driver's other
/// etf publications when the endpoint is held.
fn etf_admitted_with(
    channel: &UdpConfig,
    options: karyos_client::schedule::ScheduleOptions,
    etf_supported: bool,
    interface_index: impl FnOnce(IpAddr) -> Option<u32>,
) -> Result<Option<karyos_io::backend::EtfQueue>, crate::error::TimedNetworkUnsupported> {
    use crate::error::TimedNetworkUnsupported as Unsupported;

    let advance = options.route.etf_advance();
    match (advance, channel.etf) {
        (0, None) => Ok(None),
        (0, Some(_)) => Err(Unsupported::EtfWithoutRoute),
        (_, None) => Err(Unsupported::EtfUndeclared),
        (_, Some(_))
            if !etf_supported || !matches!(channel.destination, Destination::Unicast(_)) =>
        {
            Err(Unsupported::EtfUnavailable)
        }
        (advance, Some(_)) => {
            let queue =
                etf_queue(channel, interface_index).ok_or(Unsupported::EtfDeclarationInvalid)?;
            if u64::from(queue.delta_ns) > advance {
                return Err(Unsupported::EtfDeltaAboveAdvance);
            }
            Ok(Some(queue))
        }
    }
}

/// The etf queue of a publication on the `etf` route (ADR-0109 point 2):
/// the channel's declaration, with the index of the interface that owns
/// the channel's `interface` address. `None` for a declaration a URI could
/// not give (a zero `delta` or one of 2^32 ns or more, no interface
/// address), for the unspecified address, or for an address that no interface of this backend owns;
/// [`etf_admitted_with`] refuses those. The declaration is recorded; only the
/// priority reaches the kernel.
fn etf_queue(
    channel: &UdpConfig,
    interface_index: impl FnOnce(IpAddr) -> Option<u32>,
) -> Option<karyos_io::backend::EtfQueue> {
    let etf = channel.etf?;
    let Some(Interface::Address(address)) = channel.interface else {
        return None;
    };
    // It names no interface. The backend is not asked about it.
    if address.is_unspecified() {
        return None;
    }
    let delta_ns = u32::try_from(etf.delta.as_nanos())
        .ok()
        .filter(|delta| *delta > 0)?;
    Some(karyos_io::backend::EtfQueue::new(
        interface_index(address)?,
        etf.priority,
        delta_ns,
    ))
}

#[cfg(test)]
mod tests;

/// The envelope length of `protected` as an MTU quantity.
fn envelope_mtu(protected: super::wire::Protected) -> Result<u32, DriverError> {
    u32::try_from(protected.envelope_len()).map_err(|_| DriverError::InvalidConfig)
}

/// The log MTU of a `protected` publication on a channel of `mtu`: the
/// channel MTU less its class's envelope (ADR-0086 section 5, ADR-0114
/// section 11). The [`MIN_MTU`](karyos_protocol::network::MIN_MTU) floor
/// applies to `mtu`, the whole datagram SETUP advertises (H8-13); the
/// inner budget must only hold a DATA frame header and one payload byte
/// ([`inner_budget_holds_a_frame`]).
///
/// # Errors
///
/// [`crate::error::AuthRefusal::Mtu`] when `mtu` is below the floor, above
/// [`MAX_ENCRYPTED_MTU`](karyos_protocol::channel::MAX_ENCRYPTED_MTU) on
/// an encrypted channel, or its inner budget holds no frame.
fn inner_mtu(protected: super::wire::Protected, mtu: u32) -> Result<u32, DriverError> {
    let refused = DriverError::AuthenticatedRefused {
        reason: crate::error::AuthRefusal::Mtu,
    };
    if mtu < karyos_protocol::network::MIN_MTU {
        return Err(refused);
    }
    // The encrypted ceiling (ADR-0114 section 11) holds whatever set the
    // MTU, a typed configuration or a URI's network default, not only a
    // URI's `mtu`: above it a DATA frame exceeds the AEAD plaintext bound.
    if matches!(protected, super::wire::Protected::Enc(_))
        && mtu > karyos_protocol::channel::MAX_ENCRYPTED_MTU
    {
        return Err(refused);
    }
    mtu.checked_sub(envelope_mtu(protected)?)
        .filter(|inner| inner_budget_holds_a_frame(*inner))
        .ok_or(refused)
}

/// The inner budget rule of a protected log (H8-13): `inner` holds a
/// DATA frame header and one payload byte, `align_down(inner, 32) > 32`,
/// the condition every log and image of that MTU is built under
/// ([`karyos_sys::sizing::FragmentPlan::new`]). Above the 256-byte wire
/// floor it always holds (172 inner bytes for the encrypted class, 208
/// for the authenticated one).
pub(crate) fn inner_budget_holds_a_frame(inner: u32) -> bool {
    karyos_sys::sizing::FragmentPlan::new(inner, karyos_sys::frame::Flags::NONE).is_ok()
}

/// The datagram MTU of a `protected` publication whose log holds `inner`
/// bytes: the inverse of [`inner_mtu`].
fn wire_mtu(protected: super::wire::Protected, inner: u32) -> Result<u32, DriverError> {
    inner
        .checked_add(envelope_mtu(protected)?)
        .ok_or(DriverError::InvalidConfig)
}
