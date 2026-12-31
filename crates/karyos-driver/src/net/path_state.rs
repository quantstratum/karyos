// SPDX-License-Identifier: Apache-2.0

//! What the operator can read of each declared path of a multicast subscription
//! (ADR-0158 decision 8): where its controls leave from and why not from a socket on
//! its interface, and whether its RTTM REQUESTs have replies. Two gauges count the paths
//! in each of these states, and a record says when a path enters or leaves one.
//!
//! It is read from what the driver has and from what its agents tell
//! ([`path_health`](crate::agents::path_health)). It changes nothing.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use karyos_io::backend::driver::Backend;
use karyos_io::backend::{BackendEpoch, Capability, CapabilityState};
use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};
use karyos_sys::host_clock::age_ns;

use super::path_table::{PathStage, Sends};
use super::{LATER_PATHS, MAX_PATHS, NetSubscription, Network, NetworkSubscription};
use crate::agents::endpoints::Away;
use crate::agents::path_health::{ControlSendFailures, PathCells, PathRead};
use crate::embedded::StreamTerms;

/// How often the states are looked at: 100 ms.
const INTERVAL: u64 = 100_000_000;

/// Why a declared path has no control socket of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoPathSocket {
    /// The driver is configured without control endpoints.
    Disabled,
    /// The endpoint table has no place for it beside those of the paths that wait for
    /// their receive endpoints (`AgentConfig::max_endpoints`).
    TableFull,
    /// The command ring of an agent was full.
    Busy,
    /// It could not be opened.
    Refused {
        /// The error number of the system, if it gave one.
        errno: Option<i32>,
    },
    /// It was not on the interface of the receive endpoint.
    OtherInterface,
    /// The path has no address, and its interface is not known.
    UnknownInterface,
    /// The path has no address, and its interface has none for it: no primary IPv4
    /// address.
    NoAddress {
        /// The index of the interface.
        interface: u32,
    },
    /// It has one now. The path was established before, and keeps its source until it is
    /// established again.
    StillBound,
}

impl fmt::Display for NoPathSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("the control endpoint is off"),
            Self::TableFull => f.write_str("the endpoint table has no place for a socket"),
            Self::Busy => f.write_str("a command ring is full"),
            Self::Refused { errno: Some(errno) } => {
                write!(f, "its socket could not be opened (os error {errno})")
            }
            Self::Refused { errno: None } => f.write_str("its socket could not be opened"),
            Self::OtherInterface => {
                f.write_str("its socket was not on the interface it receives on")
            }
            Self::UnknownInterface => f.write_str("its interface is not known"),
            Self::NoAddress { interface } => {
                write!(f, "interface {interface} has no address for its socket")
            }
            Self::StillBound => f.write_str("until it is established again from its socket"),
        }
    }
}

/// Why the receive endpoint of a declared path has no socket and waits for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathAway {
    /// The interface of the path is gone, or its address is on none.
    InterfaceGone,
    /// The path has an interface again, and another socket took its port meanwhile.
    PortInUse,
}

impl fmt::Display for PathAway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InterfaceGone => "its interface is gone",
            Self::PortInUse => "its port is in use",
        })
    }
}

/// Why a declared path is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MissingPath {
    /// The driver still tries: its address is in use by an endpoint that closes, or a
    /// command ring was full.
    Waits,
    /// The endpoint table was full (`AgentConfig::max_endpoints`). It is not tried again.
    TableFull,
    /// It has no address, and its interface is not known. It is not tried again.
    UnknownInterface,
    /// It has no address, and its interface has none for it. It is not tried again.
    NoAddress,
    /// It is on the interface of another path, or on an endpoint that the stream has
    /// already. It is not tried again.
    NotApart,
    /// It could not be opened. It is not tried again.
    Refused,
    /// It was there, and its receive endpoint failed for good. It is not opened again: the
    /// subscription has to be removed and added. An image can go on with what it has from
    /// the control socket until its liveness timeout.
    Failed,
}

/// Where the controls of a declared path leave from: its CHALLENGEs, SOLICITs, SMs, NAKs
/// and RTTM REQUESTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathControls {
    /// A socket of its own, bound to this interface.
    Interface(u32),
    /// A socket of its own with the address of the path alone: the routing tables choose
    /// the interface, so the path can seem to work over the link of another one. The
    /// state is that of the device binding, with its reason.
    Address(CapabilityState),
    /// Its receive endpoint, for this reason.
    ReceiveEndpoint(NoPathSocket),
    /// None now: its socket failed for good and is being opened again. A path that was in
    /// a fallback before counts as in it until the new one is there.
    Reopening,
    /// None now, for this reason: nothing leaves, no image is bound here, and the path goes
    /// on when the reason is gone.
    Waits(NoPathSocket),
    /// The receive endpoint of the path has no socket now, for this reason: nothing arrives,
    /// and the driver tries for as long as that lasts. An image keeps its binding meanwhile,
    /// and what it sends from a control socket is still tried: `failures` counts what does
    /// not leave.
    Away(PathAway),
    /// No interface has the address of the path now, or for a path that names none its
    /// interface has no address. Its sockets stay open, and it goes on when the address is
    /// back. Meanwhile what it sends is tried, and `failures` counts what does not leave.
    /// The driver looks once a second.
    NoAddress,
    /// None: the path is not there.
    Missing(MissingPath),
}

/// The state of one declared path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkPathState {
    /// Its place in `paths`, from 0.
    pub path: usize,
    /// Its address, as the channel gives it.
    pub address: IpAddr,
    /// Where its controls leave from.
    pub controls: PathControls,
    /// Its control socket failed for good and is being opened again.
    pub recovering: bool,
    /// When the last RTTM REPLY to a REQUEST of this path was accepted, by the clock of
    /// the driver, in ns; `None`: never. A `NAK_REPLY` does not count, as it can answer
    /// the NAK of another path.
    pub last_reply_ns: Option<u64>,
    /// The REQUESTs that were submitted since then and have no reply. If several
    /// publishers are on the path it is of the one that has not replied for longest.
    pub unanswered: u64,
    /// The path gets data, and a REQUEST submitted at least `image_liveness_timeout` ago
    /// is the oldest since the last reply: routes or a filter can keep the replies away.
    pub without_replies: bool,
    /// The controls that did not leave the endpoint of `controls`, by their error. Paths
    /// that share a socket have them in common, and a new socket begins again.
    pub failures: ControlSendFailures,
}

impl NetworkPathState {
    /// Whether its controls leave from another place than a socket on its interface, or
    /// from none until it has one, or no interface has its address, or nothing arrives until
    /// its receive endpoint has a socket, without the operator having asked for that. Not one
    /// that is [`PathControls::Reopening`], nor one that is not there.
    #[must_use]
    pub const fn in_fallback(&self) -> bool {
        matches!(
            self.controls,
            PathControls::Address(_)
                | PathControls::Waits(_)
                | PathControls::Away(_)
                | PathControls::NoAddress
                | PathControls::ReceiveEndpoint(
                    NoPathSocket::TableFull
                        | NoPathSocket::Busy
                        | NoPathSocket::Refused { .. }
                        | NoPathSocket::OtherInterface
                        | NoPathSocket::UnknownInterface
                        | NoPathSocket::NoAddress { .. }
                        | NoPathSocket::StillBound
                )
        )
    }
}

/// What the agents tell of the paths of a subscription, one cell for each.
pub(super) type Cells = [Option<Arc<PathCells>>; MAX_PATHS];

/// What a subscription keeps of the states of its paths.
#[derive(Debug, Clone, Default)]
pub(super) struct PathStates {
    /// Each path of a multicast channel with two or more has one.
    pub(super) cells: Cells,
    /// Why a later path is not there and not tried again.
    pub(super) missing: [Option<MissingPath>; LATER_PATHS],
    /// The epoch of the receive endpoint of each path in which the last look found that the
    /// path has no address ([`interface_watch`](super::interface_watch)).
    pub(super) no_address: [Option<BackendEpoch>; MAX_PATHS],
    /// Which of the two states each path was in when it was last looked at.
    shown: [Shown; MAX_PATHS],
    /// The state of each path after the last duty cycle.
    #[cfg(test)]
    stages: [Option<PathStage>; MAX_PATHS],
}

/// The states that have a gauge and a record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Shown {
    fallback: bool,
    silent: bool,
}

impl PathStates {
    /// Whether the channel declares its paths: a multicast one with two or more.
    pub(super) fn declared(&self) -> bool {
        self.cells.iter().any(Option::is_some)
    }

    /// The cells of a channel with `paths` paths.
    pub(super) fn new(paths: usize) -> Self {
        let mut states = Self::default();
        for cells in states.cells.iter_mut().take(paths) {
            *cells = Some(Arc::default());
        }
        states
    }
}

/// How many paths are in each state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PathGauges {
    pub(crate) fallback: u64,
    pub(crate) silent: u64,
}

/// A path that entered or left a state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PathChange {
    subscription: NetworkSubscription,
    state: NetworkPathState,
    /// The state is that of its replies, and not that of its source.
    pub(crate) replies: bool,
    entered: bool,
}

impl PathChange {
    #[cfg(test)]
    pub(crate) const fn new(
        subscription: NetworkSubscription,
        state: NetworkPathState,
        (replies, entered): (bool, bool),
    ) -> Self {
        Self {
            subscription,
            state,
            replies,
            entered,
        }
    }

    /// Its key in the error log: the subscription, and then the path with whether it
    /// entered the state.
    pub(crate) fn key(&self) -> [u64; 2] {
        let of = self.subscription;
        let stream = u64::from(of.stream_id.cast_unsigned());
        let path = u64::try_from(self.state.path).unwrap_or(u64::MAX);
        [
            (u64::from(of.endpoint.0) << 32) | stream,
            path.saturating_mul(2) | u64::from(self.entered),
        ]
    }
}

impl fmt::Display for PathChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let NetworkPathState {
            path,
            address,
            controls,
            unanswered,
            ..
        } = self.state;
        write!(f, "path {path} ")?;
        match (self.replies, self.entered) {
            (true, true) => write!(
                f,
                "has data and no reply to {unanswered} RTTM REQUESTs: look at the routes to its \
                 address and at the reverse path filter"
            ),
            (true, false) => f.write_str("has replies again, or no publisher"),
            (false, true) => {
                f.write_str("in a control fallback: ")?;
                match controls {
                    PathControls::Address(state) => {
                        write!(f, "its socket has its address alone, {state:?}")
                    }
                    PathControls::ReceiveEndpoint(reason) => {
                        write!(f, "it sends from its receive endpoint, {reason}")
                    }
                    PathControls::Waits(reason) => write!(f, "it waits, {reason}"),
                    PathControls::Away(reason) => write!(f, "it receives nothing, {reason}"),
                    PathControls::NoAddress => f.write_str("no interface has an address for it"),
                    PathControls::Interface(_)
                    | PathControls::Reopening
                    | PathControls::Missing(_) => Ok(()),
                }
            }
            (false, false) => match controls {
                PathControls::Interface(interface) => {
                    write!(f, "sends from a socket on interface {interface}")
                }
                _ => f.write_str("is in no control fallback any more"),
            },
        }?;
        let stream = self.subscription.stream_id;
        write!(f, "; stream {stream}, address {address}")
    }
}

/// The text of a record, on the stack: the duty cycle writes it without an allocation.
/// What does not fit is cut off.
pub(crate) struct RecordText {
    bytes: [u8; Self::LEN],
    len: usize,
}

impl RecordText {
    /// What the error log keeps of a message. Each text of a [`PathChange`] fits.
    const LEN: usize = karyos_sys::diag::MESSAGE_BYTES;

    pub(crate) fn of(what: impl fmt::Display) -> Self {
        let mut text = Self {
            bytes: [0; Self::LEN],
            len: 0,
        };
        // An error means that the rest was cut off.
        let _ = fmt::Write::write_fmt(&mut text, format_args!("{what}"));
        text
    }

    pub(crate) fn as_str(&self) -> &str {
        let written = self.bytes.get(..self.len).unwrap_or_default();
        std::str::from_utf8(written).unwrap_or_default()
    }
}

impl fmt::Write for RecordText {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        for char in part.chars() {
            let end = self.len.saturating_add(char.len_utf8());
            let Some(place) = self.bytes.get_mut(self.len..end) else {
                // This ends the whole text, so nothing after it is written.
                return Err(fmt::Error);
            };
            let _ = char.encode_utf8(place);
            self.len = end;
        }
        Ok(())
    }
}

/// The address of the path to `config`, as its channel gives it.
fn address_of(config: MulticastConfig) -> IpAddr {
    match config.interface {
        InterfaceSel::Address(address) => address.into(),
        _ => std::net::Ipv4Addr::UNSPECIFIED.into(),
    }
}

impl<T: StreamTerms, B: Backend> Network<T, B> {
    /// The states of the declared paths of `subscription`; none for a channel that
    /// declares none, for one of unicast paths, and for an unknown subscription.
    pub(crate) fn path_states(
        &self,
        subscription: &NetworkSubscription,
    ) -> impl Iterator<Item = NetworkPathState> + '_ {
        let of = (subscription.endpoint, subscription.stream_id);
        self.subscriptions
            .iter()
            .filter(move |entry| !entry.removing && (entry.endpoint, entry.stream_id) == of)
            .flat_map(|entry| (0..MAX_PATHS).filter_map(|path| self.path_state(entry, path)))
    }

    /// The state of the path at `path` of `entry`, if its channel declares it.
    fn path_state(&self, entry: &NetSubscription, path: usize) -> Option<NetworkPathState> {
        let cells = entry.states.cells.get(path)?.as_ref()?;
        let config = match path.checked_sub(1) {
            None => entry.first_multicast?,
            Some(at) => entry.later_routes.get(at).copied().flatten()?.1?,
        };
        let address = address_of(config);
        let Some((receive, _)) = entry.group_path(path) else {
            let at = path.checked_sub(1)?;
            let why = entry.states.missing.get(at).copied().flatten();
            return Some(NetworkPathState {
                path,
                address,
                controls: PathControls::Missing(why.unwrap_or(MissingPath::Waits)),
                recovering: false,
                last_reply_ns: None,
                unanswered: 0,
                without_replies: false,
                failures: ControlSendFailures::default(),
            });
        };
        let PathRead {
            last_reply,
            unanswered,
            silent,
            on_receive,
        } = cells.read();
        let socket = entry.sockets.get(path)?;
        let recovering = socket
            .endpoint
            .is_some_and(|own| self.control_recovery.is_recovering(own));
        let away = self.endpoints.away(receive).map(|why| match why {
            Away::InterfaceGone => PathAway::InterfaceGone,
            Away::PortInUse => PathAway::PortInUse,
        });
        let noted = entry.states.no_address.get(path).copied().flatten();
        let no_address = noted.is_some() && noted == self.endpoints.epoch(receive);
        // What the receiver was told last comes before what it tells of its images.
        let waits = |why: &NoPathSocket| PathStage::without_socket(*why) == PathStage::Waits;
        let controls = match (away, socket.endpoint, socket.refused) {
            _ if self.endpoints.has_failed(receive) => PathControls::Missing(MissingPath::Failed),
            (Some(why), ..) => PathControls::Away(why),
            (None, None, Some(why)) if waits(&why) => PathControls::Waits(why),
            _ if no_address => PathControls::NoAddress,
            (None, Some(_), _) if on_receive => {
                PathControls::ReceiveEndpoint(NoPathSocket::StillBound)
            }
            (None, Some(own), _) => self.socket_controls(own),
            (None, None, why) => PathControls::ReceiveEndpoint(why.unwrap_or(NoPathSocket::Busy)),
        };
        let from = match PathStage::of(controls).row().sends {
            Sends::Receive => receive,
            Sends::Socket | Sends::Nothing | Sends::AsBefore => socket.endpoint.unwrap_or(receive),
        };
        Some(NetworkPathState {
            path,
            address,
            controls,
            recovering,
            last_reply_ns: last_reply,
            unanswered,
            without_replies: silent,
            failures: self.links.send_faults.read(from),
        })
    }

    /// Each duty cycle of each test moves the declared paths as the table says.
    #[cfg(test)]
    pub(super) fn check_path_stages(&mut self) {
        for index in 0..self.subscriptions.len() {
            for path in 0..MAX_PATHS {
                let entry = &self.subscriptions[index];
                let state = self.path_state(entry, path).filter(|_| !entry.removing);
                let now = state.map(|state| PathStage::of(state.controls));
                let held = &mut self.subscriptions[index].states.stages[path];
                if let (Some(from), Some(to)) = (std::mem::replace(held, now), now) {
                    assert!(
                        from.leads_to(to),
                        "path {path} went from {from:?} to {to:?}"
                    );
                }
            }
        }
    }

    /// What the control socket `own` is bound to, as it reports it.
    fn socket_controls(&self, own: crate::agents::EndpointId) -> PathControls {
        let mut known = self.endpoints.capabilities();
        let Some((_, capabilities)) = known.find(|(id, _)| *id == own) else {
            // It failed for good and reports nothing any more.
            return PathControls::Reopening;
        };
        match capabilities.state(Capability::DeviceBinding) {
            // One that is bound and does not name the interface has the one asked for.
            CapabilityState::Active => PathControls::Interface(
                capabilities
                    .interface
                    .unwrap_or_else(|| self.socket_device(own)),
            ),
            state => PathControls::Address(state),
        }
    }

    /// The interface that the control socket `own` was asked for; 0 if none.
    fn socket_device(&self, own: crate::agents::EndpointId) -> u32 {
        let mut sockets = self.subscriptions.iter().flat_map(|entry| &entry.sockets);
        let held = sockets.find(|socket| socket.endpoint == Some(own));
        held.and_then(|socket| socket.device).unwrap_or(0)
    }

    /// Looks at the states of all declared paths at `now`, at most every [`INTERVAL`]
    /// and at once after an add, and gives `each` one that entered or left a state.
    /// Returns how many are in each, if it looked. Nothing allocates.
    pub(crate) fn watch_path_states(
        &mut self,
        now: u64,
        mut each: impl FnMut(PathChange),
    ) -> Option<PathGauges> {
        let due = std::mem::take(&mut self.path_states_due);
        if !due && age_ns(now, self.path_states_seen) < INTERVAL {
            return None;
        }
        self.path_states_seen = now;
        let mut gauges = PathGauges::default();
        for index in 0..self.subscriptions.len() {
            for path in 0..MAX_PATHS {
                let Some(entry) = self.subscriptions.get(index).filter(|it| !it.removing) else {
                    break;
                };
                let Some(state) = self.path_state(entry, path) else {
                    continue;
                };
                let subscription = NetworkSubscription {
                    endpoint: entry.endpoint,
                    stream_id: entry.stream_id,
                };
                let before = entry.states.shown.get(path).copied().unwrap_or_default();
                let reopens = state.controls == PathControls::Reopening;
                let now = Shown {
                    fallback: state.in_fallback() || (reopens && before.fallback),
                    silent: state.without_replies,
                };
                gauges.fallback = gauges.fallback.saturating_add(u64::from(now.fallback));
                gauges.silent = gauges.silent.saturating_add(u64::from(now.silent));
                let shown = self
                    .subscriptions
                    .get_mut(index)
                    .and_then(|entry| entry.states.shown.get_mut(path));
                let Some(shown) = shown else {
                    continue;
                };
                let was = std::mem::replace(shown, now);
                for (replies, was, entered) in [
                    (false, was.fallback, now.fallback),
                    (true, was.silent, now.silent),
                ] {
                    if was != entered {
                        each(PathChange {
                            subscription,
                            state,
                            replies,
                            entered,
                        });
                    }
                }
            }
        }
        Some(gauges)
    }
}
