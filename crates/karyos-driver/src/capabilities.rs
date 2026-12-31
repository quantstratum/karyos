// SPDX-License-Identifier: Apache-2.0

//! Each network endpoint's effective capabilities in the CnC, for tools
//! (SPEC §16.8; `quantstratum-docs:
//! karyos/design/management-agent-gap-analysis.md`, M3).
//!
//! - **Cells.** Each endpoint in the table has one gauge per entry of
//!   [`LABELS`], keyed by participant kind [`KIND_ENDPOINT`] and its
//!   instance id (`key2`), stream and lane zero. The conductor allocates
//!   them when it first sees the endpoint, rewrites them when the endpoint
//!   reopens at a new capability epoch, and frees them when the endpoint
//!   leaves the table or the network closes. It is their only writer.
//! - **States.** A capability's gauge holds [`state_code`]: the state in
//!   bits 7 to 0 (0 not requested, 1 active, 2 fallback, 3 unavailable),
//!   the reason in bits 15 to 8 (0 none, 1 not built, 2 platform, 3 library
//!   API, 4 unsupported, 5 denied, 6 probe failed, 7 below request, 8
//!   unverified, 9 inconclusive) and the reason's detail in bits 63 to 32:
//!   the OS error number, or the effective value below the request.
//!   The numbers are those of [`karyos_io::backend::gauges`].
//! - **Without a gauge.** The path MTU, which a route has, the `io_uring` ring
//!   and the AF_XDP socket have no field in the snapshot and no gauge here. A
//!   state that a backend sets for them changes no gauge, and a fallback of
//!   theirs is not counted (R-CORE-28).
//! - **Degradations.** `capability fallback` counts, once per endpoint
//!   epoch, every capability with a gauge whose state is a fallback; `capability
//!   missing` counts opens and reopens refused because a required
//!   capability was not active. Unrequested capabilities the platform
//!   lacks are reported in their gauges and counted in neither.
//!
//! - **One read.** An endpoint's gauges are written together, inside a
//!   sampling pass on its `capability pass` cell ([`PASS_LABEL`], same
//!   keys): odd while the conductor writes them, even after, with the
//!   Release fences of `begin_pass` and `end_pass`. A reader takes them as
//!   one with `karyos_sys::counters::read_pass` over that cell
//!   (management-agent-gap-analysis.md, M6b;
//!   `karyos_client::capabilities` reads them so).
//!
//! Allocation happens only when an endpoint appears; a steady duty cycle
//! compares epochs and writes nothing.

use karyos_io::backend::{CapabilityState, gauges};
use karyos_io::sockets::endpoint::CapabilitySnapshot;
use karyos_sys::counters::{Counter, CounterKeys, KIND_ENDPOINT};

use crate::agents::EndpointId;
use crate::counters::{DriverCounters, Event, TYPE_GAUGE};
use crate::net::PathGauges;

/// The label of an endpoint's pass cell, its gauges' seqlock epoch.
pub(crate) const PASS_LABEL: &str = "capability pass";

/// The label of the gauge of channels to a group whose paths are not all on
/// interfaces of their own now, or cannot be told apart (karyos#1711).
pub(crate) const NOT_APART_LABEL: &str = "network channels with paths not apart";

/// The label of the gauge of declared paths whose controls do not leave from a socket on
/// their interface (ADR-0158 decision 8).
pub(crate) const PATHS_IN_FALLBACK_LABEL: &str = "network paths in a control fallback";

/// The label of the gauge of declared paths that get data and no RTTM REPLY (ADR-0158
/// decision 8). One whose link is down gets no data and is not among them.
pub(crate) const PATHS_WITHOUT_REPLIES_LABEL: &str = "network paths without replies";

/// An endpoint's capability gauges, in [`values`] order.
pub(crate) const LABELS: [&str; 20] = [
    "capability epoch",
    "capability platform",
    "capability copy mode",
    "capability queue assignment",
    "capability max datagram",
    "capability observation points",
    "capability clock granularity",
    "capability dont fragment",
    "capability tx batch",
    "capability rx batch",
    "capability gso",
    "capability gro",
    "capability kernel stamps",
    "capability hardware stamps",
    "capability busy poll",
    "capability user observations",
    "capability send buffer",
    "capability recv buffer",
    "capability send buffer bytes",
    "capability recv buffer bytes",
];

/// The states of `snapshot`'s capabilities, in the order of their labels.
fn states(snapshot: &CapabilitySnapshot) -> [CapabilityState; 11] {
    [
        snapshot.dont_fragment,
        snapshot.tx_batch,
        snapshot.rx_batch,
        snapshot.gso,
        snapshot.gro,
        snapshot.kernel_stamps,
        snapshot.hardware_stamps,
        snapshot.busy_poll,
        snapshot.user_observations,
        snapshot.send_buffer.state,
        snapshot.recv_buffer.state,
    ]
}

/// The gauges of `snapshot`, in [`LABELS`] order. Platform 1 is Linux, 2
/// macOS; copy mode 1 is staged; queue assignment 1 is kernel selected, 2
/// backend assigned; observation points has bit 0 for send return and bit 1 for receive
/// return; a buffer's bytes are 0 when the platform does not report them.
/// The numbers are those of [`gauges`].
fn values(snapshot: &CapabilitySnapshot) -> [u64; LABELS.len()] {
    let [
        dont_fragment,
        tx_batch,
        rx_batch,
        gso,
        gro,
        kernel_stamps,
        hardware_stamps,
        busy_poll,
        user_observations,
        send_buffer,
        recv_buffer,
    ] = states(snapshot).map(state_code);
    [
        u64::from(snapshot.epoch.get().get()),
        gauges::platform(snapshot.platform),
        gauges::copy_mode(snapshot.copy_mode),
        gauges::queue_assignment(snapshot.queue_assignment),
        u64::from(snapshot.max_datagram),
        u64::from(snapshot.observation_points.send_return)
            | u64::from(snapshot.observation_points.recv_return) << 1,
        snapshot.clock.granularity_ns,
        dont_fragment,
        tx_batch,
        rx_batch,
        gso,
        gro,
        kernel_stamps,
        hardware_stamps,
        busy_poll,
        user_observations,
        send_buffer,
        recv_buffer,
        u64::from(snapshot.send_buffer.effective.unwrap_or(0)),
        u64::from(snapshot.recv_buffer.effective.unwrap_or(0)),
    ]
}

/// `state` as a gauge (module documentation, States).
pub(crate) fn state_code(state: CapabilityState) -> u64 {
    let (code, reason) = gauges::state(state);
    let (reason, detail) = reason.map_or((0, 0), gauges::reason);
    u64::from(code) | u64::from(reason) << 8 | u64::from(detail) << 32
}

/// The capabilities of `snapshot` that run on a fallback.
fn fallbacks(snapshot: &CapabilitySnapshot) -> u64 {
    let count = states(snapshot)
        .iter()
        .filter(|state| matches!(state, CapabilityState::Fallback(_)))
        .count();
    // At most the 11 capabilities: it fits.
    u64::try_from(count).unwrap_or(0)
}

/// One endpoint's cells.
#[derive(Debug)]
struct EndpointCells {
    id: EndpointId,
    /// The capability epoch the cells show.
    epoch: u32,
    /// The pass cell and its last even value.
    pass: Option<Counter>,
    passes: u64,
    cells: Vec<Option<Counter>>,
    /// Seen in the current sync.
    seen: bool,
}

/// Every endpoint's cells, and the endpoint table's counts published:
/// `capability missing`, `endpoint reopens waited` and `endpoint ports
/// moved`; and the gauges [`NOT_APART_LABEL`], [`PATHS_IN_FALLBACK_LABEL`] and
/// [`PATHS_WITHOUT_REPLIES_LABEL`].
#[derive(Debug, Default)]
pub(crate) struct CapabilityCells {
    endpoints: Vec<EndpointCells>,
    /// The gauge of [`NOT_APART_LABEL`], with a network and room for it.
    not_apart: Option<Counter>,
    /// What it shows.
    channels_not_apart: u64,
    /// The gauges of [`PATHS_IN_FALLBACK_LABEL`] and [`PATHS_WITHOUT_REPLIES_LABEL`].
    in_fallback: Option<Counter>,
    without_replies: Option<Counter>,
    missing: u64,
    reopens_waited: u64,
    ports_moved: u64,
}

impl CapabilityCells {
    /// The cells of a driver with a network, before it has an endpoint: the gauges
    /// alone.
    pub(crate) fn of_network(counters: &mut DriverCounters) -> Self {
        Self {
            not_apart: counters.allocate_keyed(TYPE_GAUGE, NOT_APART_LABEL, CounterKeys::DRIVER),
            in_fallback: counters.allocate_keyed(
                TYPE_GAUGE,
                PATHS_IN_FALLBACK_LABEL,
                CounterKeys::DRIVER,
            ),
            without_replies: counters.allocate_keyed(
                TYPE_GAUGE,
                PATHS_WITHOUT_REPLIES_LABEL,
                CounterKeys::DRIVER,
            ),
            ..Self::default()
        }
    }

    /// Brings the cells in line with `snapshots`, the endpoint table's
    /// current epochs, and publishes its counts: `missing`, the refused
    /// opens, `reopens_waited`, the resets that waited for their port, and
    /// `ports_moved`, the resets that took a new one (control path, each
    /// conductor duty cycle).
    pub(crate) fn sync<'a>(
        &mut self,
        counters: &mut DriverCounters,
        snapshots: impl Iterator<Item = (EndpointId, &'a CapabilitySnapshot)>,
        missing: u64,
        reopens_waited: u64,
        ports_moved: u64,
    ) {
        for endpoint in &mut self.endpoints {
            endpoint.seen = false;
        }
        for (id, snapshot) in snapshots {
            let epoch = snapshot.epoch.get().get();
            match self.endpoints.iter_mut().find(|cells| cells.id == id) {
                Some(cells) => {
                    cells.seen = true;
                    if cells.epoch != epoch {
                        cells.epoch = epoch;
                        cells.write(counters, snapshot);
                    }
                }
                None => {
                    let keys = CounterKeys {
                        kind: KIND_ENDPOINT,
                        participant: u64::from(id.0),
                        ..CounterKeys::DRIVER
                    };
                    let pass = counters.allocate_keyed(TYPE_GAUGE, PASS_LABEL, keys);
                    let cells = LABELS
                        .iter()
                        .map(|label| counters.allocate_keyed(TYPE_GAUGE, label, keys))
                        .collect();
                    let mut cells = EndpointCells {
                        id,
                        epoch,
                        pass,
                        passes: 0,
                        cells,
                        seen: true,
                    };
                    cells.write(counters, snapshot);
                    self.endpoints.push(cells);
                }
            }
        }
        let mut index = 0;
        while let Some(endpoint) = self.endpoints.get(index) {
            if endpoint.seen {
                index += 1;
            } else {
                let gone = self.endpoints.swap_remove(index);
                gone.free(counters);
            }
        }
        if let Some(delta) = missing.checked_sub(self.missing).filter(|delta| *delta > 0) {
            counters.add(Event::CapabilityMissing, delta);
            self.missing = missing;
        }
        if let Some(delta) = reopens_waited
            .checked_sub(self.reopens_waited)
            .filter(|delta| *delta > 0)
        {
            counters.add(Event::EndpointReopensWaited, delta);
            self.reopens_waited = reopens_waited;
        }
        if let Some(delta) = ports_moved
            .checked_sub(self.ports_moved)
            .filter(|delta| *delta > 0)
        {
            counters.add(Event::EndpointPortsMoved, delta);
            self.ports_moved = ports_moved;
        }
    }

    /// Publishes `channels`, those whose paths are not all on interfaces of their
    /// own (karyos#1711).
    pub(crate) fn set_not_apart(&mut self, channels: u64) {
        if self.channels_not_apart == channels {
            return;
        }
        self.channels_not_apart = channels;
        if let Some(gauge) = &self.not_apart {
            gauge.set(channels);
        }
    }

    /// Publishes how many declared paths are in each state.
    pub(crate) fn set_path_states(&mut self, paths: PathGauges) {
        for (gauge, count) in [
            (&self.in_fallback, paths.fallback),
            (&self.without_replies, paths.silent),
        ] {
            if let Some(gauge) = gauge {
                gauge.set(count);
            }
        }
    }

    /// Frees every endpoint's cells and the gauges (the network closed).
    pub(crate) fn close(&mut self, counters: &mut DriverCounters) {
        let gauges = [
            &mut self.not_apart,
            &mut self.in_fallback,
            &mut self.without_replies,
        ];
        for gauge in gauges.into_iter().filter_map(Option::take) {
            counters.free(gauge);
        }
        for endpoint in self.endpoints.drain(..) {
            endpoint.free(counters);
        }
    }
}

impl EndpointCells {
    /// Writes `snapshot` into the gauges inside one pass (module
    /// documentation, One read) and counts its fallbacks.
    fn write(&mut self, counters: &DriverCounters, snapshot: &CapabilitySnapshot) {
        // Checked: 2^63 passes of one endpoint never come; at the end the
        // gauges are written without a pass.
        let odd = self.passes.checked_add(1);
        let even = odd.and_then(|odd| odd.checked_add(1));
        if let (Some(pass), Some(odd)) = (&self.pass, odd) {
            pass.begin_pass(odd);
        }
        for (cell, value) in self.cells.iter().zip(values(snapshot)) {
            if let Some(cell) = cell {
                cell.set(value);
            }
        }
        if let (Some(pass), Some(even)) = (&self.pass, even) {
            pass.end_pass(even);
            self.passes = even;
        }
        let fallbacks = fallbacks(snapshot);
        if fallbacks > 0 {
            counters.add(Event::CapabilityFallback, fallbacks);
        }
    }

    fn free(self, counters: &mut DriverCounters) {
        for cell in self
            .pass
            .into_iter()
            .chain(self.cells.into_iter().flatten())
        {
            counters.free(cell);
        }
    }
}

#[cfg(test)]
mod tests;
