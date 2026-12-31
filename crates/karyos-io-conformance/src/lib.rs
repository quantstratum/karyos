// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of the network backend contract
//! ([`karyos_io::backend::driver::Backend`]; `quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`;
//! karyos#1566), with public items of the other crates only.
//!
//! The user of the suite gives a [`Harness`]: it makes the backend, names
//! the addresses, says which faults it can cause, and sets the limit of every
//! wait. [`Suite::run`] runs every case; [`Suite::names`] and
//! [`Suite::run_one`] let each case have a process of its own, for a backend
//! that starts only once in a process: no case makes a second one. Its peer is
//! then a backend of another type, or [`Harness::reaches_peer`] says why there is
//! none. The suite writes nothing to standard output. A case never panics: it
//! gives an [`Outcome`]. One that needs a fault or a peer which the harness does
//! not have is [`Outcome::NotRun`], with the [`Need`] and the reason, and never
//! passes.
//!
//! A case for a rule that came with a later minor is in the suite only for a
//! backend that is written for that minor.
//!
//! These parts of the contract have no case yet:
//!
//! - that `failure` of a half stays the first one;
//! - a report that is not empty when a call gets it;
//! - a commit of a frame that was claimed before the link went down;
//! - `share_recv` and `shared_recv_failed`;
//! - `submit_borrowed`, and how long a backend that borrows keeps a lease;
//! - a queue with the timed route: a case shows only that an endpoint without the
//!   route refuses one, and none what `drain_etf` tells and `tai_now_ns` reads;
//! - that the numbers of the interfaces are true (`interface_index`,
//!   `route_interface`): which interface has an address and which one leads to a
//!   destination, that two interfaces have two numbers, and that all addresses of one
//!   have the same. The suite has one address, sees that its number is not 0, and
//!   compares it with the one that an endpoint names;
//! - that `owns_address` is `false` only for an address that no interface has;
//! - that `on_interface` is `No` for an interface that is gone or no longer has the
//!   address, and `Nowhere` for an address that no interface has: a case shows only that it
//!   is neither for the address and the interface of an open endpoint;
//! - that `has_address` is `Some(false)` for an interface without one: a case shows only
//!   that it is not for the interface of the address of the suite;
//! - that `etf_supported` fits what an open with the timed route answers, and that
//!   `EtfQueue::interface` has the number that the backend gave;
//! - that the driver refuses a publication with the `etf` route before it opens
//!   anything when `etf_supported` is `false`;
//! - what the driver does with these answers: which channels with redundant paths it
//!   refuses, on Linux and elsewhere (`isolates_paths`);
//! - what the text leaves to the driver: how long it pauses between two rounds of a
//!   stop (`Progress::NotYet`), how it counts a `detach_bound`, and what it does with
//!   redundant paths to a group that it cannot tell apart, when it adds the channel
//!   or after a reset (`CapabilitySnapshot::interface`);
//! - what a datagram to a group is on the wire, as the suite has one address and
//!   joins nothing: that it leaves over the interface that has the local address,
//!   with this address as its source and with the TTL and the loopback of
//!   `group_tx`, for the whole epoch; and that it fails, and takes no other
//!   interface, when that one can no longer send;
//! - that the index which a backend names for groups is that of this interface:
//!   the suite sees that there is one and that it is not 0, also after a reset;
//! - what the binding to an interface does on the wire: that nothing leaves over
//!   another one, or arrives from one, when the routes change or the interface is
//!   lost; that an endpoint without an address gets one of this interface; and that a
//!   request for an interface that does not exist, or with a group or the timed route
//!   too, is refused;
//! - what an endpoint that joins a group names as its interface: that of the join, or
//!   none if the backend cannot find it, and never a guess;
//! - how such an endpoint sends to this group and to others: with the TTL and the
//!   loopback of the join, and over its interface when the membership selects one;
//! - a scope ID in the local address or in a group, also after a reset;
//! - that no join is needed or made to send to a group;
//! - that an event releases each item which its flush reported with
//!   `Release::Deferred`, and that only one does;
//! - a submitted item whose operation is cancelled or fails before the device read
//!   it: that its release is no proof of a send can only be read;
//! - how a flush reports a burst that the device takes in part, and which cause it
//!   names for the first item that stays;
//! - an endpoint that is dropped with an item which its gate permitted and which
//!   stayed pending: the suite looks at items that were denied or never offered, as
//!   it cannot make a device refuse one;
//! - what a dropped endpoint sends after the case has looked, its drop after a real
//!   error of the backend, and a half that closes on another thread meanwhile;
//! - a gate that panics, in the check or when it learns of a handoff;
//! - an observation on another clock than the base clock of the endpoint;
//! - frames in flight at a close: that a reset names one of them is no failure,
//!   and neither is that it names none;
//! - what a counter of the backend means: a half that counts twice in a total, or
//!   not at all, is not seen, only a total that falls;
//! - when the kernel or the device takes a datagram: a backend that promises
//!   bounded handoffs for managed guards and reads `t1` too early is not seen,
//!   and neither is a handoff that it keeps to itself when a send fails;
//! - that there is room for a new endpoint after a refused join, or after the end
//!   of the only one: without another endpoint the backend can lack the evidence
//!   for it, so these cases look at the address alone.
//!
//! [`cable::Cable`] is a backend in memory without any socket, over which
//! the suite tests itself.
//!
//! Internal to the Karyos workspace and not published. The contract has a promise
//! of its own, and the suite has none: it can change in any release.

pub mod cable;
mod carry;
mod ends;
mod halves;
mod harness;
mod late;
mod rig;
mod step;
mod suite;
mod watched;

pub use harness::{Fault, Harness, Need};
pub use suite::{CaseResult, Outcome, Report, Suite, UnknownCase};
