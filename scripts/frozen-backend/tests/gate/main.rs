// SPDX-License-Identifier: Apache-2.0

//! The frozen backend in use: the conformance suite, a driver, and on Linux a
//! daemon. This is the integration of somebody else's backend, which may follow
//! the core (ADR-0147 rules 8 and 10): the contract does not cover it.

mod counters;
#[cfg(target_os = "linux")]
mod daemon;
mod driver;
mod suite;

/// Both ways to get the values of a sender to groups that names none give the same.
#[test]
fn a_sender_to_groups_has_one_default() {
    use frozen_backend::words::GROUP_TX;
    assert_eq!(karyos_io::backend::driver::GroupTx::default(), GROUP_TX);
}
