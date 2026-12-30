// SPDX-License-Identifier: Apache-2.0

//! Each candidate names the index of a proposal it accepted (karyos#1722):
//! the shared check of `karyos-sim/tests/conformance`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "../../../crates/karyos-sim/tests/conformance/mod.rs"]
mod conformance;

use conformance::{cut_off, received_names_each_proposal};
use karyos_raft_eval::openraft_core::{OpenRaft, OpenRaftBatch16, OpenRaftNoPreVote};
use karyos_raft_eval::raft_rs::{RaftRs, RaftRsBatch16, RaftRsNoPreVote};

#[test]
fn raft_rs_names_the_index_of_each_proposal() {
    received_names_each_proposal::<RaftRs>(cut_off);
    received_names_each_proposal::<RaftRsNoPreVote>(cut_off);
    received_names_each_proposal::<RaftRsBatch16>(cut_off);
}

#[test]
fn openraft_names_the_index_of_each_proposal() {
    received_names_each_proposal::<OpenRaft>(cut_off);
    received_names_each_proposal::<OpenRaftNoPreVote>(cut_off);
    received_names_each_proposal::<OpenRaftBatch16>(cut_off);
}
