// SPDX-License-Identifier: Apache-2.0

//! The safe implementations behind `abi`: each takes checked Rust values
//! and answers a handle, a value or a [`Failure`](crate::status::Failure).

pub(crate) mod archive;
pub(crate) mod client;
pub(crate) mod clock;
pub(crate) mod cluster;
#[cfg(feature = "test-hooks")]
pub(crate) mod cluster_harness;
pub(crate) mod conflated;
pub(crate) mod driver;
pub(crate) mod outcomes;
pub(crate) mod publication;
pub(crate) mod subscription;
