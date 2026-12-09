// SPDX-License-Identifier: Apache-2.0

//! The C ABI of Karyos (quantstratum-docs: karyos/SPEC.md §10.2, ADR-0053,
//! ADR-0067; karyos/design/ffi-gap-analysis.md).
//!
//! The crate has no public Rust API: its interface is the C symbols
//! `include/karyos.h` declares. `unsafe` is denied in the crate and
//! expected only in the boundary module `abi`, which turns each pointer and
//! length into a checked safe value before the safe modules see it.
//!
//! Built: the ABI version, the status codes and their text, the bounded
//! handle tables and the panic boundary (F1); clients (F2); publications
//! and subscriptions (F3, F4); and the Archive's client with replay and
//! the Cluster client, at ABI 0.1.10 (`include/karyos.h`).
//!
//! Its Rust items are internal to the Karyos workspace and unstable in
//! alpha, with no compatibility promise; its C ABI is supported under its
//! own `0.y.z` rule.

#![deny(unsafe_code)]

#[expect(
    unsafe_code,
    reason = "the C ABI boundary: exported symbols and raw pointer arguments (ADR-0053)"
)]
mod abi;
mod api;
mod boundary;
pub mod c_header;
#[expect(
    dead_code,
    reason = "the other handle kinds get their tables from F3 on"
)]
mod handles;
mod status;
mod threads;

#[cfg(test)]
mod header;
#[cfg(test)]
mod test_drivers;
