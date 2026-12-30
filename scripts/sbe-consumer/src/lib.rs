// SPDX-License-Identifier: Apache-2.0

//! A user of `karyos-sbe` with an SBE schema of their own (karyos#1718).
//!
//! It stands outside the workspace, as the user's crate does, and is never
//! published. Its only normal dependency is `karyos-sbe`; its build script takes
//! `ironsbe-codegen` (quantstratum-docs:
//! karyos/reviews/dependency-admission-ironsbe.md, "Amendment of 2026-12-29").
//! `scripts/check-sbe-consumer.sh` writes its manifest, with the version of the
//! generator that `karyos-sbe` takes, and runs its test in each gate.

#![forbid(unsafe_code)]

/// The codecs of `schema.xml`.
pub mod codec {
    use karyos_sbe::ironsbe_core;
    include!(concat!(env!("OUT_DIR"), "/schema.rs"));
}
