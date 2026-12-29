// SPDX-License-Identifier: Apache-2.0

//! Backend traits, the sockets backend, hardware timestamps and timed transmission; the `uring` and `xdp` features add the other backends.
//!
//! That is the planned scope from `quantstratum-docs: karyos/SPEC.md` §14.
//! Implemented so far: the backend-agnostic types and traits of
//! `karyos/design/sockets-backend.md` sections 3.1 to 3.7 ([`backend`]),
//! the sockets system call seam with its scripted test double, the sockets
//! endpoint state machine over that seam and its implementations over
//! `rustix` on Linux and `std::net` with three options of `rustix` on macOS
//! ([`sockets`]); lane
//! selection at submission ([`lanes`]); and, on Linux behind the `uring`
//! and `xdp` features, the `io_uring` datagram backend and the AF_XDP
//! copy-mode backend (`uring`, `xdp`).
//!
//! Published on crates.io because `karyos-driver` and `karyos-archive`
//! depend on it. It is internal to Karyos and unstable in alpha, with no
//! compatibility promise, and not supported surface. The supported API, as
//! the Karyos README lists it: the `karyos` facade, `karyos-client`,
//! `karyos-archive` and the analysis surface of `karyos-trace`, and the C
//! ABI under its own `0.y.z` rule; `karyos-cluster-sim` is the public
//! simulation surface of the Cluster. Depend on the `karyos` facade rather
//! than on this crate.
//!
//! One part has a promise of its own: the network backend contract, which
//! [`backend::driver`] describes. It has a version, and a backend written for it
//! keeps building and working over every release that serves the same major.

/// Counts this test binary's allocations, for the data calls that must not
/// allocate (`karyos_sys::alloc_count`).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

pub mod backend;
pub mod lanes;
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "the libc calls rustix has no API for (multicast-all off, the etf route's error queue recvmsg), behind a safe interface under the joint libc record (SPEC.md §14; owner items 12 and 29)"
)]
mod linux_sys;
#[cfg(target_os = "linux")]
pub mod netlink;
pub mod sockets;
#[cfg(test)]
mod test_skip;
#[cfg(any(feature = "uring", feature = "test-hooks", test))]
pub mod uring;
#[cfg(any(feature = "xdp", feature = "test-hooks", test))]
pub mod xdp;
