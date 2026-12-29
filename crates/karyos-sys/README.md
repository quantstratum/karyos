<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-sys

Shared memory mappings, AtomicBuffer, rings, broadcast buffer, counters, seqlock slots, TSC and NUMA placement.

This crate is internal to Karyos and unstable in alpha, with no compatibility promise; depend on the `karyos` facade instead.

Three items have a promise of their own, as part of the network backend contract of `karyos-io`: `log_buffer::ReadLease`, `log_buffer::LeaseCopyError` and `host_clock::host_monotonic_ns`. They change with a version of that contract only.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
