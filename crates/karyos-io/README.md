<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-io

Backend traits, the sockets backend, hardware timestamps and timed transmission; the uring and xdp features add the other backends.

This crate is internal to Karyos and unstable in alpha, with no compatibility promise; depend on the `karyos` facade instead.

One part has a promise of its own: the network backend contract, in `karyos_io::backend`. It has a version, 1.0, and a backend written for it keeps building and working over every release that serves the same major. That version is not the one of this crate.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
