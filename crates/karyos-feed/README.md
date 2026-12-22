<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-feed

Pure A/B arbitration for external exchange feeds. An `Arbiter` merges two feed lines into one ordered stream, repairs messages missing on one line from the other, and reports gaps when both lines miss a sequence. It has no socket, no Karyos subscription, and no clock, and a steady cycle does not allocate.

This crate is internal to Karyos and unstable in alpha, with no compatibility or API promise. It is not part of the supported API, and any release may change or remove its API. See the [Karyos README](https://github.com/quantstratum/karyos#readme) for the supported API surface.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
