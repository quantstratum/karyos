<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-sbe

SBE 1.0 framing and feed adapters for Karyos through IronSBE. Its feed adapters plug into `karyos-feed` for A/B line arbitration, frame messages by their SBE message header, and borrow frames for in place decoding.

This crate is internal to Karyos and unstable in alpha, with no compatibility or API promise. It is not part of the supported API, and any release may change or remove its API. See the [Karyos README](https://github.com/quantstratum/karyos#readme) for the supported API surface.

Third party notices for IronSBE (MIT) and Real Logic's example SBE schemas (Apache-2.0) are in `THIRD-PARTY-NOTICES.md`.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
