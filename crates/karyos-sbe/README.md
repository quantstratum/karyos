<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-sbe

SBE 1.0 framing and feed adapters for Karyos through IronSBE. Its feed adapters plug into `karyos-feed` for A/B line arbitration, frame messages by their SBE message header, and borrow frames for in place decoding.

For a schema of your own, generate the codecs in your build script with `ironsbe-codegen` `=0.9.1`, the version that matches this release, and bring `karyos_sbe::ironsbe_core` into scope beside them. Your crate then needs no direct dependency on `ironsbe-core`. The documentation of that module has the example.

This crate is internal to Karyos and unstable in alpha, with no compatibility or API promise. It is not part of the supported API, and any release may change or remove its API. See the [Karyos README](https://github.com/quantstratum/karyos#readme) for the supported API surface.

Third party notices for IronSBE (MIT) and Real Logic's example SBE schemas (Apache-2.0) are in `THIRD-PARTY-NOTICES.md`.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
