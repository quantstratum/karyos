### Added

- Added a test-only semantic conformance selection and accountancy harness in `crates/karyos-ffi/tests/` that validates every scenario file of the suite statically (86 in this release), keeps ABI-layer `call` scenarios out of semantic execution, and verifies semantic outcomes and index-row coverage against explicit manifests. The conformance suite, ABI reference runner, and library production code are unchanged.
