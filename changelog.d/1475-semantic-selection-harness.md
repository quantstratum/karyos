### Added

- Added a test-only semantic conformance selection and accountancy harness in `crates/karyos-ffi/tests/` that validates all 78 suite files statically, keeps ABI-layer `call` scenarios out of semantic execution, and verifies semantic outcomes and index-row coverage against explicit manifests. The conformance suite, ABI reference runner, and library production code are unchanged.
