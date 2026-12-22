### Added

- The conformance suite holds the semantic target ledger contract of ADR-0139 (`crates/karyos-ffi/conformance/FORMAT.md`, marker `semantic-target-ledger: 1`): how a runner that wraps the Rust crates validates the whole suite, accounts for every scenario and obligation against a reviewed coverage manifest, and how a release gate derives the result again. A reference runner and gate with a failing control for each error are in `crates/karyos-ffi/tests/support/`.
- Eight semantic scenarios, `op.cluster.*`, one for each Cluster `call` scenario that has a meaning above the C ABI, with seven more `cluster.*` ops and arguments for `cluster.open`, so a binding over the Rust crates can prove its Cluster client through its public API. Every runner that offers the feature `cluster` runs them from step B4.
- The index row `poll handler on the calling thread`, pending until an op takes a handler (karyos#1475).
