### Fixed

- `UringTx::reap` and `XdpEndpoint::poll_completions` now loop in `REAP` (64) stack-buffered chunks up to `budget.datagrams()` instead of capping at a single 64-completion reap per poll cycle (karyos#1628).
