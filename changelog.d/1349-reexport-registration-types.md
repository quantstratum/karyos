### Added

- `karyos-trace` re-exports `NetSide`, `Lane` and `LayoutError` from `karyos-protocol` and lists them in its supported alpha surface, so a crate that depends only on `karyos-trace` can register every journal exactly: both sides of `TraceReport::add_network_source`, any lane of `TraceReport::add_subscriber_source` and `TraceReport::out_of_scope` (built with `Lane::try_new`, whose refusal is `LayoutError::InvalidLane`), without a direct `karyos-protocol` dependency or a lane-zero `Default` workaround (karyos#1349).
