### Changed

- Query `DriverBackend` (`owns_address`, `path_interface`, `etf_supported`, `interface_index`, unstable until R-CORE-26) for redundant-path and ETF channel admission instead of opening sockets or reading `/proc` directly in `net::publish` and `net::subscribe`. A backend that answers `true` to `isolates_paths` must now answer `path_interface` (and `owns_address` for paired paths), or its redundant paths are refused.
