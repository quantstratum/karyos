### Changed

- Query `DriverBackend` (`owns_address`, `path_interface`, `etf_supported`, `interface_index`, unstable until R-CORE-26) for redundant-path and ETF channel admission instead of opening sockets or reading `/proc` directly in `net::publish` and `net::subscribe`.
