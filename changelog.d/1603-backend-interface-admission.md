### Changed

- Query `DriverBackend` (`owns_address`, `interface_index`, `route_interface`, `etf_supported`, unstable until R-CORE-26) for redundant-path and ETF channel admission instead of opening sockets or reading `/proc` directly in `net::publish` and `net::subscribe`.
