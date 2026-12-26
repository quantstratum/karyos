### Added

- An operator sees that a publisher moved to another port. A publisher on port 0
  whose port another socket takes during a reset goes on at a new one, and a
  receiver behind a firewall that knows only the old port is then lost later,
  without a hint at the cause. The driver counter `endpoint ports moved` counts
  each such move, and the error log has a record with the old and the new
  address, with the new code `EndpointPortMoved` (18). The smallest
  `counters_capacity` that a driver accepts goes from 83 to 84. For Rust
  programs that drive the endpoint table themselves, `EndpointEvent` has the new
  variant `Moved`: a `match` that names every variant no longer compiles until
  it names this one too. (#1636)
