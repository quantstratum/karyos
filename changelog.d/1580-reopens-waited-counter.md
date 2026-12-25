### Added

- The driver counter `endpoint reopens waited` counts the resets of a network
  endpoint that found their own port in use and had to wait for it, once per
  reset, whether the port was free in time or not. A wait that ends well leaves
  no entry in the error log, so this is where an operator sees it. The
  smallest `counters_capacity` that a driver accepts goes from 82 to 83.
  (#1580)
