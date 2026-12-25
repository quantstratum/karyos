### Fixed

- `Endpoints` now retries a `reopen` that encounters `EADDRINUSE` on the
  endpoint's own fixed/pinned port across duty cycles for up to 500 ms before
  failing with `EndpointError::ReopenTimedOut`, preventing a child process
  between `fork` and `exec` from causing a permanent endpoint loss. (#1573)
- `Network::open_send_endpoint` returns retryable `DriverError::NetworkBusy` on
  `EADDRINUSE` within the 500 ms post-retire window for a recently retired
  fixed-port address. (#1573)
