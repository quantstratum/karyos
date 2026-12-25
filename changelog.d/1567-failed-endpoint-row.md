### Fixed

- After a network endpoint failed for good, for example because another socket
  took its port during a reset, the driver gave the dead endpoint to the next
  publication or subscription on the same address: it sent or received nothing,
  without an error, until the driver restarted. The next one now opens a new
  endpoint. A publication whose endpoints have all failed reads the new
  `NetworkPublicationState::EndpointFailed`, and the driver's error log records
  each failed endpoint with its reason (`EndpointFailed`, code 13). Publications
  and subscriptions that used it must be removed and added again.
  `NetworkPublicationState` is now `#[non_exhaustive]`, so a `match` on it in
  another crate needs a wildcard arm. (#1567)
