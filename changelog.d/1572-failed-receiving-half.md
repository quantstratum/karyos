### Fixed

- When the receiving half of a network endpoint failed, for example because an
  administrator destroyed its socket (`ss -K` on Linux), the driver did not
  notice: nothing arrived on that address any more, for a subscription or for a
  publication's status messages, without an error, until the driver restarted.
  The driver now resets the endpoint, whichever half receives the error, also
  with receive shards (at most once per second, and less often while it fails
  again), and records it in the error log (`EndpointHalfFailed`, code 14).
  (#1572)
