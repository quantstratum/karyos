### Fixed

- A multicast subscription whose NAK control group endpoint failed for good gets
  a new one, on each of its paths, and its images use it at once. Before, it ran
  without the group until it was removed and added again: its receivers did not
  hear the NAKs of their peers and sent all their own, while losses were still
  repaired by the NAKs to the publisher. The driver opens the endpoint 10 ms
  after the failure and doubles the pause after each try, up to 1 s, as for the
  endpoint of the `SOLICIT`s. `network_control_join_failures` counts each new
  endpoint that could not open, but not one that waits for an address in use by
  another endpoint of the driver for a moment. For a control endpoint that it
  replaces by itself, the record `EndpointFailed` in the error log says so and no
  longer asks to add the subscription again (karyos#1695).
