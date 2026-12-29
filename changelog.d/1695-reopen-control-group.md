### Fixed

- A multicast subscription whose NAK control group endpoint failed for good gets
  a new one, on each of its paths, and its images use it at once. Before, it ran
  without the group until it was removed and added again: its receivers did not
  hear the NAKs of their peers and sent all their own, while losses were still
  repaired by the NAKs to the publisher. The driver opens the endpoint 10 ms
  after the failure and doubles the pause after each try, up to 1 s, as for the
  endpoint of the `SOLICIT`s. A new endpoint that fails later than 1 s after the
  receiver was told of it begins again at 10 ms. `network_control_join_failures`
  counts each of these tries that fails, except one that finds the address in use
  by another endpoint of the driver for a moment. At the add of a subscription it
  counts every failure, as before. For a control endpoint that it replaces by
  itself, the record `EndpointFailed` in the error log says so and no longer asks
  to add the subscription again (karyos#1695).
- A new endpoint for `SOLICIT`s that fails before the receiver was told of it
  goes on from the pause it had, twice as long. It began again at 10 ms
  (karyos#1695).
- A NAK control group has an endpoint of its own also where another subscription
  of the driver receives data from the same group and port. With
  `multicast_loopback` off and the same TTL they shared one, and that
  subscription received nothing. The receiver now knows a control group endpoint
  from its first poll on, so nothing that comes there is read as other traffic.
  Where the host has no room for a second socket on the port, as outside Linux,
  the later of the two is refused or runs without the group (karyos#1695).
- On Linux the endpoint of a NAK control group is bound to its group, so it no
  longer takes the unicast datagrams of its port. Where a subscription receives
  data on that port, whatever its group, the replies of the publisher could end
  there and were dropped. An image whose loss could no longer be repaired then
  did not learn of it: it asked for the data without end and did not close. A
  backend that answers `InvalidConfig` to such an address is asked again for the
  unspecified one, and there the replies can still be lost. After any other error
  it is not asked again at once (karyos#1695).
- The text of `EndpointRequest::local` says that the driver may ask for the
  address of the group for a membership. This explains the contract of the
  backends and does not change it (karyos#1695).
