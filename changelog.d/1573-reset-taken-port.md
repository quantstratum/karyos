### Fixed

- A reset of a network endpoint could lose it for good when the program started
  another process at that moment: the child holds a copy of the closed socket
  until its `exec`, so the port was still in use, and the driver took that as a
  final failure. The driver now tries the port again for up to one second, and
  the publications and subscriptions on the endpoint go on. A port that another
  program really holds still ends in a failure, and the error log says how long
  the driver tried. An endpoint that nobody needs any more while it waits is
  gone at once. In the same way, adding a publication or subscription at an
  address whose last one was removed less than a second ago is now refused with
  the retryable `DriverError::NetworkBusy` while the port is still in use,
  instead of `DriverError::NetworkEndpoint`. (#1573)
