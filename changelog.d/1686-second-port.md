### Fixed

- The conformance suite of the backend contract finds a port for a second endpoint
  also when the first one has port 65535 or one close to it. It searched only
  above the first port, and such a case failed without a fault of the
  backend. (#1686)
