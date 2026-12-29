### Fixed

- The conformance suite of the backend contract waits for the agents of a driver as
  long as the limit of the harness allows when it closes the driver. It waited one
  second, so a case could fail on a loaded host although the backend had done nothing
  wrong (karyos#1715).
