### Added

- Added an opt-in Cluster diagnostic that stops and reopens three child
  processes. It checks which requests survived a leader failure or a
  full restart, then verifies that retries apply each request once.
  It records results as JSON Lines using schema version 3. The test
  sends `SIGKILL` between completed operations and does not simulate
  power loss (karyos#1487, karyos#15).
