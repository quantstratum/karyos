### Added

- The conformance suite tests a poll's handler above the C ABI: the ops
  `subscription.poll_handler` and `cluster.poll_handler` take a handler that
  keeps its items, polls its own object or fails, and six scenarios check
  the inner poll's status, the failure that reaches the caller, what later
  polls deliver, and the calling thread. A binding that ships a handler
  offers `poll-handler` or `cluster-poll-handler`, and its manifest must
  name `ships` for that feature, which the manifest's review checks. The
  release gate takes one spelling of a driver's artifact digest and only
  printable ASCII in its revision, so no driver counts twice (karyos#1475).
