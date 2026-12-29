### Changed

- Texts of the backend contract, before its version 1.0; no behaviour changes.
  Three rules ask less of the driver or of a backend than before. A later minor can
  ask the backend which interface has an address, and over one that does not answer
  the operating system is asked as today (`isolates_paths`,
  `EtfQueue::interface`). The pause between two rounds of a stop and how the driver
  counts a `detach_bound` are no longer promised, only that this wait never fails
  an endpoint before the bound has passed. A backend that borrows keeps its leases as it likes:
  `LeaseLedger` is one way and no part of the contract. Besides, the text names
  every closed type, the items that stand outside `karyos_io::backend`, and
  `karyos_sys::host_clock::host_monotonic_ns` as the clock of the handoff times
  (karyos#1673).
- The conformance suite of the backend contract has one more case: an endpoint that
  was not opened for the timed route opens no timed queue, and its other queues
  refuse a send time and `drain_etf` (karyos#1673).
