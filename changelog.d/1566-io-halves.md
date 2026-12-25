### Added

- `karyos_io::backend::driver` has the traits `TxHalf` and `RxHalf`: the calls
  that the driver's agents make on the two halves of an endpoint beyond
  `TxBackend` and `RxBackend`. The sockets halves implement them.
  `SubmissionId::new`, `TxTicket::new`, `TxReport::writer`,
  `ReportWriter::push` and `RxDatagram::new` are public, so a backend in
  another crate can issue tickets, fill reports and lend datagrams.
  `CapabilitySnapshot` and the types of its fields moved to that module and
  stay available in `sockets::endpoint`. All of it is unstable until the
  backend contract has a version (R-CORE-26). No behaviour changes. (#1566)
