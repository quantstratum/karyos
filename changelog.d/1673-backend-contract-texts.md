### Changed

- Texts of the backend contract, before its version 1.0; no code changes.
  An item that comes back (`ReturnReason`) gives no frame back, as the text said:
  the commit took it. `TxItemOutcome::Submitted` keeps apart when an item is
  submitted, taken by the device and released. `Progress::NotYet` says what the
  driver does over a backend that never ends, and that this is no promise.
  `Seat::close` promises how long the handles of `share_recv` can live, and no
  longer in which duty cycle they go. `SharedRecv::recv_batch` has its rules in
  its own text. Any backend may offer the timed route, not only the sockets one.
  The types that are closed on purpose are all named (karyos#1673).
