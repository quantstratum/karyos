### Changed

- The traits `TxHalf` and `RxHalf` of `karyos_io::backend::driver` have a new
  required method, `failure`, with which the driver finds a half that stopped,
  and `RxHalf` has another, `shared_recv_failed`, for an error that a handle of
  `share_recv` received (ADR-0146 rule 12). A box of a half is a half, and the
  seats of the sockets backend are boxes. `Seat::close` now says that such a
  handle can still live when the half closes. In `karyos-driver`, the functions that send on one
  endpoint, such as `ControlRoutes::send` and `Outbound::serve`, take any
  `TxHalf` instead of `SocketsTx`. No behaviour changes, and the backend traits
  stay unstable until the contract has a version (R-CORE-26). (#1566)
