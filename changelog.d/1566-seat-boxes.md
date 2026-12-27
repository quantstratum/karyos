### Changed

- The traits `TxHalf` and `RxHalf` of `karyos_io::backend::driver` have the
  required method `failure`, with which the driver finds a half that stopped,
  and `RxHalf` has another, `shared_recv_failed`, for an error that a handle of
  `share_recv` received (ADR-0146 rule 12). A box of a half is a half, and the
  seats of the sockets backend are boxes. `Seat::close` now says that such a
  handle can still live when the half closes, and when the driver drops it. In
  `karyos-driver`, the functions that send, such as `ControlRoutes::send`,
  `Outbound::serve` and `RepairPath::serve_routes`, take any `TxHalf` instead of
  `SocketsTx`. No behaviour changes, and the backend traits stay unstable until
  version 1.0 of the contract is released (R-CORE-26). (#1566)
