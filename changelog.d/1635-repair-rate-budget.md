### Fixed

- Track returned-unsent datagram ranges per lane in `GuardGate` and pass repairs inside those ranges through `GuardGate`'s rate limiter in `RepairPath::serve_routes` so no datagram leaves for the first time outside the guard's rate budget (holding the repair job at its cursor until the budget refills), while repairs of already-sent datagrams remain free of the budget (karyos#1635).
