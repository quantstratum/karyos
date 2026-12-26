### Fixed

- Pass `ReturnReason` through `karyos_io::lanes::Left::Returned(ReturnReason)` so the data agent advances its sent frontier and removal end tracking when a datagram is returned because the link is down or its next hop is unresolved (`LinkDown`, `NeighbourUnresolved`, `NeighbourTableFull`), while keeping `Cancelled`, `QueueClosed`, and `Reset` out of the frontier and keeping the guard gate treating returned heads as unsent (karyos#1634).
