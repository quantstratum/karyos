### Fixed

- Retry later subscription paths and NAK control groups that failed with `NetworkBusy` from `Network::duty` (up to 500 attempts at 10 ms intervals) without allocating, stop retrying when the subscription is removed, update existing receiver images when a retried control group joins, and expose `network paths missing` as a driver CnC gauge (raising `counters_capacity` from 83 to 84) (#1606).
