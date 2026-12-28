### Fixed

- Retry later subscription paths and NAK control groups that failed with `NetworkBusy` from `Network::duty` (up to 500 attempts at 10 ms intervals) without allocating, stop retrying when the subscription is removed, count non-passing refusals once without retrying, update existing receiver images when a retried control group joins, and expose `network paths missing` (driver-wide sum of unopened later paths; excludes post-open endpoint failures and missing control groups) as a driver CnC gauge (raising `counters_capacity` from 83 to 84) (#1606).
