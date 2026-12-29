### Fixed

- The `ttl` of a multicast channel takes effect. Until now it was read and not used:
  everything left with a TTL or hop limit of 1. A publication sends SETUP, data,
  heartbeats and repairs to its group with it, and a subscription its NAKs to a NAK
  control group. Channels that name a `ttl` above 1 now reach further than the local
  network. Publications with different values have send endpoints of their own, and
  subscriptions control endpoints of their own on the same port. A second
  subscription of one stream with another `ttl` is refused if it has a control group
  (`DriverError::MulticastTtlMismatch`) (karyos#1709).
- `NetworkConfig::multicast_loopback`, and `multicast_loopback` in the `[io]` table of
  the `karyosd` configuration file, say whether what the driver sends to groups can
  also reach receivers on its own host. The default is `true`, as before. With
  `false`, subscriptions on the host get nothing of its multicast publications, and
  its receivers do not see each other's NAKs on a control group. The loopback
  interface is an exception: what is sent over it always comes back to the host. The
  setting is for backends whose device cannot give a sender its own multicast back
  (karyos#1709).
