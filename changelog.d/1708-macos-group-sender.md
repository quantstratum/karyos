### Fixed

- On macOS a publication to an IPv4 multicast group leaves over the interface that has
  its `interface` address, and so do the NAKs to a control group. Until now they left
  over the interface of the default route. `ttl` takes effect for IPv6 groups too, where
  only 1 could be set (karyos#1708, karyos#1709).
- **Breaking.** On macOS a publication to an IPv6 group whose `interface` is not a
  link-local address is refused with `DriverError::GroupTxUnsupported`: no call finds the
  interface that has the address, and the datagrams could leave over another one. A
  link-local `interface` works with a scope ID in the group, and so does a group without
  `interface`. A link-local address with a value in its second segment, such as
  `fe80:2::1`, is refused too: the kernel overwrites that segment, so the source would be
  another address (karyos#1708).
