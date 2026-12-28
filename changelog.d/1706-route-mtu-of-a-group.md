### Fixed

- On Linux the sockets backend measures the route MTU of a multicast group over the
  interface that carries the endpoint's datagrams. Until now it measured over the
  one that the routing table prefers. On a host with interfaces of different MTU a
  publication could be refused with `PathTooSmall` although its datagrams fit, or
  accepted although they do not; then its first send that is too large faults the
  queue. IPv4 and IPv6 groups were affected, and publications that name their
  interface by its address. Unicast routes are measured as before (karyos#1706).
