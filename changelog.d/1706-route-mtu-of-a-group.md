### Fixed

- On Linux the sockets backend measures the route MTU of a multicast group with the
  multicast interface and the bound address of the endpoint. Until now it measured
  over the interface that the routing table prefers. On a host with interfaces of
  different MTU a publication could be refused with `PathTooSmall` although its
  datagrams fit, or accepted although they do not; then its first send that is too
  large faults the queue. IPv4 and IPv6 groups were affected, and publications that
  name their interface by its address. Unicast routes are measured as before. As
  before, the measurement does not see a routing rule that looks at the source port
  (karyos#1706).
