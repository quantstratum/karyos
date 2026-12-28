### Fixed

- A publication to an IPv6 multicast group leaves over the interface that has its
  `interface` address. Until now the routing table decided, so on a host with more
  than one interface the datagrams could leave over another network than the
  channel names. The scope ID of an IPv6 group (`group=[ff12::1%5]:40456`) names the
  interface too: a link-local `interface` works with it, and a scope ID in a group
  of wider scope is no longer ignored. A channel whose `interface` and scope ID name
  two interfaces is refused. The interface stays until the endpoint is opened again
  (karyos#1708).
- **Breaking.** An endpoint has to be opened for sends to groups:
  `EndpointRequest` and `SocketsConfig` have `group_tx` (`GroupTx`: the TTL and the
  loopback). Without it, or a joined group, `add_route` refuses a group with
  `RouteError::Unsupported`. The `io_uring` endpoint cannot be opened so and refuses
  every group. A backend obeys `group_tx` or refuses it by name, and the driver
  then answers `DriverError::GroupTxUnsupported` at the add (karyos#1708).
- A multicast address in `endpoint`, in a destination of a multi-destination
  channel, in a paired path, in `control` or in `add_network_destination` is refused
  with `DriverError::UnsupportedChannel`. Such a channel was taken and its receivers
  could not work as documented (karyos#1708).
- A publication to a group has a send endpoint, and so a port and TX slots, apart
  from those of unicast publications on the same interface (karyos#1708).
