### Fixed

- With two drivers on one host, a subscription to a multicast channel with two or more
  `paths` could stay without RTTM samples and without `NAK_REPLY`. Each declared path now
  sends its controls from a socket of its own, bound to the path's address and, where the
  system allows it, to its interface. A socket that fails for good is opened again; if that
  does not succeed in time, only its path is lost (ADR-0158, karyos#1790).
  - **Sockets.** A driver needs one endpoint more for each different pair of address and
    interface among its declared paths, and one less per address family if no channel
    without `paths` uses the control endpoint. The receive endpoints go first: in a table
    that is too small (`AgentConfig::max_endpoints`, 16 by default) a path sends from
    its receive endpoint until there is room.
  - **Firewalls.** These controls leave from ephemeral ports, one for each interface.
  - A channel whose first path has no address is refused with `UnknownInterface` if the
    interface of that path is not known, and with the new `NoInterfaceAddress` if it has
    no primary IPv4 address. A later path like that is counted as a failed path.
  - **An interface that is gone.** The receive endpoint of a path that is reset while its
    interface is gone waits for it. Before, it failed for good, and the subscription had to
    be removed and added again.
