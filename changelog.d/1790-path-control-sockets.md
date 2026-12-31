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
    no primary IPv4 address, also when the endpoint table is full. A later path like that is
    counted as a failed path. If the address goes later, the path ends and waits for one.
  - **An interface that is gone.** When the interface of a path is deleted, or another one
    has its address, the driver sees it within about a second and resets the receive endpoint
    of the path and that of its NAK control group. They wait until there is an interface
    again, also one with another index under the same name, and the path comes back there.
    The other paths go on. Meanwhile they do not hold their port: a channel of another group
    can have it, and if it still does when the interface is back, the path waits for the port.
    Before, nothing noticed it, and an endpoint that was reset in the
    meantime failed for good: the subscription had to be removed and added again. This is
    for Linux with the sockets backend, and for the paths of a subscription; the endpoints
    of a publication do not follow yet (karyos#1813).
  - **An address that is gone.** While no interface has the address of a path, nothing is
    reset: the path shows `NoAddress`, also when a route leads to that address over the same
    interface, and goes on when the address is back.
