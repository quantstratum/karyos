### Added

- Backend contract 1.1, not released yet: `EndpointRequest::device` binds a unicast
  endpoint to one interface, so its datagrams leave over it whatever the routing tables
  say, and `Capability::DeviceBinding` says whether it is bound. The sockets backend does
  it on Linux without a privilege; elsewhere, or when the system refuses the right, the
  endpoint has its address alone and reports a fallback. An endpoint that names no address
  gets a primary one of the interface: of global scope if there is one, else of link and then
  of host scope. A backend that does not know the field works as before. The
  driver asks for it for the paths of a multicast channel that declares two or more
  (karyos#1790).
- Backend contract 1.1, not released yet: `Backend::on_interface` says whether an interface
  still exists and has an address, as `OnInterface`: `Yes`, `No`, or `Nowhere` if no
  interface has the address. The driver asks it once a second for each path of a multicast
  subscription with two or more `paths`. At `No` it resets the endpoint of the path, at
  `Nowhere` it shows that the path has no address. The default is `None`, unknown, at which
  nothing happens, so a backend for contract 1.0 works as before. The conformance suite
  checks that the answer is `Yes` or unknown for the interface that an endpoint names
  (karyos#1790).
- Backend contract 1.1, not released yet: `Backend::has_address` says whether an endpoint that
  is opened on an interface and names no address would get one. The driver asks it before it
  adds a path without an address and while such a path waits for one. The default is `None`,
  unknown: the driver then finds out by the open, if its endpoint table has a place
  (karyos#1790).
