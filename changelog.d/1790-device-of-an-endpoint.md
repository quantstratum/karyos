### Added

- Backend contract 1.1, not released yet: `EndpointRequest::device` binds a unicast
  endpoint to one interface, so its datagrams leave over it whatever the routing tables
  say, and `Capability::DeviceBinding` says whether it is bound. The sockets backend does
  it on Linux without a privilege; elsewhere, or when the system refuses the right, the
  endpoint has its address alone and reports a fallback. A backend that does not know the
  field works as before. The driver does not ask for it yet (karyos#1790).
