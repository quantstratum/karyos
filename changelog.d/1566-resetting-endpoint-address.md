### Changed

- While a network endpoint is being reset, a new publication or subscription on
  its address that cannot share it is refused with `NetworkBusy`, so the caller
  tries again. Before, it could get an address in use as a final error, although
  the endpoint may be gone after the reset. One that can share the endpoint
  still joins it. This also holds for sockets, for the short time of a reset.
  (#1566)
