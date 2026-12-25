### Fixed

- While a network endpoint failed for good but a half of it was still out, a new
  publication or subscription on its address could get the dying endpoint, or an
  address in use as a final error. It is now refused with `NetworkBusy`, and
  succeeds once the failed endpoint has gone. Over sockets, a half that never
  comes back keeps the address busy until the driver closes. (#1566)
