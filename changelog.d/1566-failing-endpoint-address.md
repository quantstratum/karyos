### Fixed

- While a network endpoint failed for good but a half of it was still out, a new
  publication or subscription on its address could get the dying endpoint, or an
  address in use as a final error. It is now refused with `NetworkBusy`, and
  succeeds once the failed endpoint has gone. A half that never comes back keeps
  the address busy until the driver closes; step 6 of ADR-0145 will bound that
  wait. Two adds do not answer `NetworkBusy`: a later path of a subscription and
  a NAK control group at such an address are left out for the life of the
  subscription, and counted as a failed path and a failed join. (#1566)
