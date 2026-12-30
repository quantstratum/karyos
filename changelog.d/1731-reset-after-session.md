### Fixed

- The close of a guarded publication becomes effective after a reset of its
  endpoint when its session has ended, because the endpoint came back at another
  address or its receiver expired. It stayed applied with work in flight for good,
  since such a publication is not served again. This holds with one path and with
  redundant paths (karyos#1731).
