### Changed

- The network driver of `karyos-driver` asks a backend that answers
  `Progress::NotYet` to a reset or a retirement again in the next duty cycle,
  until it is done or gives an error (rule 5 of ADR-0145). Before, that answer
  failed the endpoint for good. The endpoint keeps its address meanwhile, and
  waiting counts as no work. Sockets never answer it. (#1566)
