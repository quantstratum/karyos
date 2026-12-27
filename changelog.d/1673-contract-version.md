### Added

- The contract of a network backend has a version of its own,
  `karyos_io::backend::driver::SERVED_CONTRACT` (`ContractVersion`, `major.minor`),
  now 1.0 and not released yet. `Backend` has the required constant `CONTRACT`: a
  backend names there, in numbers, the version that it is written for. A core
  serves a backend of the same major whose minor is not higher. A build that makes a
  driver over a backend that does not fit fails, with a text that names both
  versions; `cargo check` does not see it. The conformance suite compares the
  backend under test and its peer in the same way, and its report names both
  versions. `--versions` has the field `backend_contract` with the rule
  `exact-major-min-minor` and with `released`, now `false`: until version 1.0 is
  released the contract can change under the same number
  (`SERVED_CONTRACT_RELEASED`). An older `karyos-tools compat` answers `not_covered`
  for it, as for each field that it does not know. (#1673)
