### Added

- The network driver of `karyos-driver` keeps to
  `karyos_io::backend::driver::Backend::detach_bound` (rule 6 of ADR-0145): an
  endpoint whose half its agent does not give back in that time fails for good
  with the new `EndpointError::DetachBound`, and its address becomes free. The
  default, and the sockets backend, have no bound, so nothing changes for them.
  (#1566)
