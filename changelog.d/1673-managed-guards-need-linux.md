### Changed

- A network publication that names a managed guard is refused on every system but Linux
  with `DriverError::ManagedRouteUnsupported`, whatever the backend answers to
  `Backend::supports_managed_guards`. The gate of such a guard has a clock on Linux
  alone and lets nothing through elsewhere, so over a backend that answers `true` there
  the publication was added and never sent. The sockets backend is not affected: it
  answers `false` there (karyos#1673).
