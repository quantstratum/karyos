### Changed

- A network endpoint that retires, is being reset or fails for good makes an add
  at its address wait only if both can be on the same interface: a multicast
  group on another interface is not refused with `NetworkBusy`. This holds over a
  backend that isolates paths (`Backend::isolates_paths`), such as the sockets of
  Linux. Over any other one, such as the portable sockets, the add still waits.
  The public `agents::endpoints::Endpoints::reserved` of `karyos-driver` takes the
  multicast configuration of the add. (#1566)
- An `etf` publication whose priority on the interface is held only by an
  endpoint that fails for good or is about to retire is refused with
  `NetworkBusy`, so the caller tries again, and not with `EtfPriorityShared`.
  (#1566)
