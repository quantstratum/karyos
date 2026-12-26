### Changed

- The public enum `agents::endpoints::EndpointError` of `karyos-driver` keeps
  the reason of a backend: `Join` and `Drain` carry the `OpenError`, which the
  driver's error log shows. The new `HalfMissing` stands for a half that gave
  nothing back, and `Endless` for a reset or a retirement that returned more
  items than an endpoint can hold. (#1566)
