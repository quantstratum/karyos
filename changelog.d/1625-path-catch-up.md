### Fixed

- A publication over several paths sent at most one datagram per lane and cycle
  on a path that had fallen behind. On a socket whose send buffer another
  publication kept full, the path fell further behind and was taken out of use.
  Now it sends there all that it still holds, at most eight datagrams per lane
  and cycle, as long as they find room. For that,
  `RoutedLaneSender::catch_up` of `karyos-io` takes a budget as a new
  parameter. (#1625)
