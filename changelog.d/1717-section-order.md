### Changed

- A Cluster node writes the sections of a snapshot in one order: by kind,
  and the service's parts by ascending id, so one state gives one sequence of
  bytes. `ClusteredService::restore` gets the parts by ascending id, from the
  node's own disk and from a leader alike, where it got them in the order
  `ClusteredService::snapshot` wrote them.

  **Migration.** A service that finds its parts by id needs no change. One
  that relies on their position must write them by ascending id, or read
  them by id. Snapshots of earlier builds stay readable, and their parts
  come by id too. An earlier build reads the new ones (karyos#1717).

  A leader's snapshot with more than one consensus section is refused before
  it is stored: the order would decide which membership counts.
