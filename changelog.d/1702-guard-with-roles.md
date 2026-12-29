### Added

- `EmbeddedDriver::add_guarded_network_publication_with_roles` adds a network
  publication that has a guard and whose receivers have roles. Once its sender has
  applied a close it permits no new submission, whichever receivers have joined, and
  the close is effective when the outstanding work has drained. A message that still
  waits for its first submission, for a required receiver for example, ends as
  `Aborted`. The incarnation after a reopen has the same roles. Protected channels
  take no roles, so they are refused. The documentation of each call that adds a
  network publication now says whether it takes a `NetworkGuard`, and what a host
  does for several destinations, which take none yet. That of the client says that
  its commands carry none (karyos#1702).
