### Added

- `EmbeddedDriver::add_guarded_network_publication_with_roles` adds a network
  publication that has a guard and whose receivers have roles. After its sender
  has applied a close, no DATA, repair, EOS or SETUP leaves, whichever receivers
  have joined; what waited for a required receiver ends as `Aborted`. The incarnation
  after a reopen has the same roles. The documentation of each call that adds a
  network publication now says whether it takes a guard, and what a host does for
  several destinations, which take none yet. It also says that a client cannot ask
  for a guard (karyos#1702).
