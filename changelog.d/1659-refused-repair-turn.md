### Fixed

- A repair that a path refuses, for example as too large, and that no other
  path sends no longer keeps the younger repairs of its lane from being sent:
  it is tried again after them (karyos#1659).
- A repair request that goes before a later one of the same receiver no
  longer lets newer requests go before older ones of other receivers
  (karyos#1659).
