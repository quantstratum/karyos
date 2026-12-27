### Fixed

- Two tests of the admission socket could fail when another test started a
  process at the same time: the child holds a copy of a closed
  listener until its exec, so the next start finds a live driver. The tests now
  wait until nobody listens. `listen` itself is unchanged. (#1675)
