### Fixed

- A test of the Archive that starts and stops 1000 recordings no longer
  fails on a slow disk: it waits as long as signals keep coming, and fails
  when none comes for a minute, where it had 300 s for all of them. Tests
  only (karyos#1690).
