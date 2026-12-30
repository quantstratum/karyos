### Added

- From 0.1.0-alpha.11 on each release records the directories that three servers
  of a Cluster leave, with a log, snapshots and what has to come out of them, and
  the tests of every later version open them and go on from them
  (`crates/karyos-cluster/tests/directories/`, ADR-0152 section 8). `RELEASING.md`
  has the step after the tag that writes the file (karyos#1717).
