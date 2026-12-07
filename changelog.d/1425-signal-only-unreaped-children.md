### Fixed

- The workspace's tests signal a child process only while it is unreaped,
  through one shared helper that sends nothing to a child that has exited,
  and `scripts/sim-arch-compare.sh` stops its containers by the ids Docker
  returned (`KARYOS_LINUX_CIDFILE` of `scripts/linux-test.sh`), never by a
  name another container may have taken; `CONTRIBUTING.md` states the rule
  (karyos#1425).
