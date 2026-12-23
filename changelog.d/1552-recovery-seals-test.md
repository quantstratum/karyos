### Fixed

- The `karyosd` test of what a kill leaves of a trace recording no longer
  fails when the kill finds the recording sealed to its end, or its last
  records not recorded yet. It kills the daemon only at a point where the
  files hold an unsealed tail. `karyosd` itself is unchanged (#1552).
