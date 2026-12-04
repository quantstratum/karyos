### Fixed

- `karyos-driver`: `managed_store::boot_id` reads no file under Miri and
  returns 0 there, the unknown boot. Miri's isolation ended the process at
  the `open` of `/proc/sys/kernel/random/boot_id`, so no test that builds
  an embedded driver could run and the `karyos-ffi` half of `make miri`
  failed. A build on Linux reads the file as before (karyos#1346).
