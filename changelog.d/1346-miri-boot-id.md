### Fixed

- `karyos-driver`: `managed_store::boot_id` reads no file under Miri and
  returns 0 there, the unknown boot. Miri's isolation ended the process at
  the `open` of `/proc/sys/kernel/random/boot_id`, so no test that builds
  an embedded driver could run and the `karyos-ffi` half of `make miri`
  failed. A build on Linux reads the file as before (karyos#1346).
- `karyos-sys`: a counters region on the heap is read cell by cell, not
  through a view of the whole region on every counter read and write. The
  results are the same; under Miri each such view was retagged word by
  word, so one driver's fixed counters took minutes to allocate
  and `make miri`'s `karyos-ffi` half could not finish (karyos#1346).
