### Fixed

- Tests: `karyos-io`'s `a_batched_receive_does_not_allocate_in_steady_state`
  no longer fails on a loaded macOS host when a batch returns some datagrams
  and then `EAGAIN`. It waits, within its 10 s limit, for the rest, and still
  checks 32 datagrams and no allocation (karyos#1468).
