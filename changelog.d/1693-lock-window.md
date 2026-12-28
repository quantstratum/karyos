### Fixed

- The documentation and the messages of a refused lock no longer say that
  another holder has it for certain (karyos#1693). The locks behave as
  before: a held lock is tried again for 1 s
  (`karyos_sys::spawn_window::LOCK_SPAWN_WINDOW`), then refused. But a
  child process shares the lock of a file its parent has closed until its
  exec, and a disk busy with syncs can delay that exec beyond the second. So
  the entry of karyos#1067 that such a lock is "no longer refused as held"
  holds nearly always, not always: a caller that closed its own handle may
  see `Locked`, and may try again. The messages of
  `IntegrityError::Locked`, the calibration journal's
  `JournalError::Locked`, `OfflineError::Live`, the wire keys'
  `StoreError::Locked` and `SecureDirError::Locked` changed; no variant
  did.
- The test that opens a journal again while processes start runs in a test
  binary of its own, so its children no longer hold the locks of the other
  tests of `karyos-archive`. A new test beside it gives a child the lock of
  a closed journal and of a closed ledger until an open was refused once, so
  it fails without the retry every time (karyos#1693).
