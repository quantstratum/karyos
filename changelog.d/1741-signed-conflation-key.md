### Fixed

- The documentation of a recorded failure (`Outcome::Failed`) names both of its
  signed fields. The key of a `KeyOutOfRange` failure is an `i64` and is
  recorded sign-extended, as an `errno` is; before, only the `errno` was named.
  The recorded bytes do not change (karyos#1741).
