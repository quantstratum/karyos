### Changed

- `agents::control::ControlRefusal` has a new field, `in_doubt`, and is
  `#[non_exhaustive]`. This breaks code outside the crate that builds it with a
  literal or matches all its fields (karyos#1734).
