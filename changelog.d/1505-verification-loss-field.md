### Changed

- Breaking: `karyos_archive::integrity::verify::Verification` has a new public field, `loss: Option<JournalLoss>`, and is now `#[non_exhaustive]` (karyos#1505). It holds the proof that the journal lost records, if there is one. Code outside the crate can no longer build a `Verification` by hand, and a pattern over its fields needs `..`; reading its fields does not change.
