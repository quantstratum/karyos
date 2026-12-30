### Added

- `karyos-catalog verify` shows the digest of the seal record of each
  sealed range beside its counter: `seal_digest=HEX` in the text, and
  `"seal_digest"` in JSON, `null` for a range with no seal. It is the
  value the next record of the journal carries as its previous digest, not
  the digest of the sealed bytes, and no verdict: an inconsistent range has
  one too. `RangeReport` has it as the new public field `seal_digest`, so
  code that builds a `RangeReport` with a literal must set it
  (karyos#1775).
