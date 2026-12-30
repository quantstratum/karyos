### Changed

- A recording group records an offer of a concurrent publication that an abort
  won: `Outcome::Aborted` with its lane and position. New group journals say
  capture contract 2 (`CONTRACT_VERSION`), and 0.1.0-alpha.10 refuses each of
  them at the header with `Unsupported(Contract { found: 2 })`, also one with no
  aborted offer. Journals of contract 1 are still read and replayed and keep
  their rules, also when reopened: there the handler gets `Aborted`, the outcome
  is not recorded, and the event ends incomplete. A record that the journal's
  contract does not hold is refused with `JournalError::Contract` (karyos#1742).
