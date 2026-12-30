### Changed

- A recording group records an offer of a concurrent publication that an abort
  won: `Outcome::Aborted` with its lane and position. New group journals say
  capture contract 2 (`CONTRACT_VERSION`), and 0.1.0-alpha.10 refuses each of
  them at the header with `Unsupported(Contract { found: 2 })`, also one with no
  aborted offer. Journals of contract 1 (`CONTRACT_VERSION_1`) are still read
  and replayed and keep their rules, also when reopened: there the handler gets
  `Aborted`, the outcome is not recorded, and the event ends incomplete. Strict
  capture ends at it, and best effort goes on. A record that the journal's
  contract does not hold is refused with `JournalError::Contract`;
  `GroupJournal::contract_version()` gives the contract (karyos#1742).
- `--versions` names a rule for the capture contract alone,
  `wire.capture_contract_rule`: `min-reader`, a reader whose number is at least
  the writer's. `exact` keeps its meaning for the other fields (karyos#1742).
