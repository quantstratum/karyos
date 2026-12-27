### Added

- The conformance suite of the backend contract has a case for the release of an
  item: one that a flush reported with `Release::AtSubmission` gets no
  `TxEvent::Released`. The texts of both now say so. The meaning is the one that
  `Release` had, so the version of the contract stays. (#1683)
