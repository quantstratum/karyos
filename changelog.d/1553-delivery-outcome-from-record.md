### Added

- `karyos-archive`: `DeliveryOutcome::from_record` makes a delivery outcome
  from the client's `OutcomeRecord`, so a `Port` outside the crate can
  deliver outcomes into a session. A lane no stream has, a receiver on a
  message kind and a lost count on a kind other than outcomes lost are each
  refused with the new `DeliveryOutcomeError` (karyos#1553).
