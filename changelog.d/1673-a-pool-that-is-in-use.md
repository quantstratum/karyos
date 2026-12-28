### Changed

- Backend contract: `ClaimError::PoolExhausted` says that no slot is free now and that
  one can come back, also with the completion of a submitted item. The text knew only a
  quarantined slot that a reset frees, although a backend that releases storage later
  gets there in normal work. `IdentityExhausted` is only for slots whose generations
  are used up. `QueueFull` may count submitted items that are not released yet. The
  conformance suite has one more case, `halves_get_slots_back_without_a_reset`, which
  also looks for two items with one identity (karyos#1673).
