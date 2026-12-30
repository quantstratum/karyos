### Changed

- `EmbeddedDriver::deregister_guard_sender` ends only what
  `register_guard_sender` returned. For the sender of a network publication it answers
  `UnknownGuardSender`: that one ends with its publication. The host still has to
  publish the close in the cell of a sender that it deregistered, or a close that
  concerns it is never effective (karyos#1758).
- `TooManyGuardSenders` also answers when twice `max_guard_senders` senders are live or
  ended with work that is not settled. The driver reserves the entries for them when it
  starts, as many again for each of `max_guards`, and the sender agent a place for each
  part of their work; without the memory it answers `InvalidConfig`. `PENDING_KEPT` is
  128 instead of 64 (karyos#1758).
