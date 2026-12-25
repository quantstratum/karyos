### Added

- `ReturnReason::LinkDown`: a backend that keeps its endpoint open while the
  link is down returns the items of a flush with it. `TxBackend` says what
  such a wait means: a claim and a flush answer `NotActive`, every other call
  goes on, and no reset is needed. The sockets backend does not wait for a
  link, and nothing changes for it. (#1570)
