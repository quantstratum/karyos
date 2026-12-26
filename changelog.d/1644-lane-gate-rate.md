### Changed

- `karyos_protocol::lanes::drr` knows lanes that only a shared rate holds:
  `Probe` gains `Payable` and `Held`, `Service` gains `Held`, and `Drr` gains
  `waiting`. `LaneSource` gains `next_charge`, with a default, so that a visit
  whose next head is above its deficit ends before the call budget is asked. In
  `karyos-io`, `LaneGate::admits` no longer answers for the rate: the new
  `LaneGate::rate` does, as a `HeadRate`, about the head the sender would send.
  Its default is for a gate with no rate. A gate that has one must implement it,
  and one that wraps another must pass it on. (#1644)
