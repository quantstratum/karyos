### Changed

- **Breaking**: `Effects::external` takes the longest length of the value,
  `max`, and answers with `External`: `Admitted` (exactly these bytes are in
  the event's recording), `Unrecorded` (best effort), `Refused` or `Unknown`
  (replay only). Strict capture checks the room for `max` before it runs
  `read`; before, a handler got a value that the event's buffer had no room for
  and could not know that it was not recorded. The recorded bytes do not change
  (karyos#1744).
- **Breaking**: `Dispatched::Event` has a field `complete`: whether all the
  observations of the event were captured. A pattern `Event { .. }` still
  compiles and ignores it, so check each place that acts after a dispatch
  (karyos#1744).
- **Breaking**: `Gateway::new` refuses a capture mode that is not the one in the
  journal's header, with `ConfigError::Capture` (karyos#1744).
- **Breaking**: in a replay's divergence, `Call::External` names the call's `max`
  and `Recorded::External` the value's `length`. `ReplayEvent::capture` gives
  the journal's capture mode (karyos#1744).
