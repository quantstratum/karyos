### Added

- The driver states the wire stream id and session id of a publication in the trace mirror entry of each publisher journal, and the trace export of `karyos-agent` delivers them as the `wire` member of a live `publisher` entry: `{"stream_id":S,"session_id":N}`, or `null` when the driver states none (ADR-0144, proposed). A consumer compares them with word 4 of a layout version 5 `Publish` to attest its sampling declaration. The mirror layout version stays 1: an `alpha.8` reader reads the entry as before (karyos#1460).
- `karyos-sys`: `trace_mirror::WireIds` and the public field `JournalEntry::wire`. Code that builds a `JournalEntry` with a struct literal must name the new field; `JournalEntry::open` sets it to `None`.
