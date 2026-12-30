### Changed

- A `TimedNode` of `karyos-cluster` sends in each append the longest run of
  entries that its largest frame holds, at most 64 entries and 1 MiB of
  payload (ADR-0152 section 7). `TimedConfig` gains `largest_frame`, from
  65,709 to 1,050,216 bytes. A start refuses limits under which the longest
  entry could never be sent: `in_flight_bytes` below 65,581 and
  `log_read_bytes` below 65,617. The harness keeps its batch of 16 and has no
  such limits (karyos#1717).
- An entry longer than 65,581 bytes is refused for good, and no longer as a
  lack of room: `driver::Refused`, `consensus::ProposeError`,
  `ProposeRefused` and `GuardProposal` gain `TooLarge`.
  `service::Propose` answers with `CoreRefused`, which holds `NotLeader`
  or that. The crate stays internal (karyos#1717).
