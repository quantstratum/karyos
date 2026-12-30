### Added

- Agent API v1: `archive-state DIR`, for every role, answers with the state of
  the Archive of a driver, in groups of the same shape as `cluster-state`:
  the mode and the written and durable positions of each recording,
  replication, storage tiers, the background scrub, seals and the external
  anchor, the retention policy's rules, and what the Archive would purge. A
  product that runs the Archive beside the agent reports them through
  `ArchiveGateway` and `Agent::attach_archive`. For an Archive reached over its
  control streams the agent reports the positions and the policy's identity
  and version; those streams do not carry the rest, which is `unavailable`
  with the reason `not_carried`. The answer is of one collection, at the time of
  its listing, and `last_error` says when a later one failed. It has at most
  16 000 rows and counts the ones left out. `karyos_archive`'s `DurableQuery`
  gains `sequence` and `with_sequence`, to go on after another requester
  (karyos#1768).
