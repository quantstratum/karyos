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
  with the reason `not_carried` (karyos#1768).
