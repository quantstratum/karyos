### Added

- The `authenticated` protection class is enabled (owner decision D56, karyos#648): `security=authenticated` parses on one unicast `endpoint` with `channel-key`, `pairwise-key`, `receiver-id`, `channel-id` and `publisher-id`, and an optional guard authority (`authority-key`, `authority-id`, `guard-id`, `guard-control`, `follower-id`). The driver admits it through the existing authenticated admission. Multicast and the multi-receiver forms stay refused. `require-abort-ack=true` now holds on an authenticated channel with a guard authority; elsewhere it is still refused, typed.
