### Added

- A test of the custom Raft core that a live leader commits an entry within two heartbeat intervals after its append and then its acknowledgement are lost: the next heartbeat makes the follower reject and the leader send the entry again, and the heartbeat after it is acknowledged (karyos#1359).
