### Added

- The encrypted R4 runs attribute each too-old refusal of a shard datagram: one received before a job dispatched first that committed a replay window past it (ADR-0127 decision 5 bounds only jobs in flight) is counted apart, from a test-only log of the role's recent commits, and the runs fail on any other. Genuine RTTM REPLYs that gave no sample are accounted for by cause (karyos#650).
