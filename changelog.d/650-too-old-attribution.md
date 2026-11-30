### Fixed

- A too-old refusal of an encrypted shard datagram is attributed when the datagram left the replay window between its receive and its dispatch (ADR-0127 bounds only jobs in flight), and counted apart; the R4 runs fail on any other. Genuine RTTM REPLYs that gave no sample are accounted for in the R4 runs (karyos#650).
