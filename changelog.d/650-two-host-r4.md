### Added

- The encrypted R4 runs (H10) split over two hosts: `r4_flood::two_host` runs the publisher with its forgers on one host and the receiver on another, over a real link, exchanging their counts on a control connection outside the measured paths; the receiver moves its threads off the CPU that serves the flow's receive softirqs (karyos#650).

### Fixed

- A too-old refusal of an encrypted shard datagram is attributed when the datagram left the replay window between its receive and its dispatch (ADR-0127 bounds only jobs in flight), and counted apart; the R4 runs fail on any other. Genuine RTTM REPLYs that gave no sample are accounted for in the R4 runs (karyos#650).
