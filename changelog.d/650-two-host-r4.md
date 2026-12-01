### Added

- The encrypted R4 runs (H10) split over two hosts: `r4_flood::two_host` runs the publisher with its forgers on one host and the receiver on another, over a real link, exchanging their counts on a control connection outside the measured paths; the receiver moves its threads off the CPU that serves the flow's receive softirqs (karyos#650).
