### Added

- `karyos-cluster-sim`, the published crate of the Cluster simulation surface (R-CORE-4, owner decision D66): the seeded scheduler of several nodes on skewed virtual clocks, the faulty simulated network, the simulated disk, the run generator and `Failure`, moved from `karyos-sim`, which now builds on it and re-exports them unchanged (karyos#748, part).
