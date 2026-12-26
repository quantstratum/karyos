### Changed

- The benchmark `r4_flood` reports what a poll costs by the number of datagrams
  in it, up to p99.99 and the maximum, and the cost of one more datagram. The
  time that the receiver waits for its receive shards or for verifiers is
  measured apart and left out. The percentiles of the whole poll are gone: they
  jumped between two levels from run to run, and a comparison of two builds
  could show a loss or a gain that was not there. The report names the level of
  the run instead. The new figures are not comparable with the older ones, which
  include the waits (karyos#1637).
