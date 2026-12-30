### Fixed

- The counter `network bytes sent` of a publication with redundant paths counts
  the bytes of its datagrams. It stayed at 0. A datagram counts once, as in
  `network frames sent`, whatever the number of paths (karyos#1738).
