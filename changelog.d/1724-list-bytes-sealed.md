### Fixed

- The counter `network bytes sent` of an authenticated or encrypted publication
  with a list of destinations includes the envelope of each datagram (48 or 84
  bytes), as it does without a list. It was too low by that much. A datagram
  still counts once, whatever the number of destinations (karyos#1724).
