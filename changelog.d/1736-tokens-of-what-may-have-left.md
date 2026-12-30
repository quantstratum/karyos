### Fixed

- With one path and with redundant paths, the rate of a guard gave tokens back for a
  datagram that may have left: its report was missing, named another datagram or came
  twice. For a first send this happened at a close or at the next send of its lane,
  and for a repair at once. The tokens now stay taken, as they did with a list of
  destinations. A datagram that comes back unsent still gives its tokens back
  (karyos#1736).
