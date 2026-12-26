### Fixed

- On a publication with several lanes and a rate, a lane whose datagrams cost
  more tokens than those of another could stop for good: the cheaper lane took
  each token as it came, whether a datagram cost more messages or more bytes. A
  lane that the rate held also lost what was left of its share. Now the rate
  waits for the lane whose turn it is, and no other lane takes tokens meanwhile;
  datagrams that need none go on. A held lane keeps its share, so lanes that are
  always busy get the rate by their quanta, in charged bytes. A small datagram
  may therefore wait for a large one of another lane that came to its turn
  first. (#1644)
