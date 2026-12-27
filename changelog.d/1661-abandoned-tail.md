### Fixed

- Over redundant paths, a datagram that only one path held was given back
  unsent when that path left. If it was the last one of its lane, no repair
  could send it, since it was above the sent frontier: its receivers' NAKs were
  refused, and on a reliable channel they closed the image after
  `range_invalid_limit` of them. The frontier now passes such a datagram, but
  never one that a path which can send still holds (#1663 says what counts for a
  path that cannot). A repair sends it, under the guard and the
  rate of a first send, and a removed lane still sends its EOS. The same holds
  for a datagram that only a path being reset held while another path still
  holds an earlier one. (#1661)
