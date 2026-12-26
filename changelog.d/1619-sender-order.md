### Fixed

- When the send buffer of a socket stayed full, the first publications of a
  driver could take all the room that got free, and the later ones that send
  from the same socket sent nothing for as long as it lasted. Now they take
  turns: the publication that was passed over most often on one of its
  sockets sends first. (#1619)
