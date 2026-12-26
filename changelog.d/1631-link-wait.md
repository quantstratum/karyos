### Fixed

- After a backend had waited for its link, a publication with several
  destinations could send datagrams again at a later endpoint reset that its
  receivers had long consumed. A control tried during the wait closed its queue
  and its route, and the next one opened them again. Neither happens now. The
  sockets backend does not wait for a link, and nothing changes for it. (#1631)
