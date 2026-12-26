### Fixed

- The driver's admission socket has mode `0600` from the moment it appears.
  Before, a client that came while the driver started could get "the admission
  socket is not a socket of this uid with mode 0600", a final error, for a
  socket that was only not ready yet. Such a client now finds no socket, one
  that refuses the connection, or the driver. A start also works after a driver
  that died before it had set the mode: a socket of the same user that nobody
  listens on is replaced whatever its mode, as long as its owner may write to
  it. Two drivers that start in the same
  directory at the same time now take turns by a lock of the directory, so
  neither can remove the socket of the other; before, both could start and
  clients reached only one of them. A start waits up to one second for that
  lock and then fails. So nothing else may keep a `flock` of the socket
  directory: a driver started as `flock <dir> karyosd --dir <dir>`, which
  worked before, is now refused. Lock another file instead. (#1626)
