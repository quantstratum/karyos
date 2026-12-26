### Fixed

- `karyos-agent` starts after an agent that died during its own start. Before,
  such an agent could leave a socket with the mode of the umask, and every later
  start failed with "the API socket path holds something other than an API
  socket" until somebody removed the file. A socket of the same user that nobody
  listens on is now replaced, whatever its mode, as long as its owner may write
  to it. Only an unusual umask such as `0277` leaves one that still has to be
  removed by hand, unless the agent runs as root. A start also no longer fails
  if the agent before it ends at that moment and removes its socket. Agents that
  start in the same directory at the same time now take turns by a lock of the
  directory, so one serves and the others name it; before, one could remove the
  socket of another, which then served a socket that nobody could reach. A start
  waits up to one second for that lock and then fails. So nothing else may keep a
  `flock` of the API directory: an agent started as
  `flock <dir> karyos-agent --api-dir <dir>`, which worked before, is now
  refused. Lock another file instead. (#1629)
