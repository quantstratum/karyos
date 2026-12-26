### Fixed

- A start of `karyos-agent` no longer waits without a bound when the agent that
  already runs in its directory does not accept connections and its queue is
  full. It now ends with the error that names the live agent. (#1640)
