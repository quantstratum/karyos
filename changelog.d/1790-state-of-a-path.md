### Added

- `EmbeddedDriver::network_path_states` gives the state of each path of a multicast
  subscription with two or more `paths`: where its controls leave from, with the reason if
  that is no socket on its interface; whether it waits for an address, for its interface or
  for its port; whether no interface has its address now; whether that socket is being opened again; the last
  accepted RTTM REPLY and the REQUESTs without one since; and the controls that could not
  be sent, by their error. The gauges `network paths in a control fallback` and `network
  paths without replies` count the paths in these states, and the error log has a record
  when a path enters or leaves one, codes 21 and 22. A path whose link is down is in neither
  gauge while its socket is bound to the interface: its failed sends show it (ADR-0158,
  karyos#1790).
