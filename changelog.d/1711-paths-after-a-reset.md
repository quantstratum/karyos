### Fixed

- The redundant `paths` of a channel to a group are compared again whenever one of
  their endpoints has been opened again, not only when the channel is added. If an
  address has moved, an endpoint can come back on the interface of another path, and
  one failure then stops both. Until now nothing said so. Both paths stay and work;
  the driver writes the record `PathsNotApart` (19) in its error log, one for each
  channel and pair of paths, and the new gauge `network channels with paths not apart`
  says how many channels are so now. A path whose endpoint no longer names its
  interface is reported in the same way, over a backend that isolates paths. An open
  endpoint stays on its interface: after the address is back, remove the channel and
  add it again, or wait for the next reset. Paired unicast paths are not compared.
  A driver with a network takes one more cell of its counters region (karyos#1711).
