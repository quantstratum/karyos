### Fixed

- The redundant `paths` of a channel to a group are compared again whenever one of
  their endpoints has been opened again, not only when the channel is added. If an
  address has moved, an endpoint can come back on the interface of another path, and
  one failure then stops both. Until now nothing said so. Both paths stay and work;
  the driver writes the record `PathsNotApart` (19) in its error log, one for each
  channel, pair of paths and interface, and the new gauge
  `network channels with paths not apart` says how many channels are so now. A path of
  such a channel whose endpoint no longer names its interface is reported in the same
  way, over a backend that isolates paths. An open
  endpoint stays on its interface: put the address back, and then the endpoint has to
  be opened again, by its reset or once every channel on it has been removed. To
  remove and add one channel is not enough while another one holds the endpoint.
  Paired unicast paths are not compared. A driver with a network takes one more cell
  of its counters region; if none is free there is no gauge, and `counters
  unavailable` counts that (karyos#1711).
