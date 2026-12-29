### Fixed

- On Linux each image of a multicast subscription gets the replies of its
  publisher to its own NAKs and round trip requests, whatever other groups,
  paths or interfaces the driver receives data on at the same port. They come by
  unicast, and the system gives them to only one of the sockets on a port. Before,
  the driver dropped those that came to the endpoint of another subscription or
  path. An image whose loss could no longer be repaired then asked for the data
  without end and did not close, and it measured no round trips, so the timing of
  its NAKs stayed at the initial value. Replies that no image waits for are
  dropped and counted as before. Where two drivers of one host receive data on one
  port, each can still get the replies of the other (karyos#1728).
- A repair that arrived before the reply that its range is no longer available
  wins over that reply. The image closed as unrecoverable although it had the
  data, when both were handled in one duty cycle (karyos#1728).
