### Changed

- An image of an authenticated unicast channel has one path: the source and the
  endpoint it was established on. A setup of its publication from another
  source, or at another endpoint of the process, is refused, and
  `setup_second_path` counts it. If the address of the publisher changes, the
  channel is established again once that image has ended. Multicast channels and
  the other profiles are as before (karyos#1776).
