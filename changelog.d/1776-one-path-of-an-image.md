### Changed

- An image of an authenticated unicast channel has one path: the source and the
  endpoint it was established on. A setup of its publication from another
  source, or at another endpoint of the process, is refused, whatever is
  subscribed there, and the receiver counts it in `setup_second_path`, a
  counter of its own like `setup_other_receiver`. If the address of the
  publisher changes, or the path expires before the image, the path comes back
  with a new image. While an image lives or is being set up, an endpoint of a
  group with the same pairwise key asks for no setup on its session and stream.
  Later paths of the images of multicast channels and of the other profiles are
  as before (karyos#1776).
- An authenticated subscription takes no DATA and no heartbeat without an
  envelope: one from a source that is not bound asks for no setup, and is
  counted in `auth_bare` (karyos#1776).
