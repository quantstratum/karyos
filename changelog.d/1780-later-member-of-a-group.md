### Fixed

- A member that subscribes to an authenticated multicast group once another one
  is established joins it. Before, it stayed without an image, because the
  publisher announces no more by then. It now asks for the setup when it sees
  data of a publication it has no image of, within the bounds of the
  configuration for each source and for the driver (karyos#1780).
