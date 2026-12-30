### Fixed

- Fixed delivery of multicast repair and round trip replies when several receive
  endpoints share a port within one driver. Replies now reach their intended
  image while retaining the channel's protection requirements. Also fixed an
  ordering problem that could close a nonencrypted image after its missing data
  had already been processed (karyos#1728).
