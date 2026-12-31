### Fixed

- A publisher no longer loses a receiver of four paths when all of them fail together and only
  one comes back, at a new source port. It recorded at most 4 bindings for each receiver, so
  the new port found no place until the old bindings expired, all at once, and a required
  receiver was lost although its status messages still arrived. It now records up to 16; more than that
  within `image_liveness_timeout` are counted in `paths_full` as before. The new port still
  needs a free row in `receiver_bindings` (64 by default) (karyos#1790).
