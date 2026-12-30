### Fixed

- An authenticated channel comes back after a silence longer than the image
  liveness while both processes run: one endpoint, a list, a subscription that
  registers, or a multicast group. Before, it stayed without an image until one
  process started again. A unicast receiver can come back eight times for each
  file epoch of its pairwise key on one publication; the next one is refused and
  counted in `auth_boot_ids_full`, or in `reg_full` if it registers. A member of
  a group has no such bound (karyos#1776).
- A receiver that registers is accepted again once its pairwise key has a new
  file epoch, also when the publication had reached the bound of its boot ids
  under the last one. Before, `reg_full` went on after the rotation
  (karyos#1776).
