### Fixed

- An authenticated channel comes back after a silence longer than the image
  liveness while both processes run: one endpoint, a list, a subscription that
  registers, or a multicast group. Before, it stayed without an image until one
  process started again. A publication keeps at most eight retired boot ids for
  each receiver and file epoch of its pairwise key; a further one is refused
  and counted in `auth_boot_ids_full`, or in `reg_full` if the receiver
  registers. A member of a group keeps one boot id as long as the publication's
  id is kept (karyos#1776).
- A receiver that registers is accepted again once its pairwise key has a new
  file epoch, also when the publication had reached the bound of its boot ids
  under the last one. Before, `reg_full` went on after the rotation
  (karyos#1776).
- An image of an authenticated channel is of one receiver id. A subscription of
  the same process with another id no longer becomes a path of it: it gets no
  image while that one lives, and `setup_other_receiver` counts the setups
  that are refused for it (karyos#1776).
- A subscription that is removed is no longer asked for: its open request for a
  setup ends with it (karyos#1776).
