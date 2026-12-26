### Changed

- Document that a dynamic publication binds its `control` address as a fixed
  port (rejecting `interface`) and cannot move to an ephemeral port on reset;
  if a registrant ever faces publisher silence, it detects the silence once
  its image loses liveness (`image_liveness_timeout`, 10 s by default) and
  re-registers at `control`, so the gap is at least `image_liveness_timeout`.
  A new test covers this silence and re-registration path
  (`a_registered_receiver_re_registers_after_a_port_move`).
  `add_dynamic_network_subscription` documents the behaviour (karyos#1598).
