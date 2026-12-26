### Changed

- Document that a dynamic publication binds its `control` address as a fixed
  port (rejecting `interface`) and does not move to an ephemeral port on reset;
  when the publisher stops sending, the receiver detects the silence once its
  image loses liveness (`image_liveness_timeout`, 10 s by default) and
  re-registers at `control`, so the gap is at least `image_liveness_timeout`.
  A new test covers this silence and re-registration path
  (`a_registered_receiver_re_registers_after_publisher_silence`).
  `add_dynamic_network_subscription` documents the behaviour (karyos#1598).
