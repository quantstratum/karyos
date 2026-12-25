### Fixed

- After the publisher's endpoint moves to a new ephemeral port, registered
  receivers (dynamic registration) are not announced to, because the publisher's
  listed-destination logic does not cover them. The receiver detects the
  silence once its image loses liveness (`image_liveness_timeout`, 10 s by
  default) and re-registers at the control address, which does not move,
  receiving a fresh ANNOUNCE with the new data address and binding it.
  The gap is at most `image_liveness_timeout`. A new test covers this path
  (`a_registered_receiver_re_registers_and_receives_after_a_port_move`).
  `add_dynamic_network_subscription` documents the behaviour (karyos#1598).
