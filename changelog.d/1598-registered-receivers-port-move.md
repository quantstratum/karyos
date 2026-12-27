### Fixed

- Refuse `control` port 0 in `add_dynamic_network_publication` with
  `DriverError::UnsupportedChannel` (`net/publish.rs`), matching the URI parser,
  and document in `add_dynamic_network_subscription` that a dynamic
  publication binds `control` as a fixed port (trying `REOPEN_BOUND`, 1 s,
  before failing if held at reset) and that after publisher silence (no
  heartbeats) the receiver's image ends after `image_liveness_timeout` (10 s)
  and re-registers after `alias_quarantine` (10 s), about 20 s with defaults
  plus up to one REGISTER interval. Added tests
  `a_dynamic_publication_refuses_port_zero_control` and
  `a_registered_receiver_re_registers_after_publisher_silence` (karyos#1598).
