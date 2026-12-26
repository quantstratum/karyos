### Fixed

- While other publications kept the send buffer of a socket full, a removed
  publication could not send its end of stream frame, and its receivers kept
  their images until the liveness timeout. Now it is sent in the publication's
  turn, and each destination and path gets one: those that found no room come
  before any repeat. A frame that still finds no room before the linger is
  over is counted on its own (`removals_eos_unsent`), no longer in
  `removals_undrained`. (#1622)
