### Fixed

- While other publications kept the send buffer of a socket full, a removed
  publication could not send its end of stream frame, and its receivers kept
  their images until the liveness timeout. Now it is sent in the publication's
  turn, and each destination and path gets one: those that found no room come
  before any repeat, and so do those whose send was interrupted or answered
  with a peer's error. A removal with a frame that still did not leave when it
  ended, on one of several paths too, is counted on its own
  (`removals_eos_unsent`), no longer in `removals_undrained`. (#1622)
