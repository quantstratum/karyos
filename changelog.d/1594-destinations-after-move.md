### Fixed

- A publication with several destinations went silent for good after its
  publisher did not run for longer than `image_liveness_timeout` (default 10 s),
  for example a suspended machine, or after another socket took its ephemeral
  port during an endpoint reset. It did not announce itself again to the
  destinations it already had. Now it does, and each gets the stream again. After
  a move to a new port, a reliable destination that is required, or that the
  others wait for (`fc=min`, or in the group of `fc=tagged`), also gets what it
  missed if it answers before it times out. Any other reliable destination that
  answers in time gets it while the publisher still has it, and is otherwise
  removed and reported as slow. A destination that timed out, as after a pause
  longer than `image_liveness_timeout`, goes on at the current position and does
  not get all it missed. A publication, with one destination or several, no
  longer asks for another reset while it waits for its receivers after one.
  (#1594)
