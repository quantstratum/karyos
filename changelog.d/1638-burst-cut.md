### Fixed

- A guarded publication with a small message burst no longer stops for good
  when several small messages wait at once, or when a reset reads again
  messages that had left apart: a datagram never starts more messages than
  the burst. A datagram that was ready before a policy lowered the burst below
  its messages pays for them in parts, at the rate (karyos#1638).
