### Fixed

- Tests of the Archive agent and of its recording groups no longer fail on a
  slow disk because a healthy recording took more than 5 s or 10 s: those
  waits, which only guard against a hang, share one limit of 60 s. The times
  that a test checks are as they were. Tests only (karyos#1691).
