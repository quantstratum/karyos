### Fixed

- The conformance suite's reference runner could fail
  `op.poll.report.resumed` with `back_pressured` on a busy host. An offer
  made before the embedded driver's next cycle met the limit of the last one,
  and the runner did not try it again. It now retries `back_pressured` for up
  to 10 s on every publication, serving its client, and `FORMAT.md` asks the
  same of a binding's runner. No scenario and no library behaviour changes.
  (#1551)
