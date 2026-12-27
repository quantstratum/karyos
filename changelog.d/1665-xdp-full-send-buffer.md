### Fixed

- The wake-ups of karyos#1653 are not repeated for nothing while the kernel's send buffer is full: `poll_completions` of the AF_XDP backend then wakes the kernel as often as the completions that came back make room for, and at least once, and not for every waiting frame in each call (karyos#1665).
