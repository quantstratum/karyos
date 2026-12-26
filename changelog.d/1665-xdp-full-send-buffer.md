### Fixed

- The AF_XDP backend no longer repeats its wake-ups for nothing while the kernel's send buffer is full: `poll_completions` then wakes the kernel as often as the completions that came back make room for, and at least once, instead of for every waiting frame in each call (karyos#1665).
