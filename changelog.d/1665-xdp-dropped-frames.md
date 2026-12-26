### Fixed

- The AF_XDP backend: `poll_completions` no longer stops waking the kernel when the device drops a frame (`EBUSY`), and with a full send buffer it wakes the kernel as often as the completions that came back make room for, and at least once, instead of for every waiting frame in each call (karyos#1665).
