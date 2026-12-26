### Fixed

- The AF_XDP backend no longer falls behind when a cycle sends more datagrams than the kernel takes in the system calls of its flushes: `poll_completions` now wakes the kernel as often as the waiting frames need, within its budget of operations, instead of once. It makes no such call when no frame waits. An implementation of `XskOps` needs the new method `tx_waiting` (karyos#1653).
