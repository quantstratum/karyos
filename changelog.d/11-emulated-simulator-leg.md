### Changed

- `make sim-arch` ends with one verdict: `comparison: passed`, `LEGS DIFFER` or `NOT VERIFIED`. It now fails when the emulated linux/amd64 leg runs and fails, or reports other tests than the native leg, which it used to report as not verifiable with exit 0. `KARYOS_SIM_ARCH_REQUIRED=1` also fails a comparison that was not made. The hosted arm64 simulator job sets it and installs Ubuntu 26.04's `qemu-user-binfmt` for the emulated leg (karyos#11).
