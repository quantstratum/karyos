### Fixed

- Two tests of a `karyos:ipc` stream with several lanes could lose a step that
  they had asked their driver thread for. They then failed with no fault in the
  driver, or passed without the reconfiguration that they test. The driver is
  unchanged. (#1681)
