### Added

- `karyos_trace::clocks::realtime::RealtimePages` takes the pages of an export of a driver's realtime evidence and gives the snapshot to resolve against (karyos#1726). It refuses a page of another driver instance, one that does not start at its cursor, one that says the driver has ended while records follow, and one whose coverage or first record cannot follow the last coverage known. When the driver goes away before every record was read, the time of the rest is `export_lost` and not `missing`. The module is not part of the surface supported in alpha.
