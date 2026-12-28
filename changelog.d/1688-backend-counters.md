### Added

- A network backend can show counters of its own, at most 128
  (`karyos_io::backend::driver::Backend::backend_counters` and
  `read_backend_counters`, ADR-0148, R-CORE-5). It names totals and gauges;
  the driver allocates their cells with the new type ids 9 and 10 and the
  conductor reads the values when it samples the positions, and once more at
  the close, except while a panic unwinds. A set with more, with a name that is empty, longer than 64 bytes
  or used twice, or with a control character is refused with
  `DriverError::BackendCounters` before an agent starts. Both methods have a
  default, so a backend without counters needs no change. (#1688)
- `karyos-stat` lists the counters of a network backend under `backend
  counters:`, a heading that is absent without them, and the exporter and OTLP
  have them in two new families, `karyos_backend_events_total` and
  `karyos_backend_gauge`, with the labels `driver` and `name`. A name that the
  driver uses too changes no answer of these tools. Tools of an earlier release
  can mistake such a counter for the driver's: update the agent before a driver
  whose backend names counters. (#1688)
- The conformance suite of the backend contract has four more cases: a driver
  takes the counters of the backend and they stay the same set, and no total
  falls when halves join, are refused, are reset, retire or are dropped. A
  backend without counters passes them. (#1688)
