### Fixed

- `karyos-tools`'s daemon network trace tests (`karyosd_archive.rs`) now let `karyosd` bind an ephemeral loopback UDP port directly (`karyos:udp?endpoint=127.0.0.1:0`) and point the network publication at the subscription's reported `bound_address()` instead of probing and dropping a candidate port first. This removes the TOCTOU port race that could fail `add_subscription` with `ResourcesUnavailable` under concurrent runs (karyos#1482).
