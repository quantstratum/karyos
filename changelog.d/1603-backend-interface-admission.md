### Changed

- Backend contract 1.1, not released yet: `SERVED_CONTRACT_RELEASED` is `false` again,
  and `karyosd --versions` says so. `karyos_io::backend::driver::Backend` has four new
  methods with a default: `owns_address`, `interface_index`, `route_interface` and
  `etf_supported`. Before it adds a channel with redundant paths or an `etf`
  declaration, the driver puts these questions to the backend and no longer to the
  operating system, so a backend with interfaces of its own can have such channels. The
  defaults give the answers of the operating system: nothing changes for a backend that
  does not implement them, and one for contract 1.0 builds and works as it is. A backend
  that implements them numbers its own interfaces, also in `EtfQueue::interface` and
  `CapabilitySnapshot::interface`. The sockets backend is for contract 1.1 and answers as
  before (karyos#1603).
- The conformance suite has one more case for a backend that is written for contract 1.1:
  the backend has the address of an open endpoint (karyos#1603).
