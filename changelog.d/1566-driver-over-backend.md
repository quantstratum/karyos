### Changed

- The agents and the endpoint table of `karyos-driver` work over any
  `karyos_io::backend::driver::Backend` (step 4 of ADR-0145, #1566). The network
  driver runs over the operating system's sockets unless its caller gives it
  another backend (`EmbeddedDriver::with_backend`). For callers of the
  agents:
  - The first type parameter of `NetworkAgents`, `AgentLinks`, `AgentRunner`,
    `Endpoints` and the types around them is a `Backend`, such as
    `Sockets<OsSocket>`, not a `SocketOps`.
  - `Endpoints::new` takes the backend. `Endpoints::open` takes an
    `EndpointRequest` and no socket.
  - `AgentCommand::Attach` carries a `HalfSeat`, which the agent opens on its
    own thread. `AgentEvent::Refused` has the error of a seat that did not open
    instead of the half. `AgentEvent::Detached`, `Stopped::halves` and
    `Endpoints::reclaim` carry a `HalfBack`, what a closed half gave back.
  - `take_unread_halves` of the two agents is gone: `Endpoints::reclaim` drops
    the seats that they did not read.
  - `EndpointError::Split` is gone. A socket that cannot be duplicated gives
    `EndpointError::Open`.
- At a stop, an endpoint with a seat that no agent opened closes without a
  retirement, so `NetworkShutdown::endpoints_retired` can be lower than before.
  The new `NetworkShutdown::endpoints_dropped` counts it, and every other one
  that did not retire, so the two make all that were open. The struct is
  `#[non_exhaustive]` now, so code outside the crate cannot build it field by
  field. Every descriptor still closes. An open that the backend refuses now
  uses up an instance number. (#1566)
