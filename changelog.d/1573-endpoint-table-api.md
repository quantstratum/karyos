### Changed

- In the Rust API of the endpoint table (`karyos_driver::agents::endpoints`),
  `Endpoints::retiring_at` is now `Endpoints::reserved`: it is also true for an
  address whose endpoint waits for its port during a reset. `Endpoints::retire`
  drops such an endpoint at once, without an `EndpointEvent::Retired`. (#1573)
