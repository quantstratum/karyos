### Fixed

- `Publication::registration` was always `None` for a client of a driver in another process, so `Client::network_admission`, and the same call of the C ABI, never gave a state there. The handle now keeps the registration of its grant (karyos#1783).
