### Fixed

- `karyos_cluster_client_generation`, `karyos_cluster_client_leader` and `karyos_cluster_client_bounds` also return `KARYOS_E_INTERNAL` once the Cluster client's event accounting failed, as every other call on the client does. The `karyos_cluster_client_poll` contract now says that a limit of 0 delivers nothing, and that only with a limit above 0 does `KARYOS_OK` with 0 delivered mean nothing was deliverable (follow-up to karyos#1309).
