### Added

- The `karyos` facade exports the Archive's client and the Cluster's client behind two features, both off by default, so that a product or a language binding (karyos-python, karyos-cpp) builds on the facade alone (SPEC §14, ADR-0007, karyos#1427).
  - `archive` adds `karyos::archive`: the control streams (`ArchiveConnection`), the recording lister, the replayer and the rejoin's `ArchiveClient`, the calls the C ABI's `karyos_archive_*` wrap, with every type they name.
  - `cluster` adds `karyos::cluster`: the Cluster's client (`ClusterClient`), the calls the C ABI's `karyos_cluster_client_*` wrap, with every type they name. It is alpha, with no compatibility promise yet. The node, the consensus core and the administration are not exported.
  - `karyos::Error` gains a variant for each of their errors, behind its feature. `karyos-archive`'s `OpenError` is now `Copy`, as `ClientError` is, so that `karyos::Error` stays `Copy`. That is a commitment of a supported crate: `OpenError` can no longer gain a field that is not `Copy` without a breaking change.
  - `karyos::schedule` (no feature) re-exports `now` and `ClockDomain`, the clocks of timed publications, which `karyos-client` had and the facade did not.
  - Without the features the facade's dependencies are unchanged. `make pre-push` checks the dependency graph with each feature and that every type the two modules' signatures name is exported.
