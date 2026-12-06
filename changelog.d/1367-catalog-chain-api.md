### Added

- `karyos_archive::integrity::catalog_chain`: `chain_unchained`, `CatalogRepair` and `CatalogChainError`, the repair the Archive runs at each start (karyos#1365), for a caller that drives a `Catalog` and an `IntegrityJournal` itself. It chains every record of the catalog's log the journal lacks, leaves unchained the records of a recording the journal contradicts, and says how many it chained, how many it left and which recordings are contradicted. The Archive's agent and the operations journal of `karyos-agent` both call it (karyos#1367).
