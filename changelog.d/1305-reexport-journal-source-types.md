### Added

- `karyos-trace` re-exports `Stamp`, `DropRange` and `JournalError` from `karyos-protocol` and lists them in its supported alpha surface, so a crate that depends only on `karyos-trace` can implement `JournalSource`: it builds the collection stamp of `Collected::Record` and the loss ranges of `SourceLosses::ranges` with struct literals, without a direct `karyos-protocol` dependency or a `Default` workaround (karyos#1305).
