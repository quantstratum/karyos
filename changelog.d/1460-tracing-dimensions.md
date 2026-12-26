### Added

- Add `ExportDimensions` (`backend`, `backend_mode`, `protection_class` as `Dimension<T>`) on `ExportPage` and its JSON `dimensions` field, plus `ExportRecord::sampling` to decode `PublishSampling` from layout version 5 `Publish` records without cadence inference, and document consumer/compatibility rules in `trace_export` (karyos#1460).
