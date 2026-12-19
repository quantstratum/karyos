### Added

- `EmbeddedDriver::declare_stream`, `LocalStreamConfig` and `LocalPublication` in the internal `karyos-driver` crate so consumers using only `karyos` and `karyos-driver` can declare local streams without importing `karyos-sys` storage types (karyos#1476). Validation, error logging and lifecycle match `EmbeddedDriver::add_stream`, and neither `karyos-driver` nor `karyos::embedded` becomes supported surface.
