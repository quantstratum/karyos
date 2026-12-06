### Changed

- The supported way for a product that runs against `karyosd` to record a group is stated: its Gateway records every payload inline, up to `MAX_INLINE` (65 535 bytes), and never by reference to a recording the daemon keeps; a larger payload is recorded unavailable under best effort capture, and strict capture ends the journal at it. The documentation of `karyos_archive::group::record::MAX_INLINE` says so, and a `karyosd` test holds it: a payload of exactly `MAX_INLINE` bytes is recorded inline and one a byte longer is recorded unavailable, its length kept (karyos#1368).
