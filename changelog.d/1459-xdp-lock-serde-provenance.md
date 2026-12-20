### Fixed

- `bpf/karyos-xdp/Cargo.lock` now pins `serde`, `serde_core` and
  `serde_derive` at 1.0.230 instead of the yanked 1.0.229 release
  (karyos#1459). Rebuilding `karyos_xdp.bpf.o` with
  `scripts/xdp-object.sh` on two independent hosts produced the committed
  3064-byte object byte for byte, and
  `crates/karyos-io/src/xdp/karyos_xdp.manifest.toml` records the updated
  provenance and reproductions.
