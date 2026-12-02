### Changed

- `scripts/sign-release.sh` signs release archives and `SHA256SUMS` with OpenPGP, one detached armored signature per file (`.asc`), with the release key named by its full fingerprint, instead of `cosign` with a PKCS #11 token (owner decision D63; karyos-deploy ADR-0022, accepted by owner decision D64).
