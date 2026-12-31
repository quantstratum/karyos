<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dependency admission record

Every external dependency is recorded here before code using it is merged
(ADR-0033, SPEC.md §14). The resolved graph is pinned by the committed
`Cargo.lock`; builds use `--locked`. `cargo deny check` enforces the licence
allowlist and sources in `deny.toml` and refuses crates with an open RustSec
advisory; CI runs the advisory check in its own job (karyos#933). Build scripts and native linkage are
reviewed by hand, because `cargo deny` does not establish their absence.

## Direct dependencies

| Crate | Version | Source | Features | Scope | Targets | Licence | Family approval |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `thiserror` | 2.0.21 | crates.io | default features off | runtime, `karyos-sys`, `karyos-io` (the backend error types, quantstratum-docs: karyos/design/sockets-backend.md 11.0 O-1; coordinator approved 2026-10-16, ACS 14546), `karyos-protocol`, `karyos-client`, `karyos-driver`, `karyos-trace`, `karyos-archive` (the segment store's errors, A2), `karyos-cluster` (the Raft log's errors, C4), `karyos-agent` (the management agent, M6a), `karyos` | all | MIT OR Apache-2.0 | ADR-0033 (`thiserror`, all crates) |
| `io-uring` | 0.7.16 | crates.io | default features off, none enabled (no `direct-syscall`, `io_safety`, `overwrite` or `bindgen`) | runtime, `karyos-io`, optional behind feature `uring`: the `io_uring` backend's rings (`src/uring/ring.rs`, the only `unsafe` of the crate); brings `libc`, `bitflags` and `cfg-if`, already in the graph; no direct `libc` edge (repr(C) mirrors) | Linux only (`cfg(target_os = "linux")`) | MIT OR Apache-2.0 | ADR-0033 (`io-uring`, io, feature `uring`); resolution admitted under R8, quantstratum-docs: karyos/reviews/dependency-admission-io-uring.md (owner decision ACS 71206) |
| `libc` | 0.2.190 | crates.io | default features off, none enabled | runtime, `karyos-io`, direct: `IP_MULTICAST_ALL` and `IPV6_MULTICAST_ALL` off on every socket that joins a group (`src/linux_sys.rs`, a safe wrapper; with `uring::ring` the only `unsafe` of the crate), so redundant path sockets are isolated (owner item 12, karyos#624); `SO_BINDTOIFINDEX` on a socket that is asked to be bound to an interface, through the same `unsafe` block (karyos#1790, quantstratum-docs: karyos/reviews/dependency-admission-libc-bind-to-interface.md, proposed); already in the graph under `signal-hook` and `cpufeatures` | Linux only (`cfg(target_os = "linux")`) | MIT OR Apache-2.0 | ADR-0033 (`libc`); scope widening and policy exception admitted under R8, quantstratum-docs: karyos/reviews/dependency-admission-libc-linux-sockets.md (owner decision ACS 71206) |
| `aya` | 0.16.0 (exact) | crates.io | default features off, none enabled (it enables `hashbrown`'s `default-hasher` itself, bringing `foldhash` 0.2.0 under the scoped Zlib exception in `deny.toml`) | runtime, `karyos-io`, optional behind feature `xdp`: loads the prebuilt XDP object (ADR-0038) | Linux only (`cfg(target_os = "linux")`) | MIT OR Apache-2.0 | ADR-0033 (`aya`, io, feature `xdp`); resolution admitted under R8, quantstratum-docs: karyos/reviews/dependency-admission-aya-af-xdp.md (owner decision ACS 71206) |
| `libc` | 0.2.190 | crates.io | default features off | runtime, `karyos-io` only, in `src/linux_sys.rs` only: `recvmsg(MSG_ERRQUEUE | MSG_DONTWAIT)` on an `etf` socket and the `msghdr`, `iovec` and `MSG_*` items it needs; no other call | Linux only (`cfg(target_os = "linux")`) | MIT OR Apache-2.0 | joint Linux `libc` record of owner items 12 and 29, quantstratum-docs: karyos/reviews/dependency-admission-libc-linux-sockets.md (owner decision ACS 71206) |
| `rustix` | 1.1.6 | crates.io | default features off; `std`, `event`, `fs`, `mm`, `net`, `param`, `process`, `rand`, `time` (`net` and `process` owner approved 2026-10-15 for IPC, quantstratum-docs: karyos/design/ipc-implementation.md; `event`, for polling the client's pidfd, owner approved 2026-10-15 for i3; `rand`, for `getrandom` behind `karyos_sys::random` and the driver's random `driver_id`, owner decision 2026-10-15, ACS 11410, confirmed by the coordinator in ACS 12439; `time`, for `host_monotonic_ns` over `clock_gettime(CLOCK_MONOTONIC)` (quantstratum-docs: karyos/design/observability-and-tools.md, Timestamps), owner decision 2026-10-15, ACS 12585; `thread`, for `sched_setaffinity` in the two-host R4 test only, approved by the team lead, 2026-11-30, karyos#650) | runtime, `karyos-sys`; `karyos-io` (sockets backend datagram send and receive, Linux only, declared directly with `std`, `net`, `time` and `linux_4_11`, no `event`; owner decision 2026-10-16 O-1, quantstratum-docs: karyos/design/sockets-backend.md 11.0; `time` for `SO_TXTIME`'s clock id under the joint `libc` record, and `linux_4_11`, an empty feature exposing `CLOCK_TAI`, karyos#625); `karyos-io` on macOS (declared directly with `std` and `net`: the setters of `IP_MULTICAST_IF`, `IPV6_MULTICAST_IF` and `IPV6_MULTICAST_HOPS` in `src/sockets/portable.rs`, and their getters in its tests; no other call; admitted under R8, quantstratum-docs: karyos/reviews/dependency-admission-rustix-macos.md, karyos#1708); dev, `karyos-driver` (declared directly with `thread`, Linux only: the two-host R4 test moves the receiver's threads off the receive softirq CPU with `sched_setaffinity`; tests only, no library build sees it; approved by the team lead, 2026-11-30, karyos#650) | Linux (`cfg(target_os = "linux")`); macOS for `karyos-io` only (`cfg(target_os = "macos")`) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | ADR-0033 (`rustix`, sys and io) |
| `syn` | 3.0.8 | crates.io | default features off; `derive`, `parsing`, `printing`, `proc-macro`, `clone-impls` (its default set, as `thiserror-impl` resolves it) | compile time only, `karyos-codec-derive` (the codec derive, karyos#661); `make codec-derive-check` shows it in no runtime graph and that it is the `syn` major `thiserror-impl` already builds | all | MIT OR Apache-2.0 | ADR-0033 (`syn`, `quote`, `proc-macro2` for the codec derive); resolution review under owner decision 2026-10-21 item 15, which needs no second family vote (karyos#661) |
| `quote` | 1.0.47 | crates.io | default features off; `proc-macro` | compile time only, `karyos-codec-derive` | all | MIT OR Apache-2.0 | as `syn` |
| `proc-macro2` | 1.0.107 | crates.io | default features off; `proc-macro` | compile time only, `karyos-codec-derive` | all | MIT OR Apache-2.0 | as `syn` |
| `ironsbe-core` | 0.9.1 (pinned `=0.9.1`) | crates.io | default features (it declares no other) | runtime, `karyos-sbe` only (the SBE 1.0 framing: the message header, the decode error and the runtime of the generated codecs, karyos#646); `make sbe-graph-check` keeps it out of every other crate | all | MIT | the IronSBE admission record (quantstratum-docs: karyos/reviews/dependency-admission-ironsbe.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; bumped to 0.9.0 by quantstratum-docs#1000 and to 0.9.1 by its 0.9.1 update (IronSBE#80, lint-clean generated code) |
| `ironsbe-codegen` | 0.9.1 (pinned `=0.9.1`) | crates.io | default features (it declares no other) | build time only, a build dependency of `karyos-sbe` (generates its codecs from `crates/karyos-sbe/schemas/`, karyos#646), and of the test consumer `scripts/sbe-consumer` outside the workspace, at the same version (`make sbe-consumer-check`, karyos#1718; the record's amendment of 2026-12-29); brings `ironsbe-schema` 0.9.1 and `quick-xml`, also build time only | all | MIT | as `ironsbe-core` |
| `loom` | 0.7.2 | crates.io | default features off | model checking, only under `--cfg loom` | all | MIT | ADR-0033 (`loom`, dev only) |
| `proptest` | 1.11.0 | crates.io | default features off; `std` | dev-dependency of `karyos-sys`, `karyos-protocol`, `karyos-io`, `karyos-archive`, `karyos-tools`, `karyos-agent` and `karyos-cluster` (tests only; `karyos-agent` for the properties of the join request parser, the join registry and the exporter's HTTP head parser, untrusted-input parsers under ADR-0062, karyos#893, coordinator approved 2026-10-30, ACS 37404; `karyos-tools` for the properties of the compat JSON reader, an untrusted-input parser under ADR-0062, karyos#732, coordinator approved 2026-10-29, ACS 37060; `karyos-archive` for the segment store's crash-point properties of A2, quantstratum-docs: karyos/design/archive-gap-analysis.md, coordinator approved 2026-10-17, ACS 16727; `karyos-protocol` added for the layout properties of issue #10, coordinator approved 2026-10-15; `karyos-io` for the backend slot, queue and report properties of P2.3, quantstratum-docs: karyos/design/sockets-backend.md section 12, coordinator approved 2026-10-16, ACS 14546; `karyos-cluster` for the properties of the peer message codec only, `peer_codec`, an untrusted-input parser under ADR-0062, karyos#1717: a scope widening under ADR-0070 as amended by ADR-0136, see "proptest in karyos-cluster" below) | all | MIT OR Apache-2.0 | ADR-0033 (`proptest`, dev only); owner confirmed phase 1 on 2026-10-15 (Q25, issue #40) |
| `criterion` | 0.7.0 (pinned `=0.7.0`) | crates.io | default features off; `cargo_bench_support` | microbenchmarks only, dev-dependency of `karyos-bench` | all | Apache-2.0 OR MIT | owner approved 2026-10-15 (Q25, issue #12); exact resolution 0.7.0 under ADR-0033, coordinator decision 2026-10-15 (ACS 13315) |
| `signal-hook` | 0.4.5 | crates.io | default features off (no `channel`, `iterator` or `extended-siginfo`); only the safe `signal_hook::flag::register` is used | runtime, `karyos-tools` (`signals::stop_flag`: `SIGTERM` and `SIGINT` set a flag, for `karyosd`, `karyos-trace`, the test kit's `karyos-admission-stub` and a daemon built on the library) and `karyos-agent` (the `karyos-agent` binary's bounded clean stop, karyos#710); a package edge, so `karyos-agent`'s library graph has it too, though its library does not call it | all | MIT OR Apache-2.0 | owner decision ACS 13810 (2026-10-16), under ADR-0033; widened to `karyos-agent` by owner decision ACS 71206 (2026-11-12) on quantstratum-docs `karyos/reviews/dependency-admission-signal-hook-agent.md` |
| `tracing` | 0.1.44 | crates.io | default features off (no `std` request, no `attributes` proc macro) | runtime, `karyos-tools` only (control-path logs of `karyosd`, SPEC.md §11) | all | MIT | owner approved phase 1 on 2026-10-15 (Q25, ACS 11869, issue #40); exact resolution owner decision ACS 13810 (2026-10-16), under ADR-0033 |
| `tracing-subscriber` | 0.3.23 | crates.io | default features off; `fmt`, `std` (no `ansi`, `env-filter`, `regex`, `tracing-log`, `smallvec`) | runtime, `karyos-tools` only (the subscriber the `karyosd` binary installs; no library installs one) | all | MIT | owner decision ACS 13810 (2026-10-16), under ADR-0033 |
| `serde` | 1.0.230 | crates.io | default features off; `std`, `derive` | runtime, `karyos-tools` (the `karyosd` configuration file, R-CORE-43; re-exported by `karyos_tools::config`); `karyos-control` (the token header, claims and key set, the JWT verification and JWKS retrieval records (quantstratum-docs: karyos/reviews/dependency-admission-jwt-verification.md, dependency-admission-jwks-retrieval.md), owner decision on quantstratum-docs#899 with the Codex half ACS 77226, 2026-11-18) | all | MIT OR Apache-2.0 | ADR-0033 (`serde`, `toml`: Configuration, tools); exact resolution under ADR-0033, coordinator decision 2026-10-29 (ACS 35711); the JWT verification record for `karyos-control` |
| `toml` | 1.1.8+spec-1.1.0 | crates.io | default features off; `std`, `serde`, `parse` (no `display`: nothing is written) | runtime, `karyos-tools` only (parses the `karyosd` configuration file, R-CORE-43; re-exported by `karyos_tools::config`) | all | MIT OR Apache-2.0 | ADR-0033 (`serde`, `toml`: Configuration, tools); exact resolution under ADR-0033, coordinator decision 2026-10-29 (ACS 35711) |
| `hyper` | 1.12.0 | crates.io | default features off; `server`, `http1`; `client` for the issuer's discovery document and key set (the JWKS retrieval record) | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it) | all (x86_64 and aarch64 through `graviola`) | MIT | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `hyper-util` | 0.1.21 | crates.io | default features off; `tokio` | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it) | all | MIT | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `tokio` | 1.54.1 | crates.io | default features off; `rt`, `net`, `time` (`hyper` turns on `sync`) | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it) | all | MIT | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `tokio-rustls` | 0.26.6 | crates.io | default features off | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it) | all | MIT OR Apache-2.0 | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `rustls` | 0.23.46 | crates.io | default features off; `std` (`rustls-graviola` turns on `tls12`; TLS 1.3 only is configured) | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it); and runtime and dev, `karyos-agent` behind its `exporter-tls` feature, off by default and enabled by no crate (karyos-exporter's native TLS, karyos#887; x86_64 and aarch64 only, as `rustls-graviola`) | all | Apache-2.0 OR ISC OR MIT | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965); the exporter TLS record (quantstratum-docs: karyos/reviews/dependency-admission-exporter-tls.md, quantstratum-docs#1007, approved by the team lead under the owner's delegation of TLS admission), for `karyos-agent`'s `exporter-tls` feature (karyos#887) |
| `graviola` | 0.4.2 | crates.io | default features off (its `default` is empty); signature verification and hashing only, no randomness | runtime and dev, `karyos-control` only (karyos#708); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it); and runtime and dev, `karyos-agent` behind its `exporter-tls` feature, off by default and enabled by no crate (karyos-exporter's native TLS, karyos#887; x86_64 and aarch64 only, as `rustls-graviola`) | x86_64 and aarch64 only | Apache-2.0 OR ISC OR MIT-0 | the JWT verification and JWKS retrieval records (quantstratum-docs: karyos/reviews/dependency-admission-jwt-verification.md, dependency-admission-jwks-retrieval.md), owner decision on quantstratum-docs#899 with the Codex half ACS 77226, 2026-11-18; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965); the exporter TLS record (quantstratum-docs: karyos/reviews/dependency-admission-exporter-tls.md, quantstratum-docs#1007, approved by the team lead under the owner's delegation of TLS admission), for `karyos-agent`'s `exporter-tls` feature (karyos#887) |
| `rustls-graviola` | 0.4.0 | crates.io | default features off | runtime and dev, `karyos-control` only (the control-plane component, karyos#708; not a default member, nothing depends on it); and runtime, `karyos-tiering` (the Archive's object storage client, karyos#965; not a default member, `karyos-archive` does not depend on it); and runtime and dev, `karyos-agent` behind its `exporter-tls` feature, off by default and enabled by no crate (karyos-exporter's native TLS, karyos#887; x86_64 and aarch64 only, as `rustls-graviola`) | x86_64 and aarch64 only | Apache-2.0 OR ISC OR MIT-0 | the agent HTTP stack's record (quantstratum-docs: karyos/reviews/dependency-admission-agent-http-stack.md), owner decision ACS 71206, 2026-11-12, under ADR-0083; the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965); the exporter TLS record (quantstratum-docs: karyos/reviews/dependency-admission-exporter-tls.md, quantstratum-docs#1007, approved by the team lead under the owner's delegation of TLS admission), for `karyos-agent`'s `exporter-tls` feature (karyos#887) |
| `rusty-s3` | 0.11.0 (pinned `=0.11.0`) | crates.io | default features off; `graviola` (its SigV4 signing over `graviola`) | runtime, `karyos-tiering` only (signs the S3 requests of the Archive's object storage client, karyos#965) | x86_64 and aarch64 only (through `graviola`) | BSD-2-Clause | the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `url` | 2.5.9 | crates.io | declared with default features off and `std`; resolved with `default`, `std` (`rusty-s3` turns on its default) | runtime, `karyos-tiering` only (`rusty-s3`'s `Bucket` takes a `url::Url`) | all | MIT OR Apache-2.0 | the object storage record (quantstratum-docs: karyos/reviews/dependency-admission-object-storage.md, owner decision ACS 71206, amended by quantstratum-docs#926), for `karyos-tiering` (karyos#965) |
| `serde_json` | 1.0.157 (pinned `=1.0.157`) | crates.io | default features off; `std` | runtime and dev, `karyos-control` only (karyos#708) | all | MIT OR Apache-2.0 | the JWT verification and JWKS retrieval records (quantstratum-docs: karyos/reviews/dependency-admission-jwt-verification.md, dependency-admission-jwks-retrieval.md), owner decision on quantstratum-docs#899 with the Codex half ACS 77226, 2026-11-18 |
| `sha2` | 0.11.1 (pinned `=0.11.1`) | crates.io | default features off (no `alloc` or `oid`); `zeroize`, enabled by `karyos-protocol` to erase the keyed HMAC states (feature unification also enables it in `karyos-archive`); SHA-256 only | runtime: `karyos-archive` (the seal digests and hash chain of the integrity journal, SPEC.md §8.4, ADR-0051 item 2, karyos#662) and `karyos-protocol` (HMAC-SHA-256 of the wire authentication profile, ADR-0086, karyos#648) and `karyos-driver` (the keyed SHA-256 fingerprints of the wire key state, `wire_keys::state`, over `karyos-protocol`'s `protection::hmac_key`; its HKDF-SHA-256 is `karyos-protocol`'s `protection::hkdf`, karyos#648) | all | MIT OR Apache-2.0 | archive: owner decision ACS 71206 (2026-11-12) on quantstratum-docs `karyos/reviews/dependency-admission-sha2.md`, ADR-0079 row `sha2` (archive), karyos#660; protocol: owner decision D51 (2026-11-23) on quantstratum-docs `karyos/reviews/dependency-admission-wire-auth-hmac.md`, ADR-0079 row `hmac`, `sha2`, `hkdf` |
| `hmac` | 0.13.0 (pinned `=0.13.0`) | crates.io | default features off; `zeroize` (erases the keyed state on drop) | dev only: `karyos-driver` tests cross-check the erased HMAC-SHA-256 of `karyos-protocol` (`protection::hmac_key`, written over `sha2` so the padded key blocks are erased) against it; it is also the HMAC under the dev-only `hkdf`. Never at runtime: the profile's HMAC (`protection::HmacSha256`, ADR-0086, karyos#648) and the workspace's one HKDF (`protection::hkdf`, used by `karyos-driver` `wire_keys::Context::derive` and by the encrypted profile, ADR-0114, karyos#650) are `protection::hmac_key` over `sha2`, because `hmac`'s key setup leaves its padded key and intermediates unerased (karyos#1067 batch D) | all | MIT OR Apache-2.0 | owner decision D51 (2026-11-23) on quantstratum-docs `karyos/reviews/dependency-admission-wire-auth-hmac.md`, ADR-0079 row `hmac`, `sha2`, `hkdf` |
| `ed25519-dalek` | 3.0.0 (pinned `=3.0.0`) | crates.io | default features off; `zeroize` (no `fast`, `batch`, `rand_core`, `pkcs8`, `pem`, `serde`, `digest`, `hazmat` or `legacy_compatibility`); `VerifyingKey::verify_strict` only; `SigningKey` only in tests in `karyos-archive`, and in `karyos-driver` for the guard authority's own signing (`authority::Ed25519Signer`, loaded only by the authority's driver, ADR-0086 section 8) | runtime: `karyos-archive` (archival signed heads and the key registry, SPEC.md §8.4, ADR-0051 items 4 and 6, karyos#663) and `karyos-driver` (guard and abort authority, `authority::Ed25519Verifier` and `Ed25519Signer`, ADR-0086 section 8, karyos#648); an archival key is never a wire key and a wire key never signs a head | all | BSD-3-Clause | archive: owner decision ACS 71206 (2026-11-12) on quantstratum-docs `karyos/reviews/dependency-admission-ed25519-archival.md`, ADR-0079 (archive scope), karyos#660; driver: owner decision D51 (2026-11-23) on quantstratum-docs `karyos/reviews/dependency-admission-wire-auth-hmac.md`, ADR-0079 (driver scope with the ADR-0044 profile) |
| `zeroize` | 1.9.2 (pinned `=1.9.2`) | crates.io | default features off | runtime, a direct dependency of `karyos-driver` (`wire_keys` secrets and derived keys erased on drop); already resolved through `ed25519-dalek` | all | Apache-2.0 OR MIT | owner decision D51 (2026-11-23) on quantstratum-docs `karyos/reviews/dependency-admission-wire-auth-hmac.md`, ADR-0079 row `zeroize` |
| `aes-gcm-siv` | 0.12.1 (pinned `=0.12.1`) | crates.io | default features off; `aes`, `zeroize` (no `alloc`, `getrandom`, `rand_core`, `arrayvec`, `bytes` or `hazmat`); AES-256-GCM-SIV through the detached in-place API only | runtime: `karyos-protocol` (`protection::aes_gcm_siv`, the encrypted protection profile v1 of ADR-0114, karyos#650); no channel enables it yet: the channel gate keeps `encrypted` refused | all | MIT OR Apache-2.0 | owner decision D53 (2026-11-25) on quantstratum-docs `karyos/reviews/dependency-admission-aead-gcm-siv.md`, ADR-0114 |
| `aes` | 0.9.4 (pinned `=0.9.4`) | crates.io | default features off; `zeroize` (erases the AES key schedule on drop) | runtime, a direct dependency of `karyos-protocol` declared to enable `zeroize` on the instance `aes-gcm-siv` uses; no direct use | all | MIT OR Apache-2.0 | owner decision D53 (2026-11-25), which supersedes D51 for AEAD, on quantstratum-docs `karyos/reviews/dependency-admission-aead-gcm-siv.md` |
| `polyval` | 0.7.3 (pinned `=0.7.3`) | crates.io | default features off; `zeroize` (erases the POLYVAL key on drop) | runtime, a direct dependency of `karyos-protocol` declared to enable `zeroize` on the instance `aes-gcm-siv` uses; no direct use | all | MIT OR Apache-2.0 | owner decision D53 (2026-11-25) on quantstratum-docs `karyos/reviews/dependency-admission-aead-gcm-siv.md` |
| `hkdf` | 0.13.0 (pinned `=0.13.0`) | crates.io | default features off | dev only: `karyos-protocol` tests cross-check `protection::hkdf` against it (RFC 5869 cases and a property test); never at runtime, since it leaves its PRK and output blocks unerased | all | MIT OR Apache-2.0 | owner decision D51 (2026-11-23) on quantstratum-docs `karyos/reviews/dependency-admission-wire-auth-hmac.md`, ADR-0079 row `hmac`, `sha2`, `hkdf` |

The management agent depends on `karyos-cluster` only behind its opt-in
`replicated-guards` feature, off by default and turned on by no crate
(karyos#683: the guard follower the agent hosts per driver, C9 part b).
Owner decision, 2026-11-30, karyos#683, on owner item 52: the agent's
default graph stays sys, protocol, client, trace and archive, and
`cargo tree -p karyos-agent -e normal` without features contains no
`karyos-cluster`; `crate_graph.rs`
(`the_agent_brings_in_the_cluster_only_behind_replicated_guards`) checks
both builds.

The control-plane component `karyos-control` (karyos#708) holds the agent
HTTP stack admitted by its record (quantstratum-docs:
karyos/reviews/dependency-admission-agent-http-stack.md; owner decision
ACS 71206, 2026-11-12, under ADR-0083), pinned with `=` at the record's
versions and features. It is a workspace member but not a default member
(`default-members` in the root `Cargo.toml`, condition 2), and nothing
depends on it, so `cargo tree -p karyos-agent -e normal` and the default
build's `cargo tree -e normal` contain none of these crates;
`make control-plane-graph-check` (in pre-push) checks that and that no
`ring`, `aws-lc-rs`, `aws-lc-sys` or `cc` is built for it on any target
(conditions 3 and 4). `graviola` is pinned at 0.4.2 in `Cargo.lock`
(condition 6): the record's evidence was taken at 0.4.2, it is now three
weeks old with no advisory in the RustSec database and no yank; 0.4.3,
0.4.4 and 0.4.5 have appeared since, and moving to any of them needs the
independent review of condition 7. Its transitive crates, admitted under
the same record, resolve to `atomic-waker` 1.1.2, `bytes` 1.12.2,
`futures-core` 0.3.34, `getrandom` 0.4.3, `graviola` 0.4.2, `http` 1.5.0,
`http-body` 1.1.0, `httparse` 1.10.1, `httpdate` 1.0.3, `mio` 1.2.5,
`rustls-pki-types` 1.16.0, `rustls-webpki` 0.103.17, `socket2` 0.6.5,
`subtle` 2.6.1, `untrusted` 0.9.0 and `zeroize` 1.9.2, besides `libc`,
`once_cell`, `pin-project-lite`, `cfg-if`, `itoa` and `smallvec` already in
the graph; `bytes`, `mio`, `rustls-pki-types`, `rustls-webpki` and
`zeroize` are patch releases after the record's evidence, under ADR-0033's
ordinary policy within its scope. `ring` 0.17.14, `getrandom` 0.2.17,
`r-efi`, `wasi` and the `windows-sys` 0.52 family are in the lockfile only:
`ring` as `rustls-webpki`'s optional dependency behind a weak feature,
never enabled, and the others for targets Karyos does not support; none
is built. `graviola` panics at its first operation on a CPU without its
required features; the component checks them at start and refuses with a
typed error (condition 5). That record (condition 8) admits neither JWT
verification, JWKS retrieval, OIDC support, an outbound TLS client, `axum`
nor HTTP/2; under it alone the component's tests use `rustls`'s client
side, compiled in the admitted `rustls` already, as a test client only.
The production outbound TLS client and JWKS retrieval are admitted by the
later records below, which are the authority for them.

The Archive's object storage client `karyos-tiering` (karyos#965) holds
`rusty-s3` and `url` and shares the agent HTTP stack above, at the same
pinned versions, under the object storage record (quantstratum-docs:
karyos/reviews/dependency-admission-object-storage.md, its condition 4
amended by quantstratum-docs#926). It is not a default member and
`karyos-archive` does not depend on it, so the recording path cannot reach
object storage; `scripts/check-tiering-graph.sh` checks that. Its resolved
normal and build graph adds, through `rusty-s3` and `url`:
`form_urlencoded` 1.2.3, `percent-encoding` 2.3.2, `idna` 1.1.0,
`idna_adapter` 1.2.2, `icu_collections`, `icu_locale_core`,
`icu_normalizer`, `icu_normalizer_data`, `icu_properties`,
`icu_properties_data` and `icu_provider` 2.4.0, `jiff` 0.2.43 and
`jiff-core` 0.1.5 (`alloc`, `std`), `displaydoc` 0.2.7, `litemap` 0.8.3,
`potential_utf` 0.1.6, `stable_deref_trait` 1.2.1, `tinystr` 0.8.5,
`utf8_iter` 1.1.0, `utf_types` 1.0.0, `writeable` 0.6.4, `yoke` and
`yoke-derive` 0.8.4, `zerofrom` and `zerofrom-derive` 0.1.8, `zerotrie`
0.2.5, `zerovec` 0.11.9, `zerovec-derive` 0.11.7 and `synstructure`
0.14.0; and through `hyper`'s client, `want` 0.3.2 and `try-lock` 0.2.5.
The generated inventory (`deps/dependency-inventory.json`) records the
exact resolution.

`karyos-control` also verifies OIDC access tokens and fetches its issuer's
key set (karyos#708), under the JWT verification and JWKS retrieval
records (quantstratum-docs:
karyos/reviews/dependency-admission-jwt-verification.md and
dependency-admission-jwks-retrieval.md; owner decision on
quantstratum-docs#899, Codex half ACS 77226, 2026-11-18). That adds
`graviola` 0.4.2 as a direct dependency, for signature verification and
hashing only, `serde` and `serde_json` in this crate, and `hyper`'s
`client` feature. The new transitive crates are `memchr` 2.8.3 (Unlicense
OR MIT) and `zmij` 1.0.23 (MIT) under `serde_json`, and `try-lock` 0.2.5
and `want` 0.3.2 (MIT) under `hyper`'s client; `serde_derive`'s graph was
already in the lockfile. The first implementation's measurements
(condition 5 of each record) are in those records. No `ring`, `aws-lc-rs`,
`aws-lc-sys` or `cc` is built: `make control-plane-graph-check`.

`serde_json` was pinned at 1.0.154 until karyos#1438, which moves it to
1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (both published
2026-12-06; 1.0.157 is the first patched version), subject to the owner's
decision on the admitted version (condition 1 of the JWT verification
record). Both advisories need `serde_json`'s `raw_value` feature, which no
crate of the workspace enables (`cargo tree -e features -i serde_json`:
`std` and `default` only). A probe at 1.0.154 showed it: the advisory's
stack overflow payload (400 layers, 1.7 MB) passed to `jwt::KeySet::parse`
and to `serde_json::from_str::<Value>` was refused or parsed on a 256 KiB
stack with `std` alone, and overflowed the stack only with `raw_value`
turned on; at 1.0.157 it was refused with `raw_value` too. The normal
dependencies, the features and the licence are unchanged; the build script
now also writes two generated modules to `OUT_DIR` (the build scripts table
below). `serde_json` is also in the build graph of the XDP program
(`bpf/karyos-xdp`, under `aya-build`'s `cargo_metadata`), never in the
program: the object rebuilt by `scripts/xdp-object.sh` from the moved lock
is the committed one byte for byte, and its manifest records the new lock
(`make xdp-manifest-check`).

`criterion` is pinned to `=0.7.0`. The owner admitted the criterion family
(Q25), and ADR-0033 allows a compliant exact resolution within an admitted
family without a new approval. The 0.8 line is excluded by ADR-0006 (no C or
C++ toolchain): from 0.8.0 criterion depends unconditionally, for every
`unix` and `windows` target and whatever its features, on `alloca`, whose
build script compiles C with `cc` on every build. A move to 0.8 or later
therefore needs a deliberate change and a fresh check of this rule.

`signal-hook`, `tracing` and `tracing-subscriber` are dependencies of
`karyos-tools`, so they reach the operational binaries (owner decision ACS
13810, 2026-10-16). `signal-hook` is also a dependency of the
`karyos-agent` package (owner item 55, ACS 71206): Cargo has no
binary-only dependency, so `karyos-agent`'s library graph gains
`signal-hook`, `signal-hook-registry`, `libc` and `errno`, though only its
binary registers a flag; nothing depends on `karyos-agent`. Their transitive runtime
crates, all admitted under the same decision and ADR-0033, are:
`signal-hook-registry` 1.4.8 (MIT OR Apache-2.0), `libc` 0.2.190 (MIT OR
Apache-2.0) and `errno` 0.3.14 (MIT OR Apache-2.0) under `signal-hook`;
`tracing-core` 0.1.36 (MIT), `pin-project-lite` 0.2.19 (Apache-2.0 OR MIT)
and `once_cell` 1.21.4 (MIT OR Apache-2.0) under `tracing`; and
`sharded-slab` 0.1.7 (MIT), `lazy_static` 1.5.1 (MIT OR Apache-2.0),
`thread_local` 1.1.10 (MIT OR Apache-2.0) and `cfg-if` 1.0.5 (MIT OR
Apache-2.0) under `tracing-subscriber`'s `fmt` registry. Every one of them
was already in the lockfile through `loom` or a dev-dependency except
`signal-hook` and `signal-hook-registry`. The lockfile's resolved feature
list for `tracing-subscriber` is the union with `loom`'s request
(`ansi`, `env-filter`, `tracing-log` and others); a normal build of
`karyos-tools` enables only `alloc`, `fmt`, `registry`, `sharded-slab`,
`std` and `thread_local` (`cargo tree -e normal,features`).

`serde` and `toml` are dependencies of `karyos-tools` only, so no library
crate of the core gains them; `karyos_tools::config` re-exports both, so
a backend outside the core (`karyosd-native`) derives its configuration
table against these versions, and a major version of either is a
breaking change of `karyos-tools` (coordinator decision ACS 35711,
2026-10-29). Their transitive crates, admitted under the same decision and
ADR-0033, are `serde_core` 1.0.230 and `serde_derive` 1.0.230 (proc macro;
MIT OR Apache-2.0) under `serde`; and `serde_spanned` 1.1.2,
`toml_datetime` 1.1.2+spec-1.1.0, `toml_parser` 1.1.5+spec-1.1.0 (MIT OR
Apache-2.0) and `winnow` 1.0.4 (MIT) under `toml`. `serde_derive`'s
`proc-macro2`, `quote`, `syn` and `unicode-ident` were already in the
lockfile through `thiserror`. `serde` and `serde_core` have build scripts,
reviewed by hand at 1.0.229 and again at 1.0.230: each writes a generated
module into `OUT_DIR` and emits `cfg` flags from `rustc --version`; neither
compiles C nor links anything.

`serde` was at 1.0.229 until 2026-12-10 (the pull request that closes
karyos#1455 and karyos#1456): crates.io yanked `serde`, `serde_core` and
`serde_derive` 1.0.229, which `deny.toml` refuses (`yanked = "deny"`), and
1.0.230 is the one release above it. `karyos-control` pins `serde`
exactly, so the lock could not move alone. Owner decision D105 admits
1.0.230 under condition 1 of the JWT verification record (karyos#1457,
tracked in karyos#1458). The sources of the three
crates were compared by hand between the two versions: 1.0.230 raises
the minimum Rust of `serde` and `serde_core` from 1.56 to 1.71, which
`serde_derive` 1.0.229 already required, and removes what served older
compilers (the `no_core_cstr`, `no_std_atomic`, `no_std_atomic64`,
`no_target_has_atomic` and `no_serde_derive` flags and the code under
them), inlines format arguments, and no longer marks the inherent
functions a `remote` derive writes `#[automatically_derived]`. No
dependency, feature or licence changes. The two build scripts lose the
branches for those compilers and do nothing new. Why 1.0.229 was yanked
is not recorded in the crates' sources.

The XDP object's own lock, `bpf/karyos-xdp/Cargo.lock`, also pins `serde`,
`serde_core` and `serde_derive` at 1.0.230 under owner decision D105 for
the version. Owner decision D106 held that lock frozen until reproduction
and approved the separate rebuild in karyos#1459. Those crates are only in
the build graph of the program's tooling (`aya-build`), never in the eBPF
program itself. The object rebuilt by the maintainer recipe
(`scripts/xdp-object.sh`) from the moved lock matches the committed
`karyos_xdp.bpf.o` byte for byte on two independent hosts.
`crates/karyos-io/src/xdp/karyos_xdp.manifest.toml` records the new source
revision, lock digest and reproductions (`make xdp-manifest-check`,
ADR-0038).

`sha2` is a dependency of `karyos-archive`, as its admission record
scopes it, and of `karyos-protocol` for the wire authentication profile
(owner decision D51; `hmac` 0.13.0, a dev dependency only, adds no
runtime crate; its lock brought `digest` 0.11.3, whose constant time
comparison `ctutils::CtEq` the D51 record names, with `ctutils` 0.4.8
and `cmov` 0.5.4, both Apache-2.0 OR MIT with no build script). Its transitive runtime crates, admitted with it, are `digest`
0.11.3, `block-buffer` 0.12.1, `crypto-common` 0.2.2, `hybrid-array`
0.4.15, `typenum` 1.20.1 and `cpufeatures` 0.3.1 (all MIT OR
Apache-2.0); `cfg-if` 1.0.5 and `libc` 0.2.190 (under `cpufeatures`, for
CPU feature detection on aarch64 Linux and macOS) were already in the
lockfile. Of these only `libc` has a build script, already admitted with
`libc` itself: it emits `cfg` flags from `rustc --version` and the target,
and compiles no C. None of the crates added with `sha2` has one.

`aes-gcm-siv` is a dependency of `karyos-protocol` for the encrypted
protection profile (owner decision D53, ADR-0114), with `aes` and `polyval`
declared beside it only to enable `zeroize` on the instances it uses. Its
transitive runtime crates, admitted with it by the same record
(quantstratum-docs `karyos/reviews/dependency-admission-aead-gcm-siv.md`,
"Families"), are `aead` 0.6.1, `cipher` 0.5.2, `inout` 0.2.6, `cpubits`
0.1.1, `ctr` 0.10.1 and `universal-hash` 0.6.1 (all MIT OR Apache-2.0).
`zeroize`, `ctutils`, `cmov`, `cpufeatures`, `crypto-common`,
`block-buffer`, `hybrid-array` and `typenum` were already in the lockfile
through `sha2` and `hmac`. None of the crates added with `aes-gcm-siv` has
a build script.

`aya` is a dependency of `karyos-io` on Linux only, optional behind the
`xdp` feature, which is off by default. With the feature on, its graph
adds eight crates besides `hashbrown` 0.17.1 and `foldhash` 0.2.0 (the
`aya` row above): `aya-obj` 0.6.0, `object` 0.40.0, `crc32fast` 1.5.5,
`indexmap` 2.14.2, `equivalent` 1.0.3, `assert_matches` 1.5.0, `log`
0.4.34 and `scopeguard` 1.2.0, each MIT OR Apache-2.0 or Apache-2.0 OR MIT
(`assert_matches` declares it as `MIT/Apache-2.0`). The record that admits
`aya` (quantstratum-docs `karyos/reviews/dependency-admission-aya-af-xdp.md`,
the resolved graph under "Features"; owner decision ACS 71206) names all
eight in the graph it reviewed, `log` at 0.4.35 there. `bytes`, `memchr`,
`once_cell`, `thiserror`, `bitflags`, `libc` and `cfg-if`, which `aya` also
reaches, were already in the lockfile. Of the eight only `crc32fast` has a
build script: it runs `rustc --version` to set the cfgs of the stabilised
CRC and carry-less multiplication intrinsics, and compiles nothing. The
record states that `aya` and `aya-obj` have no build script and does not
name this one. `dependency-inventory.json` is generated for default
features, so it holds no package that only this feature reaches, and
neither its `build_script` flag nor the table under "Build scripts" lists
`crc32fast`.

`ed25519-dalek` is a dependency of `karyos-archive`, for the archival
purpose its admission record scopes, and of `karyos-driver` for the guard
and abort authority that owner decision D51 admits (the wire
authentication record); the two purposes share no key. Its transitive crates, admitted with it,
are `curve25519-dalek` 5.1.0 and `subtle` 2.6.1 (BSD-3-Clause), `ed25519`
3.0.0, `signature` 3.0.0 and `zeroize` 1.9.2 (Apache-2.0 OR MIT), and the
build dependencies `rustc_version` 0.4.1 and `semver` 1.0.28 (MIT OR
Apache-2.0) of `curve25519-dalek`'s build script, which only emits `cfg`
flags (word size and backend) and compiles no C. On x86_64 only,
`curve25519-dalek` also selects the proc macro `curve25519-dalek-derive`
0.1.1 (MIT OR Apache-2.0), which generates its SIMD backend's target
feature variants at compile time and is absent from the aarch64 graph. It
reuses `sha2` for SHA-512 inside its own implementation.
`curve25519-dalek` was locked at 5.0.0 until 0.1.0-alpha.5, which moves it
to 5.1.0 for RUSTSEC-2026-0620 (published 2026-11-29): the AVX-512 IFMA
backend of 5.0.0, chosen at compile time on x86_64 with `avx512ifma` and
`avx512vl`, can return a wrong point from a scalar multiplication. 5.1.0
has the same licence, the same dependencies and the same build script.
Owner decision D78 (2026-12-04, quantstratum-docs
`owner-decisions/2026-12-04/owner-decisions-2026-12-04.md`) admits 5.1.0
in place of 5.0.0 for this graph, and the test of the admitted
cryptographic versions (`crates/karyos-tools/tests/crate_graph.rs`) names
it. The same release replaces `pin-project-lite` 0.2.17, yanked on
2026-12-02, with 0.2.19 (karyos#1345).

`loom` is declared as a `cfg(loom)` target dependency of `karyos-sys`, so it is
absent from every normal and release build and from the graph shipped to
users; it is compiled only by `make loom`.

### proptest in karyos-cluster

karyos#1717 widens the scope of an admitted family: `karyos-cluster` takes
`proptest` 1.11.0 as a dev-dependency, with the features it already has
(default features off, `std`), for the properties of `peer_codec` only. A
further use in this crate is another widening. ADR-0070, as amended by
ADR-0136, requires delegated consensus of the Claude and Codex sessions for
it: two approving reviews of one head of the pull request that adds this
section. The widening holds from then on.

- Performance: none on a data path, since no library or binary build of any
  crate resolves `proptest`. The crate's tests now build it, which the
  workspace's tests already did.
- Licence: MIT OR Apache-2.0, in the allowlist and unchanged. Nothing of it
  ships.
- Maintenance: the version, the MSRV and the alternatives are those of the
  first admission (ADR-0033); they were not examined again for this one.
- Security and supply chain: the lockfile gains no package and no version;
  it gains one edge. The build scripts of its graph are those listed under
  "Build scripts" with reach `dev`, none of which compiles C or C++.
  Its `unsafe` code and its provenance were not examined again.
- Need: the codec reads bytes from another host, and `rules/global_rules.md`
  asks for properties of every such parser (ADR-0062). The standard library
  has no generator of cases and no shrinking, and a generator of our own
  would be more code to review for less.

The direct edge from `karyos-cluster` to `karyos-codec-derive`, of the same
change, is to a crate of this workspace that the Cluster already reached
through `karyos-archive`. It resolves no new package, version or feature.

## Evaluation-only admissions

The two Raft candidates of ADR-0043, `raft` 0.7.0 (with `raft-proto`
0.7.0) and `openraft` 0.10.0-alpha.37 (with `openraft-rt` and
`openraft-macros` 0.10.0-alpha.37), are admitted for evaluation only
(quantstratum-docs:
karyos/reviews/dependency-admission-raft-candidates-evaluation.md; owner
decision ACS 71206, 2026-11-12; karyos#677). That record admits nothing to
a shipped graph, and the runtime admission of the selected core is a
separate record (plan issue 074).

karyos#1472 moves the evaluation reference from the historical
`openraft` `0.10.0-alpha.37` baseline to `openraft`, `openraft-rt` and
`openraft-macros` `0.10.2`, admitted for the isolated evaluation only
(quantstratum-docs:
karyos/reviews/dependency-admission-raft-candidates-0.10.2.md; owner
decision of 2026-12-22, quantstratum-docs#1502; evaluation manifest
karyos/evaluations/1472-openraft-0.10.2-port.md). That addendum admits
nothing to a shipped graph either. Historical C5 comparison reproduction
stays pinned at commit `502b597399cb5805e9e5ff54fd1e4a8f4017df43`. Any
output generated at `0.10.2` is diagnostic only and never scores for C5.

The conditions of the evaluation admission, as this repository applies
them:

- **Mechanism: a separate crate.** The candidates enter only
  `karyos-raft-eval`, an unpublished crate (`publish = false`) in its own
  workspace, `eval/raft-candidates`, with its own `Cargo.lock` and
  `deny.toml`. It is not a member of this workspace, so neither this
  `Cargo.lock` nor `dependency-inventory.json` lists a candidate, and no
  crate here may depend on it. The candidates are never a
  `[dependencies]` entry of `karyos-sim`, `karyos-cluster` or any other
  crate of the core.
- **Enforced by a check, not by review.** `make shipped-graph-check`
  (`scripts/check-shipped-graph.sh`, run by `make pre-push`) runs
  `cargo tree -e normal,build --target all` over the whole workspace and
  over `karyos-tools`, which ships `karyosd`, each with the default
  features and with `--all-features` (so an optional dependency behind a
  nondefault feature is caught), and fails if `raft`,
  `raft-proto`, `protobuf-build`, `openraft`, `openraft-rt`,
  `openraft-rt-tokio`, `openraft-macros` or `karyos-raft-eval` appears
  anywhere, or `tokio` appears outside the crates it is admitted for
  (`karyos-control`, the owner-admitted HTTP stack: karyos#704, ACS 71206).
  Tokio is checked in the workspace graph with its features unified:
  every workspace member from which it is reachable must be admitted, so
  a crate reaching it through `karyos-control`, through a member that
  `karyos-control` uses, or through a shared dependency's feature that
  `karyos-control` turns on, is still refused.
  `scripts/check-shipped-graph-selftest.sh`, run with it, proves in a
  throwaway workspace that the check fails with exactly the expected
  diagnostic on a plain, a feature-gated, a transitively admitted and a
  feature-unified Tokio, and on a candidate in the admitted crate, and passes silently on
  Tokio in the admitted crate and on a clean graph. karyos#926 removed the unused `karyos-tools` to `karyos-sim` edge, so a
  candidate placed in `karyos-sim` no longer reaches `karyosd` that way.
- **Rows, evaluation only** (`eval/raft-candidates/Cargo.toml`; the
  graph is that workspace's `Cargo.lock`):

  | Crate | Version | Features | Scope |
  | --- | --- | --- | --- |
  | `raft` | `=0.7.0` | default features off; `protobuf-codec` | evaluation only, `karyos-raft-eval` (karyos#678) |
  | `protobuf` | `=2.28.0` | default features off | evaluation only: `raft-proto`'s codec, already in `raft`'s graph; encodes raft-rs messages between the real processes |
  | `slog` | 2.8.2 | default features off | evaluation only: `raft`'s own logger crate, already in its graph; `RawNode::new` takes a `slog::Logger`, given a discarding one |
  | `openraft` | `=0.10.2` (historical C5 baseline `=0.10.0-alpha.37`) | declared with default features off (no `tokio-rt` or `clap`), resolves with no features enabled | evaluation only, `karyos-raft-eval` (karyos#1472, quantstratum-docs#1502; historical baseline karyos#690) |
  | `openraft-rt` | `=0.10.2` (historical C5 baseline `=0.10.0-alpha.37`) | declared with default features off, transitively activates its empty `default` feature through `openraft` (`single-threaded` stays off) | evaluation only, the `AsyncRuntime` the manually pumped executor implements |
  | `futures-channel` | 0.3.34 | default features off; `std` | evaluation only: the executor's mpsc and oneshot, already in `openraft-rt`'s graph |
  | `futures-util` | 0.3.34 | default features off; `std` | evaluation only: the executor's async mutex and stream helpers, already in `openraft-rt`'s graph |
  | `rand` | 0.10.4 | default features off | evaluation only: the executor's seeded `SmallRng` (`openraft-rt`'s `ThreadLocalRng`), already in its graph |

  Historical #1471 policy evidence (recorded while
  `eval/raft-candidates/Cargo.lock` still pinned `0.10.0-alpha.37` and
  retained verbatim below).

  RUSTSEC-2026-0543 (`chrono` 0.4.45 unmaintained, a non-optional
  dependency of `openraft` and `openraft-macros` at `0.10.0-alpha.37`) was
  temporarily ignored only in `eval/raft-candidates/deny.toml` under a
  historical amendment (karyos#690, owner decision in karyos#959). That
  ignore ended at the first of three triggers, so expiry occurred no later
  than the independently known C5 v3 comparison freeze under
  quantstratum-docs#1070 at `16f57c50` on 2026-11-26, and the comparison
  completed under karyos#691 on 2026-11-28. The expired ignore was removed
  in karyos#1471 with no new exception, and the CI `format` job checks
  `eval/raft-candidates/deny.toml` with
  `eval/raft-candidates/check-deny-policy.py`. RUSTSEC-2026-0543 remains
  an open finding on the pinned evaluation graph kept for historical
  reproduction only, which does not waive the finding or permit candidate
  adoption. Only the unpublished evaluation workspace resolves `chrono`,
  `make shipped-graph-check` keeps the candidates out of every shipped
  graph, and the root `deny.toml` has never ignored this advisory.
  `eval/raft-candidates/README.md` records the full history.

  At the current `openraft` `0.10.2` pin (karyos#1472), `chrono`
  is absent from `eval/raft-candidates/Cargo.lock`. Both
  `eval/raft-candidates/deny.toml` and
  `eval/raft-candidates/check-deny-policy.py` remain unchanged so
  RUSTSEC-2026-0543 stays withdrawn. Historical reproduction of the
  `0.10.0-alpha.37` baseline requires commit
  `502b597399cb5805e9e5ff54fd1e4a8f4017df43`.

- **Versions and features.** The historical admitted baseline pinned
  `raft` `=0.7.0` without default features and with `protobuf-codec` only,
  `openraft` `=0.10.0-alpha.37` and `openraft-rt` `=0.10.0-alpha.37` with
  default features off, and `openraft-macros` `0.10.0-alpha.37` in
  `eval/raft-candidates/Cargo.lock`. The current reference
  (karyos#1472, quantstratum-docs#1502) keeps `raft` `=0.7.0` unchanged and
  pins `openraft` `=0.10.2` (declared with default features off, resolving
  with no features enabled, so `tokio-rt` and `clap` remain off),
  `openraft-rt` `=0.10.2` (declared with default features off,
  transitively activating its empty `default` feature through `openraft`,
  with `single-threaded` off), and `openraft-macros` `0.10.2` in
  `eval/raft-candidates/Cargo.lock` (resolving with no features enabled).
  A change of either candidate requires a reviewed change of the admission
  record.
- **Advisories.** RUSTSEC-2024-0437 (`protobuf` 2.28.0) and
  RUSTSEC-2025-0057 (`fxhash` 0.2.1) in the `raft` graph are ignored only
  by the evaluation workspace's own `deny.toml`, never by this one; they
  are findings of the comparison.
- **`protoc`.** `raft-proto`'s build script runs `protoc` (a system one,
  or a prebuilt executable bundled in `protobuf-build`); the evaluation
  records the version and origin of the one it used.
- **Tokio** in any form is excluded from the candidates' graphs and from
  every shipped graph but `karyos-control`'s. A Tokio probe would need its
  own record and is reconnaissance only.

## Maintainer tools

Tools a maintainer installs to check committed output. They are never a
dependency of any crate, so they are absent from `Cargo.lock`, the
resolved graph below and `deps/dependency-inventory.json`.

| Tool | Version | Source | Use | Licence | Admission |
| --- | --- | --- | --- | --- | --- |
| `cbindgen` | 0.29.4, exactly (`cargo install cbindgen --version 0.29.4 --locked`) | crates.io | Generates `crates/karyos-ffi/include/karyos.h` from `karyos-ffi` with `crates/karyos-ffi/cbindgen.toml`; `make header-check` (part of `make pre-push`) and the CI job "Generated C header" regenerate it and fail on any difference, and refuse another version (karyos#697) | MPL-2.0, a scoped exception: the tool is never distributed and its output is Karyos source | Owner decision ACS 71206 (2026-11-12) on quantstratum-docs: karyos/reviews/dependency-admission-cbindgen.md (ADR-0083; ADR-0079 catalogue row) |

## Resolved graph

[`dependency-inventory.json`](dependency-inventory.json) lists every external
package in the resolved graph: package id, version, raw source, licence,
build script and proc macro flags, resolved features, every incoming edge
(dependent package id, kind, exact target condition, `uses_default_features`
and requested features of the declaration), and for each reach class the
minimal target conditions along the paths that reach it. Only an edge whose
condition is exactly `cfg(loom)` makes a path `loom-*`; any other condition is
kept verbatim. Generation writes a temporary file and replaces the committed
one only on success. Its `evaluated` section lists, for x86_64 and aarch64
Linux and aarch64 macOS, the target-filtered dependency graph that
`cargo tree --target --edges normal,build` reports for default features: an
approximation of what a normal build compiles there, not a build record. It is generated from `Cargo.lock` by
`scripts/dependency-inventory.py` (`make deps-inventory`); `make deps-check`
runs in CI and fails when the committed file is stale, so a lockfile, feature
or build-script change cannot reuse old admission evidence. Reach classes:

- `runtime`: may be linked into Karyos builds. On the supported targets the
  evaluated runtime graph of the library crates is `thiserror`, plus
  `rustix`, `bitflags` and `linux-raw-sys` on Linux and `rustix`, `bitflags`,
  `errno` and `libc` on macOS (under `karyos-io`), plus `karyos-archive`'s
  `sha2`, `digest`, `block-buffer`, `crypto-common`, `hybrid-array`,
  `typenum`, `cpufeatures` and `cfg-if` everywhere, its `ed25519-dalek`,
  `curve25519-dalek`, `ed25519`, `signature`, `subtle` and `zeroize`
  everywhere, and `libc` (under
  `cpufeatures`) on aarch64 Linux and macOS. The `karyos-tools`
  binaries add `signal-hook`, `signal-hook-registry`, `libc`, `errno`,
  `tracing`, `tracing-core`, `pin-project-lite`, `once_cell`,
  `tracing-subscriber`, `sharded-slab`, `lazy_static`, `thread_local` and
  `cfg-if` on every supported target. `karyos-sbe` adds `ironsbe-core`,
  `crossbeam-queue` and `crossbeam-utils` (karyos#646). The raw edges also list `libc` and
  `errno` under `rustix`, either as optional dependencies of the
  `linux_raw` backend that only the unused `use-libc` feature enables, or
  behind `rustix_use_libc` or `miri`; on Linux neither applies to normal builds.
- `build`: runs only at compile time, as a proc macro or its dependency
  (`thiserror-impl`, `syn`, `quote`, `proc-macro2`, `unicode-ident`), and
  `karyos-sbe`'s build script's `ironsbe-codegen`, `ironsbe-schema`,
  `quick-xml` and `memchr` (karyos#646).
  ADR-0033 approves `syn`, `quote` and `proc-macro2` for the codec; they
  enter through `thiserror`'s derive and, as direct dependencies, through
  the codec derive `karyos-codec-derive` (karyos#661), at the same
  resolutions.
- `dev`: reached only through a dev-dependency, compiled for tests and
  never linked into a library or binary build: `proptest` 1.11.0 and its
  graph (`rand`, `rand_core`, `rand_chacha`, `rand_xorshift`, `getrandom`,
  `zerocopy`, `ppv-lite86`, `num-traits`, `unarray`, `regex-syntax`, and
  `libc` under `getrandom` on macOS and on Linux with the `gnu` or `musl`
  environment). `zerocopy-derive` and `syn` 2 appear only
  behind `cfg(any())`, which is never true, and `r-efi`, `wasip2` and
  `wit-bindgen` only for UEFI or `wasm32-wasip2` targets.
- `loom-runtime` and `loom-build`: the same classes reached only through the
  `cfg(loom)` dependency, compiled only by `make loom`, never in normal, test
  or release builds.

Counts per class change with the lockfile and are read from the JSON
rather than repeated here.

On x86_64 and aarch64 Linux `rustix` uses its `linux_raw` backend: system
calls through Rust inline assembly and the pure-Rust `linux-raw-sys`
bindings, with no `libc`. The `karyosd` and `karyos-agent` binaries link
`libc` through `signal-hook-registry`, which installs the `sigaction`
handler; no library code installs one, and `karyos-agent`'s library has
the edge only as a package dependency. On Linux the `libc` backend of
`rustix` (`errno`, `libc`) is selected only by `--cfg rustix_use_libc`, which
Karyos never sets, or under Miri. On macOS it is the only backend, and
`karyos-io` uses it for three socket options.

Effective target conditions that exclude packages from the supported
targets: `windows-sys`, `windows-result` and `windows-link` (`cfg(windows)`)
and `valuable` (`cfg(tracing_unstable)`, a flag Karyos never sets).

## Build scripts

The packages below have build scripts (the inventory's `build_script` flag lists every one, including those of unsupported targets), besides `ring` 0.17.14, which is in the lockfile only and never built (see the control-plane paragraph above). None compiles C or C++ on a
supported target (x86_64 and aarch64 Linux, aarch64 macOS):

| Package | Reach | What the build script does |
| --- | --- | --- |
| `thiserror` 2.0.21 | runtime | Runs `rustc --version` and a probe compile to set cfgs |
| `proc-macro2` 1.0.107 | build | Runs `rustc --version` and a probe compile to set cfgs |
| `rustix` 1.1.6 | runtime (Linux; macOS under `karyos-io`) | Runs `rustc` probes to select the backend and set cfgs; no build dependencies |
| `quote` 1.0.47 | build | Runs `rustc --version` to set cfgs |
| `signal-hook` 0.4.5 | runtime, `karyos-tools` only | Empty `main` unless the `extended-siginfo-raw` feature is on, which would compile `extract.c` with the optional `cc` build dependency; Karyos leaves it off, so `cc` is not requested |
| `curve25519-dalek` 5.1.0 | runtime, `karyos-archive` and `karyos-driver` (under `ed25519-dalek`) | Reads the target's pointer width and features through `rustc_version` to emit `curve25519_dalek_bits` and `curve25519_dalek_backend` cfgs; compiles nothing |
| `rustversion` 1.0.23 | loom | Runs `rustc --version` to generate version constants |
| `libc` 0.2.190 | runtime, `karyos-io` directly on Linux (`src/linux_sys.rs`, karyos#624); runtime, `karyos-archive` under `sha2`'s `cpufeatures` on aarch64 Linux and macOS (CPU feature detection); runtime, `karyos-tools`, under `signal-hook` and `signal-hook-registry` on every supported target; loom; dev, under `getrandom` on macOS and Linux `gnu`/`musl` (tests only); also behind `rustix`'s libc backend: in library builds on macOS under `karyos-io`, on Linux only with `rustix_use_libc` or Miri | Runs `rustc --version`; queries `freebsd-version` or `emcc` only on FreeBSD or Emscripten targets; compiles nothing |
| `generator` 0.8.10 | loom | Invokes `cc` to assemble `asm_ppc64le_elf.S` only when the target architecture is `powerpc64`, which Karyos does not support |
| `valuable` 0.1.1 | loom | Emits atomic-support cfgs from the target name |
| `getrandom` 0.3.4 | dev | Runs `rustc --version` to choose cfgs (sanitizer and old Windows backends); compiles nothing |
| `num-traits` 0.2.19 | dev | `autocfg` probe compile of one Rust expression to set a cfg |
| `zerocopy` 0.8.63 | dev | Runs `rustc --version` to emit version cfgs |
| `wit-bindgen` 0.57.1 | dev, `wasm32-wasip2` only | Never built for a supported target |
| `rustls` 0.23.46 | runtime, `karyos-control`, `karyos-tiering`, and `karyos-agent` with `exporter-tls` | Empty `main` unless the `read_buf` feature is on (off here), which emits one cfg on nightly; compiles nothing |
| `httparse` 1.10.1 | runtime, `karyos-control` only | Runs `rustc --version` to set SIMD cfgs; compiles nothing |
| `getrandom` 0.4.3 | runtime, `karyos-control` only | Emits a cfg under the memory sanitizer; compiles nothing |
| `crossbeam-utils` 0.8.23 | runtime, `karyos-sbe` only, under `ironsbe-core` | Reads the compiler's target configuration to set cfgs; compiles nothing |
| `serde_json` 1.0.157 | runtime, `karyos-control` only; dev, under `criterion` | Emits arithmetic-width cfgs from the target, and writes two generated Rust modules to `OUT_DIR` (a `__private157` module that re-exports the crate's private items, and its test twin), which its `src/lib.rs` includes; compiles nothing |
| `zmij` 1.0.23 | runtime, `karyos-control` only, under `serde_json`; dev | Runs `rustc --version` to set cfgs; compiles nothing |

`cc` 1.8.0 and its dependencies are in the graph only as `generator`'s
build dependency and do nothing on supported targets.
