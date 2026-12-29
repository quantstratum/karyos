# SPDX-License-Identifier: Apache-2.0

CARGO ?= cargo
# Pinned nightly for Miri: rustc 1.101.0-nightly (6f5da406b 2026-10-10).
MIRI_TOOLCHAIN ?= nightly-2026-10-11

.PHONY: fmt fmt-check lint doc test netem privileged loom loom-full sim sim-arch sim-arch-check unsafe-report bench soak soak-smoke measure timing-build-check miri miri-sys-log-buffer miri-sys-log-buffer-1 miri-sys-log-buffer-2 miri-sys-log-buffer-3 miri-sys-log-buffer-4 miri-sys-rest miri-ffi miri-parts-check build-release libkaryos libkaryos-static-check libkaryos-copies-check cluster-c-check libkaryos-testkit libkaryos-release-check sign-release-check release-checks-selftest release-notices-check abi-manifest-check xdp-manifest-check header-check header test-hooks-absent-check deny deps-inventory deps-check shipped-graph-check control-plane-graph-check otlp-graph-check cluster-backup-graph-check cluster-sim-graph-check codec-derive-check sbe-graph-check facade-surface-check backend-contract-check frozen-backend-check sbe-consumer-check raft-eval lint-sync changelog-check lint-linux linux-gate linux-gate-check pre-push

# The frozen backend stands outside the workspace, so cargo does not find it.
FROZEN_BACKEND = scripts/frozen-backend/src/lib.rs scripts/frozen-backend/tests/gate/main.rs
# So does the consumer of karyos-sbe.
SBE_CONSUMER = scripts/sbe-consumer/build.rs scripts/sbe-consumer/src/lib.rs scripts/sbe-consumer/tests/round_trip.rs

fmt:
	$(CARGO) fmt --all
	rustfmt --edition 2024 $(FROZEN_BACKEND) $(SBE_CONSUMER)

fmt-check:
	$(CARGO) fmt --all -- --check
	rustfmt --edition 2024 --check $(FROZEN_BACKEND) $(SBE_CONSUMER)

lint:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

# Clippy for Linux with every feature, from any host: the Linux-only code
# (cfg(target_os = "linux")) is checked before a push, not first in Docker.
# Needs `rustup target add aarch64-unknown-linux-gnu`.
lint-linux:
	$(CARGO) clippy --workspace --all-targets --all-features --locked --target aarch64-unknown-linux-gnu -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --locked

test:
	$(CARGO) test --workspace --locked

loom:
	RUSTFLAGS="--cfg loom" $(CARGO) test -p karyos-sys --release --locked --test 'loom_*'

# loom plus the slow models marked #[ignore] (about 11 minutes more). Hosted
# CI is off, so this is a merge gate: a PR that touches the counters seqlock
# or its layout (crates/*/src/counters*, crates/karyos-sys/tests/loom_counters.rs)
# cites a green `make loom-full` run on its exact head as review evidence
# (coordinator decision, ACS 12607). It is also a release gate, run at every
# release head (RELEASING.md).
loom-full:
	RUSTFLAGS="--cfg loom" $(CARGO) test -p karyos-sys --release --locked --test 'loom_*' -- --include-ignored

sim:
	@start=$$(date +%s); \
	KARYOS_SIM_SEED= KARYOS_SIM_SEEDS=2000 $(CARGO) test -p karyos-sim --release --locked --test scenarios --test uring_model --test xdp_model; status=$$?; \
	end=$$(date +%s); \
	printf 'simulator sweep elapsed: %s seconds (fixed seeds 1..=2000)\n' "$$((end - start))"; \
	exit $$status

# aarch64 native against emulated linux/amd64 (issue #11), never a merge
# gate. Fails when the native leg fails or the legs differ; a comparison that
# this host cannot make is reported as NOT VERIFIED, and fails only with
# KARYOS_SIM_ARCH_REQUIRED=1.
sim-arch:
	scripts/sim-arch-compare.sh

# The rules by which scripts/sim-arch-compare.sh tells those outcomes apart.
# Runs nothing in Docker. Part of pre-push.
sim-arch-check:
	scripts/sim-arch-selftest.sh

# The workspace's `unsafe` surface from the source (issue #11): a report,
# never a gate.
unsafe-report:
	scripts/unsafe-report.sh

bench:
	$(CARGO) run -p karyos-bench --release --locked -- $(BENCH_ARGS)

soak:
	$(CARGO) run -p karyos-bench --release --locked -- soak $(SOAK_ARGS)

soak-smoke:
	$(CARGO) test -p karyos-bench --locked --test soak_smoke

measure:
	scripts/measure.sh $(MEASURE_ARGS)

# The bench binary built as measure.sh builds it must be a timing build
# (no alloc-count; an --all-features build never is one).
timing-build-check:
	$(CARGO) build -p karyos-bench --release --locked
	test "$$($${CARGO_TARGET_DIR:-target}/release/karyos-bench build-info)" = "build timing"
	! $${CARGO_TARGET_DIR:-target}/release/karyos-bench measure --plan synthetic --plan-only >/dev/null 2>&1
	$${CARGO_TARGET_DIR:-target}/release/karyos-bench measure --plan synthetic --plan-only 2>&1 | grep -q "needs the synthetic build"

# Miri in parts that CI runs as separate jobs (karyos#161). karyos-sys's log
# buffer tests are the longest part and run in shards of their sorted list
# (scripts/miri-shard.sh; karyos#1518). miri-parts-check fails unless every
# karyos-sys library test is in exactly one part and the CI matrix has
# exactly these parts; it builds natively and runs no Miri.
MIRI_LOG_BUFFER_SHARDS := 4
MIRI_PARTS := miri-sys-log-buffer-1 miri-sys-log-buffer-2 miri-sys-log-buffer-3 miri-sys-log-buffer-4 miri-sys-rest miri-ffi
MIRI_LOG_BUFFER_PARTS := $(filter miri-sys-log-buffer-%,$(MIRI_PARTS))

miri: $(MIRI_PARTS)

miri-sys-log-buffer: $(MIRI_LOG_BUFFER_PARTS)

$(MIRI_LOG_BUFFER_PARTS): miri-sys-log-buffer-%:
	CARGO="$(CARGO)" MIRI_TOOLCHAIN="$(MIRI_TOOLCHAIN)" scripts/miri-shard.sh run $* $(MIRI_LOG_BUFFER_SHARDS)

miri-parts-check:
	CARGO="$(CARGO)" scripts/miri-shard.sh check $(MIRI_LOG_BUFFER_SHARDS)

miri-sys-rest:
	CARGO="$(CARGO)" MIRI_TOOLCHAIN="$(MIRI_TOOLCHAIN)" scripts/miri-shard.sh rest

miri-ffi:
	$(CARGO) +$(MIRI_TOOLCHAIN) miri test -p karyos-ffi --locked

build-release:
	RUSTFLAGS="-D warnings" $(CARGO) build --workspace --release --locked

# libkaryos packaged for the language bindings (include, lib, pkg-config,
# the conformance suite and a MANIFEST) into LIBKARYOS_DIR, by default
# target/libkaryos (quantstratum-docs: karyos/design/bindings-plan.md, B1).
# Not part of pre-push.
libkaryos:
	CARGO="$(CARGO)" scripts/package-libkaryos.sh $(LIBKARYOS_DIR)

# A C program linked statically through the package's karyos-static.pc.
# It compiles C, so it is not part of pre-push.
libkaryos-static-check: libkaryos
	scripts/check-libkaryos-static.sh $(LIBKARYOS_DIR)

# Two copies of the package's library in one process each refuse the
# other's handles (C-LINKAGE). It compiles C, so it is not part of
# pre-push.
libkaryos-copies-check: libkaryos
	scripts/check-libkaryos-copies.sh $(LIBKARYOS_DIR)

# A C program drives the Cluster client against the test kit's harness
# cluster (karyos#698): libkaryos with the karyos-ffi feature `test-hooks`,
# in a target directory of its own. It compiles C, so it is not part of
# pre-push.
cluster-c-check:
	CARGO="$(CARGO)" scripts/check-cluster-c.sh

# The C header's ABI manifest (sizes, offsets, constants) matches the
# committed one, crates/karyos-ffi/abi/manifest.txt: a layout change
# without a new ABI version fails (owner item 48; karyos#700).
abi-manifest-check:
	scripts/check-abi-manifest.sh

# The committed XDP object's manifest is true of the tree: its lock, source
# and object digests are those of the files (karyos#1438).
xdp-manifest-check:
	scripts/check-xdp-manifest.sh
	scripts/check-xdp-manifest-selftest.sh

# The C header is generated by cbindgen 0.29.4 (a maintainer tool, not a
# dependency; karyos#697): header-check regenerates it and fails on any
# difference, header rewrites it.
header-check:
	scripts/check-header.sh

# The release signing and verify scripts against throwaway keys in a
# throwaway keyring (karyos-deploy ADR-0022): a signed directory verifies,
# and each tampering and refusal fails. Signs nothing real. Part of
# pre-push, so every gate host needs gpg (GnuPG 2.2 or later; studiom4,
# xaskar, flumix and swarmer03 have it).
sign-release-check:
	scripts/sign-release-selftest.sh

# The release checks that karyos#1408 found unable to fail, fed what they
# exist to refuse: a library that exports or carries the test kit's fault
# hook, and an artifact that holds the other. Builds throwaway libraries
# with the host's cc and throwaway archives; nothing of the workspace. And
# the third-party notices (karyos#1558), with a crate without its text.
release-checks-selftest:
	scripts/release-checks-selftest.sh

# Every crate that a release artifact links, on each target, has its licence
# text, and the standard library of the pinned Rust is the reviewed one
# (karyos#1558; deps/notices/README.md). Offline: the packages must be in the
# registry cache (`cargo fetch --locked`). REQUIRE_RUST_SRC=1, as in CI, refuses
# a toolchain without the component rust-src.
release-notices-check:
	CARGO="$(CARGO)" python3 -I scripts/release-notices.py check$(if $(filter 1,$(REQUIRE_RUST_SRC)), --require-rust-src)

header:
	scripts/check-header.sh --write

# The release library has none of the conformance test kit's fault hook
# (karyos-ffi feature `test-hooks`): no `karyos_test_` symbol and none of
# its code (karyos#699). After build-release, whose libraries it reads.
# No shipped build enables the archival test signer (karyos-archive
# feature `test-hooks`, the ed25519-dalek admission's tests-only
# `SigningKey`; karyos#973).
test-hooks-absent-check: build-release
	scripts/check-test-hooks-absent.sh
	scripts/check-archive-test-hooks-absent.sh

# The conformance test kit beside the package: karyosd from the same
# commit, for the suite's archive-replay scenarios (Linux only). Not part
# of the release package (owner item 44), and not part of pre-push.
libkaryos-testkit: libkaryos
	CARGO="$(CARGO)" scripts/package-testkit.sh $(LIBKARYOS_DIR)

# The release artifacts of libkaryos, karyosd and, on a Linux host,
# karyos-agent, built as separate archives from a clean tree
# (scripts/release-libkaryos.sh; the agent since karyos#1464), checked
# against their SHA256SUMS, and the conformance suite run against the
# libkaryos archive itself, not a build tree (scripts/conformance-package.sh;
# owner item 44, karyos#700). Signs and publishes nothing: signing
# (scripts/sign-release.sh, OpenPGP; karyos-deploy ADR-0022) and
# publication are the release key holder's steps. Into RELEASE_ARTIFACTS_DIR, by default
# target/release-artifacts. Needs a clean git tree; not part of pre-push.
RELEASE_ARTIFACTS_DIR ?= $(CURDIR)/target/release-artifacts
libkaryos-release-check:
	rm -rf $(RELEASE_ARTIFACTS_DIR)
	CARGO="$(CARGO)" scripts/release-libkaryos.sh $(RELEASE_ARTIFACTS_DIR)
	set -- $(RELEASE_ARTIFACTS_DIR)/libkaryos-*.tar.gz && [ $$# -eq 1 ] && [ -f "$$1" ] && \
		CARGO="$(CARGO)" scripts/conformance-package.sh "$$1"

deny:
	$(CARGO) deny check

deps-inventory:
	python3 scripts/dependency-inventory.py deps/dependency-inventory.json

deps-check:
	@tmp=$$(mktemp) && python3 scripts/dependency-inventory.py $$tmp && diff -u deps/dependency-inventory.json $$tmp; status=$$?; rm -f $$tmp; exit $$status

# The control-plane component's graph stays out of the agent's and the
# default build's, with no native crypto (karyos#708; the agent HTTP
# stack's admission record, conditions 3 and 4).
control-plane-graph-check:
	scripts/check-control-plane-graph.sh

# The OTLP export's graph stays out of the agent's and the default build's,
# with no TLS and no HTTP/2 (karyos#706; the opentelemetry admission record,
# conditions 2 and 3).
otlp-graph-check:
	scripts/check-otlp-graph.sh

# The object storage client stays out of every data-path graph and the
# default build's, with no native crypto (karyos#965; the object storage
# admission record, conditions 3 and 4).
tiering-graph-check:
	scripts/check-tiering-graph.sh

# The cluster backup (karyos-cluster's `backup` feature) stays out of every
# data-path crate's graph (karyos#717).
cluster-backup-graph-check:
	scripts/check-cluster-backup-graph.sh

# karyos-cluster never reaches karyos-sim or karyos-cluster-sim, which
# drive it (karyos#713, karyos#748), and karyos-cluster-sim reaches only
# published crates; so does karyos-driver, published from 0.1.0-alpha.8
# (karyos#1447). The published crates require each other at the exact version.
cluster-sim-graph-check:
	scripts/check-cluster-sim-graph.sh
	python3 -I scripts/check-published-graph.py karyos-driver
	python3 -I scripts/check-published-graph.py --exact
	scripts/check-published-graph-selftest.sh

# The codec derive's crates stay compiler-side and add no `syn` major
# (karyos#661; owner decision 2026-10-21 item 15).
codec-derive-check:
	scripts/check-codec-derive-graph.sh

# The SBE boundary (karyos#631; the IronSBE admission record's condition
# 2): IronSBE only in karyos-sbe, none of its excluded crates anywhere, and
# karyos-feed never depending on karyos-sbe; with its negative controls.
sbe-graph-check:
	CARGO="$(CARGO)" python3 scripts/check-sbe-graph.py
	CARGO="$(CARGO)" scripts/check-sbe-graph-selftest.sh

# A driver and the conformance suite over a backend for another version of the
# backend contract do not build, and the message names both versions
# (karyos#1673), with its control.
backend-contract-check:
	CARGO="$(CARGO)" scripts/check-backend-contract.sh

# A backend that was written for the first version of the served major of the
# backend contract still builds, passes the conformance suite, and runs in a
# driver and, on Linux, in a daemon (karyos#1673), with its self test.
frozen-backend-check:
	CARGO="$(CARGO)" scripts/check-frozen-backend.sh

# A user's crate with an SBE schema of their own builds outside the workspace
# with karyos-sbe as its only normal dependency, and its generated codecs write
# a message and read it back (karyos#1718).
sbe-consumer-check:
	CARGO="$(CARGO)" scripts/check-sbe-consumer.sh

# Every type a top-level signature of the karyos facade names is nameable
# through karyos (karyos#1357); with its negative controls. Reads the
# sources; nothing is built.
facade-surface-check:
	python3 scripts/check-facade-surface.py
	scripts/check-facade-surface-selftest.sh
	CARGO="$(CARGO)" scripts/check-facade-graph.sh

# No Raft candidate and not the evaluation crate in any shipped graph, and
# no Tokio outside karyos-control's (cargo tree, every target, default and every feature; with
# negative controls): the evaluation-only admission's
# conditions 2 and 3 (karyos#677).
shipped-graph-check:
	CARGO="$(CARGO)" scripts/check-shipped-graph.sh
	CARGO="$(CARGO)" scripts/check-shipped-graph-selftest.sh
# The Raft candidates' evaluation workspace (eval/raft-candidates, its own
# lockfile): format, clippy, docs and tests, with the bundled protoc 3.9.0
# that raft-proto's build script needs (karyos#678).
raft-eval:
	CARGO="$(CARGO)" eval/raft-candidates/check.sh
lint-sync:
	scripts/check-lint-sync.sh

# Each fragment of changelog.d/ starts with exactly one section header.
changelog-check:
	scripts/changelog-assemble.sh --check

# The network fault tests under tc netem in Linux Docker (W6). Needs
# Docker with NET_ADMIN; not part of pre-push. KARYOS_NETEM sets the
# profile.
netem:
	scripts/netem-test.sh

# The sockets rows that need NET_ADMIN, SYS_ADMIN and seccomp profiles in
# Linux Docker (karyos#179, decision O-7); not part of pre-push.
privileged:
	scripts/privileged-test.sh

# The Linux gate (karyos#1401): the workspace's tests in Docker, then the
# runs that need a kernel profile or a capability (io_uring, AF_XDP, the
# etf qdisc, the immutable attribute), each required and none skipped, on
# one target volume that is removed at the end. Needs Docker on a Linux
# host; not part of pre-push.
linux-gate:
	scripts/linux-gate.sh --clean

# The rules by which scripts/linux-gate.sh judges a step, on logs written
# by the check, and the form of the line by which a test says that it did
# not run. Runs nothing in Docker. Part of pre-push.
linux-gate-check:
	scripts/linux-gate-selftest.sh

pre-push: fmt-check changelog-check sign-release-check release-checks-selftest lint-sync linux-gate-check sim-arch-check deps-check release-notices-check shipped-graph-check control-plane-graph-check otlp-graph-check tiering-graph-check cluster-backup-graph-check cluster-sim-graph-check header-check codec-derive-check sbe-graph-check facade-surface-check abi-manifest-check xdp-manifest-check lint lint-linux doc test backend-contract-check frozen-backend-check sbe-consumer-check miri-parts-check raft-eval loom build-release test-hooks-absent-check timing-build-check
