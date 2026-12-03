#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# The simulator drives the shipped Cluster core through the interface
# karyos-cluster exposes, never the other way round (quantstratum-docs:
# karyos/issues 101, karyos#713): karyos-sim depends on karyos-cluster, so
# karyos-cluster must not reach karyos-sim in any graph. Cargo refuses a
# cycle of normal dependencies on its own; a dev-dependency could still
# close one, which this check refuses.
set -u
tree=$(cargo tree --locked -p karyos-cluster -e normal,dev,build --prefix none) || exit 1
if printf "%s\n" "$tree" | grep -E "^karyos-sim "; then
  echo "karyos-cluster reaches karyos-sim" >&2
  exit 1
fi
# The published simulation surface (karyos-cluster-sim, karyos#748): the core
# never reaches it either, and it reaches only published crates, or it could
# not be published (karyos-sim, karyos-driver and the other workspace
# crates with publish = false): check-published-graph.py, by package
# name in cargo metadata, failing closed.
if printf "%s\n" "$tree" | grep -E "^karyos-cluster-sim "; then
  echo "karyos-cluster reaches karyos-cluster-sim" >&2
  exit 1
fi
python3 -I "$(dirname "$0")/check-published-graph.py" karyos-cluster-sim || exit 1
# The shipped node's simulation fault hooks (karyos-cluster's `sim-hooks`
# feature, the delayed apply; karyos#748) stay out of every shipped crate's
# graph: only karyos-cluster-sim enables them.
shipped=$(cargo tree --locked -p karyos -p karyos-tools -p karyos-agent -p karyos-ffi --all-features -e normal,build,features --prefix none) || exit 1
if printf "%s\n" "$shipped" | grep -F "karyos-cluster feature \"sim-hooks\""; then
  echo "a shipped crate enables karyos-cluster/sim-hooks" >&2
  exit 1
fi
