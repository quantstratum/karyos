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
# crates with publish = false).
if printf "%s\n" "$tree" | grep -E "^karyos-cluster-sim "; then
  echo "karyos-cluster reaches karyos-cluster-sim" >&2
  exit 1
fi
surface=$(cargo tree --locked -p karyos-cluster-sim --all-features -e normal,build --prefix none) || exit 1
for crate in $(printf "%s\n" "$surface" | awk "/^karyos/ {print \$1}" | sort -u); do
  manifest="crates/$crate/Cargo.toml"
  [ -f "$manifest" ] || continue
  if ! grep -qE "^publish = true" "$manifest"; then
    echo "karyos-cluster-sim reaches $crate, which is not published" >&2
    exit 1
  fi
done
