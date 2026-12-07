# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
#
# Stopping a container by the id Docker wrote for it, shared by
# scripts/linux-test.sh and scripts/sim-arch-compare.sh. Sourced, never run.
#
# A script that must stop a container it started passes `docker run
# --cidfile <path>` (a path that does not exist yet) and stops the
# container by the id it reads back (karyos#1425). Never by its name: once
# the container is gone another can take that name. Never by signalling
# the Docker client's `$!` either: bash reaps a background job as soon as
# it ends, after which its pid can be another process's. A container id is
# never given to another container.

# karyos_container_stop <cidfile>: stops the container whose id Docker
# wrote to <cidfile>. Status 0 once an id was read (the container is then
# stopped, or was already gone); 1 while the file holds no whole id, that
# is while the container is not created yet. Only 64 hexadecimal digits
# are taken as an id.
karyos_container_stop() {
    local id=''
    if [ -s "$1" ]; then
        id="$(cat "$1")"
    fi
    case "$id" in
        '' | *[!0-9a-f]*) return 1 ;;
    esac
    [ "${#id}" -eq 64 ] || return 1
    docker stop "$id" >/dev/null 2>&1 || true
}
