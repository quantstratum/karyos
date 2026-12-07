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

# karyos_job_running <scratch file>: whether a background job of the
# calling shell still runs, read from bash's own job table (`jobs -r`,
# through a file rather than a command substitution's subshell). No pid is
# probed, so a pid reused after the job ended cannot answer for it.
karyos_job_running() {
    jobs -r >"$1"
    [ -s "$1" ]
}

# karyos_container_stop <cidfile>: stops the container whose id Docker
# wrote to <cidfile>. Only 64 hexadecimal digits are taken as an id.
# Status:
#   0  stopped, or already not running (stopped, or gone with --rm);
#   1  no whole id in the file yet: the container is not created;
#   2  `docker stop` failed three times while the container still exists
#      and runs (or Docker cannot tell), said on standard error; a caller
#      tries again later.
karyos_container_stop() {
    local id='' tries=0 state
    if [ -s "$1" ]; then
        id="$(cat "$1")"
    fi
    case "$id" in
        '' | *[!0-9a-f]*) return 1 ;;
    esac
    [ "${#id}" -eq 64 ] || return 1
    until docker stop "$id" >/dev/null 2>&1; do
        # A failed stop of a container that is gone, or no longer runs,
        # has nothing left to do.
        if state="$(docker container inspect -f '{{.State.Running}}' "$id" 2>&1)"; then
            [ "$state" = false ] && return 0
        else
            case "$state" in
                *'No such'*) return 0 ;;
            esac
        fi
        tries=$((tries + 1))
        if [ "$tries" -ge 3 ]; then
            printf 'container %s: docker stop failed (%s)\n' "$id" "$state" >&2
            return 2
        fi
        sleep 1
    done
}
