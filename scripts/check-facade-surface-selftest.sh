#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of check-facade-surface.py (karyos#1357), over this tree: with
# one name withdrawn from what the facade exports, the check fails and
# names the type that a signature still uses. The names cover a field of
# a struct, a payload of an enum, a parameter of an inherent method, a
# bound of a type parameter, a default type parameter, a type exported
# under another name, and a name only `karyos::embedded` exports. A name
# the facade does not export is refused. Nothing is built.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# withdrawn NAME TYPE: without NAME, the check fails on TYPE.
withdrawn() {
    if python3 -I "$here/check-facade-surface.py" --root "$root" --without "$1" \
        >"$work/out" 2>"$work/err"; then
        echo "check-facade-surface-selftest: passed without $1" >&2
        exit 1
    fi
    if ! grep -q "^check-facade-surface: \`$2\` is not nameable through karyos" "$work/err"; then
        echo "check-facade-surface-selftest: without $1, \`$2\` was not reported:" >&2
        cat "$work/err" >&2
        exit 1
    fi
}

withdrawn JoinLoss JoinLoss
withdrawn UnknownCode UnknownCode
withdrawn ReplayStop ReplayStop
withdrawn TermBytes TermBytes
withdrawn HeapTerms HeapTerms
withdrawn OutcomeKind Kind
withdrawn ConductorError ConductorError

if python3 -I "$here/check-facade-surface.py" --root "$root" --without NotAFacadeName \
    >"$work/out" 2>"$work/err"; then
    echo "check-facade-surface-selftest: accepted a name the facade does not export" >&2
    exit 1
fi
grep -q "the facade does not export it" "$work/err"

echo "check-facade-surface-selftest: 8 controls hold"
