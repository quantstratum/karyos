#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of check-facade-surface.py (karyos#1357), over this tree.
#
# With one name withdrawn from what the facade exports, the check fails and
# names the type that a signature still uses. The names cover a field of a
# struct, a payload of an enum, a parameter of an inherent method, a bound
# of a type parameter, a default type parameter, a type exported under
# another name, a name only `karyos::embedded` exports and a payload of the
# facade's own error. A name the facade does not export is refused.
#
# `karyos::embedded` is not part of the supported surface: the check fails
# on a signature that names a type only that module exports, unless the
# script lists the type with its reason.
#
# With a line added to the facade, the check fails on an export whose API
# names a type the facade does not export, written flat and after a block
# comment that touches its keywords; on an item of the facade's own that
# names one (a struct, a function); and on what it cannot read (a nested
# group, a glob, a module it does not know). It passes when the same export
# is inside a nested block comment.
#
# A type that rustfmt breaks over several lines is read to its last line:
# the check fails on a type named only on a continuation line of a struct's
# field (one the facade does not export, and one only `karyos::embedded`
# exports and the script does not list), of an element and of a field of an
# enum's variant, and of an associated type of a trait impl. Nothing is
# built.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
controls=0

check() {
    python3 -I "$here/check-facade-surface.py" --root "$root" "$@" >"$work/out" 2>"$work/err"
}

# reported WHAT TEXT: the failure says TEXT.
reported() {
    if ! grep -qF -- "$2" "$work/err"; then
        echo "check-facade-surface-selftest: $1: the failure does not say \"$2\":" >&2
        cat "$work/err" >&2
        exit 1
    fi
    controls=$((controls + 1))
}

# withdrawn NAME TYPE: without NAME, the check fails on TYPE.
withdrawn() {
    if check --without "$1"; then
        echo "check-facade-surface-selftest: passed without $1" >&2
        exit 1
    fi
    reported "without $1" "\`$2\` is not nameable through karyos"
}

# added LINE: the facade with LINE appended, as $work/lib.rs.
added() {
    cp "$root/crates/karyos/src/lib.rs" "$work/lib.rs"
    printf '%s\n' "$1" >>"$work/lib.rs"
}

# refused LINE TEXT: with LINE added to the facade, the check fails and says TEXT.
refused() {
    added "$1"
    if check --facade "$work/lib.rs"; then
        echo "check-facade-surface-selftest: passed with \"$1\" in the facade" >&2
        exit 1
    fi
    reported "with \"$1\"" "$2"
}

withdrawn JoinLoss JoinLoss
withdrawn UnknownCode UnknownCode
withdrawn ReplayStop ReplayStop
withdrawn TermBytes TermBytes
withdrawn HeapTerms HeapTerms
withdrawn OutcomeKind Kind
withdrawn ClientConductor ClientConductor
withdrawn OfferError OfferError

if check --without NotAFacadeName; then
    echo "check-facade-surface-selftest: accepted a name the facade does not export" >&2
    exit 1
fi
reported "a name the facade does not export" "the facade does not export it"

# `RefreshCycle` is in karyos-client's root and its API names `CycleError`,
# which the facade does not export.
leak="\`CycleError\` is not nameable through karyos"
refused 'pub use karyos_client::RefreshCycle;' "$leak"
refused 'pub/* a comment */use karyos_client::RefreshCycle;' "$leak"
refused 'pub struct Leak(pub karyos_client::CycleError);' "$leak"
refused 'pub fn leak(error: karyos_client::CycleError) {}' "$leak"
refused 'pub fn through(outcome: embedded::OfferOutcome) {}' \
    "\`OfferOutcome\` is nameable only through karyos::embedded"
refused 'pub use karyos_client::{refresh::{RefreshCycle}};' "cannot read"
refused 'pub use karyos_client::{refresh::RefreshCycle, Lane as Other};' "cannot read"
refused 'pub use karyos_client::*;' "cannot read"
refused 'pub mod extra { pub use karyos_client::RefreshCycle; }' "does not read"
refused "$(printf 'pub mod extra {\n    pub use karyos_client::RefreshCycle;\n}')" "does not know"

# A type over several lines, in rustfmt's layout: every name of it is on a
# continuation line.
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    pub pair: (' \
    '        karyos_client::CycleError,' \
    '        karyos_client::CycleError,' \
    '    ),' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Through {' \
    '    pub pair: (' \
    '        embedded::OfferOutcome,' \
    '        embedded::OfferOutcome,' \
    '    ),' \
    '}')" "\`OfferOutcome\` is nameable only through karyos::embedded"
refused "$(printf '%s\n' \
    'use karyos_client::CycleError;' \
    'pub enum Leak {' \
    '    Pair(' \
    '        CycleError,' \
    '        CycleError,' \
    '    ),' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub enum Leak {' \
    '    Pair {' \
    '        pair: (' \
    '            karyos_client::CycleError,' \
    '            karyos_client::CycleError,' \
    '        ),' \
    '    },' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Iterator for Leak {' \
    '    type Item = (' \
    '        karyos_client::CycleError,' \
    '        karyos_client::CycleError,' \
    '    );' \
    '    fn next(&mut self) -> Option<Self::Item> {' \
    '        None' \
    '    }' \
    '}')" "$leak"

added '/* outer /* inner */ pub use karyos_client::RefreshCycle; */'
if ! check --facade "$work/lib.rs"; then
    echo "check-facade-surface-selftest: read an export inside a nested block comment:" >&2
    cat "$work/err" >&2
    exit 1
fi
controls=$((controls + 1))

echo "check-facade-surface-selftest: $controls controls hold"
