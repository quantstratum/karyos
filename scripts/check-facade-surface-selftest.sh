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
# The supported modules `karyos::archive`, `karyos::cluster` and
# `karyos::schedule` (karyos#1427) are checked as the top level is: with
# one of their exports withdrawn the check fails on the signature that
# names it, and a name both the top level and a module behind a feature
# export stands, in each one's signatures, only for that one's type; an
# export from
# another crate than the module's, and one with no definition, are
# refused; and the Cluster's node, exported there, fails on what its API
# names. The name of an associated type bound in a generic argument is
# skipped and the type bound to it is read.
#
# `karyos::embedded` is not part of the supported surface: the check fails
# on a signature that names a type only that module exports, unless the
# script lists the type with its reason, and on a listed type that no
# signature names (a stale entry).
#
# `RemoteClient` is exported at the top level by its name only
# (karyos#1385): with its API read, the check fails on what its methods
# name; without its export, on the signature that names it; a type listed
# as name only that the facade does not export at its top level is a stale
# entry; and the exception is that one name: another top-level export
# whose methods name a type the facade does not export still fails. Its
# API is not parsed at all: in a copy of the sources, an impl row the check
# has no rule for passes in an impl of `RemoteClient`, is refused there
# once its API is read, and is refused in an impl of another export; and
# its name must still resolve: with its definition gone, the check fails.
#
# With a line added to the facade, the check fails on an export whose API
# names a type the facade does not export, written flat and after a block
# comment that touches its keywords; on an item of the facade's own that
# names one (a public field of a tuple struct, a function, a constant, a
# static, a type alias, a method, an associated type and an associated
# constant of a trait, the trait of a trait impl and its associated
# constant, an associated constant of an inherent impl); on an export that
# does not come from `karyos-client`; and on what it cannot read (a nested
# group, a glob, a module it does not know). It passes when the same export
# is inside a nested block comment, and on a field of a tuple struct that
# is not public.
#
# A block comment that leads a line hides nothing: the field, the variant
# or the item after it is read, also when the comment began on an earlier
# line. Code after a block comment that began behind other code on an
# earlier line is refused as unreadable.
#
# What the check has no rule for it refuses, with the file and the line: an
# attribute with an item after it on its line, a macro call in the body of
# a struct, a trait or an impl, an associated type of an inherent impl, a
# function of the facade with an ABI. A member that is not public passes.
#
# An item behind `cfg(test)` or `cfg(all(test, ...))`, or marked
# `#[doc(hidden)]` (the attribute alone, not inside a `cfg_attr`), is not
# API and passes; one behind `cfg(not(test))` or
# `cfg(any(test, ...))` is read.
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

# accepted WHAT LINE: with LINE added to the facade, the check passes.
accepted() {
    added "$2"
    if ! check --facade "$work/lib.rs"; then
        echo "check-facade-surface-selftest: $1:" >&2
        cat "$work/err" >&2
        exit 1
    fi
    controls=$((controls + 1))
}

withdrawn JoinLoss JoinLoss
withdrawn UnknownCode UnknownCode
withdrawn ReplayStop ReplayStop
withdrawn TermBytes TermBytes
withdrawn HeapTerms HeapTerms
withdrawn OutcomeKind Kind
withdrawn ClientConductor ClientConductor
withdrawn OfferError OfferError
withdrawn ConcurrentPublisher ConcurrentPublisher
withdrawn ConcurrentPublisherClaim ConcurrentPublisherClaim
withdrawn archive::ControlStreams ControlStreams
withdrawn archive::FailKind FailKind
withdrawn cluster::ClusterId ClusterId
withdrawn cluster::Request Request
withdrawn ClockDomain ClockDomain
# A name both surfaces export stands only for its own: without the
# client's `Accepted` at the top level, `Publication::offer` fails though
# `karyos::cluster` exports a type of that name, and without the
# Cluster's, `ClusterClient::new` fails though the top level exports one.
withdrawn Accepted Accepted
withdrawn cluster::Accepted Accepted
# An error of a module behind a feature, in a variant of `Error`, is
# read through that module.
withdrawn archive::OpenError OpenError
# A qualified name in one item stands for that item alone: a function
# behind the `cluster` feature that takes `cluster::Accepted` does not
# make the client's `Accepted`, withdrawn, nameable for
# `Publication::offer` (PR #1432 review).
takes_cluster_accepted="$(printf '%s\n' '#[cfg(feature = "cluster")]' 'pub fn take(_: cluster::Accepted) {}')"
added "$takes_cluster_accepted"
if check --facade "$work/lib.rs" --without Accepted; then
    echo "check-facade-surface-selftest: passed without Accepted, with a function taking cluster::Accepted" >&2
    exit 1
fi
reported "without Accepted, with a function taking cluster::Accepted" "\`Accepted\` is not nameable through karyos: \`Claim\` names it"
accepted "read cluster::Accepted through its module" "$takes_cluster_accepted"
# A bare use beside a qualified one still needs the default export.
added "$(printf '%s\n' '#[cfg(feature = "cluster")]' 'pub fn both(_: cluster::Accepted, _: Accepted) {}')"
if check --facade "$work/lib.rs" --without Accepted; then
    echo "check-facade-surface-selftest: passed without Accepted, with a function taking both" >&2
    exit 1
fi
reported "without Accepted, with a function taking both" "\`Accepted\` is not nameable through karyos"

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
refused 'pub struct Leak<T: Fn(u8)>(pub T, pub Option<karyos_client::CycleError>) where T: Copy;' "$leak"
accepted "read a field of a tuple struct that is not public" \
    'pub struct Kept<T: Fn(u8)>(pub T, Option<karyos_client::CycleError>, pub(crate) karyos_client::CycleError);'
refused 'pub fn leak(error: karyos_client::CycleError) {}' "$leak"
refused 'pub fn through(outcome: embedded::OfferOutcome) {}' \
    "\`OfferOutcome\` is nameable only through karyos::embedded"
refused 'pub const LEAK: Option<karyos_client::CycleError> = None;' "$leak"
# The type ends at the `=` of the value, not at one inside its brackets.
refused 'pub static LEAK: Option<Box<dyn Iterator<Item = karyos_client::CycleError>>> = None;' "$leak"
refused 'pub type Leak = Option<karyos_client::CycleError>;' "$leak"
refused 'pub use karyos_sys::frame::Flags;' "comes from \`karyos_sys::frame\`"
refused "$(printf '%s\n' 'pub mod archive {' '    pub use karyos_client::Client;' '}')" \
    "\`karyos::archive::Client\` comes from \`karyos_client\`: this module re-exports \`karyos_archive\` only"
refused "$(printf '%s\n' 'pub mod cluster {' '    pub use karyos_cluster::client::NoSuchClient;' '}')" \
    "cannot find the definition of \`karyos::cluster::NoSuchClient\`"
refused "$(printf '%s\n' 'pub mod cluster {' '    pub use karyos_cluster::node::ClusterNode;' '}')" \
    "is not nameable through karyos: \`cluster::ClusterNode\` names it"
refused 'pub fn leak<C: Connection<Terms = karyos_client::CycleError>>() {}' "$leak"
accepted "skip the name of an associated type bound in a generic argument" \
    'pub fn bound<C: Connection<Terms = HeapTerms>>() {}'
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    fn leak(&self) -> karyos_client::CycleError;' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    type Out: Into<karyos_client::CycleError>;' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    const LEAK: Option<karyos_client::CycleError>;' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Leak {' \
    '    pub const LEAK: Option<karyos_client::CycleError> = None;' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl From<karyos_client::CycleError> for Leak {' \
    '    fn from(_: karyos_client::CycleError) -> Self {' \
    '        Self' \
    '    }' \
    '}')" "$leak"
# The snippet is read, not compiled: the constant's type is the leak.
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'pub trait Holder<T> {' \
    '    const HELD: Option<T>;' \
    '}' \
    'impl Holder<u8> for Leak {' \
    '    const HELD: Option<karyos_client::CycleError> = None;' \
    '}')" "$leak"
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

accepted "read an export inside a nested block comment" \
    '/* outer /* inner */ pub use karyos_client::RefreshCycle; */'

# A block comment that leads its line, which rustfmt leaves where it is.
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    /* a comment */ pub one: karyos_client::CycleError,' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub enum Leak {' \
    '    /* a comment */ One(karyos_client::CycleError),' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    /* a comment' \
    '       of two lines */ pub one: karyos_client::CycleError,' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    '/* a comment */ pub fn leak(error: karyos_client::CycleError) {}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    pub zero: u8, /* a comment' \
    '    of two lines */ pub one: karyos_client::CycleError,' \
    '}')" "does not read it"

refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    kept: u8,' \
    '    /* a comment */ pub one: karyos_client::CycleError,' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    /* a comment */ fn leak(&self) -> karyos_client::CycleError;' \
    '}')" "$leak"

# The header of a method that rustfmt breaks before its return type, a
# method with an ABI, and an impl for a reference to the type.
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    fn leak(&self, one: u64, two: u64, three: u64, four: u64, five: u64, six: u64, seven: u64)' \
    '    -> karyos_client::CycleError;' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Leak {' \
    '    pub extern "C" fn leak(error: karyos_client::CycleError) {}' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    "impl<'a> From<karyos_client::CycleError> for &'a Leak {" \
    '    fn from(_: karyos_client::CycleError) -> Self {' \
    '        &Leak' \
    '    }' \
    '}')" "$leak"

# What the check has no rule for is refused, with its line: the struct
# begins on the first line after the facade's own.
unread="this check does not read"
after="$(($(wc -l <"$root/crates/karyos/src/lib.rs") + 2))"
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    #[allow(dead_code)] pub one: karyos_client::CycleError,' \
    '}')" "karyos/src/lib.rs:$after: $unread"
refused "$(printf '%s\n' \
    'pub struct Leak {' \
    '    leak!(karyos_client::CycleError);' \
    '}')" "karyos/src/lib.rs:$after: $unread"
refused "$(printf '%s\n' \
    'pub trait Leak {' \
    '    leak!(karyos_client::CycleError);' \
    '}')" "karyos/src/lib.rs:$after: $unread"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Leak {' \
    '    pub type Out = karyos_client::CycleError;' \
    '}')" "$unread"
# The generic parameters of an impl are read at any depth of nesting. A
# list whose brackets do not pair (a shift in a const expression closes
# it early, or never) is refused: the type the impl is for is not known.
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<Option<Vec<u8>>>> Leak<T> {' \
    '    pub fn from_error(&self, _: karyos_client::CycleError) {}' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<[u8; 8 >> 2]>> Leak<T> {' \
    '    pub fn from_error(&self, _: karyos_client::CycleError) {}' \
    '}')" "karyos/src/lib.rs:$after: $unread"
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<[u8; 1 << 2]>> Leak<T> {' \
    '    pub fn from_error(&self, _: karyos_client::CycleError) {}' \
    '}')" "karyos/src/lib.rs:$after: $unread"
# In the header of a struct, a fn, a trait or a method, a comparison in a
# const expression is refused as well: read to a wrong end, the list would
# declare `CycleError` from the where clause, and a declared name passes.
refused 'pub struct Leak<T: Into<[u8; { 0 < 1 } as usize]>>(pub T, pub CycleError) where T: Copy, CycleError: Copy;' \
    "karyos/src/lib.rs:$((after - 1)): $unread"
refused 'pub fn leak<T: Into<[u8; { 0 < 1 } as usize]>>(_: T, _: CycleError) where T: Copy, CycleError: Copy {}' \
    "karyos/src/lib.rs:$((after - 1)): $unread"
refused "$(printf '%s\n' \
    'pub trait Leak<T: Into<[u8; { 0 < 1 } as usize]>>' \
    'where' \
    '    T: Copy,' \
    '    CycleError: Copy,' \
    '{' \
    '    fn leak(&self) -> CycleError;' \
    '}')" "karyos/src/lib.rs:$((after - 1)): $unread"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Leak {' \
    '    pub fn leak<T: Into<[u8; { 0 < 1 } as usize]>>(&self, _: T, _: CycleError) where T: Copy, CycleError: Copy {}' \
    '}')" "karyos/src/lib.rs:$((after + 1)): $unread"
# A parameter declared after a callable bound is a parameter: the arrow
# of the bound closes nothing, in the header of a fn, a struct, a trait,
# an impl (the bound nested) and a method.
accepted "read the parameter after a callable bound of a fn" \
    'pub fn with_factory<T: Fn() -> u8, FactoryOutput: Copy>(_: T, _: FactoryOutput) {}'
accepted "read the parameter after a callable bound of a struct" \
    'pub struct Kept<T: Fn() -> u8, FactoryOutput: Copy>(pub T, pub FactoryOutput);'
accepted "read the parameter after a callable bound of a trait" \
    "$(printf '%s\n' \
        'pub trait Kept<T: Fn() -> u8, FactoryOutput: Copy> {' \
        '    fn made(&self, with: T) -> FactoryOutput;' \
        '}')"
accepted "read the parameter after a callable bound of an impl" \
    "$(printf '%s\n' \
        'pub struct Kept<T, U>(T, U);' \
        'impl<T: Into<Box<dyn Fn() -> u8>>, FactoryOutput: Copy> Kept<T, FactoryOutput> {' \
        '    pub fn made(&self) -> FactoryOutput {' \
        '        todo!()' \
        '    }' \
        '}')"
accepted "read the parameter after a callable bound of a method" \
    "$(printf '%s\n' \
        'pub struct Kept;' \
        'impl Kept {' \
        '    pub fn made<T: Fn() -> u8, FactoryOutput: Copy>(&self, _: T) -> FactoryOutput {' \
        '        todo!()' \
        '    }' \
        '}')"
# And what stands behind a callable bound is read: the arrow hides neither
# the body of an impl nor the bounds after it (with the arrow closing a
# bracket, the first of these passed).
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Fn() -> u8> Leak<T> {' \
    '    pub fn leak(&self) -> karyos_client::CycleError {' \
    '        todo!()' \
    '    }' \
    '}')" "$leak"
refused 'pub fn leak<T: Fn() -> u8, U: Into<karyos_client::CycleError>>(_: T, _: U) {}' "$leak"
refused 'pub struct Leak<T: Fn() -> u8, U: Into<karyos_client::CycleError>>(pub T, pub U);' "$leak"
# The same brackets in the type of a constant and in the field list of a
# tuple struct: a comparison ended the type at its `=`, before
# `CycleError`, which was then not read; a shift leaves the fields of the
# list untold.
refused "$(printf '%s\n' \
    'pub struct Flag<const B: bool, T>(pub Option<T>);' \
    'pub const LEAK: Flag<{ 1 >= 0 }, CycleError> = Flag(None);')" \
    "karyos/src/lib.rs:$after: $unread"
# Two comparisons: the first `>` closes the brace and the brace closes
# the list, so no bracket is left open or closes with none open, and the
# `=` of the second `>=` would end the type. Only the kind of each
# bracket that closes tells (PR #1360 review).
refused "$(printf '%s\n' \
    'pub struct Flags<const A: bool, const B: bool, T>(pub Option<T>);' \
    'pub const LEAK: Flags<{ 1 > 0 }, { 2 >= 1 }, CycleError> = Flags(None);')" \
    "karyos/src/lib.rs:$after: $unread"
refused 'pub struct Leak(pub [u8; 1 << 2], pub CycleError);' \
    "karyos/src/lib.rs:$((after - 1)): $unread"
# A field that is not public is not API, after a field whose type has an
# arrow too: the arrow does not join the two fields into one.
accepted "tell the fields of a tuple struct apart after a fn pointer" \
    'pub struct Kept(pub fn(u8) -> u8, CycleError);'
# Read, not compiled: a type whose brackets are left open is refused too.
refused 'pub const LEAK: Option<CycleError = None;' \
    "karyos/src/lib.rs:$((after - 1)): $unread"
# A name of one letter is checked like any other: a type the facade does
# not offer is refused, also where only an associated type of it is
# named; the facade's own type and a declared parameter pass.
letter="\`X\` is not nameable through karyos"
refused 'pub fn leak(_: X) {}' "$letter"
refused 'pub fn leak(_: X::Item) {}' "$letter"
accepted "read a type of one letter the facade declares" \
    "$(printf '%s\n' 'pub struct X;' 'pub fn kept<T: Iterator>(_: X, _: T::Item) {}')"
# The bounds of an impl's header are API: in its generic parameters and
# in its where clause, of an inherent impl and of a trait impl.
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<karyos_client::CycleError>> Leak<T> {' \
    '    pub fn ok(&self) {}' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T> Leak<T>' \
    'where' \
    '    T: Into<karyos_client::CycleError>,' \
    '{' \
    '    pub fn ok(&self) {}' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<karyos_client::CycleError>> Default for Leak<T> {' \
    '    fn default() -> Self {' \
    '        todo!()' \
    '    }' \
    '}')" "$leak"
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T> Default for Leak<T> where T: Into<karyos_client::CycleError> {' \
    '    fn default() -> Self {' \
    '        todo!()' \
    '    }' \
    '}')" "$leak"
# Read, not compiled: a list that never closes is refused too.
refused "$(printf '%s\n' \
    'pub struct Leak<T>(T);' \
    'impl<T: Into<Option<u8>> Leak<T> {' \
    '    pub fn from_error(&self, _: karyos_client::CycleError) {}' \
    '}')" "karyos/src/lib.rs:$after: $unread"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Leak {' \
    '    leak!(karyos_client::CycleError);' \
    '}')" "$unread"
refused "$(printf '%s\n' \
    'pub struct Leak;' \
    'impl Default for Leak {' \
    '    leak!(karyos_client::CycleError);' \
    '}')" "$unread"
refused '#[inline] pub fn leak(error: karyos_client::CycleError) {}' "$unread"
refused 'pub extern "C" fn leak(error: karyos_client::CycleError) {}' "$unread"
accepted "read a member that is not public" "$(printf '%s\n' \
    'pub struct Kept {' \
    '    kept: karyos_client::CycleError,' \
    '    pub(crate) also: karyos_client::CycleError,' \
    '}' \
    'impl Kept {' \
    '    const KEPT: Option<karyos_client::CycleError> = None;' \
    '    fn kept(&self) -> karyos_client::CycleError {' \
    '        self.kept' \
    '    }' \
    '    pub(crate) fn also(&self) -> karyos_client::CycleError' \
    '    where' \
    '        Self: Sized,' \
    '    {' \
    '        self.also' \
    '    }' \
    '}')"

# The one type exported by its name only: its methods name the
# conductor's and the protocol's types, which its API, once read, shows.
if check --read RemoteClient; then
    echo "check-facade-surface-selftest: passed with RemoteClient's API read" >&2
    exit 1
fi
reported "RemoteClient's API read" "\`StreamKey\` is not nameable through karyos: \`RemoteClient\` names it"
# Its name is checked as exported: `Client<RemoteClient>`'s impl names it.
withdrawn RemoteClient RemoteClient
# A type listed as name only that the facade does not export.
if check --name-only CycleError; then
    echo "check-facade-surface-selftest: passed with a name-only entry the facade does not export" >&2
    exit 1
fi
reported "a stale name-only entry" "\`CycleError\` is listed as exported by its name only, but the facade"
# The exception is that one name: another export of the same kind, the
# connection of an in-process client, is read whole and fails.
refused 'pub use karyos_client::ClientConductor;' "is not nameable through karyos: \`ClientConductor\` names it"
# Its API is not parsed: a row the check has no rule for, in an impl of
# it, passes, in a copy of the sources; read, it is refused; and the same
# row in an impl of another export is refused.
tree="$work/tree"
for crate in karyos karyos-client karyos-sys karyos-protocol karyos-archive karyos-cluster; do
    mkdir -p "$tree/crates/$crate"
    cp -R "$root/crates/$crate/src" "$tree/crates/$crate/src"
done
check_tree() {
    python3 -I "$here/check-facade-surface.py" --root "$tree" "$@" >"$work/out" 2>"$work/err"
}
unparsed() {
    local file="$tree/crates/karyos-client/src/$1" at
    at=$(($(wc -l <"$file") + 3))
    printf '%s\n' '' "impl $2 {" '    a_macro_the_check_does_not_read!();' '}' >>"$file"
    echo "karyos-client/src/$1:$at: this check does not read"
}
at="$(unparsed ipc.rs RemoteClient)"
if ! check_tree; then
    echo "check-facade-surface-selftest: RemoteClient's API was parsed:" >&2
    cat "$work/err" >&2
    exit 1
fi
controls=$((controls + 1))
if check_tree --read RemoteClient; then
    echo "check-facade-surface-selftest: passed an unread row with RemoteClient's API read" >&2
    exit 1
fi
reported "an unread row of RemoteClient, its API read" "$at"
at="$(unparsed error.rs ClientError)"
if check_tree; then
    echo "check-facade-surface-selftest: passed an unread row of ClientError" >&2
    exit 1
fi
reported "an unread row of ClientError" "$at"
# Exported by its name only, it must still be defined: with its
# definition renamed away, the check cannot find it (the row added to
# ClientError taken out first).
cp "$root/crates/karyos-client/src/error.rs" "$tree/crates/karyos-client/src/error.rs"
sed 's/^pub struct RemoteClient {/pub struct RemoteClientGone {/' "$root/crates/karyos-client/src/ipc.rs" \
    >"$tree/crates/karyos-client/src/ipc.rs"
grep -q '^pub struct RemoteClientGone {' "$tree/crates/karyos-client/src/ipc.rs"
if check_tree; then
    echo "check-facade-surface-selftest: passed with RemoteClient's definition gone" >&2
    exit 1
fi
reported "RemoteClient's definition gone" "cannot find the definition of \`RemoteClient\`"

# A stale entry: `OfferOutcome` is exported only in `karyos::embedded` and no
# top-level signature names it.
if check --listed OfferOutcome; then
    echo "check-facade-surface-selftest: passed with a listed type that no signature names" >&2
    exit 1
fi
reported "a stale entry" "\`OfferOutcome\` is listed as nameable only through karyos::embedded, but no top-level"

# What a `cfg` leaves out of every build that is not a test is not API; the
# rest is.
gated='pub fn leak(error: karyos_client::CycleError) {}'
accepted "read an item behind cfg(test)" "$(printf '%s\n' '#[cfg(test)]' "$gated")"
accepted "read an item behind cfg(all(test, unix))" "$(printf '%s\n' '#[cfg(all(test, unix))]' "$gated")"
accepted "read a hidden item" "$(printf '%s\n' '#[doc(hidden)]' "$gated")"
# Hidden in some builds only: the item is read.
refused "$(printf '%s\n' '#[cfg_attr(docsrs, doc(hidden))]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg_attr(not(test), doc(hidden))]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg(not(test))]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg(any(test, feature = "test-hooks"))]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg(unix)]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg(not(unix))]' "$gated")" "$leak"
refused "$(printf '%s\n' '#[cfg(all(unix, not(test)))]' "$gated")" "$leak"
accepted "read an item behind cfg(any(test, all(test, unix)))" \
    "$(printf '%s\n' '#[cfg(any(test, all(test, unix)))]' "$gated")"

echo "check-facade-surface-selftest: $controls controls hold"
