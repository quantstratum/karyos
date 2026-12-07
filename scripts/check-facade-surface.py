#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every type a top-level signature of the `karyos` facade names is nameable
through `karyos` (karyos#1357).

A crate that admits only the facade cannot write a type the facade does not
export, even when a facade signature hands it one: karyos#1305, #1349 and
#1350 were each one such type. This check reads the sources, not the
compiled crate:

1. The facade's top-level exports (`crates/karyos/src/lib.rs`), its own
   top-level items and the exports of its supported modules,
   `karyos::archive` and `karyos::cluster` (behind features; karyos#1427)
   and `karyos::schedule`, are the checked set, and the nameable set.
2. Each checked top-level export is followed through `karyos-client`'s
   root to the module that defines it, in `karyos-client`, `karyos-sys` or
   `karyos-protocol`. Each export of `karyos::archive` is followed from
   the module of `karyos-archive` it names, each of `karyos::cluster`
   from that of `karyos-cluster` and each of `karyos::schedule` from that
   of `karyos-client`; an export of one of them from another crate is
   refused. A constant there is read for its type, a function for its
   signature.
   The surface behind a feature never stands in for the default one, nor
   the default one for a feature's own types (PR #1432 review): a name a
   signature of the top level or of `karyos::schedule` uses must be
   exported without a feature; a name a signature of `karyos::archive` or
   `karyos::cluster` uses must be exported by that module when the
   module's crate defines a type of that name, and otherwise without a
   feature or by that module; and a name one of the facade's own items
   uses must be exported without a feature, except where that item
   writes it through a module behind a feature (`archive::OpenError` in a
   variant of `Error`), which must then export it: the qualified name
   stands only for itself, and a bare use of the same name in the item,
   or one in any other item, still needs the default export.
3. Its public API is read there: the `pub` fields of a struct, the variants of
   an enum, the methods, associated types and associated constants of a
   trait, the target of a type alias, the `pub fn` signatures and the `pub
   const` types of its inherent impls, the trait, associated types and
   associated constants of each `impl Trait for` it in its crate, and the
   header of each of those impls whole: the bounds of its generic
   parameters and of its `where` clause too. The
   facade's own types, functions and constants are read the same way.
4. Every capitalised identifier in that API must be nameable, a generic
   parameter, a name of the standard library listed below, or an exception
   listed below with its reason.
5. `karyos::embedded` is not part of the supported surface (owner decision D83
   of 2026-12-05). A type it alone exports can be written, but a checked
   signature may name one only if it is listed below with its reason; an
   entry that no signature names any more is refused too.
6. A type the facade exports at its top level by its name only is listed
   below with its reason (owner decision of 2026-12-06, karyos#1385): its
   name must resolve to a definition, and its own API is not read, since
   it is not part of the supported surface: neither its definition's body
   nor its impls are parsed, so nothing in them can fail the check. Any
   other top-level type is read as point 3 says; an entry the facade does
   not export at its top level is refused.

What it cannot read it refuses, so that nothing passes unread: a `pub use`
of the facade or of `karyos-client`'s root that is not `path::Name`,
`path::Name as Other` or `path::{Name, Name as Other}` (a glob, a nested
group, a path inside a group); a module of the facade it does not know; a
public item of the facade of another kind; code that follows, on its last
line, a block comment that began after other code on an earlier line; an
attribute with an item after it on its line; and, in the body of a checked
struct, trait or impl, a row that is none of the members it reads or knows
as not public (a macro call, an associated type of an inherent impl); and
a header (of a struct, an enum, a trait, a type alias, a union, a fn or an
impl) whose generic parameters have brackets that do not pair, as a shift
or a comparison in a const expression makes them (`{ N > 1 }`,
`[u8; 1 << 2]`): where the list ends is then not known, so neither are
the parameters it declares nor, for an impl, the type it is for. The
field list of a tuple struct and the type of a constant or a static are
refused for the same reason. Each refusal names the file and the line.

Limits, since this is not a compiler. Names are matched by their last path
segment: a type that shares its name with a nameable one passes, and the
impls of every type of that name in the defining crate are read, and the
impls for a reference to it; an impl for a type that wraps it (`Box<T>`, a
tuple) or for a type parameter (a blanket impl) is not. The methods of a
trait impl are not read: their signatures are the trait's. Items
marked `#[doc(hidden)]` are skipped by design: they are not API a caller
is meant to write (the methods of the sealed `Connection` trait are the
case, and `ReleaseOutcome`). Only the attribute alone hides: an item whose
`doc(hidden)` is inside a `cfg_attr` is documented in some builds, and is
read. So are items behind a `cfg` that is false
whenever `test` is (`cfg(test)`, `cfg(all(test, ...))`); any
other `cfg` is ignored (`cfg(not(test))` and `cfg(any(test, ...))` too), so
an item of one platform or of one feature is checked on all.
Macro-generated items are not seen, and neither is a glob
re-export inside a module of `karyos-client`, `karyos-sys` or
`karyos-protocol`. The sources are expected in rustfmt's layout; a type it
breaks over several lines (a field, an element of a variant, an associated
type) is read to its last line, and an item after a block comment that
leads its line is read as if the comment were not there. The name of an
associated type bound in a generic argument (`Connection<Terms = T>`) is
not a type a caller writes: it is skipped, and the type bound to it is
read. The items of two of the facade's modules are not checked:
`karyos::embedded` because it is not part of the supported surface, and
`karyos::alloc_count` because it is a test aid behind a feature. The
features of the facade are not read: `karyos::archive` and
`karyos::cluster` are checked whether they are on or not.

Usage: check-facade-surface.py [--root DIR] [--without NAME] [--facade FILE]
[--listed NAME] [--name-only NAME] [--read NAME] (for the selftest:
`--without NAME` drops NAME from what the facade exports without a
feature, `--without MODULE::NAME` drops it from what `karyos::MODULE`
exports, `--facade FILE`
reads FILE as the facade's `lib.rs`, `--listed NAME` adds NAME to the types
listed as nameable only through `karyos::embedded`, `--name-only NAME` adds
NAME to the types exported by their name only, and `--read NAME` takes NAME
out of them, so that its API is read.)
"""

import pathlib
import re
import sys

# Names of the standard library and the prelude that signatures use.
STD = set(
    """
    Self Result Option Some None Ok Err Vec Box String Arc Rc Cow Duration
    Instant SystemTime Path PathBuf Send Sync Sized Unpin Copy Clone Debug
    Display Default Eq PartialEq Ord PartialOrd Hash Drop Deref DerefMut
    Fn FnMut FnOnce Iterator IntoIterator Into From TryFrom TryInto AsRef
    AsMut Any Infallible Ordering Range RangeInclusive PhantomData Formatter
    Error NonZeroU8 NonZeroU16 NonZeroU32 NonZeroU64 NonZeroUsize AtomicU32
    AtomicU64 SocketAddr SocketAddrV4 IpAddr Ipv4Addr RawFd OwnedFd
    BorrowedFd AsFd AsRawFd ToOwned Write Read Item Target Output
    """.split()
)

# Types a checked signature names that stay out of the facade, each with
# the reason. An entry is a decision recorded in review, not a way to
# silence the check.
EXCEPTIONS = {
    "ConflationReader": "only `ConflatedSubscription::new` names it and no supported "
    "path gives a caller one: a view comes from a client (karyos#1350, karyos#1354)",
}

# Types a checked signature names that only `karyos::embedded` exports,
# each with the signatures that name it. One reason holds for all four:
# their own API is at the level of `karyos-sys` (it names the log buffer,
# stream keys, generation links, trace hooks), so at the top level they
# would bring that closure into the supported surface. The type can be
# written through `karyos::embedded`; its own API is not supported.
THROUGH_EMBEDDED = {
    "ClientConductor": "the connection of an in-process `Client`",
    "ClientPublication": "the per-lane handles `Publication::from_handles` takes",
    "ClientSubscription": "what `Subscription::from` and `Replay::new` take and "
    "`ReplayTargetSubscriber::subscribe` and `archive::ReplayTargets::subscribe` return",
    "ClientConcurrentPublication": "what `Client::add_concurrent_publication` returns, "
    "which `archive::Requests` wraps",
}

# Types the facade exports at its top level by their name only, each with
# the reason: the name is supported, so a signature or a binding can write
# it, and its own API (its definition's body and its impls) is not parsed,
# since it is not part of the supported surface. An entry is a decision of the owner, not a way to
# silence the check: any other top-level type's API is read whole.
NAME_ONLY = {
    "RemoteClient": "the connection of the `Client` that `Client::connect` returns (Linux), "
    "written as `Client<RemoteClient>` and used through `Client`; its own methods name the "
    "conductor's and the protocol's types (owner decision of 2026-12-06, karyos#1385)",
}

CRATES = {
    "crate": "karyos-client",
    "karyos_client": "karyos-client",
    "karyos_sys": "karyos-sys",
    "karyos_protocol": "karyos-protocol",
    "karyos_archive": "karyos-archive",
    "karyos_cluster": "karyos-cluster",
}

# The facade's modules. `embedded`: its exports are nameable, and not
# checked. `alloc_count`: neither. The others are supported modules behind
# features (karyos#1427): each re-exports from the crate named here, and
# its exports are checked and nameable as the top level's are.
MODULES = {
    "embedded": True,
    "alloc_count": False,
    "archive": "karyos_archive",
    "cluster": "karyos_cluster",
    "schedule": "karyos_client",
}
# The supported modules behind a feature of the facade: what they export
# is nameable only by their own signatures.
GATED = {"archive", "cluster"}

IDENT = re.compile(r"\b[A-Z][A-Za-z0-9]*\b")
USE = re.compile(r"pub use ([\w:]+?)(?:::\{([^{}]*)\}|::(\w+)(?: as (\w+))?);")
OPENER = re.compile(r"""//|/\*|\bb?r#*"|b?"|b?'""")
CHAR = re.compile(r"""b?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'""")
# The start of a fn, after its visibility. A string is `""` once stripped.
FN = r"(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:\"\"\s+)?)?fn\s"
CLOSERS = (")", "]", "}", ">")
# Rows that end the header of a method, at the method's own indentation: its
# return type when rustfmt breaks before it, and its `where` clause. The
# header is read whole from the row that begins it.
HEADER_ROWS = re.compile(r"->|where$|\{$")
SPACES = re.compile(r"[ \t]*")


def fail(message):
    print(f"check-facade-surface: {message}", file=sys.stderr)
    sys.exit(1)


def strip_comments(text, name):
    """Source without comments, string literals and character literals.

    One pass, so that a quote in a comment opens no string. Block comments
    nest, as in Rust. One that follows code on its line leaves a space, so
    that the tokens around it stay apart. One that leads its line leaves
    nothing, and what follows it is put at the comment's indentation: the
    readers below go by indentation, and an item is not hidden by a comment
    before it. Every line keeps its number. `name` is the file, for the one
    layout this refuses.
    """
    out = []
    at = 0
    # What the current line holds so far, while that is only whitespace.
    lead = ""

    def emit(piece):
        nonlocal lead
        out.append(piece)
        if "\n" in piece:
            last = piece.rsplit("\n", 1)[1]
            lead = last if not last.strip() else None
        elif lead is not None:
            lead = lead + piece if not piece.strip() else None

    while True:
        found = OPENER.search(text, at)
        if not found:
            out.append(text[at:])
            return "".join(out)
        start, opener = found.start(), found.group(0)
        emit(text[at:start])
        if opener == "//":
            end = text.find("\n", start)
            at = len(text) if end < 0 else end
            continue
        if opener == "/*":
            depth, end = 1, start + 2
            while depth and end < len(text):
                if text.startswith("/*", end):
                    depth, end = depth + 1, end + 2
                elif text.startswith("*/", end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
            lines = text.count("\n", start, end)
            after = SPACES.match(text, end).end()
            if lead is not None:
                emit("\n" * lines + (lead if lines else ""))
                at = after
                continue
            if lines and after < len(text) and text[after] not in "\r\n" and not text.startswith("//", after):
                fail(
                    f"{name}:{text.count(chr(10), 0, end) + 1}: code follows a block comment that"
                    " began after other code on an earlier line: this check does not read it"
                )
            blank = " "
        elif opener.endswith("'"):
            literal = CHAR.match(text, start)
            if not literal:
                # A lifetime or a loop label.
                emit(opener)
                at = found.end()
                continue
            end, blank = literal.end(), "' '"
        elif "r" in opener:
            closing = '"' + "#" * opener.count("#")
            end = text.find(closing, found.end())
            end = len(text) if end < 0 else end + len(closing)
            blank = '""'
        else:
            end = found.end()
            while end < len(text) and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            end += 1
            blank = '""'
        emit(blank + "\n" * text.count("\n", start, end))
        at = end


def use_items(text, strict=None):
    """(path, original, exported name) of each `pub use` in `text`.

    With `strict` (the name of the file, for the message), a `pub use`
    this does not read is refused: its items would go unchecked.
    """
    found = []
    for statement in re.finditer(r"\bpub use\b[^;]*;", text):
        match = USE.fullmatch(statement.group(0))
        if not match:
            if strict:
                fail(f"{strict}: cannot read `{' '.join(statement.group(0).split())}`")
            continue
        path = match.group(1)
        if match.group(2) is None:
            found.append((path, match.group(3), match.group(4) or match.group(3)))
            continue
        for item in match.group(2).split(","):
            item = " ".join(item.split())
            if not item:
                continue
            if not re.fullmatch(r"\w+(?: as \w+)?", item) or item.split()[0] == "self":
                if strict:
                    fail(f"{strict}: cannot read `{item}` in `pub use {path}::{{...}}`")
                continue
            parts = item.split(" as ")
            found.append((path, parts[0], parts[-1]))
    return found


def facade_names(text):
    """The facade's top-level exports, the exports of its modules whose
    names are nameable and are not checked, the exports of its supported
    modules as (module, path, original, exported name), and its text
    without modules and exports."""
    nameable = set()
    supported = []
    for match in re.finditer(r"^pub mod (\w+) \{(.*?)\n\}", text, flags=re.S | re.M):
        name = match.group(1)
        if name not in MODULES:
            fail(f"the facade has a module `{name}` this check does not know: list it in MODULES")
        if MODULES[name] is True:
            nameable |= {exported for _, _, exported in use_items(match.group(2), "the facade")}
        elif MODULES[name]:
            for path, original, exported in use_items(match.group(2), "the facade"):
                if path.split("::")[0] != MODULES[name]:
                    fail(
                        f"`karyos::{name}::{exported}` comes from `{path}`: this module"
                        f" re-exports `{MODULES[name]}` only"
                    )
                supported.append((name, path, original, exported))
        text = text.replace(match.group(0), "\n" * match.group(0).count("\n"))
    top = set(use_items(text, "the facade"))
    rest = re.sub(r"\bpub use\b[^;]*;", lambda m: "\n" * m.group(0).count("\n"), text)
    return top, nameable, supported, rest


def own_references(rest):
    """For each item the facade defines at its top level, by name: the
    (module, name) pairs it writes through a module behind a feature, and
    the names it also writes bare. An item's text runs from its header to
    its closing brace at the margin, or to the end of its header's line
    for an item that ends there."""
    qualified, bare = {}, {}
    lines = rest.split("\n")
    for index, line in enumerate(lines):
        header = re.match(r"pub (?:struct|enum|trait|type|union|(?:const )?(?:unsafe )?(?:async )?fn|const|static) (\w+)", line)
        if not header:
            continue
        end = index
        if not line.rstrip().endswith((";", "}")):
            while end + 1 < len(lines) and not lines[end].startswith("}"):
                end += 1
        text = "\n".join(lines[index : end + 1])
        pairs = {
            (module, name)
            for module, name in re.findall(r"\b(\w+)::([A-Z]\w*)", text)
            if module in GATED
        }
        qualified[header.group(1)] = pairs
        stripped = re.sub(r"\b\w+::[A-Z]\w*", "", text)
        bare[header.group(1)] = set(IDENT.findall(stripped))
    return qualified, bare


def own_items(facade, rest):
    """(name, where, names) for the API of each item the facade defines
    at its top level."""
    out = []
    lines = rest.split("\n")
    for index, line in enumerate(lines):
        where = f"karyos/src/lib.rs:{index + 1}"
        if attribute(where, line) or not line.startswith("pub ") or hidden(lines, index):
            continue
        kind = re.match(r"pub (struct|enum|trait|type|union) (\w+)", line)
        if kind:
            for place, names in api(facade, [], kind.group(2)) or []:
                out.append((kind.group(2), place, names))
            continue
        function = re.match(r"pub (?:const )?(?:unsafe )?(?:async )?fn (\w+)", line)
        if function:
            text = signature(lines, index)
            out.append((function.group(1), where, names_in(text, generics(text, where))))
            continue
        value = re.match(r"pub (?:const|static) (\w+)\s*:", line)
        if value:
            out.append((value.group(1), where, names_in(typed(signature(lines, index), where), set())))
            continue
        unread(where, line)
    return out


class Crate:
    """The non-test sources of one crate."""

    def __init__(self, root, name, lib=None):
        self.name = name
        self.src = root / "crates" / name / "src"
        self.files = {}
        if lib is not None:
            # The selftest's facade: this text as the crate's only file.
            self.files[pathlib.Path("lib.rs")] = lib.split("\n")
            return
        for path in sorted(self.src.rglob("*.rs")):
            relative = path.relative_to(self.src)
            if "tests" in relative.parts or relative.name == "tests.rs":
                continue
            self.files[relative] = strip_comments(
                path.read_text(encoding="utf-8"), f"{name}/src/{relative}"
            ).split("\n")

    def module_files(self, module):
        """The files of `module` (a list of segments) and of its submodules."""
        if not module:
            return [pathlib.Path("lib.rs")]
        base = pathlib.Path(*module)
        out = []
        for relative in self.files:
            if relative in (base.with_suffix(".rs"), base / "mod.rs"):
                out.append(relative)
            elif base in relative.parents:
                out.append(relative)
        return out


def block(lines, start):
    """The lines of the item that starts at `start`, by its indentation,
    its indentation, and the index in them of the first row of its body:
    the rows before it are the item's header, which `signature` reads."""
    indent = len(lines[start]) - len(lines[start].lstrip())
    header = start
    while header < len(lines) and not re.search(r"[{;}]\s*$", lines[header]):
        header += 1
    if header >= len(lines) or lines[header].rstrip().endswith((";", "{}")):
        return lines[start : header + 1], indent, header + 1 - start
    end = header + 1
    closing = " " * indent + "}"
    while end < len(lines) and not lines[end].startswith(closing):
        end += 1
    return lines[start : end + 1], indent, header + 1 - start


def unread(place, row):
    """Refuses a row this check has no rule for: nothing passes unread."""
    fail(f"{place}: this check does not read `{' '.join(row.split())[:60]}`")


def attribute(place, row):
    """Whether `row` is an attribute. One with an item after it on its
    line is refused: the readers below take an item at the start of a row.
    """
    if not row.startswith("#"):
        return False
    depth = 0
    for index, char in enumerate(row):
        depth += {"[": 1, "]": -1}.get(char, 0)
        if char == "]" and depth == 0:
            if row[index + 1 :].strip():
                unread(place, row)
            break
    return True


# The attribute alone: inside a `cfg_attr` the item is hidden in some builds
# only, and is read.
HIDDEN = re.compile(r"#\[\s*doc\s*\(\s*hidden\s*\)\s*\]$")


def hidden(lines, index):
    """Whether the item at `index` is `#[doc(hidden)]` or test-only.

    Reads the attributes above it; doc comments are blank lines here.
    """
    look = index - 1
    while look >= 0:
        row = lines[look].strip()
        if row and not row.startswith("#["):
            if not row.endswith(")]"):
                break
            # The last line of an attribute written over several lines.
            while look > 0 and not lines[look].strip().startswith("#["):
                row = lines[look - 1].strip() + " " + row
                look -= 1
        if HIDDEN.match(row) or test_only(row):
            return True
        look -= 1
    return False


def test_only(row):
    """Whether an attribute row holds a `cfg` that is false whenever `test`
    is, whatever its other predicates are: `cfg(test)`, `cfg(all(test,
    unix))`. `cfg(not(test))` and `cfg(any(test, feature = ...))` are not:
    their items are API of a build that is not a test.
    """

    def value(text):
        # False, True, or None when it depends on a predicate other than `test`.
        text = text.strip()
        call = re.fullmatch(r"(not|all|any)\s*\((.*)\)", text, flags=re.S)
        if not call:
            return False if text == "test" else None
        parts, depth, part = [], 0, ""
        for char in call.group(2):
            depth += {"(": 1, ")": -1}.get(char, 0)
            if char == "," and depth == 0:
                parts.append(part)
                part = ""
            else:
                part += char
        values = [value(part) for part in parts + [part] if part.strip()]
        if call.group(1) == "not":
            return None if not values or values[0] is None else not values[0]
        if call.group(1) == "all":
            return False if False in values else None if None in values else True
        return True if True in values else None if None in values else False

    for match in re.finditer(r"#\[cfg\(", row):
        depth, end = 1, match.end()
        while end < len(row) and depth:
            depth += {"(": 1, ")": -1}.get(row[end], 0)
            end += 1
        if value(row[match.end() : end - 1]) is False:
            return True
    return False


PAIRS = {">": "<", ")": "(", "]": "[", "}": "{"}


def bracket(text, index):
    """What the character at `index` is to the brackets of `text`: 1 for
    one that opens, -1 for one that closes, 0 for any other. This is the
    one place that says it, for every reader below. The `>` of `->` is
    not a bracket: a callable bound (`Fn() -> u8`) closes nothing."""
    char = text[index]
    if char in "<([{":
        return 1
    if char in PAIRS and text[index - 1 : index + 1] != "->":
        return -1
    return 0


def pairing(text, start):
    """The index of the bracket that closes the one at `start`, or None
    when the brackets from there do not pair: one closes another kind, as
    a shift or a comparison in a const expression reads (`<<`, `>>`, `<`,
    `>`, `<=`, `>=`), or the one at `start` never closes."""
    opened = []
    for index in range(start, len(text)):
        way = bracket(text, index)
        if way > 0:
            opened.append(text[index])
        elif way < 0:
            if opened.pop() != PAIRS[text[index]]:
                return None
            if not opened:
                return index
    return None


def typed(text, place):
    """The type of `name: Type = value`: what stands between the first
    colon and the `=` that is in no bracket. A type whose brackets do not
    pair is refused: the `=` of a `>=` in a const expression would end it
    early, and what follows would not be read (PR #1360 review)."""
    text = text.split(":", 1)[1]
    opened = []
    for index in range(len(text)):
        way = bracket(text, index)
        if way > 0:
            opened.append(text[index])
        elif way < 0:
            if not opened or opened.pop() != PAIRS[text[index]]:
                unread(place, text)
        elif text[index] == "=" and not opened:
            return text[:index]
    if opened:
        unread(place, text)
    return text


def generics(header, place):
    """The generic parameters a header declares: the list right after
    `impl`, or after the name of a fn, a type or a trait. A list whose
    brackets do not pair is refused: read to a wrong end, it would declare
    the names of whatever follows it, a `where` clause's among them, and a
    declared name is not checked (PR #1360 review)."""
    names = set()
    for match in re.finditer(r"\b(?:impl|(?:fn|struct|enum|trait|type|union) \w+)\s*<", header):
        start = match.end()
        end = pairing(header, start - 1)
        if end is None:
            unread(place, header)
        # The list at its own depth, split at its commas. Its brackets
        # pair (above), so counting them is enough, by the one rule of
        # `bracket`: with the `>` of `->` taken for one, the parameter
        # after a callable bound (`T: Fn() -> u8, U`) was lost and then
        # refused as a name the facade does not offer (PR #1360 review).
        flat, depth, inner = "", 0, header[start:end]
        for index, char in enumerate(inner):
            depth += bracket(inner, index)
            flat += char if depth == 0 or char in "<(" else ""
        for part in flat.split(","):
            found = re.match(r"\s*(?:const\s+)?([A-Z]\w*)", part)
            if found:
                names.add(found.group(1))
    return names


def signature(lines, start):
    """The text of the fn that starts at `start`, up to its body."""
    text = lines[start].strip()
    index = start
    while not re.search(r"[{;}]\s*$", text) and index + 1 < len(lines):
        index += 1
        text += " " + lines[index].strip()
    return text.rsplit("{", 1)[0] if text.rstrip().endswith(("{", "{}")) else text


def continued(rows, start, depth):
    """The row at `start` with the rows that continue it.

    rustfmt breaks a long type over several lines: the rows indented
    deeper than `depth` spaces, then the closing bracket at `depth`. Read
    to there, a field's type is whole and not only its first line.
    """
    text = rows[start].strip()
    for row in rows[start + 1 :]:
        stripped = row.strip()
        if not stripped:
            continue
        own = len(row) - len(row.lstrip())
        if own < depth or (own == depth and not stripped.startswith(CLOSERS)):
            break
        text += " " + stripped
    return text


def impl_target(place, header):
    """What the header of an impl says after `impl` and its generic
    parameters.

    The parameters are read to the bracket that closes them, at any depth
    of nesting: a bound nested three deep once hid the impl and its
    methods (PR #1360 review). A list whose brackets do not pair, as with
    a shift or a comparison in a const expression, is refused: where it
    ends is not known, so neither is the type the impl is for."""
    rest = re.sub(r"^\s*(?:unsafe )?impl\b\s*", "", header)
    if not rest.startswith("<"):
        return rest
    end = pairing(rest, 0)
    if end is None:
        unread(place, header)
    return rest[end + 1 :].lstrip()


def tuple_fields(header, name, place):
    """The header of a struct without the field list of a tuple struct,
    and the types of that list's `pub` fields. A field that is not public
    is not API, as in a struct with named fields. A list whose brackets
    do not pair is refused: its fields cannot be told apart."""
    found = re.search(rf"\bstruct {name}\s*", header)
    at = found.end()
    if header[at : at + 1] == "<":
        # Its brackets pair: `generics` refused the header otherwise.
        at = pairing(header, at) + 1
    if header[at:].lstrip()[:1] != "(":
        return header, ""
    start = header.index("(", at)
    end = pairing(header, start)
    if end is None:
        unread(place, header)
    fields, depth, field = [], 0, ""
    for index in range(start + 1, end):
        char = header[index]
        depth += bracket(header, index)
        if char == "," and depth == 0:
            fields.append(field)
            field = ""
        else:
            field += char
    public = [part for part in fields + [field] if re.match(r"\s*pub\s+(?!\()", part)]
    return header[:start] + header[end + 1 :], " ".join(public)


def names_in(text, declared):
    """The capitalised identifiers of `text` that are not its own.

    A name of one letter is a name like any other: a type parameter is
    not its own only because its header declares it (`declared`), not
    because it is short, or a type named by one letter would never be
    checked (PR #1360 review)."""
    # An associated type of `Self` or of a type parameter, and the private
    # supertrait of a sealed trait, are not names a caller writes. The
    # parameter itself stays, to be found declared.
    text = re.sub(r"\b(?:Self|sealed)::[A-Z]\w*", "", text)
    text = re.sub(r"\b([A-Z])::[A-Z]\w*", r"\1", text)
    # The name of an associated type bound in a generic argument, the
    # `Terms` of `Connection<Terms = T>`: the bound type stays. A default
    # of a type parameter follows a name and its bounds, not `<` or `,`.
    text = re.sub(r"([<,]\s*)[A-Z]\w*\s*=(?![=>])", r"\1", text)
    return {
        name
        for name in IDENT.findall(text)
        if name not in declared and not (name.isupper() and len(name) > 1)
    }


def api(crate, module, original, name_only=False):
    """(where, names) for each piece of the public API of `original`.

    With `name_only`, only that `original` is defined in `module`: an empty
    list, its body and its impls not parsed (a type exported by its name
    only, point 6)."""
    out = []
    defined = False
    for relative in crate.module_files(module):
        lines = crate.files[relative]
        for index, line in enumerate(lines):
            match = re.match(rf"\s*pub (struct|enum|trait|type|union) {original}\b", line)
            if not match:
                continue
            if name_only:
                return []
            defined = True
            kind = match.group(1)
            body, indent, first = block(lines, index)
            where = f"{crate.name}/src/{relative}:{index + 1}"
            header = signature(lines, index)
            declared = generics(header, where) | {original}
            if kind == "type":
                out.append((where, names_in(header.split("=", 1)[-1], declared)))
                continue
            if kind == "struct":
                # Of a tuple struct, the fields that are public.
                header, fields = tuple_fields(header, original, where)
                out.append((where, names_in(fields, declared)))
            out.append((where, names_in(header, declared)))
            inner = " " * (indent + 4)
            for offset in range(first, len(body) - 1):
                row = body[offset]
                if not row.startswith(inner) or row.startswith(inner + " "):
                    if kind != "enum" or not row.startswith(inner + "    ") or row.startswith(inner + "     "):
                        continue
                stripped = row.strip()
                place = f"{crate.name}/src/{relative}:{index + 1 + offset}"
                if not stripped or attribute(place, stripped) or stripped.startswith(CLOSERS) or hidden(body, offset):
                    continue
                if kind in ("struct", "union"):
                    if re.match(r"pub\s+(?:r#)?\w+\s*:", stripped):
                        text = continued(body, offset, indent + 4)
                        out.append((place, names_in(text.split(":", 1)[1], declared)))
                    elif not re.match(r"(?:pub\s*\([^)]*\)\s*)?(?:r#)?\w+\s*:", stripped):
                        # Neither a public field nor one that is not public.
                        unread(place, stripped)
                elif kind == "enum":
                    if row.startswith(inner + "    "):
                        # A field of a variant or, when rustfmt broke the
                        # variant, one of its elements: the name of a field
                        # is not capitalised, so the row is read whole.
                        out.append((place, names_in(continued(body, offset, indent + 8), declared)))
                    else:
                        out.append((place, names_in(re.sub(r"^\w+", "", stripped), declared)))
                elif kind == "trait":
                    if re.match(FN, stripped):
                        text = signature(body, offset)
                        out.append((place, names_in(text, declared | generics(text, place))))
                    elif stripped.startswith("type "):
                        # An associated type: its bounds, not its own name.
                        text = re.sub(r"^type \w+", "", signature(body, offset))
                        out.append((place, names_in(text, declared)))
                    elif re.match(r"const \w+\s*:", stripped):
                        out.append((place, names_in(typed(signature(body, offset), place), declared)))
                    elif not HEADER_ROWS.match(stripped):
                        unread(place, stripped)
    if not defined:
        return None
    for relative, lines in crate.files.items():
        for index, line in enumerate(lines):
            if not re.match(r"\s*(?:unsafe )?impl\b", line):
                continue
            header = signature(lines, index)
            where = f"{crate.name}/src/{relative}:{index + 1}"
            target = impl_target(where, header)
            trait = None
            if " for " in target.split(" where ")[0]:
                trait, target = target.split(" for ", 1)
            # An impl for a reference to the type is API of the type too.
            target = re.sub(r"^(?:&\s*(?:'\w+\s+)?(?:mut\s+)?)+", "", target.strip())
            if not re.match(rf"(?:[\w:]*::)?{original}\b", target):
                continue
            if hidden(lines, index):
                continue
            body, indent, first = block(lines, index)
            declared = generics(header, where) | {original}
            # The header whole: the trait and the type, and the bounds of
            # the generic parameters and of the `where` clause, which a
            # caller must name to use the impl (PR #1360 review).
            out.append((where, names_in(re.sub(r"^\s*(?:unsafe )?impl\b", "", header), declared)))
            inner = " " * (indent + 4)
            for offset in range(first, len(body) - 1):
                row = body[offset]
                if not row.startswith(inner) or row.startswith(inner + " "):
                    continue
                stripped = row.strip()
                place = f"{crate.name}/src/{relative}:{index + 1 + offset}"
                if not stripped or attribute(place, stripped) or stripped.startswith(CLOSERS) or HEADER_ROWS.match(stripped):
                    continue
                if trait is None:
                    if hidden(body, offset):
                        continue
                    if re.match(r"pub\s+" + FN, stripped):
                        text = signature(body, offset)
                        out.append((place, names_in(text, declared | generics(text, place))))
                    elif re.match(r"pub\s+const \w+\s*:", stripped):
                        out.append((place, names_in(typed(signature(body, offset), place), declared)))
                    elif not re.match(rf"(?:pub\s*\([^)]*\)\s*)?(?:{FN}|const \w+\s*:)", stripped):
                        # Neither public API nor an item that is not public.
                        unread(place, stripped)
                elif stripped.startswith("type "):
                    out.append((place, names_in(signature(body, offset).split("=", 1)[-1], declared)))
                elif re.match(r"const \w+\s*:", stripped):
                    out.append((place, names_in(typed(signature(body, offset), place), declared)))
                elif not re.match(FN, stripped):
                    # A method's signature is its trait's, read there.
                    unread(place, stripped)
    return out


def resolve(crates, crate_name, module, original, depth=0, name_only=False):
    """The API of `original` in `module`, following re-exports; with
    `name_only`, an empty list once its definition is found."""
    crate = crates[crate_name]
    found = api(crate, module, original, name_only)
    if found is not None:
        return found
    if depth > 4:
        return None
    for relative in crate.module_files(module):
        if relative.stem not in (module[-1] if module else "lib", "mod", "lib"):
            continue
        for path, name, exported in use_items("\n".join(crate.files[relative])):
            if exported != original:
                continue
            segments = path.split("::")
            if segments[0] in CRATES and segments[0] != "crate":
                target, rest = CRATES[segments[0]], segments[1:]
            elif segments[0] == "crate":
                target, rest = crate_name, segments[1:]
            elif segments[0] == "super":
                target, rest = crate_name, module[:-1] + segments[1:]
            elif segments[0] == "self":
                target, rest = crate_name, module + segments[1:]
            else:
                target, rest = crate_name, module + segments
            if target not in crates:
                return None
            found = resolve(crates, target, rest, name, depth + 1, name_only)
            if found is not None:
                return found
    return None


def constant(crate, module, original):
    """(where, names) of the type of the public constant or static
    `original` of `module`, or of the signature of its public function
    `original`, or None."""
    for relative in crate.module_files(module):
        lines = crate.files[relative]
        for index, line in enumerate(lines):
            where = f"{crate.name}/src/{relative}:{index + 1}"
            if re.match(rf"\s*pub (?:const|static) {original}\s*:", line):
                return [(where, names_in(typed(signature(lines, index), where), set()))]
            if re.match(rf"\s*pub {FN}{original}\b", line):
                text = signature(lines, index)
                return [(where, names_in(text, generics(text, where)))]
    return None


def main():
    args = sys.argv[1:]
    root = pathlib.Path(args[args.index("--root") + 1]) if "--root" in args else pathlib.Path(".")
    without = args[args.index("--without") + 1] if "--without" in args else None
    facade_file = pathlib.Path(args[args.index("--facade") + 1]) if "--facade" in args else None
    entries = set(THROUGH_EMBEDDED) | ({args[args.index("--listed") + 1]} if "--listed" in args else set())
    name_only = set(NAME_ONLY) | ({args[args.index("--name-only") + 1]} if "--name-only" in args else set())
    name_only -= {args[args.index("--read") + 1]} if "--read" in args else set()
    facade_text = strip_comments(
        (facade_file or root / "crates/karyos/src/lib.rs").read_text(encoding="utf-8"), "karyos/src/lib.rs"
    )
    top, embedded, supported, rest = facade_names(facade_text)
    facade = Crate(root, "karyos", lib=facade_text)
    own = own_items(facade, rest)
    in_modules = {name for _, _, _, name in supported}
    checked = {name for _, _, name in top} | {name for name, _, _ in own} | in_modules
    # What each gated module exports, and what is exported without a
    # feature: the top level, the facade's own items and the modules that
    # no feature gates.
    gated = {module: set() for module in GATED}
    for module, _, _, name in supported:
        if module in GATED:
            gated[module].add(name)
    nameable = (
        {name for _, _, name in top}
        | {name for name, _, _ in own}
        | {name for module, _, _, name in supported if module not in GATED}
    )
    if without is not None:
        module, _, name = without.rpartition("::")
        if module:
            if name not in gated.get(module, set()):
                fail(f"--without {without}: the facade does not export it")
            gated[module].discard(name)
        elif without not in nameable | embedded:
            fail(f"--without {without}: the facade does not export it")
        else:
            nameable.discard(without)
    # Nameable, but only through the module that is not supported.
    through = embedded - checked - ({without} if without and "::" not in without else set())
    # A type exported under another name is nameable by that name.
    aliased = {original for _, original, name in top if original != name}
    crates = {name: Crate(root, name) for name in set(CRATES.values())}
    client_root = {
        exported_as: (path, original)
        for path, original, exported_as in use_items(
            "\n".join(crates["karyos-client"].files[pathlib.Path("lib.rs")]), "karyos-client's root"
        )
    }
    aliased |= {
        original
        for exported_as, (_, original) in client_root.items()
        if exported_as != original and exported_as in nameable
    }
    nameable |= aliased
    for line in crates["karyos-client"].files[pathlib.Path("lib.rs")]:
        match = re.match(r"pub (?:const|static) (\w+)", line)
        if match:
            client_root[match.group(1)] = (None, match.group(1))
    # (signature's item, name it uses, where, the gated module it is of)
    used_by = []
    for name, where, names in own:
        used_by += [(name, used, where, ("own", name)) for used in names]
    for path, original, name in sorted(top):
        if path != "karyos_client":
            fail(f"`{name}` comes from `{path}`: this check follows `karyos_client` only")
        if original not in client_root:
            fail(f"`{original}` is not in karyos-client's root")
        source, defined_as = client_root[original]
        if source is None:
            continue
        segments = source.split("::")
        if segments[0] in ("karyos_sys", "karyos_protocol"):
            crate_name, module = CRATES[segments[0]], segments[1:]
        else:
            crate_name, module = "karyos-client", segments
        # Exported by its name only: its definition is found, its API is
        # not parsed (point 6).
        found = resolve(crates, crate_name, module, defined_as, name_only=name in name_only)
        if found is None:
            fail(f"cannot find the definition of `{name}` ({source}::{defined_as})")
        for where, names in found:
            used_by += [(name, used, where, None) for used in names]
    # The supported modules, each from the module of its crate it names.
    for module, path, original, name in sorted(supported):
        segments = path.split("::")
        crate_name, within = CRATES[segments[0]], segments[1:]
        found = resolve(crates, crate_name, within, original)
        if found is None:
            found = constant(crates[crate_name], within, original)
        if found is None:
            fail(f"cannot find the definition of `karyos::{module}::{name}` ({path}::{original})")
        scope = module if module in GATED else None
        for where, names in found:
            used_by += [(f"{module}::{name}", used, where, scope) for used in names]
    exported = {name for _, _, name in top}
    for name in sorted(name_only - exported):
        fail(
            f"`{name}` is listed as exported by its name only, but the facade does not export it"
            " at its top level: remove it from NAME_ONLY"
        )
    # The types each gated module's crate defines: such a name in one of
    # its signatures is that crate's type, which only the module exports.
    defines = {
        module: {
            match.group(1)
            for lines in crates[CRATES[MODULES[module]]].files.values()
            for line in lines
            for match in [re.match(r"\s*pub (?:struct|enum|trait|type|union) (\w+)", line)]
            if match
        }
        for module in GATED
    }
    # Each own item's text, with the names it writes through a gated
    # module, and whether it also writes each of them bare.
    qualified, bare = own_references(rest)
    missing, unlisted, listed = {}, {}, set()
    for name, used, where, scope in sorted(used_by, key=lambda row: row[:3]):
        if used in STD or used in EXCEPTIONS:
            continue
        if isinstance(scope, tuple):
            item = scope[1]
            via = {module for module, written in qualified.get(item, set()) if written == used}
            if all(used in gated[module] for module in via) and (
                used in nameable or (via and used not in bare.get(item, set()))
            ):
                continue
        elif scope is None:
            if used in nameable:
                continue
        elif used in defines[scope]:
            if used in gated[scope]:
                continue
        elif used in nameable or used in gated[scope]:
            continue
        if used not in through:
            missing.setdefault(used, []).append((name, where))
        elif used in entries:
            listed.add(used)
        else:
            unlisted.setdefault(used, []).append((name, where))
    for seen, what in (
        (missing, "is not nameable through karyos"),
        (unlisted, "is nameable only through karyos::embedded, which is not part of the supported surface"),
    ):
        for used in sorted(seen):
            name, where = seen[used][0]
            more = f" (and {len(seen[used]) - 1} more)" if len(seen[used]) > 1 else ""
            print(f"check-facade-surface: `{used}` {what}: `{name}` names it at {where}{more}", file=sys.stderr)
    if missing or unlisted:
        fail(
            f"the facade's top-level signatures name {len(missing)} type(s) it does not export"
            f" and {len(unlisted)} it exports only in karyos::embedded without a listed reason"
        )
    if without is None:
        for name in sorted(entries - listed):
            fail(
                f"`{name}` is listed as nameable only through karyos::embedded, but no top-level"
                " signature names it there any more: remove it from THROUGH_EMBEDDED"
            )
    print(
        f"check-facade-surface: {len(checked)} names checked ({len(in_modules)} in karyos::archive,"
        " karyos::cluster and karyos::schedule), all they name is nameable"
        f" ({len(listed)} only through karyos::embedded, each listed; {len(name_only)} exported"
        " by its name only, its API not read)"
    )


if __name__ == "__main__":
    main()
