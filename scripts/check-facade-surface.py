#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every type a top-level signature of the `karyos` facade names is nameable
through `karyos` (karyos#1357).

A crate that admits only the facade cannot write a type the facade does not
export, even when a facade signature hands it one: karyos#1305, #1349 and
#1350 were each one such type. This check reads the sources, not the
compiled crate:

1. The facade's top-level exports (`crates/karyos/src/lib.rs`) and its own
   top-level items are the checked set, and the nameable set.
2. Each checked export is followed through `karyos-client`'s root to the
   module that defines it, in `karyos-client`, `karyos-sys` or
   `karyos-protocol`.
3. Its public API is read there: the fields of a struct, the variants of
   an enum, the methods and associated types of a trait, the target of a
   type alias, the `pub fn` signatures of its inherent impls, and the trait
   and associated types of each `impl Trait for` it in its crate. The
   facade's own types, functions and constants are read the same way.
4. Every capitalised identifier in that API must be nameable, a generic
   parameter, a name of the standard library listed below, or an exception
   listed below with its reason.
5. `karyos::embedded` is not part of the supported surface (owner decision D83
   of 2026-12-05). A type it alone exports can be written, but a checked
   signature may name one only if it is listed below with its reason; an
   entry that no signature names any more is refused too.

What it cannot read it refuses, so that nothing passes unread: a `pub use`
of the facade or of `karyos-client`'s root that is not `path::Name`,
`path::Name as Other` or `path::{Name, Name as Other}` (a glob, a nested
group, a path inside a group); a module of the facade it does not know; a
public item of the facade of another kind.

Limits, since this is not a compiler. Names are matched by their last path
segment: a type that shares its name with a nameable one passes, and the
impls of every type of that name in the defining crate are read. Items
marked `#[doc(hidden)]` or behind a `cfg` that names `test` are not API and
are skipped; any other `cfg` is ignored, so an item of one platform is
checked on all. Macro-generated items are not seen, and neither is a glob
re-export inside a module of `karyos-client`, `karyos-sys` or
`karyos-protocol`. The sources are expected in rustfmt's layout; a type it
breaks over several lines (a field, an element of a variant, an associated
type) is read to its last line. The items
of the facade's modules are not checked: `karyos::embedded` because it is
not part of the supported surface, and `karyos::alloc_count` because it is
a test aid behind a feature.

Usage: check-facade-surface.py [--root DIR] [--without NAME] [--facade FILE]
(for the selftest: `--without NAME` drops NAME from what the facade exports,
and `--facade FILE` reads FILE as the facade's `lib.rs`.)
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
# each with the signatures that name it. One reason holds for all five:
# their own API is at the level of `karyos-sys` (it names the log buffer,
# stream keys, generation links, trace hooks), so at the top level they
# would bring that closure into the supported surface. The type can be
# written through `karyos::embedded`; its own API is not supported.
THROUGH_EMBEDDED = {
    "ClientConductor": "the connection of an in-process `Client`",
    "ClientPublication": "the per-lane handles `Publication::from_handles` takes",
    "ClientSubscription": "what `Subscription::from` and `Replay::new` take and `ReplayTargetSubscriber::subscribe` returns",
    "ClientConcurrentPublication": "what `Client::add_concurrent_publication` returns",
    "RemoteClient": "the connection of the `Client` that `Client::connect` returns (Linux)",
}

CRATES = {
    "crate": "karyos-client",
    "karyos_client": "karyos-client",
    "karyos_sys": "karyos-sys",
    "karyos_protocol": "karyos-protocol",
}

# The facade's modules: whether their exports are nameable. None is checked.
MODULES = {"embedded": True, "alloc_count": False}

IDENT = re.compile(r"\b[A-Z][A-Za-z0-9]*\b")
USE = re.compile(r"pub use ([\w:]+?)(?:::\{([^{}]*)\}|::(\w+)(?: as (\w+))?);")
OPENER = re.compile(r"""//|/\*|\bb?r#*"|b?"|b?'""")
CHAR = re.compile(r"""b?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'""")
ITEM = r"(?:pub\s+)?(?:struct|enum|trait|type|union)"
CLOSERS = (")", "]", "}", ">")


def fail(message):
    print(f"check-facade-surface: {message}", file=sys.stderr)
    sys.exit(1)


def strip_comments(text):
    """Source without comments, string literals and character literals.

    One pass, so that a quote in a comment opens no string. Block comments
    nest, as in Rust, and leave a space, so that the tokens around one stay
    apart. Every line keeps its number.
    """
    out = []
    at = 0
    while True:
        found = OPENER.search(text, at)
        if not found:
            out.append(text[at:])
            return "".join(out)
        start, opener = found.start(), found.group(0)
        out.append(text[at:start])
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
            blank = " "
        elif opener.endswith("'"):
            literal = CHAR.match(text, start)
            if not literal:
                # A lifetime or a loop label.
                out.append(opener)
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
        out.append(blank + "\n" * text.count("\n", start, end))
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
    names are nameable, and its text without modules and exports."""
    nameable = set()
    for match in re.finditer(r"^pub mod (\w+) \{(.*?)\n\}", text, flags=re.S | re.M):
        name = match.group(1)
        if name not in MODULES:
            fail(f"the facade has a module `{name}` this check does not know: list it in MODULES")
        if MODULES[name]:
            nameable |= {exported for _, _, exported in use_items(match.group(2), "the facade")}
        text = text.replace(match.group(0), "\n" * match.group(0).count("\n"))
    top = set(use_items(text, "the facade"))
    rest = re.sub(r"\bpub use\b[^;]*;", lambda m: "\n" * m.group(0).count("\n"), text)
    return top, nameable, rest


def own_items(facade, rest):
    """(name, where, names) for the API of each item the facade defines
    at its top level."""
    out = []
    lines = rest.split("\n")
    for index, line in enumerate(lines):
        if not line.startswith("pub ") or hidden(lines, index):
            continue
        where = f"karyos/src/lib.rs:{index + 1}"
        kind = re.match(r"pub (struct|enum|trait|type|union) (\w+)", line)
        if kind:
            for place, names in api(facade, [], kind.group(2)) or []:
                out.append((kind.group(2), place, names))
            continue
        function = re.match(r"pub (?:const )?(?:unsafe )?(?:async )?fn (\w+)", line)
        if function:
            text = signature(lines, index)
            out.append((function.group(1), where, names_in(text, generics(text))))
            continue
        value = re.match(r"pub (?:const|static) (\w+)\s*:", line)
        if value:
            text = signature(lines, index).split(":", 1)[1].split("=", 1)[0]
            out.append((value.group(1), where, names_in(text, set())))
            continue
        fail(f"{where}: this check does not read `{' '.join(line.split())[:60]}`")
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
            self.files[relative] = strip_comments(path.read_text(encoding="utf-8")).split("\n")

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
    """The lines of the item that starts at `start`, by its indentation."""
    indent = len(lines[start]) - len(lines[start].lstrip())
    header = start
    while header < len(lines) and not re.search(r"[{;}]\s*$", lines[header]):
        header += 1
    if header >= len(lines) or lines[header].rstrip().endswith((";", "{}")):
        return lines[start : header + 1], indent
    end = header + 1
    closing = " " * indent + "}"
    while end < len(lines) and not lines[end].startswith(closing):
        end += 1
    return lines[start : end + 1], indent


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
        if "doc(hidden)" in row or re.search(r"cfg\(.*\btest\b", row):
            return True
        look -= 1
    return False


def generics(header):
    """The generic parameters a header declares: the list right after
    `impl`, or after the name of a fn, a type or a trait."""
    names = set()
    for match in re.finditer(r"\b(?:impl|(?:fn|struct|enum|trait|type|union) \w+)\s*<", header):
        depth, start = 1, match.end()
        end = start
        while end < len(header) and depth:
            depth += {"<": 1, ">": -1}.get(header[end], 0)
            if header[end] == ">" and header[end - 1] == "-":
                depth += 1
            end += 1
        flat, depth = "", 0
        for char in header[start : end - 1]:
            depth += {"<": 1, "(": 1, ">": -1, ")": -1}.get(char, 0)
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


def names_in(text, declared):
    """The capitalised identifiers of `text` that are not its own."""
    # An associated type of `Self` or of a type parameter, and the private
    # supertrait of a sealed trait, are not names a caller writes.
    text = re.sub(r"\b(?:Self|[A-Z]|sealed)::[A-Z]\w*", "", text)
    return {
        name
        for name in IDENT.findall(text)
        if name not in declared and not (name.isupper() and len(name) > 1) and len(name) > 1
    }


def api(crate, module, original):
    """(where, names) for each piece of the public API of `original`."""
    out = []
    defined = False
    for relative in crate.module_files(module):
        lines = crate.files[relative]
        for index, line in enumerate(lines):
            match = re.match(rf"\s*pub (struct|enum|trait|type|union) {original}\b", line)
            if not match:
                continue
            defined = True
            kind = match.group(1)
            body, indent = block(lines, index)
            where = f"{crate.name}/src/{relative}:{index + 1}"
            header = signature(lines, index)
            declared = generics(header) | {original}
            if kind == "type":
                out.append((where, names_in(header.split("=", 1)[-1], declared)))
                continue
            out.append((where, names_in(header, declared)))
            inner = " " * (indent + 4)
            for offset, row in enumerate(body[1:-1], start=1):
                if not row.startswith(inner) or row.startswith(inner + " "):
                    if kind != "enum" or not row.startswith(inner + "    ") or row.startswith(inner + "     "):
                        continue
                stripped = row.strip()
                if stripped.startswith(("#",) + CLOSERS) or hidden(body, offset):
                    continue
                place = f"{crate.name}/src/{relative}:{index + 1 + offset}"
                if kind in ("struct", "union"):
                    if stripped.startswith("pub ") and ":" in stripped:
                        text = continued(body, offset, indent + 4)
                        out.append((place, names_in(text.split(":", 1)[1], declared)))
                elif kind == "enum":
                    if row.startswith(inner + "    "):
                        # A field of a variant or, when rustfmt broke the
                        # variant, one of its elements: the name of a field
                        # is not capitalised, so the row is read whole.
                        out.append((place, names_in(continued(body, offset, indent + 8), declared)))
                    else:
                        out.append((place, names_in(re.sub(r"^\w+", "", stripped), declared)))
                elif kind == "trait":
                    if re.match(r"(?:unsafe )?(?:const )?(?:async )?fn ", stripped):
                        text = signature(body, offset)
                        out.append((place, names_in(text, declared | generics(text))))
                    elif stripped.startswith("type "):
                        # An associated type: its bounds, not its own name.
                        text = re.sub(r"^type \w+", "", signature(body, offset))
                        out.append((place, names_in(text, declared)))
            if kind == "struct" and re.search(r"\);\s*$", header):
                fields = header.split("(", 1)[1]
                public = " ".join(part for part in fields.split(",") if part.strip().startswith("pub "))
                out.append((where, names_in(public, declared)))
    if not defined:
        return None
    for relative, lines in crate.files.items():
        for index, line in enumerate(lines):
            if not re.match(r"\s*(?:unsafe )?impl\b", line):
                continue
            header = signature(lines, index)
            target = re.sub(r"^\s*(?:unsafe )?impl(?:<[^<>]*(?:<[^<>]*>[^<>]*)*>)?\s*", "", header)
            trait = None
            if " for " in target.split(" where ")[0]:
                trait, target = target.split(" for ", 1)
            if not re.match(rf"(?:[\w:]*::)?{original}\b", target.strip()):
                continue
            if hidden(lines, index):
                continue
            body, indent = block(lines, index)
            declared = generics(header) | {original}
            where = f"{crate.name}/src/{relative}:{index + 1}"
            if trait is not None:
                out.append((where, names_in(trait, declared)))
            else:
                out.append((where, names_in(target.split(" where ")[0], declared)))
            inner = " " * (indent + 4)
            for offset, row in enumerate(body[1:-1], start=1):
                if not row.startswith(inner) or row.startswith(inner + " "):
                    continue
                stripped = row.strip()
                place = f"{crate.name}/src/{relative}:{index + 1 + offset}"
                if trait is None:
                    if re.match(r"pub (?:const )?(?:unsafe )?(?:async )?fn ", stripped) and not hidden(body, offset):
                        text = signature(body, offset)
                        out.append((place, names_in(text, declared | generics(text))))
                elif stripped.startswith("type "):
                    out.append((place, names_in(signature(body, offset).split("=", 1)[-1], declared)))
    return out


def resolve(crates, crate_name, module, original, depth=0):
    """The API of `original` in `module`, following re-exports."""
    crate = crates[crate_name]
    found = api(crate, module, original)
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
            found = resolve(crates, target, rest, name, depth + 1)
            if found is not None:
                return found
    return None


def main():
    args = sys.argv[1:]
    root = pathlib.Path(args[args.index("--root") + 1]) if "--root" in args else pathlib.Path(".")
    without = args[args.index("--without") + 1] if "--without" in args else None
    facade_file = pathlib.Path(args[args.index("--facade") + 1]) if "--facade" in args else None
    facade_text = strip_comments((facade_file or root / "crates/karyos/src/lib.rs").read_text(encoding="utf-8"))
    top, embedded, rest = facade_names(facade_text)
    facade = Crate(root, "karyos", lib=facade_text)
    own = own_items(facade, rest)
    checked = {name for _, _, name in top} | {name for name, _, _ in own}
    if without is not None and without not in checked | embedded:
        fail(f"--without {without}: the facade does not export it")
    nameable = checked - {without}
    # Nameable, but only through the module that is not supported.
    through = embedded - checked - {without}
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
    used_by = []
    for name, where, names in own:
        used_by += [(name, used, where) for used in names]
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
        found = resolve(crates, crate_name, module, defined_as)
        if found is None:
            fail(f"cannot find the definition of `{name}` ({source}::{defined_as})")
        for where, names in found:
            used_by += [(name, used, where) for used in names]
    missing, unlisted, listed = {}, {}, set()
    for name, used, where in sorted(used_by):
        if used in nameable or used in STD or used in EXCEPTIONS:
            continue
        if used not in through:
            missing.setdefault(used, []).append((name, where))
        elif used in THROUGH_EMBEDDED:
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
        for name in sorted(set(THROUGH_EMBEDDED) - listed):
            fail(
                f"`{name}` is listed as nameable only through karyos::embedded, but no top-level"
                " signature names it there any more: remove it from THROUGH_EMBEDDED"
            )
    print(
        f"check-facade-surface: {len(checked)} top-level names checked, all they name is nameable"
        f" ({len(listed)} only through karyos::embedded, each listed)"
    )


if __name__ == "__main__":
    main()
