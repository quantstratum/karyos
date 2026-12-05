#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every type a top-level signature of the `karyos` facade names is nameable
through `karyos` (karyos#1357).

A crate that admits only the facade cannot write a type the facade does not
export, even when a facade signature hands it one: karyos#1305, #1349 and
#1350 were each one such type. This check reads the sources, not the
compiled crate:

1. The facade's top-level exports (`crates/karyos/src/lib.rs`) are the
   checked set. Those and the exports of `karyos::embedded` are the
   nameable set.
2. Each checked name is followed through `karyos-client`'s root to the
   module that defines it, in `karyos-client`, `karyos-sys` or
   `karyos-protocol`.
3. Its public API is read there: the fields of a struct, the variants of
   an enum, the methods and associated types of a trait, the target of a
   type alias, the `pub fn` signatures of its inherent impls, and the trait
   and associated types of each `impl Trait for` it in its crate.
4. Every capitalised identifier in that API must be nameable, a generic
   parameter, a name of the standard library listed below, or an exception
   listed below with its reason.

Limits, since this is not a compiler. Names are matched by their last path
segment: a type that shares its name with a nameable one passes, and the
impls of every type of that name in the defining crate are read. Items
marked `#[doc(hidden)]` or behind a `cfg` that names `test` are not API and
are skipped; any other `cfg` is ignored, so an item of one platform is
checked on all. Macro-generated items and glob re-exports are not seen. The
sources are expected in rustfmt's layout. The low-level `karyos::embedded`
items are not checked: whether that module is part of the supported promise
is not decided (karyos#1357).

Usage: check-facade-surface.py [--root DIR] [--without NAME]
(`--without NAME` drops NAME from the nameable set, for the selftest: the
check must then fail.)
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

CRATES = {
    "crate": "karyos-client",
    "karyos_client": "karyos-client",
    "karyos_sys": "karyos-sys",
    "karyos_protocol": "karyos-protocol",
}

IDENT = re.compile(r"\b[A-Z][A-Za-z0-9]*\b")
ITEM = r"(?:pub\s+)?(?:struct|enum|trait|type|union)"


def fail(message):
    print(f"check-facade-surface: {message}", file=sys.stderr)
    sys.exit(1)


TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?\*/|\br(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'""",
    flags=re.S,
)


def strip_comments(text):
    """Source without comments, string literals and character literals, in
    one pass so that a quote in a comment opens no string, with every line
    kept at its number."""

    def blank(match):
        token = match.group(0)
        lines = "\n" * token.count("\n")
        if token.startswith("/"):
            return lines
        return ("' '" if token.startswith("'") else '""') + lines

    return TOKEN.sub(blank, text)


def use_items(text):
    """(path, original, exported name) of each `pub use` in `text`."""
    found = []
    for match in re.finditer(r"pub use ([\w:]+?)(?:::\{([^}]*)\}|::(\w+)(?: as (\w+))?);", text):
        path = match.group(1)
        if match.group(2) is not None:
            for item in match.group(2).split(","):
                item = item.strip()
                if not item:
                    continue
                parts = item.split(" as ")
                found.append((path, parts[0].strip(), parts[-1].strip()))
        else:
            found.append((path, match.group(3), match.group(4) or match.group(3)))
    return found


def facade_names(root):
    """The facade's top-level names and its `embedded` names."""
    text = strip_comments((root / "crates/karyos/src/lib.rs").read_text(encoding="utf-8"))
    modules = {}
    for match in re.finditer(r"pub mod (\w+) \{(.*?)\n\}", text, flags=re.S):
        modules[match.group(1)] = {name for _, _, name in use_items(match.group(2))}
        text = text.replace(match.group(0), "")
    top = {(path, original, name) for path, original, name in use_items(text)}
    own = set(re.findall(r"^pub (?:struct|enum|trait|type) (\w+)", text, flags=re.M))
    return top, own, modules.get("embedded", set())


class Crate:
    """The non-test sources of one crate."""

    def __init__(self, root, name):
        self.name = name
        self.src = root / "crates" / name / "src"
        self.files = {}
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
                if stripped.startswith(("#", "}", ")")) or hidden(body, offset):
                    continue
                place = f"{crate.name}/src/{relative}:{index + 1 + offset}"
                if kind in ("struct", "union"):
                    if stripped.startswith("pub ") and ":" in stripped:
                        out.append((place, names_in(stripped.split(":", 1)[1], declared)))
                    elif header.rstrip().endswith(");"):
                        pass
                elif kind == "enum":
                    if row.startswith(inner + "    "):
                        if ":" in stripped:
                            out.append((place, names_in(stripped.split(":", 1)[1], declared)))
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
                    out.append((place, names_in(stripped.split("=", 1)[-1], declared)))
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
    top, own, embedded = facade_names(root)
    checked = {name for _, _, name in top}
    nameable = (checked | own | embedded) - {without}
    # A type exported under another name is nameable by that name.
    aliased = {original for _, original, name in top if original != name}
    if without is not None and without not in checked | own | embedded:
        fail(f"--without {without}: the facade does not export it")
    crates = {name: Crate(root, name) for name in set(CRATES.values())}
    client_root = {
        exported: (path, original)
        for path, original, exported in use_items("\n".join(crates["karyos-client"].files[pathlib.Path("lib.rs")]))
    }
    aliased |= {
        original
        for exported, (_, original) in client_root.items()
        if exported != original and exported in nameable
    }
    nameable |= aliased
    for line in crates["karyos-client"].files[pathlib.Path("lib.rs")]:
        match = re.match(r"pub (?:const|static) (\w+)", line)
        if match:
            client_root[match.group(1)] = (None, match.group(1))
    problems = []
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
            for used in sorted(names):
                if used in nameable or used in STD or used in EXCEPTIONS:
                    continue
                problems.append((name, used, where))
    if problems:
        seen = {}
        for name, used, where in problems:
            seen.setdefault(used, []).append((name, where))
        for used in sorted(seen):
            name, where = seen[used][0]
            more = f" (and {len(seen[used]) - 1} more)" if len(seen[used]) > 1 else ""
            print(f"check-facade-surface: `{used}` is not nameable through karyos: `{name}` names it at {where}{more}", file=sys.stderr)
        fail(f"{len(seen)} type(s) the facade's top-level signatures name are not exported by it")
    print(f"check-facade-surface: {len(checked)} top-level names checked, all they name is nameable")


if __name__ == "__main__":
    main()
