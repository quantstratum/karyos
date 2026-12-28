#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write the third-party notices of a release archive (karyos#1558).

Usage:
  release-notices.py generate --artifact NAME --target TRIPLE --out FILE
                              (--binary FILE | --libraries NAME[,NAME...])
  release-notices.py check [--require-rust-src]
  release-notices.py rust-std
  release-notices.py generate --workspace DIR --package PACKAGE
                              --artifact NAME --target TRIPLE --out FILE
                              (--binary FILE | --libraries NAME[,NAME...] |
                              --no-libraries)
                              [--features NAME[,NAME...]]
                              [--no-default-features]
  release-notices.py check --workspace DIR --package PACKAGE --artifact NAME
                           [--target TRIPLE]... [--no-libraries]
                           [--features NAME[,NAME...]] [--no-default-features]

"generate" writes THIRD-PARTY-NOTICES.txt for one artifact. It reads what the
artifact links from Cargo, offline, and copies the texts from the packages in
the registry. deps/notices/README.md says what is listed, which licence of a
choice is taken and what the tables there hold. It refuses, and writes
nothing, when a crate has no text of its licence, a notice in its sources
that cannot be copied or a remark there on an origin that nobody reviewed, a dynamic library of --binary has no row, or the Rust
standard library is not the reviewed one. The last line of the file has the
SHA-256 of the lines above it, which scripts/verify-release.sh compares.

"check" does the same for every artifact and target, with every library of
the tables, and writes nothing: a dependency without a text fails on the
change that brings it in, not at the release. With the rust-src component it
also compares the notices of the standard library with what "rust-std" prints;
without it, it says that it did not, or refuses with --require-rust-src.

"rust-std" prints deps/notices/rust-std-VERSION.txt for the toolchain in use,
from its rust-src component. Run it, and review the result, when
rust-toolchain.toml changes.

With --workspace, both do so for one package of another Cargo workspace that
is built on the crates of this tree: Cargo and the toolchain are those of DIR,
the tables and texts those of this tree. NAME is what the file calls the
artifact. --features and --no-default-features are those that the artifact is
built with: the crates that it links depend on them, and the file says which
they are. The crates of this tree are then listed with their licence. Those in
DIR are named without their notices, whoever wrote them. Refused are a crate
from a directory that is in neither, one of this tree from another checkout in
DIR, and a notice file in a crate of DIR, which the tables here cannot know.
--no-libraries leaves out the
section on shared libraries, for a workspace that names those itself, and the
file says so. "check" reads each TRIPLE, all of them without one; whether the
tables have rows that nothing links, and what rust-src says, is for the check
of this tree.

The output depends on the tree, the registry packages that Cargo.lock pins,
the target and the names of the dynamic libraries, and on nothing else of the
host: no path, time or host name is in it.
"""

import argparse
import functools
import hashlib
import json
import os
import re
import subprocess
import sys

ARTIFACTS = {"libkaryos": "karyos-ffi", "karyosd": "karyos-tools", "karyos-agent": "karyos-agent"}
LINUX = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
MACOS = ["aarch64-apple-darwin"]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"

# The licences that can be taken, in the order of preference, each with
# phrases that its text holds. MIT first, as crates/karyos-io/src/xdp/NOTICE
# does: its text carries the copyright notice that it asks for.
LICENCES = {
    # The whole phrase: the Unicode licence begins with the same words.
    "MIT": ["permission is hereby granted, free of charge, to any person obtaining a copy of this software and "
            "associated documentation files"],
    "BSD-3-Clause": ["redistribution and use in source and binary forms", "neither the name"],
    "BSD-2-Clause": ["redistribution and use in source and binary forms"],
    "ISC": ["permission to use, copy, modify, and/or distribute this software"],
    "Zlib": ["this software is provided 'as-is', without any express or implied warranty"],
    "Unicode-3.0": ["unicode license v3"],
    "Apache-2.0": ["apache license", "version 2.0, january 2004"],
    "Apache-2.0 WITH LLVM-exception": ["apache license", "llvm exception"],
}
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|unlicense)", re.I)
NOTICE_FILE = re.compile(r"^(copyright|notice|third[-_]party|acknowledg)", re.I)
# A line that names a copyright holder, not one that speaks of copyright, as
# "copyright license to reproduce" or "COPYRIGHT AND PERMISSION NOTICE" do.
HOLDER = re.compile(r"\b(?:[Cc]opyright|COPYRIGHT):?[ \t]*(?:\([cC]\)|©|\d{4})|(?:\([cC]\)|©)[ \t]*\d{4}"
                    r"|\bCopyright[ \t]+(?!(?:And|Holders?|Law|Licen[cs]e|Notices?|Owners?)\b)[A-Z]"
                    r"|\b[Cc]opyright[ \t]+by[ \t]+\S"
                    r"|\b[Cc]opyright[ \t]+the[ \t][^\n]*\b(?:[Aa]uthors|[Cc]ontributors|[Dd]evelopers|[Pp]roject|[Tt]eam)\b"
                    r"|(?<![\w)])(?:\([cC]\)|©)[ \t]+[A-Z][a-z]"
                    r"|SPDX-FileCopyrightText:")
# "(C) ACME", which code can have too, as a cast or the argument of a macro:
# it counts in a comment, and outside one it is not refused.
HOLDER_IN_CAPITALS = re.compile(r"(?<![\w)])(?:\([cC]\)|©)[ \t]+[A-Z]{2}")
PERMISSION = re.compile(r"permission\s+is\s+hereby\s+granted|permission\s+to\s+use,\s+copy,\s+modify"
                        r"|redistribution\s+and\s+use\s+in\s+source", re.I)
# A comment that names an author and a licence is a notice too.
AUTHOR = re.compile(r"^\W*(?:[Oo]riginal |ORIGINAL )?(?:[Aa]uthors?|AUTHORS?)[ \t]*(?:\(|:|$)"
                    r"|\b[Ww]ritten by [A-Z]", re.M)
LICENSED = re.compile(r"\blicen[cs]e[ds]?\b|\bpublic domain\b", re.I)
# What a comment next to a notice says when it goes on with its terms.
TERMS = re.compile(r"licen[cs]|permission|permitted|redistribut|warrant|\bliab|disclaim|copyright|\bas is\b"
                   r"|(?:following|these|above) conditions|\bthis notice\b|\bendorse", re.I)
# A comment that says that code came from others: "taken from" and the like,
# with an address, a file, or a name that the linked crates use for one.
ORIGIN = re.compile(r"\b(?:copied|taken|adapted|derived|ported|borrowed|stolen|translated|transliterated)\s+from\s+(?:the\s+|`\w+`\s+in\s+)?"
                    r"[<`\"']*(?:https?://|[\w.-]+/[\w.-]+|(?:std|core|num)\b|Rust\b|standard library|C implementation"
                    r"|MaybeUninit|bytemuck|mbedtls)|\bvendored\b|\bis a fork of\b|\boriginally derived from\b|\bpolyfill of [\w ]+ from https?://", re.I)
SOURCE_FILE = re.compile(r"\.(rs|c|cc|cpp|h|hpp|inc|in|s|asm)$", re.I)
# One comment, or several with only blank lines between them.
COMMENT = re.compile(r"/\*.*?\*/|(?:^[ \t]*//[^\n]*\n)+", re.S | re.M)
RULE = "=" * 78

# The crates of the Rust standard library that a program links on the
# targets above, and those of the sysroot that it does not.
STD_IN_TREE = ["alloc", "compiler_builtins", "core", "panic_abort", "panic_unwind", "rustc_std_workspace_alloc",
               "rustc_std_workspace_core", "rustc_std_workspace_std", "std", "std_detect", "unwind"]
STD_VENDORED = ["addr2line", "adler2", "cfg_if", "gimli", "hashbrown", "libc", "memchr", "miniz_oxide", "object",
                "rustc_demangle"]
STD_NOT_LINKED = ["getopts", "proc_macro", "profiler_builtins", "rustc_literal_escaper", "sysroot", "test"]


class Refusal(Exception):
    """Something without its notice or text: no file is written."""


def run(command: list, directory: str = None) -> str:
    env = dict(os.environ, LC_ALL="C")
    try:
        result = subprocess.run(command, capture_output=True, encoding="utf-8", env=env, cwd=directory)
    except OSError as e:
        raise Refusal("cannot run %s: %s" % (command[0], e))
    if result.returncode != 0:
        hint = " (a package that is not in the registry cache: cargo fetch --locked)" if "--offline" in command else ""
        raise Refusal("%s failed%s: %s" % (" ".join(command[:2]), hint, result.stderr.strip()))
    return result.stdout


def read(path: str) -> str:
    """A text with its line ends as LF, and nothing else changed."""
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Refusal("cannot read %s: %s" % (path, e))
    return text.replace("\r\n", "\n").strip("\n") + "\n"


def table(root: str, name: str, columns: int) -> list:
    rows = []
    path = os.path.join(root, "deps/notices", name)
    for number, line in enumerate(read(path).splitlines(), 1):
        if line and not line.startswith("#"):
            row = line.split("\t")
            if len(row) != columns or not all(row):
                raise Refusal("%s:%d: needs %d columns, none empty" % (name, number, columns))
            rows.append(row)
    return rows


def recorded(root: str, file: str, sha256: str) -> str:
    """A text of this repository, refused when it is not the reviewed one."""
    path = os.path.join(root, file)
    text = read(path)
    with open(path, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != sha256:
            raise Refusal("%s is not the text whose SHA-256 deps/notices records" % file)
    return text


# Licence expressions.


def options(expression: str) -> list:
    """The sets of licences, each of which satisfies an SPDX expression."""
    tokens = re.findall(r"\(|\)|[^\s()/]+|/", expression or "")
    tokens = ["OR" if t == "/" else t for t in tokens]

    def alternatives() -> list:
        out = both()
        while tokens and tokens[0] == "OR":
            tokens.pop(0)
            out = out + both()
        return out

    def both() -> list:
        out = one()
        while tokens and tokens[0] == "AND":
            tokens.pop(0)
            right = one()
            out = [a | b for a in out for b in right]
        return out

    def one() -> list:
        token = tokens.pop(0) if tokens else ")"
        if token == "(":
            out = alternatives()
            if not tokens or tokens.pop(0) != ")":
                raise Refusal("cannot read the licence expression %r" % expression)
            return out
        if token in (")", "OR", "AND", "WITH"):
            raise Refusal("cannot read the licence expression %r" % expression)
        if tokens[:1] == ["WITH"]:
            tokens.pop(0)
            token += " WITH " + (tokens.pop(0) if tokens else "")
        return [frozenset([token])]

    out = alternatives()
    if tokens:
        raise Refusal("cannot read the licence expression %r" % expression)
    return out


def preferred(expression: str) -> list:
    """The options that can be taken, the preferred one first."""
    order = list(LICENCES)
    known = [sorted(order.index(l) for l in o) for o in options(expression) if all(l in LICENCES for l in o)]
    if not known:
        raise Refusal("no licence of %r is one that release-notices.py knows" % expression)
    return [[order[i] for i in o] for o in sorted(known, key=lambda o: (o[-1], o))]


def is_text_of(licence: str, text: str) -> bool:
    flat = " ".join(text.lower().split())
    return all(phrase in flat for phrase in LICENCES[licence])


# What an artifact links.


def linked(root: str, cargo: str, package: str, target: str, features: list = (), defaults: bool = True) -> dict:
    """The packages that an artifact links on a target, as (name, version),
    each with its features and whether it is a procedural macro.

    "cargo tree" resolves the features of the one package that is built;
    "cargo metadata" merges those of the whole workspace and its tests, so
    it only says where each package is and what its manifest declares. It
    leaves out the packages of a feature that is not on: with "features" it
    is asked for those of all."""
    manifest = os.path.join(root, "Cargo.toml")
    common = ["--locked", "--offline", "--color", "never", "--manifest-path", manifest]
    every = ["--all-features"] if features else []
    chosen = ([] if defaults else ["--no-default-features"]) + (["--features", ",".join(features)] if features else [])
    meta = json.loads(run([cargo, "metadata", "--format-version", "1", "--filter-platform", target] + every + common, root))
    packages = {}
    for p in meta["packages"]:
        packages.setdefault((p["name"], p["version"]), []).append(p)
    tree = run([cargo, "tree", "--package", package, "--target", target, "--edges", "normal", "--no-dedupe",
                "--prefix", "depth", "--format", "{p}|{f}"] + chosen + common, root)
    found = {}
    inside = None
    for line in filter(None, tree.splitlines()):
        m = re.match(r"^(\d+)(\S+) v(\S+)([^|]*)\|(.*)$", line)
        if not m:
            raise Refusal("cannot read this line of cargo tree: %r" % line)
        depth, name, version = int(m.group(1)), m.group(2), m.group(3)
        # What a procedural macro depends on runs in the compiler and is
        # not in the artifact.
        if inside is not None and depth > inside:
            continue
        macro = "(proc-macro)" in m.group(4)
        inside = depth if macro else None
        candidates = packages.get((name, version), [])
        if len(candidates) != 1:
            raise Refusal("%s %s is %d packages in cargo metadata, not one" % (name, version, len(candidates)))
        found[(name, version)] = (candidates[0], set(filter(None, m.group(5).split(","))), macro)
    if not found:
        raise Refusal("cargo tree lists nothing for %s on %s" % (package, target))
    return found


def uncommented(comment: str) -> str:
    lines = [re.sub(r"^\s*(/\*+|\*+/|\*|//+!?)?\s?", "", l).replace("*/", "").rstrip() for l in comment.splitlines()]
    return "\n".join(lines).strip("\n")


def names_holder(text: str) -> bool:
    """Whether a comment or a licence text, not code, names a holder."""
    return bool(HOLDER.search(text) or HOLDER_IN_CAPITALS.search(text))


def notices_in(source: str, where: str) -> list:
    """The notices in the comments of a source file. Blank lines can split a
    notice into several comments: from the first to the last one of a row of
    comments that is a notice or has terms, all are taken."""
    rows, end = [], None
    for comment in COMMENT.finditer(source):
        if end is None or source[end:comment.start()].strip():
            rows.append([])
        rows[-1].append(comment)
        end = comment.end()
    found, spans = [], []
    for row in rows:
        texts = [uncommented(comment.group()) for comment in row]
        notice = [bool(names_holder(t) or PERMISSION.search(t) or AUTHOR.search(t) and LICENSED.search(t)) for t in texts]
        if not any(notice):
            continue
        taken = [i for i, t in enumerate(texts) if notice[i] or TERMS.search(t)]
        found.append("\n\n".join(texts[taken[0]:taken[-1] + 1]))
        spans.append((row[taken[0]].start(), row[taken[-1]].end()))
    for pattern in (HOLDER, PERMISSION):
        for m in pattern.finditer(source):
            if not any(start <= m.start() < end for start, end in spans):
                raise Refusal("%s:%d has a copyright notice that is not in a comment release-notices.py can read"
                              % (where, source.count("\n", 0, m.start()) + 1))
    return found


@functools.lru_cache(maxsize=None)
def source_notices(top: str, parts: tuple) -> tuple:
    """The notices in the source files under the directories "parts" of
    "top", whole, each once, with the files that have it."""
    notices = {}
    for part in parts:
        for directory, directories, files in os.walk(os.path.join(top, part)):
            directories.sort()
            for file in sorted(files):
                if not SOURCE_FILE.search(file):
                    continue
                path = os.path.relpath(os.path.join(directory, file), top).replace(os.sep, "/")
                for text in notices_in(read(os.path.join(directory, file)), os.path.join(os.path.basename(top), path)):
                    paths = notices.setdefault(" ".join(text.split()), (text, []))[1]
                    if path not in paths:
                        paths.append(path)
    return tuple((text, tuple(paths)) for text, paths in sorted(notices.values(), key=lambda n: (n[1][0], n[0])))


def source_sections(found: tuple, prefix: str = "") -> list:
    out = []
    for text, paths in found:
        out += ["In %s%s%s:" % (prefix, paths[0], " and %d more" % (len(paths) - 1) if len(paths) > 1 else ""),
                "", text, ""]
    return out


def crate_texts(root: str, package: dict, rows: list) -> tuple:
    """The licences taken of a registry package, the texts of these by file,
    and its other notice files."""
    name, version = package["name"], package["version"]
    top = os.path.dirname(package["manifest_path"])
    choices = preferred(package.get("license"))
    licence_files, others = [], []
    for directory, directories, files in os.walk(top):
        directories.sort()
        for file in sorted(files):
            relative = os.path.relpath(os.path.join(directory, file), top).replace(os.sep, "/")
            in_licences = os.path.dirname(relative).lower() in ("licenses", "licences")
            if LICENCE_FILE.match(file) or in_licences or relative == package.get("license_file"):
                # A licence file below the top is that of code the crate
                # took in, whichever licence it is.
                if "/" in relative and not in_licences and relative != package.get("license_file"):
                    others.append(relative)
                else:
                    licence_files.append(relative)
            elif NOTICE_FILE.match(file) and not file.endswith(".rs"):
                others.append(relative)
    held = {file: read(os.path.join(top, file)) for file in licence_files}

    def in_package(licence: str) -> dict:
        return {file: text for file, text in held.items() if is_text_of(licence, text)}

    def in_table(licence: str) -> dict:
        return {"%s (%s)" % (r[3], r[4]): recorded(root, r[3], r[5])
                for r in rows if r[:3] == [name, version, licence]}

    # The first option whose texts the package has, then the first that the
    # table completes.
    for find in (in_package, lambda licence: in_package(licence) or in_table(licence)):
        licences = next((c for c in choices if all(find(licence) for licence in c)), None)
        if licences:
            break
    else:
        raise Refusal("%s %s has no text of its licence (%s), and deps/notices/crates.tsv has no row for it"
                      % (name, version, package["license"]))
    texts = {}
    for licence in licences:
        texts.update(find(licence))
    return licences, texts, {file: read(os.path.join(top, file)) for file in others}


@functools.lru_cache(maxsize=None)
def origin_remarks(top: str) -> tuple:
    """The comments of a package that ORIGIN finds and that name no holder, as
    (file, line, comment). source_notices copies one that names a holder; a
    notice elsewhere in the file can be of other code."""
    found = []
    for directory, directories, files in os.walk(top):
        directories.sort()
        for file in sorted(files):
            if SOURCE_FILE.search(file):
                source = read(os.path.join(directory, file))
                path = os.path.relpath(os.path.join(directory, file), top).replace(os.sep, "/")
                for comment in COMMENT.finditer(source):
                    text = uncommented(comment.group())
                    if ORIGIN.search(" ".join(text.split())) and not names_holder(text):
                        found.append((path, source.count("\n", 0, comment.start()) + 1, comment.group()))
    return tuple(found)


def check_remarks(root: str, package: dict) -> None:
    """Refuse a comment that says that code came from others when no row of
    adapted.tsv or remarks.tsv for its file quotes words of it, and a row of
    remarks.tsv that quotes no such comment."""
    crate = [package["name"], package["version"]]
    remarks = origin_remarks(os.path.dirname(package["manifest_path"]))
    adapted = [r[2:4] for r in table(root, "adapted.tsv", 9) if r[:2] == crate]
    reviewed = [r[2:4] for r in table(root, "remarks.tsv", 5) if r[:2] == crate]

    def quotes(row: list, file: str, comment: str) -> bool:
        return (file == row[0] or row[0].endswith("/") and file.startswith(row[0])) and row[1] in comment

    for file, line, comment in remarks:
        if not any(quotes(row, file, comment) for row in adapted + reviewed):
            raise Refusal("%s %s: %s:%d says that its code came from others, and no row of deps/notices/adapted.tsv"
                          " or remarks.tsv quotes it" % (*crate, file, line))
    for row in reviewed:
        if not any(quotes(row, file, comment) for file, _, comment in remarks):
            raise Refusal("%s %s: deps/notices/remarks.tsv has a row for %s, which has no such remark with the words: %s"
                          % (*crate, *row))


def adapted_sections(root: str, package: dict, target: str) -> list:
    """What deps/notices/adapted.tsv says of code that a package took from
    others without a notice that source_notices can find."""
    name, version = package["name"], package["version"]
    rows = [r for r in table(root, "adapted.tsv", 9) if r[0] == name]
    if not rows:
        return []
    if version not in [r[1] for r in rows]:
        raise Refusal("%s %s: deps/notices/adapted.tsv has rows of version %s only: review them for this one"
                      % (name, version, ", ".join(sorted({r[1] for r in rows}))))
    texts = {row[0]: row[1:] for row in table(root, "texts.tsv", 3)}
    out, files = [], []
    for _, _, file, words, origin, notice, licence, needed, where in [r for r in rows if r[1] == version]:
        if words not in read(os.path.join(os.path.dirname(package["manifest_path"]), file)):
            raise Refusal("%s %s: %s does not have the words that deps/notices/adapted.tsv quotes: %s"
                          % (name, version, file, words))
        if where != "-" and not any(t.startswith(where + "-") for t in LINUX + MACOS):
            raise Refusal("deps/notices/adapted.tsv: no target of a release is of %s" % where)
        if where != "-" and not target.startswith(where + "-"):
            continue
        out += ["%s: from %s" % (file, origin), "  %s" % notice]
        if licence != "-":
            out += ["  Licence: %s" % licence]
        if needed != "-":
            out += ["  Text below: %s" % needed]
            files += [needed] if needed not in files else []
        out += [""]
    for file in sorted(files):
        if file not in texts:
            raise Refusal("%s has no row in deps/notices/texts.tsv" % file)
        out += ["--- %s ---" % file, "", recorded(root, "deps/notices/texts/%s" % file, texts[file][0])]
    return ["--- Code taken from others ---", ""] + out if out else []


def is_below(path: str, directory: str) -> bool:
    """Whether a path is in a directory, by their names without links."""
    directory = os.path.realpath(directory)
    return os.path.commonpath([os.path.realpath(path), directory]) == directory


def crates_of_directories(root: str, workspace: str, found: dict) -> tuple:
    """The linked crates of this tree, for an artifact of another workspace,
    and those of that workspace, whose notices the file does not have."""
    out, theirs = {}, {}
    for key, value in sorted(found.items()):
        package = value[0]
        if package["source"] is not None:
            continue
        top = os.path.dirname(package["manifest_path"])
        if is_below(top, root):
            if package.get("license") != "Apache-2.0":
                raise Refusal("%s %s is under %s, not the licence of LICENSE.md" % (*key, package.get("license")))
            out[key] = value
        elif not is_below(top, workspace):
            raise Refusal("%s %s is in %s, neither in the workspace nor in the tree of this script" % (*key, top))
        elif os.path.isdir(os.path.join(root, "crates", key[0])):
            raise Refusal("%s %s is in %s, and the tree of this script has that crate: run the script of that checkout"
                          % (*key, top))
        else:
            theirs[key] = value
            for directory, directories, files in os.walk(top):
                directories[:] = sorted(d for d in directories if d not in ("target", ".git"))
                for file in sorted(files):
                    if NOTICE_FILE.match(file) and not file.endswith(".rs"):
                        raise Refusal("%s %s has a notice file, and the tables have no rows for another workspace: %s"
                                      % (*key, os.path.relpath(os.path.join(directory, file), top)))
    return out, theirs


def repository_notices(root: str, found: dict) -> dict:
    """The notices that this repository holds for code its crates include."""
    root, out = os.path.realpath(root), {}
    rows = table(root, "repository.tsv", 3)
    for (name, _), (package, features, _) in sorted(found.items()):
        if package["source"] is not None:
            continue
        top = os.path.realpath(os.path.dirname(package["manifest_path"]))
        for crate, feature, _ in rows:
            if crate == name and feature != "-" and feature not in package["features"]:
                raise Refusal("deps/notices/repository.tsv: %s has no feature %s" % (name, feature))
        listed = {file: feature for crate, feature, file in rows if crate == name}
        for directory, directories, files in os.walk(top):
            directories[:] = sorted(d for d in directories if d != "target")
            for file in sorted(files):
                path = os.path.relpath(os.path.join(directory, file), root).replace(os.sep, "/")
                if NOTICE_FILE.match(file) and not file.endswith(".rs") and path not in listed:
                    raise Refusal("%s has no row in deps/notices/repository.tsv" % path)
        for file, feature in sorted(listed.items()):
            if feature == "-" or feature in features:
                out[file] = read(os.path.join(root, file))
    return out


# The dynamic libraries.


def libraries_of(binary: str, target: str) -> list:
    """The shared libraries that a program or library names."""
    if target in LINUX:
        dynamic = run(["readelf", "-d", "--wide", binary])
        names = re.findall(r"\(NEEDED\).*\[(.*)\]", dynamic)
    else:
        own = run(["otool", "-D", binary]).splitlines()[1:]
        names = [line.split(" (")[0].strip() for line in run(["otool", "-L", binary]).splitlines()[1:]]
        names = [name for name in names if name not in own]
    if not names:
        raise Refusal("%s names no shared library: that is not how it is built" % binary)
    return names


def library_sections(root: str, target: str, names: list) -> list:
    system = "linux" if target in LINUX else "macos"
    rows = table(root, "libraries.tsv", 6)
    for row in rows:
        if row[3] == "-" and row[1] != "macos":
            raise Refusal("%s has no licence in deps/notices/libraries.tsv: only a library of macOS can" % row[0])
    rows = [r for r in rows if r[1] == system]
    texts = {row[0]: row[1:] for row in table(root, "texts.tsv", 3)}
    components, files = {}, []
    for name in sorted(set(names)):
        row = [r for r in rows if r[0] == name]
        if len(row) != 1:
            raise Refusal("the shared library %s has %d rows in deps/notices/libraries.tsv, not one" % (name, len(row)))
        components.setdefault(tuple(row[0][2:]), []).append(name)
    out = [RULE, "Libraries linked dynamically", "",
           "This archive does not contain them: the system that runs it provides them.", ""]
    for (component, licence, copyright_line, needed), objects in sorted(components.items()):
        out += ["%s: %s" % (component, ", ".join(objects))]
        if licence == "-":
            out += ["  A part of the operating system. No notice is asked for.", ""]
            continue
        out += ["  Licence: %s" % licence, "  %s" % copyright_line]
        if licence.startswith("LGPL-"):
            out += ["  This archive's program or library uses %s. The GNU Lesser General" % component,
                    "  Public License covers %s and its use." % component]
        elif licence.endswith(" WITH GCC-exception-3.1"):
            out += ["  The GNU General Public License covers it, with the GCC Runtime Library",
                    "  Exception, which lets what links it keep its own terms."]
        else:
            raise Refusal("release-notices.py does not know what to say of a library under %s" % licence)
        out += ["  Texts below: %s" % needed, ""]
        files += [f for f in needed.split(", ") if f not in files]
    for file in sorted(files):
        if file not in texts:
            raise Refusal("%s has no row in deps/notices/texts.tsv" % file)
        out += ["--- %s ---" % file, "", recorded(root, "deps/notices/texts/%s" % file, texts[file][0])]
    return out


# The Rust standard library.


def rust_std(root: str, workspace: str, rustc: str, target: str, must_be_installed: bool) -> str:
    # In the directory of the workspace: rustup takes the toolchain from there.
    version = run([rustc, "-V"], workspace).split()[1]
    file = "rust-std-%s.txt" % version
    sha256 = next((row[1] for row in table(root, "texts.tsv", 3) if row[0] == file), None)
    if sha256 is None:
        raise Refusal("%s has no row in deps/notices/texts.tsv: no reviewed notices of the standard library of Rust %s "
                      "(release-notices.py rust-std)" % (file, version))
    library = os.path.join(run([rustc, "--print", "sysroot"], workspace).strip(), "lib/rustlib", target, "lib")
    if os.path.isdir(library):
        known = set(STD_IN_TREE + STD_VENDORED + STD_NOT_LINKED)
        present = {re.sub(r"^lib(.*)-[0-9a-f]+\.rlib$", r"\1", f) for f in os.listdir(library) if f.endswith(".rlib")}
        if not present or present - known:
            raise Refusal("the standard library for %s holds crates that nobody reviewed: %s"
                          % (target, ", ".join(sorted(present - known)) or "none found at all"))
    elif must_be_installed:
        raise Refusal("the toolchain has no standard library for %s" % target)
    return recorded(root, "deps/notices/" + file, sha256)


def check_rust_std(root: str, rustc: str, required: bool) -> str:
    """Refuse a rust-std file that is not what print_rust_std writes now: its
    SHA-256 does not say whether the patterns above have changed since."""
    version = run([rustc, "-V"], root).split()[1]
    sysroot = run([rustc, "--print", "sysroot"], root).strip()
    if not os.path.isdir(os.path.join(sysroot, "lib/rustlib/src/rust/library")):
        text = "rust-std-%s.txt NOT compared, not a pass: no rust-src component (rustup component add rust-src)" % version
        if required:
            raise Refusal(text)
        return text
    if read(os.path.join(root, "deps/notices/rust-std-%s.txt" % version)) != print_rust_std(root, rustc):
        raise Refusal("deps/notices/rust-std-%s.txt is not the output of release-notices.py rust-std: write and review it again"
                      % version)
    return "rust-std-%s.txt is the output of release-notices.py rust-std" % version


def print_rust_std(root: str, rustc: str) -> str:
    version = run([rustc, "-V"], root).split()[1]
    sysroot = run([rustc, "--print", "sysroot"], root).strip()
    source = os.path.join(sysroot, "lib/rustlib/src/rust/library")
    if not os.path.isdir(source):
        raise Refusal("the toolchain has no rust-src component: rustup component add rust-src")
    texts = {row[0]: row[1:] for row in table(root, "texts.tsv", 3)}
    out = ["The standard library of Rust %s is linked statically." % version,
           "Written by scripts/release-notices.py rust-std from the rust-src component of",
           "that toolchain, and reviewed. MIT is taken where there is a choice.", ""]
    for name in ("Rust-MIT.txt", "Unicode-3.0.txt"):
        what = {"Rust-MIT.txt": "The library itself", "Unicode-3.0.txt": "The Unicode tables of core"}[name]
        out += ["--- %s: %s ---" % (what, name), "", recorded(root, "deps/notices/texts/%s" % name, texts[name][0])]
    for file in ("backtrace/LICENSE-MIT", "portable-simd/LICENSE-MIT", "stdarch/LICENSE-MIT",
                 "compiler-builtins/LICENSE.txt", "compiler-builtins/libm/LICENSE.txt"):
        out += ["--- library/%s ---" % file, "", read(os.path.join(source, file))]
    parts = ["alloc/src", "backtrace/src", "compiler-builtins/compiler-builtins/src", "compiler-builtins/libm/src",
             "core/src", "panic_unwind/src", "portable-simd/crates/core_simd/src", "std/src",
             "std_detect/src", "stdarch/crates/core_arch/src", "unwind/src"]
    with os.scandir(os.path.join(source, "vendor")) as entries:
        vendored = sorted(e.name for e in entries)
    for name in STD_VENDORED:
        directories = [d for d in vendored if re.sub(r"-\d[^-]*(-.*)?$", "", d).replace("-", "_") == name]
        if len(directories) != 1:
            raise Refusal("rust-src vendors %s %d times, not once" % (name, len(directories)))
        top = os.path.join(source, "vendor", directories[0])
        files = [f for f in sorted(os.listdir(top)) if LICENCE_FILE.match(f) and is_text_of("MIT", read(os.path.join(top, f)))]
        if not files:
            raise Refusal("%s has no text of MIT in rust-src" % directories[0])
        # A crate can hold the same licence twice: the file named for it.
        file = next((f for f in files if "MIT" in f), files[0])
        out += ["--- %s: %s ---" % (directories[0], file), "", read(os.path.join(top, file))]
        parts.append("vendor/%s/src" % directories[0])
    out += ["--- Notices in the source files of the library ---", ""]
    for part in parts:
        if not os.path.isdir(os.path.join(source, part)):
            raise Refusal("rust-src has no library/%s" % part)
    out += source_sections(source_notices(source, tuple(parts)), "library/")
    return "\n".join(out).rstrip("\n") + "\n"


def notices(root: str, artifact: str, target: str, libraries: list, host: bool, other: tuple = None) -> str:
    """The file for an artifact of this tree, or for the package of another
    workspace, "other" as (directory, package, features, whether with the
    default ones). Without a list of libraries
    it says that it does not name them."""
    cargo, rustc = os.environ.get("CARGO", "cargo"), os.environ.get("RUSTC", "rustc")
    workspace, package_built, features, defaults = other or (root, ARTIFACTS[artifact], [], True)
    found = linked(workspace, cargo, package_built, target, features, defaults)
    rows = table(root, "crates.tsv", 6)
    out = ["Third-party notices of %s" % artifact, "target: %s" % target, ""]
    if other:
        out += ["%s contains the code named here, under the licences given. Where a" % artifact,
                "licence is a choice, one is taken. This file does not give the licence of", "%s itself." % artifact, "",
                "Read for the package: %s" % package_built,
                "Its default features: %s" % ("on" if defaults else "off"),
                "Other features asked for: %s" % (", ".join(features) or "none"), ""]
    else:
        out += ["%s is under the Apache License 2.0 (LICENSE.md). It contains the code named" % artifact,
                "here, under the licences given. Where a licence is a choice, one is taken.", ""]
    crates, refusals, own = [], [], found
    if other:
        try:
            own, theirs = crates_of_directories(root, workspace, found)
            crates += [RULE, "Crates of the workspace that %s is built in" % artifact, "",
                       "Their notices are not in this file, also those of a crate of others that was",
                       "copied into the workspace. Each with the licence that its manifest declares:"]
            crates += ["  %s %s: %s" % (*key, value[0].get("license") or "none") for key, value in theirs.items()] + [""]
        except Refusal as e:
            refusals.append(str(e))
        if own and not refusals:
            crates += [RULE, "Crates of karyos", "", "Licence: Apache-2.0", "Source: https://github.com/quantstratum/karyos"]
            crates += ["  %s %s" % key for key in own] + ["", "--- LICENSE.md ---", "", read(os.path.join(root, "LICENSE.md"))]
    for (name, version), (package, _, macro) in sorted(found.items()):
        if package["source"] is None:
            continue
        if package["source"] != REGISTRY:
            refusals.append("%s %s comes from %s, not from crates.io" % (name, version, package["source"]))
            continue
        try:
            licences, texts, others = crate_texts(root, package, rows)
            comments = source_notices(os.path.dirname(package["manifest_path"]), (".",))
            adapted = adapted_sections(root, package, target)
            check_remarks(root, package)
        except Refusal as e:
            refusals.append(str(e))
            continue
        crates += [RULE, "%s %s" % (name, version), "",
                   "Licence: %s" % " AND ".join(licences), "Declared: %s" % package["license"],
                   "Source: https://crates.io/crates/%s/%s" % (name, version)]
        if macro:
            crates += ["A procedural macro: the code that it writes is compiled in."]
        # A holder named in another file can be that of code the crate took in.
        if not any(names_holder(t) for t in texts.values()):
            if package.get("authors"):
                crates += ["Its licence text names no copyright holder. Authors, as its manifest names them: %s"
                           % ", ".join(package["authors"])]
            elif not any(names_holder(t) for t in [*others.values(), *(c[0] for c in comments)]):
                crates += ["The package names no copyright holder and no author."]
            else:
                crates += ["Its licence text names no copyright holder, and its manifest no author."]
        crates += [""]
        for file, text in sorted({**texts, **others}.items()):
            crates += ["--- %s ---" % file, "", text]
        if comments:
            crates += ["--- Notices in its source files ---", ""] + source_sections(comments)
        crates += adapted
    if refusals:
        raise Refusal("\n".join(refusals))
    out += crates
    for file, text in repository_notices(root, own).items():
        out += [RULE, "Code that %s includes: %s" % ("karyos" if other else "this repository", file), "", text]
    out += [RULE, "The Rust standard library", "", rust_std(root, workspace, rustc, target, host)]
    if libraries is None:
        out += [RULE, "Libraries linked dynamically", "", "This file does not name them.", ""]
    else:
        out += library_sections(root, target, libraries)
    text = "\n".join(out + [RULE]) + "\n"
    return text + "End of the third-party notices of %s for %s; SHA-256 of the lines above: %s\n" % (
        artifact, target, hashlib.sha256(text.encode("utf-8")).hexdigest())


def main() -> int:
    parser = argparse.ArgumentParser()
    # Another tree than this script's: the self test's.
    parser.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate")
    generate.add_argument("--artifact", required=True, help="%s, or any name with --workspace" % ", ".join(sorted(ARTIFACTS)))
    generate.add_argument("--target", choices=LINUX + MACOS, required=True)
    generate.add_argument("--out", required=True)
    which = generate.add_mutually_exclusive_group(required=True)
    which.add_argument("--binary")
    which.add_argument("--libraries")
    which.add_argument("--no-libraries", action="store_true")
    check = commands.add_parser("check")
    # CI sets it: there a comparison that was not made is a failure.
    check.add_argument("--require-rust-src", action="store_true")
    check.add_argument("--artifact")
    check.add_argument("--target", choices=LINUX + MACOS, action="append")
    check.add_argument("--no-libraries", action="store_true")
    for command in (generate, check):
        command.add_argument("--workspace")
        command.add_argument("--package")
        command.add_argument("--features")
        command.add_argument("--no-default-features", action="store_true")
    commands.add_parser("rust-std")
    args = parser.parse_args()
    other = None
    if args.command != "rust-std":
        command = generate if args.command == "generate" else check
        if args.workspace is not None:
            if not args.package or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.artifact or ""):
                command.error("--workspace needs --package and --artifact, a name of letters, digits, '.', '_' and '-'")
            if args.command == "check" and args.require_rust_src:
                command.error("--require-rust-src is for the check of this tree, without --workspace")
            features = [] if args.features is None else sorted(set(args.features.split(",")))
            if not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_+.-]*(/[A-Za-z0-9_+.-]+)?", f) for f in features):
                command.error("--features needs the names of features, with a comma between them")
            other = (os.path.abspath(args.workspace), args.package, features, not args.no_default_features)
        elif args.package is not None or args.no_libraries or args.features is not None or args.no_default_features:
            command.error("--package, --features, --no-default-features and --no-libraries need --workspace")
        elif args.command == "check" and (args.artifact is not None or args.target):
            command.error("--artifact and --target need --workspace")
        elif args.command == "generate" and args.artifact not in ARTIFACTS:
            command.error("argument --artifact: invalid choice: %r (choose from %s)"
                          % (args.artifact, ", ".join(sorted(ARTIFACTS))))
    try:
        if args.command == "generate":
            if args.no_libraries:
                names = None
            else:
                names = args.libraries.split(",") if args.libraries else libraries_of(args.binary, args.target)
            text = notices(args.root, args.artifact, args.target, names, True, other)
            with open(args.out, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        elif args.command == "check" and other:
            for target in args.target or LINUX + MACOS:
                system = "linux" if target in LINUX else "macos"
                names = None if args.no_libraries else [r[0] for r in table(args.root, "libraries.tsv", 6) if r[1] == system]
                text = notices(args.root, args.artifact, target, names, False, other)
                print("release-notices: %s for %s: %d crates, each with its text"
                      % (args.artifact, target, text.count("\nDeclared: ")))
        elif args.command == "check":
            linked_somewhere = set()
            for target in LINUX + MACOS:
                system = "linux" if target in LINUX else "macos"
                names = [r[0] for r in table(args.root, "libraries.tsv", 6) if r[1] == system]
                for artifact in sorted(ARTIFACTS):
                    if artifact == "karyos-agent" and target in MACOS:
                        continue
                    text = notices(args.root, artifact, target, names, False)
                    count = text.count("\nDeclared: ")
                    linked_somewhere |= set(re.findall(r"^Source: https://crates\.io/crates/(.+)/(.+)$", text, re.M))
                    print("release-notices: %s for %s: %d crates, each with its text" % (artifact, target, count))
            for name, columns in (("adapted.tsv", 9), ("remarks.tsv", 5)):
                for crate, version in sorted({(r[0], r[1]) for r in table(args.root, name, columns)} - linked_somewhere):
                    raise Refusal("deps/notices/%s: no artifact links %s %s" % (name, crate, version))
            print("release-notices: %s" % check_rust_std(args.root, os.environ.get("RUSTC", "rustc"), args.require_rust_src))
        else:
            sys.stdout.write(print_rust_std(args.root, os.environ.get("RUSTC", "rustc")))
    except Refusal as e:
        for line in str(e).splitlines():
            sys.stderr.write("release-notices: %s\n" % line)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
