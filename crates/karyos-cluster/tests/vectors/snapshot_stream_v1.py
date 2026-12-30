#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent vectors of the snapshot stream of schema 7 version 1.

Written from the documents alone, never from the Rust code (quantstratum-docs:
karyos/design/cluster-peer-codec.md sections 6.1 and 6.6, with the texts they
name: cluster-service-container.md section 4.1 for the membership and the
version state, replicated-guards.md section 6 for the guards). Standard
library only. It prints snapshot-stream-v1.txt:

    python3 -I crates/karyos-cluster/tests/vectors/snapshot_stream_v1.py \
        > crates/karyos-cluster/tests/vectors/snapshot-stream-v1.txt

A reader of its own, also written from the note, checks each line first.
"""

import struct
import zlib

U16, U32, U64 = 2**16 - 1, 2**32 - 1, 2**64 - 1
CONSENSUS, SESSIONS, TIMERS, GUARDS, SERVICE = 1, 2, 3, 4, 5
VERSIONS = {CONSENSUS: (1,), SESSIONS: (1, 2), TIMERS: (1,), GUARDS: (1,)}


def crc_table():
    table = []
    for byte in range(256):
        for _ in range(8):
            byte = (byte >> 1) ^ (0x82F63B78 if byte & 1 else 0)
        table.append(byte)
    return table


TABLE = crc_table()


def crc32c(data):
    """CRC-32C (Castagnoli), as RFC 3720 appendix B.4 has it."""
    crc = U32
    for byte in data:
        crc = (crc >> 8) ^ TABLE[(crc ^ byte) & 0xFF]
    return crc ^ U32


def pat(count):
    return bytes(at % 256 for at in range(count))


# What the sections hold.


def membership(voters, learners=(), counts=None, slots=None, version=2, block=58, length=70):
    """Schema 5 template 2, with the core's ids."""
    slots = slots or list(voters) + list(learners)
    slots = slots + [0] * (7 - len(slots))
    counts = counts or (len(voters), len(learners))
    return struct.pack("<HHHHI", 5, 2, version, block, length) + struct.pack("<BB7Q", *counts, *slots)


def version_state(service=1, schema=1):
    return struct.pack("<IHB", service, schema, 0)


def table_head(log_time, registration, count):
    return (
        struct.pack("<4sIIIIQQ", b"KRDT", 2, 64, 64, 8192, 60_000_000_000, log_time)
        + struct.pack("<BQ", registration is not None, registration or 0)
        + struct.pack("<BI", 1, count)
    )


def command_digest(command):
    return (len(command) << 32 | crc32c(command)) or 1


EMPTY_SESSIONS = version_state() + table_head(0, None, 0)
# One session: a reply, a sequence that never applied, a reply that was too large.
ONE_SESSION = (
    version_state()
    + table_head(1000, 5, 1)
    + struct.pack("<I5Q", 0, 1001, 5, 900, 1, 4)
    + struct.pack("<BI", 1, 3) + b"\xc0\xff\xee" + struct.pack("<Q", command_digest(b"first"))
    + b"\x00"
    + struct.pack("<BQ", 2, command_digest(b"third"))
)
NO_TIMERS = struct.pack("<BI", 0b11, 0)
TWO_TIMERS = struct.pack("<BI4Q", 0b01, 2, 7, 2000, 9, 1500)
NO_GUARDS = struct.pack("<IQQB", 16, 2_000_000_000, 500_000_000, 1) + struct.pack("<BQQI", 0, 0, 0, 0)

OWN = membership([2, 3, 4])  # servers 1, 2 and 3


# The framing. A piece is hex text or pat:N, as the file writes it.


def word(part, version):
    return part << 32 | version


class Section:
    def __init__(self, kind, version, payload=b"", length=None, magic=b"KRSN", pattern=0):
        self.payload = pat(pattern) if pattern else payload
        length = len(self.payload) if length is None else length
        self.header = magic + struct.pack("<IQQ", kind, version, length)
        self.pieces = [self.header.hex()]
        if self.payload:
            self.pieces.append("pat:%d" % pattern if pattern else self.payload.hex())


def consensus(payload=OWN, version=1, **more):
    return Section(CONSENSUS, version, payload, **more)


def sessions(payload=EMPTY_SESSIONS, version=2, **more):
    return Section(SESSIONS, version, payload, **more)


def timers(payload=NO_TIMERS, version=1, **more):
    return Section(TIMERS, version, payload, **more)


def guards(payload=NO_GUARDS, version=1, **more):
    return Section(GUARDS, version, payload, **more)


def service(part, version=1, payload=b"\x01\x02\x03\x04\x05", **more):
    return Section(SERVICE, word(part, version), payload, **more)


class Stream:
    def __init__(self, *sections, extra=b"", cut=None):
        self.sections = sections
        self.data = b"".join(s.header + s.payload for s in sections) + extra
        pieces = [piece for s in sections for piece in s.pieces]
        if extra:
            pieces.append(extra.hex())
        if cut is not None:
            self.data = self.data[:cut]
            pieces = [self.data.hex()]
        self.text = " ".join(piece for piece in pieces if piece) or "empty"
        assert unpiece(self.text) == self.data


def unpiece(text):
    out = b""
    for piece in text.split():
        if piece.startswith("pat:"):
            out += pat(int(piece[4:]))
        elif piece != "empty":
            out += bytes.fromhex(piece)
    return out


# The reader: the rules of section 6.1, in its words.


class Refused(Exception):
    pass


def read_membership(data):
    if len(data) != 70 or data[:12] != struct.pack("<HHHHI", 5, 2, 2, 58, 70):
        raise Refused("the consensus section is not one Membership entry at version 2")
    voters, learners, *slots = struct.unpack("<BB7Q", data[12:])
    if not 1 <= voters <= 5 or learners > 2:
        raise Refused("a count of the membership")
    used, unused = slots[: voters + learners], slots[voters + learners :]
    if any(unused) or 0 in used or len(set(used)) != len(used):
        raise Refused("an id of the membership")
    if min(used) < 2 or max(used) > U32 + 1:
        raise Refused("a core id that is no server's")
    split = used[:voters], used[voters:]
    if any(ids != sorted(ids) for ids in split):
        raise Refused("the order of the membership")
    return split


def read(data):
    at, last, seen, found = 0, None, {}, []
    while at < len(data):
        if len(data) - at < 24:
            raise Refused("less than a header is left")
        magic, kind, version, length = struct.unpack("<4sIQQ", data[at : at + 24])
        at += 24
        if magic != b"KRSN":
            raise Refused("magic")
        if length > len(data) - at:
            raise Refused("length")
        if kind == SERVICE:
            if version >> 48:
                raise Refused("a high bit of the word")
            place = (kind, version >> 32)
        elif kind in VERSIONS:
            if version not in VERSIONS[kind]:
                raise Refused("version")
            place = (kind, 0)
        else:
            raise Refused("kind")
        if last is not None and place <= last:
            raise Refused("order, or repeated")
        last = place
        seen[kind] = seen.get(kind, 0) + 1
        found.append((kind, version, at, length))
        at += length
    if any(kind not in seen for kind in (CONSENSUS, SESSIONS, TIMERS)):
        raise Refused("missing")
    if seen.get(SERVICE, 0) > 64:
        raise Refused("more than 64 parts")
    _, _, start, length = found[0]
    return found, read_membership(data[start : start + length])


# The lines.

IDS = set()


def line(verb, name, *columns):
    assert (verb, name) not in IDS, name
    IDS.add((verb, name))
    print(" | ".join(["%s %s" % (verb, name), *columns]))


def bound(stream, digest=None):
    digest = crc32c(stream.data) if digest is None else digest
    return "total=%d digest=0x%08x" % (len(stream.data), digest)


def described(found):
    return "sections=[%s]" % ",".join("%d/0x%x/%d/%d" % row for row in found)


def ok(name, stream):
    found, members = read(stream.data)
    assert members == ([2, 3, 4], []), name
    line("ok", name, stream.text, bound(stream), described(found))


def bad(name, stream):
    try:
        read(stream.data)
    except Refused:
        line("bad", name, stream.text, bound(stream), "reason=4")
    else:
        raise AssertionError("not refused: " + name)


def bad_digest(name, stream, digest):
    assert digest != crc32c(stream.data)
    line("bad", name, stream.text, bound(stream, digest), "reason=2")


def other(name, stream):
    _, (voters, learners) = read(stream.data)
    assert (voters, learners) != ([2, 3, 4], [])
    ids = lambda some: "[%s]" % ",".join(map(str, some))
    line("other", name, stream.text, bound(stream), "voters=%s learners=%s" % (ids(voters), ids(learners)))


def parts(name, stream, size):
    crcs = [crc32c(stream.data[at : at + size]) for at in range(0, len(stream.data), size)]
    line("parts", "%s/%d" % (name, size), " ".join("%08x" % crc for crc in crcs))


def cuts(name, stream):
    whole = []
    for length in range(len(stream.data)):
        try:
            read(stream.data[:length])
            whole.append(length)
        except Refused:
            pass
    line("cuts", name, "0..%d" % (len(stream.data) - 1), "ok=[%s]" % ",".join(map(str, whole)))


HEADER = """\
# SPDX-License-Identifier: Apache-2.0
#
# Golden vectors of the snapshot stream of schema 7 version 1 (cluster-peer-codec.md section 6.1).
# Written by snapshot_stream_v1.py from the note and the texts it names, without any codec.
# The receiver is in a cluster of servers 1, 2 and 3, whose core ids are 2, 3 and 4.
#
# ok <id> | <bytes> | total=<n> digest=<crc> | sections=[<kind>/<version word>/<offset>/<length>,...]
#   The checks before the seal take it. <offset> is that of the payload in the stream.
# bad <id> | <bytes> | total=<n> digest=<crc> | reason=<n>
#   Refused before the seal with that reason. With reason 4 the digest is right.
# other <id> | <bytes> | total=<n> digest=<crc> | voters=[...] learners=[...]
#   A valid stream of another membership, given with the core's ids: the receiver stops and sends no status.
# parts <id>/<n> | <part_crc> ...
#   The stream <id> in parts of n bytes, the last one shorter if need be. The result is that of the whole.
# cuts <id> | 0..<n> | ok=[...]
#   The first bytes of the stream <id>, at each length of the range: refused with reason 4 but for the lengths of ok.
# <bytes>: pieces of hex or pat:N, N bytes where byte i of the piece is i mod 256; or empty.
#
# Before the seal only the consensus section's payload is read. The others are read at the restore."""


def self_test():
    # RFC 3720 appendix B.4, and the check value of the CRC.
    assert crc32c(bytes(32)) == 0x8A9136AA
    assert crc32c(b"\xff" * 32) == 0x62A8AB43
    assert crc32c(bytes(range(32))) == 0x46DD794E
    assert crc32c(b"123456789") == 0xE3069283
    # The lengths that the formula of the largest stream names, and the example of the note.
    assert len(OWN) == 70 and len(table_head(0, None, 0)) == 50
    assert len(NO_TIMERS) + 16 * 1024 == 16_389
    assert word(2, 3) == 0x0000_0002_0000_0003
    # P-2 of cluster-service-container.md section 4.1.
    ids = "".join("%02x00000000000000" % one for one in (1, 2, 3, 4, 0, 0, 0))
    assert membership([1, 2, 3], [4]).hex() == "0500020002003a00460000000301" + ids


def main():
    self_test()
    print(HEADER)
    first = (consensus(), sessions(), timers())
    small = Stream(*first, service(1))
    whole = Stream(
        consensus(), sessions(ONE_SESSION), timers(TWO_TIMERS), guards(),
        service(2, 3, b"\xa0\xa1\xa2"), service(7, 1, b"\xb0\xb1\xb2\xb3"),
    )

    print("#\n# Whole streams.")
    ok("small", small)
    ok("whole", whole)
    ok("no-parts", Stream(*first))
    ok("guards-no-parts", Stream(*first, guards()))
    ok("sessions-version-1", Stream(consensus(), sessions(EMPTY_SESSIONS[7:], 1), timers()))
    ok("part-empty", Stream(*first, service(1, 1, b"")))
    ok("parts-64", Stream(*first, *(service(n, 1, bytes([n])) for n in range(64))))
    ok("sections-68", Stream(*first, guards(), *(service(n, 1, b"") for n in range(64))))
    ok("long-part", Stream(*first, service(1, pattern=200_000), service(2)))
    print("# Taken here and refused at the restore, which alone reads these payloads.")
    ok("payloads-not-read", Stream(consensus(), sessions(b"\xff"), timers(b""), guards(b"\xff\xff")))

    print("#\n# The word of a part: its id in bits 32 to 47, its version in bits 0 to 31.")
    ok("word-id-0-version-0", Stream(*first, service(0, 0)))
    ok("word-id-0-version-max", Stream(*first, service(0, U32)))
    ok("word-id-max-version-0", Stream(*first, service(U16, 0)))
    ok("word-greatest", Stream(*first, service(U16, U32)))
    ok("word-versions-fall", Stream(*first, service(1, U32), service(2, 0)))
    for bit in (48, 63):
        bad("word-bit-%d" % bit, Stream(*first, Section(SERVICE, 1 << bit | word(1, 1), b"\x01")))
    bad("word-max", Stream(*first, Section(SERVICE, U64, b"\x01")))

    print("#\n# A header.")
    bad("magic-other", Stream(consensus(magic=b"KRSM"), sessions(), timers()))
    bad("magic-reversed", Stream(consensus(magic=b"NSRK"), sessions(), timers()))
    bad("magic-of-the-last", Stream(*first, service(1, magic=b"\0\0\0\0")))
    for kind in (0, 6, 1 << 8, U32):
        bad("kind-%d" % kind, Stream(*first, Section(kind, 1, b"\x01")))
    for name, make, versions in (
        ("consensus", consensus, (0, 2, 2**32 + 1, U64)),
        ("sessions", sessions, (0, 3, 2**32 + 2, U64)),
        ("timers", timers, (0, 2, 2**32 + 1, U64)),
        ("guards", guards, (0, 2, 2**32 + 1, U64)),
    ):
        for version in versions:
            row = {"consensus": consensus(), "sessions": sessions(), "timers": timers()}
            row[name] = make(version=version)
            bad("%s-version-%d" % (name, version), Stream(*row.values()))

    print("#\n# The length of a section, without its header.")
    for name, length in (
        ("one-less", 4), ("one-more", 6), ("with-the-header", 29), ("zero", 0),
        ("plus-2-to-32", 2**32 + 5), ("wraps-to-the-end", U64 - len(small.data) + 6),
        ("wraps-by-the-header", U64 - 23), ("2-to-63", 2**63), ("max", U64),
    ):
        bad("last-length-" + name, Stream(*first, service(1, length=length)))
    for name, length in (("one-less", 56), ("one-more", 58), ("with-the-header", 81), ("max", U64)):
        bad("sessions-length-" + name, Stream(consensus(), sessions(length=length), timers(), service(1)))

    print("#\n# One each of the kinds 1, 2 and 3.")
    bad("missing-consensus", Stream(sessions(), timers(), service(1)))
    bad("missing-sessions", Stream(consensus(), timers(), service(1)))
    bad("missing-timers", Stream(consensus(), sessions(), service(1)))
    bad("missing-timers-with-guards", Stream(consensus(), sessions(), guards()))
    bad("only-consensus", Stream(consensus()))
    bad("only-parts", Stream(service(1), service(2)))
    bad("repeated-consensus", Stream(consensus(), consensus(), sessions(), timers()))
    bad("repeated-sessions", Stream(consensus(), sessions(), sessions(), timers()))
    bad("repeated-sessions-both-versions", Stream(consensus(), sessions(EMPTY_SESSIONS[7:], 1), sessions(), timers()))
    bad("repeated-timers", Stream(consensus(), sessions(), timers(), timers()))
    bad("repeated-guards", Stream(*first, guards(), guards()))
    bad("repeated-part", Stream(*first, service(1), service(1)))
    bad("repeated-part-higher-version", Stream(*first, service(1, 1), service(1, 2)))
    bad("repeated-part-lower-version", Stream(*first, service(1, 2), service(1, 1)))
    bad("repeated-part-apart", Stream(*first, service(1), service(2), service(1)))
    bad("parts-65", Stream(*first, *(service(n, 1, b"") for n in range(65))))

    print("#\n# The order: by kind, then by part id.")
    bad("order-sessions-consensus", Stream(sessions(), consensus(), timers()))
    bad("order-timers-sessions", Stream(consensus(), timers(), sessions()))
    bad("order-consensus-last", Stream(sessions(), timers(), service(1), consensus()))
    bad("order-guards-timers", Stream(consensus(), sessions(), guards(), timers()))
    bad("order-part-guards", Stream(*first, service(1), guards()))
    bad("order-part-timers", Stream(consensus(), sessions(), service(1), timers()))
    bad("order-parts-fall", Stream(*first, service(2), service(1)))
    bad("order-parts-by-version", Stream(*first, service(2, 1), service(1, 2)))
    bad("order-parts-by-low-byte", Stream(*first, service(0x0100), service(0x0001)))

    print("#\n# The consensus section: one Membership entry of 70 bytes, at schema version 2.")
    for name, payload in (
        ("empty", b""),
        ("schema-version-1", membership([2, 3, 4], version=1)),
        ("schema-version-3", membership([2, 3, 4], version=3)),
        ("cut", OWN[:-1]),
        ("extra-byte", OWN + b"\0"),
        ("twice", OWN + OWN),
        ("session-bounds", bytes.fromhex("050001000200140020000000400000004000000000200000005847f80d000000")),
        ("members-record", b"KRCM\x01\0\0\0" + OWN + struct.pack("<I", crc32c(b"KRCM\x01\0\0\0" + OWN))),
        ("schema-2", b"\x02" + OWN[1:]),
        ("block-length-57", membership([2, 3, 4], block=57)),
        ("message-length-69", membership([2, 3, 4], length=69)),
        ("no-voter", membership([], counts=(0, 0))),
        ("voters-6", membership([2, 3, 4, 5, 6, 7])),
        ("learners-3", membership([2, 3, 4], [5, 6, 7])),
        ("id-zero", membership([2, 3, 4], slots=[2, 0, 4])),
        ("id-twice", membership([2, 4, 4])),
        ("id-voter-and-learner", membership([2, 3, 4], [4])),
        ("ids-fall", membership([2, 4, 3])),
        ("unused-slot", membership([2, 3, 4], slots=[2, 3, 4, 9])),
        ("core-id-1", membership([1, 2, 3])),
        ("core-id-above-the-last", membership([2, 3, U32 + 2])),
        ("core-id-max", membership([2, 3, U64])),
        ("learner-core-id-1", membership([2, 3, 4], [1])),
        ("learner-core-id-above-the-last", membership([2, 3, 4], [U32 + 2])),
    ):
        bad("consensus-" + name, Stream(consensus(payload), sessions(), timers()))

    print("#\n# Another membership.")
    for name, payload in (
        ("other-server", membership([2, 3, 5])),
        ("five-voters", membership([2, 3, 4, 5, 6])),
        ("one-voter", membership([2])),
        ("a-learner", membership([2, 3, 4], [5])),
        ("core-ids-first-and-last", membership([2, 3, U32 + 1])),
        ("learner-core-id-first", membership([3, 4, 5], [2])),
        ("learner-core-id-last", membership([2, 3, 4], [U32 + 1])),
    ):
        other(name, Stream(consensus(payload), sessions(), timers()))

    print("# With a fault besides: the fault takes precedence, and the receiver does not stop.")
    five = consensus(membership([2, 3, 4, 5, 6]))
    after = (sessions(), timers())
    for name, stream in (
        ("magic", Stream(five, sessions(), timers(magic=b"KRSM"))),
        ("kind-6", Stream(five, *after, Section(6, 1, b"\x01"))),
        ("version", Stream(five, sessions(version=3), timers())),
        ("guards-version", Stream(five, *after, guards(version=2))),
        ("word", Stream(five, *after, Section(SERVICE, 1 << 48 | word(1, 1), b"\x01"))),
        ("length", Stream(five, *after, service(1, length=6))),
        ("missing-timers", Stream(five, sessions())),
        ("repeated-timers", Stream(five, *after, timers())),
        ("repeated-consensus", Stream(five, consensus(), *after)),
        ("order-parts", Stream(five, *after, service(2), service(1))),
        ("order-consensus-last", Stream(*after, five)),
        ("parts-65", Stream(five, *after, *(service(n, 1, b"") for n in range(65)))),
        ("extra-byte", Stream(five, *after, extra=b"\0")),
    ):
        bad("other-and-" + name, stream)
    whole_other = Stream(five, *after)
    bad_digest("other-and-digest", whole_other, crc32c(whole_other.data) ^ 1)

    print("#\n# Cut, and more bytes after the last section.")
    cuts("small", small)
    cuts("whole", whole)
    print("# No transfer has a total of 0, but a reader of the framing refuses the empty stream too.")
    bad("cut-to-nothing", Stream(cut=0))
    for name, cut in (("in-the-first-header", 23), ("after-the-first-header", 24), ("in-the-last-payload", -1)):
        bad("cut-" + name, Stream(*small.sections, cut=cut))
    for name, extra in (("1", b"\0"), ("23", b"KRSN" + bytes(19)), ("24", bytes(24)), ("stream", small.data)):
        bad("extra-" + name, Stream(*small.sections, extra=extra))

    print("#\n# The digest: the CRC-32C of the whole stream, headers included. It is checked first.")
    payloads = b"".join(s.payload for s in small.sections)
    right = crc32c(small.data)
    bad_digest("digest-one-bit", small, right ^ 1)
    bad_digest("digest-of-the-payloads", small, crc32c(payloads))
    bad_digest("digest-crc-32", small, zlib.crc32(small.data))
    bad_digest("digest-not-inverted", small, right ^ U32)
    bad_digest("digest-bytes-reversed", small, struct.unpack(">I", struct.pack("<I", right))[0])
    broken = Stream(*first, Section(6, 1, b"\x01"))
    bad_digest("digest-and-kind-6", broken, crc32c(broken.data) ^ 1)

    print("#\n# In parts: every odd size up to the first that holds the whole, and the size at the start.")
    for size in range(1, len(small.data) + 2, 2):
        parts("small", small, size)
    parts("long-part", Stream(*first, service(1, pattern=200_000), service(2)), 65_536)


if __name__ == "__main__":
    main()
