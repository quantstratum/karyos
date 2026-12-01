#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent vectors of authenticated multicast (ADR-0129, gate H5).

A second implementation of `quantstratum-docs:
karyos/adr/0129-group-key-scheme-for-authenticated-multicast.md` decisions
2 to 4 (the `group` key purpose, the domain 1 and 5 key sources on an
authenticated multicast channel, and SETUP variant 4 AUTH MC ANSWER),
written from the documents only (ADR-0129, ADR-0086 sections 2 and 4,
network-control-schemas.md sections 3 and 4, wire-key-files.md sections 2
and 3), never from the Rust code. It uses only the Python standard
library: `hmac` and `hashlib` for HMAC-SHA-256 and HKDF-SHA-256 (RFC 5869).

It prints `auth-mc-v1.txt`, the file that
`crates/karyos-driver/src/wire_auth/mc_vectors.rs` checks the
implementation against byte for byte:

    python3 crates/karyos-driver/tests/vectors/auth_mc_v1.py \
        > crates/karyos-driver/tests/vectors/auth-mc-v1.txt

Each line is `<vector> <field> <value>`: hex for byte strings, decimal for
integers. Lines starting with `#` are comments.
"""

import hashlib
import hmac
import struct
import sys

LABEL = b"karyos-wire-auth-v1\x00"


def hkdf_sha256(salt, ikm, info, length):
    """RFC 5869; `salt` None is 32 zero bytes (RFC 5869 section 2.2)."""
    if salt is None:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def self_test():
    # RFC 4231 test case 2.
    assert hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest() == (
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )
    # RFC 5869 appendix A.1 and A.3 (no salt).
    assert hkdf_sha256(bytes(range(13)), bytes([0x0B] * 22), bytes(range(0xF0, 0xFA)), 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert hkdf_sha256(None, bytes([0x0B] * 22), b"", 42).hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    )


u8 = lambda v: struct.pack("<B", v)
u16 = lambda v: struct.pack("<H", v)
u32 = lambda v: struct.pack("<I", v)
i32 = lambda v: struct.pack("<i", v)
u64 = lambda v: struct.pack("<Q", v)
id128 = lambda w: u64(w[0]) + u64(w[1])

# network-control-schemas.md 5.1 shared values.
SESSION_ID = 0x12345678
STREAM_ID = 1001
DRIVER_ID = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
REGISTRATION_ID = 7
INCARNATION = 1
TERM_LENGTH = 65536
INITIAL_TERM_ID = -2
MTU = 1408
BOOT = (0xA1A2A3A4A5A6A7A8, 0xB1B2B3B4B5B6B7B8)
NONCE = (0xC1C2C3C4C5C6C7C8, 0xD1D2D3D4D5D6D7D8)
LANES = 2
JOINS = (4096, 0)

# A `group` key file (ADR-0129 decision 2): the fields of `channel` plus
# the one authorised publisher.
GROUP_KEY_ID, GROUP_EPOCH = 21, 2
GROUP_SECRET = bytes(range(0x40, 0x60))
CHANNEL_ID, PUBLISHER_ID = 7, 5

HMAC_PROFILE = 1
DOMAIN_DATA, DOMAIN_SETUP = 1, 5
PARTY_EPOCH = 1
SEQ_FLOOR = 4660
# Manifest 4.3: HMAC-SHA-256 tags per key at most 2^48; "Move to the next
# key epoch at 75% of any usage limit". A sender whose next sequence under
# a party epoch reaches it seals under the next party epoch, from 0.
TAG_CAP = 1 << 48
ROTATE_AT = TAG_CAP * 3 // 4


def next_seal(party_epoch, seq):
    """The (party_epoch, seq) a sender seals its next datagram at."""
    if seq >= ROTATE_AT:
        return party_epoch + 1, 0
    return party_epoch, seq


def identity_block():
    return id128(DRIVER_ID) + u64(REGISTRATION_ID) + u64(INCARNATION)


def challenge_block():
    return id128(BOOT) + id128(NONCE)


def term_params():
    return u32(TERM_LENGTH) + i32(INITIAL_TERM_ID) + u32(MTU) + u32(0)


def control(frame_type, variant, count, body):
    """The 24-byte common header (network-control-schemas.md 3.2) and body."""
    return (
        i32(24 + len(body)) + u8(1) + u8(0) + u16(frame_type) + u8(variant) + u8(count)
        + u16(0) + i32(SESSION_ID) + i32(STREAM_ID) + u32(0) + body
    )


def auth_mc_answer(file_epoch, party_epoch, seq_floor):
    """SETUP variant 4 (ADR-0129 decision 4): the variant 2 body to offset
    104, the floor block (file_epoch u32, party_epoch u8, 3 reserved,
    seq_floor u64), then the join positions."""
    floor = u32(file_epoch) + u8(party_epoch) + bytes(3) + u64(seq_floor)
    body = (
        identity_block() + term_params() + challenge_block() + floor
        + b"".join(u64(j) for j in JOINS)
    )
    return control(5, 4, LANES, body)


def data_header(length, flags, frame_type, term_offset, term_id, reserved_value):
    return (
        i32(length) + u8(1) + u8(flags) + u16(frame_type) + i32(term_offset)
        + i32(SESSION_ID) + i32(STREAM_ID) + i32(term_id) + u64(reserved_value)
    )


# A heartbeat on lane 0 at the join position: header-only DATA.
HEARTBEAT = data_header(32, 0, 0x01, JOINS[0], INITIAL_TERM_ID, 0)


def kdf_group_data(party_epoch):
    # ADR-0129 decision 3, domain 1: ADR-0086's `data` context over the
    # sender's `group` secret, empty salt (multicast).
    info = (
        LABEL + b"data" + u32(GROUP_EPOCH) + u8(party_epoch) + identity_block()
        + u8(LANES) + u32(GROUP_KEY_ID) + u8(HMAC_PROFILE)
    )
    return info, hkdf_sha256(None, GROUP_SECRET, info, 32)


def kdf_group_setup():
    # ADR-0129 decision 3, domain 5: the `setup` context over the group
    # secret.
    info = LABEL + b"setup" + u32(GROUP_EPOCH) + u32(GROUP_KEY_ID) + u8(HMAC_PROFILE)
    return info, hkdf_sha256(None, GROUP_SECRET, info, 32)


def mac_envelope(key, domain, party_epoch, seq, frames):
    length = 32 + len(frames) + 16
    head = (
        i32(length) + u8(1) + u8(0) + u16(0x20) + u8(HMAC_PROFILE) + u8(16) + u8(domain)
        + u8(party_epoch) + i32(SESSION_ID) + i32(STREAM_ID) + u32(GROUP_KEY_ID) + u64(seq)
    )
    tag = hmac.new(key, LABEL + head + frames, hashlib.sha256).digest()[:16]
    return head + frames + tag


def main():
    self_test()
    out = [
        "# SPDX-License-Identifier: Apache-2.0",
        "# Generated by auth_mc_v1.py; do not edit (gate H5, ADR-0129).",
    ]
    emit = lambda name, field, value: out.append(
        f"{name} {field} {value.hex() if isinstance(value, bytes) else value}"
    )
    answer = auth_mc_answer(GROUP_EPOCH, PARTY_EPOCH, SEQ_FLOOR)
    assert len(answer) == 120 + 8 * LANES
    emit("frames", "auth-mc-answer", answer)
    emit("frames", "heartbeat", HEARTBEAT)
    emit("answer", "file_epoch", GROUP_EPOCH)
    emit("answer", "party_epoch", PARTY_EPOCH)
    emit("answer", "seq_floor", SEQ_FLOOR)

    data_info, data_key = kdf_group_data(PARTY_EPOCH)
    setup_info, setup_key = kdf_group_setup()
    emit("kdf-group-data", "info", data_info)
    emit("kdf-group-data", "okm", data_key)
    emit("kdf-group-setup", "info", setup_info)
    emit("kdf-group-setup", "okm", setup_key)

    # The ANSWER under the group SETUP proof key, then the first heartbeat
    # at the floor under the group DATA key.
    emit("env-auth-mc-answer", "datagram", mac_envelope(setup_key, DOMAIN_SETUP, 0, 1, answer))
    emit("env-heartbeat-at-floor", "datagram", mac_envelope(data_key, DOMAIN_DATA, PARTY_EPOCH, SEQ_FLOOR, HEARTBEAT))

    # The usage limit: a sender at party epoch 1 whose next sequence is
    # ROTATE_AT seals its next heartbeat under party epoch 2, from 0, with
    # the key of that epoch (ADR-0086 section 4: `party_epoch` is in the
    # `data` info).
    epoch, seq = next_seal(PARTY_EPOCH, ROTATE_AT)
    assert (epoch, seq) == (PARTY_EPOCH + 1, 0)
    next_info, next_key = kdf_group_data(epoch)
    emit("rollover", "rotate_at", ROTATE_AT)
    emit("kdf-group-data-next", "info", next_info)
    emit("kdf-group-data-next", "okm", next_key)
    emit("env-heartbeat-rollover", "datagram", mac_envelope(next_key, DOMAIN_DATA, epoch, seq, HEARTBEAT))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
