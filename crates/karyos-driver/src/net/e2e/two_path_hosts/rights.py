# SPDX-License-Identifier: Apache-2.0
"""What a process may do with SO_BINDTODEVICE, by its rights (karyos#1790).

The test two_path_hosts.rs runs this with a word for who runs it and two names of
interfaces. It tries each step on a new socket with the rights that it has, and again
after it gave up every capability. Nothing is sent.
"""

import ctypes
import errno
import os
import socket
import struct
import sys

who, first, second = sys.argv[1:4]


def effective():
    with open("/proc/self/status", encoding="ascii") as file:
        for line in file:
            if line.startswith("CapEff:"):
                return line.split()[1]
    raise SystemExit("no CapEff")


def give_up_all():
    """Clears the effective, the permitted and the inheritable capabilities."""
    version_3 = 0x20080522
    header = ctypes.create_string_buffer(struct.pack("=Ii", version_3, 0))
    none = ctypes.create_string_buffer(struct.pack("=6I", *([0] * 6)))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.capset(header, none) != 0:
        raise SystemExit(f"capset: {errno.errorcode[ctypes.get_errno()]}")
    if int(effective(), 16) != 0:
        raise SystemExit("some capabilities are left")


def tried(name, option, value):
    try:
        made.setsockopt(socket.SOL_SOCKET, option, value)
        # The kernel's own answer: the index of the device, 0 for none.
        index = made.getsockopt(socket.SOL_SOCKET, SO_BINDTOIFINDEX)
        found = f"ok, on {socket.if_indextoname(index) if index else 'no device'}"
    except OSError as error:
        found = errno.errorcode[error.errno]
    print(f"right {who}, {rights}, {name}: {found}", flush=True)


SO_BINDTOIFINDEX = 62


def device(name):
    return name.encode() + b"\0"


print(f"kernel {os.uname().release}, {who}, uid {os.getuid()}, CapEff {effective()}")
for rights in ("rights as given", "no capability"):
    if rights == "no capability":
        give_up_all()
    for name, option, values in (
        ("by name", socket.SO_BINDTODEVICE, (device(first), device(second), b"\0")),
        (
            "by index",
            SO_BINDTOIFINDEX,
            tuple(struct.pack("=i", socket.if_nametoindex(at)) for at in (first, second))
            + (struct.pack("=i", 0),),
        ),
    ):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as made:
            tried(f"{name}, first bind", option, values[0])
            tried(f"{name}, the same device again", option, values[0])
            tried(f"{name}, another device", option, values[1])
            tried(f"{name}, no device", option, values[2])
