# SPDX-License-Identifier: Apache-2.0
"""Four ways to give the controls of two paths a source (karyos#1790).

The test two_path_hosts.rs runs this with plain sockets, in a user and a network
namespace of its own. This namespace is the host of two receivers. The one of the
process in the first argument is the host of a publisher, which answers each request
from the address that it went to. Each receiver sends a request for each path and
waits for the reply. A packet socket on each link shows which way they took.

It writes one line for each case. A path reads like
`out k0 as 10.91.0.1, back k0, got`: the links that the request left on, the source
that the publisher saw, the links that the reply came in on, and who got it: `got`
is the socket that asked, `sibling` that of the other path of the same receiver,
`other` one of the other receiver, `lost` none. After a link is lost both hosts
forget their neighbours, so the lines show what holds once the old entries have aged.
"""

import errno
import os
import select
import socket
import struct
import subprocess
import sys
import time

GROUP_PORT = 40123
PUBLISHER_PORT = 40999
LINKS = ("k0", "k1")
TRIES = 3
BETWEEN = 0.1
LAST_WAIT = 0.3

publisher_pid = sys.argv[1]
home = os.open("/proc/self/ns/net", os.O_RDONLY)
there = os.open(f"/proc/{publisher_pid}/ns/net", os.O_RDONLY)


def ip(args, inside=False, may_fail=False):
    """Runs ip, on the host of the publisher if inside."""
    enter = ["nsenter", f"--net=/proc/{publisher_pid}/ns/net"] if inside else []
    done = subprocess.run([*enter, "ip", *args.split()], capture_output=True, text=True)
    if done.returncode != 0 and not may_fail:
        raise SystemExit(f"ip {args}: {done.stderr}")
    return done.stdout


def setting(name, value):
    with open(f"/proc/sys/net/ipv4/conf/{name}", "w", encoding="ascii") as file:
        file.write(str(value))


def settled():
    """Waits until every link works on both hosts."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        up = []
        for link in LINKS:
            up.append(" state UP " in ip(f"-o link show {link}"))
            up.append(" state UP " in ip(f"-o link show {link}p", inside=True))
        if all(up):
            return
        time.sleep(0.02)
    raise SystemExit("a link does not come up")


class Apart:
    """Each link has a network of its own. The default route leaves on k1."""

    name = "apart"
    receiver = ("10.91.0.1", "10.92.0.1")
    publisher = ("10.91.0.9", "10.92.0.9")
    networks = ("10.91.0.0/24", "10.92.0.0/24")

    def publisher_up(self):
        for link, address in zip(LINKS, self.publisher):
            ip(f"addr add {address}/24 dev {link}p", inside=True)

    def default_route(self):
        ip("route replace default via 10.92.0.9 dev k1")


class Shared:
    """Both links are on one network, on one switch with the publisher."""

    name = "shared"
    receiver = ("10.93.0.1", "10.93.0.2")
    publisher = ("10.93.0.9", "10.93.0.10")
    networks = ("10.93.0.0/24", "10.93.0.0/24")

    def publisher_up(self):
        ip("link add switch type bridge stp_state 0 forward_delay 0", inside=True)
        for link in LINKS:
            ip(f"link set {link}p master switch", inside=True)
        for address in self.publisher:
            ip(f"addr add {address}/24 dev switch", inside=True)
        ip("link set switch up", inside=True)

    def default_route(self):
        pass


def links_up(topology):
    for link, address in zip(LINKS, topology.receiver):
        ip(f"link add {link} type veth peer name {link}p")
        ip(f"link set {link}p netns {publisher_pid}")
        ip(f"addr add {address}/24 dev {link}")
    topology.publisher_up()
    for link in LINKS:
        ip(f"link set {link}p up", inside=True)
        ip(f"link set {link} up")
    os.setns(there, os.CLONE_NEWNET)
    for name in ("all", "default", *(f"{link}p" for link in LINKS)):
        setting(f"{name}/rp_filter", 0)
    if topology.name == "shared":
        setting("switch/rp_filter", 0)
    os.setns(home, os.CLONE_NEWNET)
    settled()


def links_gone():
    for link in LINKS:
        ip(f"link del {link}")
    ip("link del switch", inside=True, may_fail=True)


def routes(topology, routing, strict_filter):
    """plain has the main table alone. policy has a table for each source address.
    closed adds to each table that nothing else has a way, and lets an interface
    answer ARP requests for its own address only."""
    topology.default_route()
    for at, (link, address, network) in enumerate(
        zip(LINKS, topology.receiver, topology.networks)
    ):
        table = 101 + at
        ip(f"rule del pref {table}", may_fail=True)
        ip(f"route flush table {table}", may_fail=True)
        if routing != "plain":
            ip(f"route add {network} dev {link} src {address} table {table}")
            ip(f"rule add pref {table} from {address} lookup {table}")
        if routing == "closed":
            ip(f"route add unreachable default metric 4000 table {table}")
    for name in ("all", *LINKS):
        setting(f"{name}/rp_filter", int(strict_filter))
        setting(f"{name}/arp_ignore", int(routing == "closed"))
        setting(f"{name}/arp_announce", 2 * int(routing == "closed"))
    ip("neigh flush all")
    ip("neigh flush all", inside=True)


STATES = ("up", "k0 down", "k1 down", "k0 without carrier")


def lose(state):
    if state == "k0 without carrier":
        ip("link set k0p down", inside=True)
    elif state != "up":
        ip(f"link set {state.split()[0]} down")
    ip("neigh flush all")
    ip("neigh flush all", inside=True)


def restore(state):
    if state == "k0 without carrier":
        ip("link set k0p up", inside=True)
    elif state != "up":
        ip(f"link set {state.split()[0]} up")
    if state != "up":
        settled()


WAYS = ("group port", "one endpoint", "address", "device")


def udp(address, port, device=None, share=False):
    made = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    made.setblocking(False)
    if share:
        made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if device:
        made.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
    made.bind((address, port))
    return made


def sockets(way, topology):
    """The socket of each path of a receiver."""
    if way == "group port":
        return [udp("0.0.0.0", GROUP_PORT, share=True) for _ in LINKS]
    if way == "one endpoint":
        one = udp("0.0.0.0", 0)
        return [one, one]
    devices = LINKS if way == "device" else (None, None)
    return [udp(address, 0, device) for address, device in zip(topology.receiver, devices)]


def drain(ready):
    while True:
        try:
            yield ready.recvfrom(2048)
        except OSError as error:
            # An ICMP error of an earlier send is not this call's.
            if error.errno in (errno.EAGAIN, errno.ENETDOWN):
                return


def exchange(topology, receivers, answering, sniffers, round_name, tries):
    """Sends for each path of each receiver, and says what became of it."""
    seen = {}
    for r, paths in enumerate(receivers):
        for p, _ in enumerate(paths):
            token = f"{round_name}/{r}/{p}".encode()
            seen[token] = {"error": None, "out": set(), "as": set(), "back": set(), "got": set()}
    asked = {}
    for r, paths in enumerate(receivers):
        for p, asker in enumerate(paths):
            asked.setdefault(asker, set()).add(f"{round_name}/{r}/{p}".encode())

    def serve(until):
        while (left := until - time.monotonic()) > 0:
            everything = [*asked, *answering, *sniffers]
            for ready in select.select(everything, [], [], left)[0]:
                for data, source in drain(ready):
                    if ready in answering:
                        if data in seen:
                            seen[data]["as"].add(source[0])
                            try:
                                ready.sendto(b"re " + data, source)
                            except OSError as error:
                                seen[data]["as"].add(errno.errorcode[error.errno])
                    elif ready in asked:
                        token = data[3:]
                        if token in seen:
                            if token in asked[ready]:
                                who = "got"
                            elif ready in receivers[int(token.split(b"/")[2])]:
                                who = "sibling"
                            else:
                                who = "other"
                            seen[token]["got"].add(who)
                    else:
                        header = 4 * (data[0] & 15)
                        length = struct.unpack("!H", data[2:4])[0]
                        payload = data[header + 8 : length]
                        reply = payload.startswith(b"re ")
                        token = payload[3:] if reply else payload
                        if token in seen:
                            seen[token]["back" if reply else "out"].add(sniffers[ready])

    for _ in range(tries):
        for r, paths in enumerate(receivers):
            for p, asker in enumerate(paths):
                token = f"{round_name}/{r}/{p}".encode()
                try:
                    asker.sendto(token, (topology.publisher[p], PUBLISHER_PORT))
                except OSError as error:
                    seen[token]["error"] = errno.errorcode[error.errno]
        serve(time.monotonic() + BETWEEN)
    serve(time.monotonic() + LAST_WAIT)
    return seen


def text(found):
    def listed(values):
        return "+".join(sorted(values)) or "none"

    error = f" ({found['error']})" if found["error"] else ""
    return (
        f"out {listed(found['out'])}{error} as {listed(found['as'])}, "
        f"back {listed(found['back'])}, {listed(found['got']).replace('none', 'lost')}"
    )


def one_case(topology, way, state, name, number):
    receivers = [sockets(way, topology) for _ in range(2)]
    os.setns(there, os.CLONE_NEWNET)
    answering = [udp(address, PUBLISHER_PORT) for address in topology.publisher]
    os.setns(home, os.CLONE_NEWNET)
    sniffers = {}
    for link in LINKS:
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        sniffer.bind((link, 3))
        sniffer.setblocking(False)
        sniffers[sniffer] = link
    # The sockets are open and have worked before the link is lost.
    exchange(topology, receivers, answering, sniffers, f"{number}/before", 1)
    lose(state)
    found = exchange(topology, receivers, answering, sniffers, f"{number}/after", TRIES)
    for token, seen in found.items():
        _, _, receiver, path = token.decode().split("/")
        print(f"way {name}, receiver {receiver}, path k{path}: {text(seen)}", flush=True)
    for one in {*receivers[0], *receivers[1], *answering, *sniffers}:
        one.close()
    restore(state)


def main():
    ip("link set lo up")
    ip("link set lo up", inside=True)
    number = 0
    for topology in (Apart(), Shared()):
        links_up(topology)
        for routing in ("plain", "policy", "closed"):
            for strict in (False, True):
                for state in STATES:
                    for way in WAYS:
                        # A link that went down has lost its routes.
                        routes(topology, routing, strict)
                        words = "strict filter" if strict else "no filter"
                        name = f"{topology.name}, {routing}, {words}, {state}, {way}"
                        one_case(topology, way, state, name, number)
                        number += 1
        links_gone()
    print(f"ways {number}", flush=True)


main()
