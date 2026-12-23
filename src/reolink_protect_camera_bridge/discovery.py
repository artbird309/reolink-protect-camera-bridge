"""UDP 10001 discovery responder, adapted from Keystone's discovery.py via g6emu (Apache-2.0); modified.

Keystone may run on the same host, and it binds 0.0.0.0:10001. A second wildcard socket would compete with it for
unicast packets. So this binds one socket per destination address instead: our own IP, the multicast group, and the
broadcast addresses. Linux then gives each program its own unicast, and a copy of every broadcast and multicast.
"""

from __future__ import annotations

import asyncio
import fcntl
import ipaddress
import logging
import socket
import struct
import time
from collections.abc import Callable

from . import tlv
from .identity import Identity
from .profiles import Profile

LOG = logging.getLogger(__name__)
PORT = 10001
GROUP = "233.89.188.1"
_SIOCGIFADDR, _SIOCGIFBRDADDR, _SIOCGIFNETMASK = 0x8915, 0x8919, 0x891B


def parse_query(wire: bytes, mac: bytes) -> int | None:
    """The command to answer (0 = scan, 4 = query for our MAC), or None to ignore the packet."""
    if not 4 <= len(wire) <= 64:
        return None
    version, command, length = tlv.HEADER.unpack_from(wire)
    if version != 1 or len(wire) != 4 + length:
        return None
    if command == 0 and length == 0:
        return 0
    return 4 if command == 4 and wire[4:] == mac else None


def broadcast_address(ip: str) -> str | None:
    """The subnet broadcast address of the interface whose subnet holds `ip`."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            request = struct.pack("256s", name.encode()[:15])
            try:
                primary, broadcast, mask = (
                    socket.inet_ntoa(fcntl.ioctl(sock.fileno(), code, request)[20:24])
                    for code in (_SIOCGIFADDR, _SIOCGIFBRDADDR, _SIOCGIFNETMASK))
            except OSError:
                continue
            network = ipaddress.IPv4Network((primary, mask), strict=False)
            if ipaddress.IPv4Address(ip) in network and broadcast != "0.0.0.0":
                return broadcast
    return None


class Responder(asyncio.DatagramProtocol):
    def __init__(self, profile: Profile, identity: Identity, *, ip: str, hostname: str, controller: str,
                 is_online: Callable[[], bool] = lambda: True, port: int = PORT) -> None:
        self.profile, self.identity, self.hostname, self.controller = profile, identity, hostname, controller
        self.ip, self.port, self.is_online = ip, port, is_online
        self.mac = tlv.mac_bytes(identity.mac)
        self.started = time.monotonic()
        self.transports: list[asyncio.DatagramTransport] = []  # the first is bound to our IP and sends all replies
        self.answered = 0

    def build(self, command: int) -> bytes:
        return tlv.encode(command, self.profile.discovery_fields(
            mac=self.mac, ip=socket.inet_aton(self.ip), uptime=int(time.monotonic() - self.started),
            hostname=self.hostname, adopted=self.identity.adopted, guid=self.identity.guid))

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        command = parse_query(data, self.mac)
        if command is None or addr[0] != self.controller or not self.transports or not self.is_online():
            return
        if not self.answered:
            LOG.info("First discovery query from the console; answering as %s", self.profile.model)
        self.answered += 1
        self.transports[0].sendto(self.build(command), addr)

    def announce(self, port: int) -> None:
        """One unsolicited reply straight to the console, for networks where its broadcasts don't arrive."""
        self.transports[0].sendto(self.build(0), (self.controller, port))

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        for address in dict.fromkeys((self.ip, GROUP, "255.255.255.255", broadcast_address(self.ip))):
            if address is None:
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            try:
                sock.bind((address, self.port))
                if address == GROUP:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    socket.inet_aton(GROUP) + socket.inet_aton(self.ip))
            except OSError as exc:
                sock.close()
                if address == self.ip:
                    raise
                LOG.warning("Discovery is not listening on %s: %s", address, exc.strerror)
                continue
            transport, _ = await loop.create_datagram_endpoint(lambda: self, sock=sock)
            self.transports.append(transport)

    def close(self) -> None:
        for transport in self.transports:
            transport.close()
        self.transports.clear()
