"""Ubiquiti discovery v1 packet format: a 4-byte header followed by type-length-value fields.

From g6emu (Apache-2.0); modified: the parts only its probe tool needs are removed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

HEADER = struct.Struct(">BBH")  # version, command, payload length
FIELD = struct.Struct(">BH")  # type, value length


class T(IntEnum):
    HWADDR = 0x01
    IPINFO = 0x02  # MAC (6 B) + IPv4 (4 B)
    FW_VERSION = 0x03
    UPTIME = 0x0A  # seconds, big-endian u32
    HOSTNAME = 0x0B
    PLATFORM = 0x0C  # display model, e.g. "UVC G5 Turret Ultra"
    SYSID = 0x10  # little-endian u16, e.g. 0xa59c
    DEFAULT = 0x17  # 1 = factory default / unadopted
    GUID = 0x20  # ASCII UUID
    PRIMARY_ADDRESS = 0x2F  # MAC + IPv4, required by Protect 7.4+


@dataclass(frozen=True)
class Packet:
    version: int
    command: int
    fields: list[tuple[int, bytes]]

    def get(self, kind: int) -> bytes | None:
        return next((value for t, value in self.fields if t == kind), None)


def encode(command: int, fields: list[tuple[int, bytes]], *, version: int = 1) -> bytes:
    payload = b"".join(FIELD.pack(kind, len(value)) + value for kind, value in fields)
    return HEADER.pack(version, command, len(payload)) + payload


def decode(packet: bytes) -> Packet:
    if len(packet) < HEADER.size:
        raise ValueError("packet shorter than header")
    version, command, length = HEADER.unpack_from(packet)
    end = min(len(packet), HEADER.size + length)
    fields: list[tuple[int, bytes]] = []
    pos = HEADER.size
    while pos + FIELD.size <= end:
        kind, size = FIELD.unpack_from(packet, pos)
        pos += FIELD.size
        fields.append((kind, packet[pos:pos + size]))
        pos += size
    return Packet(version, command, fields)


def mac_bytes(mac: str) -> bytes:
    cleaned = mac.replace(":", "").replace("-", "").strip()
    if len(cleaned) != 12:
        raise ValueError(f"invalid MAC: {mac!r}")
    return bytes.fromhex(cleaned)
