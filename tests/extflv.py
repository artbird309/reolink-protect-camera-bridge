"""Reads Protect's extendedFlv the way the documentation describes it, independently of flv.py's writer."""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass
class ParsedTag:
    kind: int
    ts: int
    body: bytes
    clock: tuple[int, int, int]


def parse(data: bytes) -> list[ParsedTag]:
    assert data[:13] == b"FLV\x01\x07\x00\x00\x00\x09\x00\x00\x00\x00"
    tags, at = [], 13
    while at + 11 <= len(data):
        size = int.from_bytes(data[at + 1:at + 4], "big")
        end = at + 11 + size
        if end + 20 > len(data):
            break  # the capture stopped inside this tag
        assert struct.unpack(">I", data[end:end + 4])[0] == 11 + size
        ts = int.from_bytes(data[at + 4:at + 7], "big") | data[at + 7] << 24
        tags.append(ParsedTag(data[at], ts, data[at + 11:end], struct.unpack(">IIq", data[end + 4:end + 20])))
        at = end + 20
    return tags


def nals(payload: bytes, width: int = 4) -> list[bytes]:
    out, at = [], 0
    while at < len(payload):
        size = int.from_bytes(payload[at:at + width], "big")
        assert size and at + width + size <= len(payload)
        out.append(payload[at + width:at + width + size])
        at += width + size
    return out


def to_annexb(tags: list[ParsedTag]) -> tuple[str, list[bytes]]:
    """(codec, NAL units) of the video, with the parameter sets first."""
    video = [t.body for t in tags if t.kind == 9]
    codec = "hevc" if video[0][0] & 0x0F == 8 else "h264"
    units: list[bytes] = []
    if codec == "hevc":
        assert video[0][:2] == b"\x68\x01"
        for body in video:
            if body[0] == 0x68:
                units += nals(body[2:], 2)
            else:
                assert body[0] in (0x18, 0x28) and body[1] == 1
                units += nals(body[5:])
    else:
        assert video[0][:2] == b"\x17\x00"
        config = video[0][5:]
        sps = int.from_bytes(config[6:8], "big")
        pps = int.from_bytes(config[9 + sps:11 + sps], "big")
        units += [config[8:8 + sps], config[11 + sps:11 + sps + pps]]
        for body in video[1:]:
            assert body[0] in (0x17, 0x27)
            if body[1] == 1:
                units += nals(body[5:])
    return codec, units
