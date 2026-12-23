"""H.264-in-FLV clean-ups that Protect's ingest needs, adapted from Keystone's aiport_flv.py (Apache-2.0).

Copied from g6emu, not modified apart from this line."""

from __future__ import annotations

import struct
from collections.abc import Iterator

AVC_CODEC_ID = 7
_STRIPPED_NAL_TYPES = frozenset({6, 9})  # SEI and AUD


def normalize_avc_sequence_header(data: bytes) -> bytes:
    """Canonicalize FLV AVC sequence headers to single-SPS / single-PPS for Protect ms.

    Protect's EvoStream ``InitializeRTMPVideoCapabilities`` assumes exactly 1 SPS and
    1 PPS in ``AVCDecoderConfigurationRecord``; cameras or relays (e.g. Scrypted Nest)
    that emit duplicate SPS/PPS entries or trailing profile-extension bytes cause it to
    misread the PPS length and drop the ingest connection.
    """
    if len(data) < 13 or data[0] != 0x17 or data[1] != 0x00 or data[5] != 0x01:
        return data
    pos = 10
    num_sps = data[pos] & 0x1F
    pos += 1
    if num_sps < 1:
        return data
    sps_list: list[bytes] = []
    for _ in range(num_sps):
        if pos + 2 > len(data):
            return data
        sps_len = (data[pos] << 8) | data[pos + 1]
        pos += 2
        if pos + sps_len > len(data):
            return data
        sps_list.append(data[pos : pos + sps_len])
        pos += sps_len
    if pos >= len(data):
        return data
    num_pps = data[pos]
    pos += 1
    if num_pps < 1:
        return data
    pps_list: list[bytes] = []
    for _ in range(num_pps):
        if pos + 2 > len(data):
            return data
        pps_len = (data[pos] << 8) | data[pos + 1]
        pos += 2
        if pos + pps_len > len(data):
            return data
        pps_list.append(data[pos : pos + pps_len])
        pos += pps_len
    if num_sps == 1 and num_pps == 1 and pos == len(data):
        return data
    sps0 = sps_list[0]
    pps0 = pps_list[0]
    return (
        data[:10]
        + b"\xe1"
        + struct.pack(">H", len(sps0))
        + sps0
        + b"\x01"
        + struct.pack(">H", len(pps0))
        + pps0
    )


def _avc_nal_units(data: bytes, pos: int, end: int, length_size: int) -> Iterator[tuple[int, int, int]]:
    """Yield the start, end and type of each length-prefixed NAL unit."""
    if end > len(data):
        raise ValueError("Truncated AVC NALU payload")
    while pos < end:
        header = pos + length_size
        size = int.from_bytes(data[pos:header], "big")
        next_pos = header + size
        if not size or next_pos > end:
            raise ValueError("Invalid AVC NAL unit length")
        yield pos, next_pos, data[header] & 0x1F
        pos = next_pos


def strip_avc_aux_nalus(data: bytes, *, nal_length_size: int = 4) -> bytes | None:
    """Remove SEI and AUD from an FLV AVC NALU payload for Protect live view.

    Preserve the FLV video header and all other length-prefixed NAL units verbatim.
    Return the original payload for clean or malformed data, or None when only
    SEI and AUD were present.
    """
    if (
        len(data) < 5
        or data[0] & 0x0F != AVC_CODEC_ID
        or data[1] != 0x01
        or nal_length_size not in (1, 2, 3, 4)
    ):
        return data

    keep_from = 5
    kept: list[bytes] | None = None
    try:
        for pos, nal_end, kind in _avc_nal_units(data, 5, len(data), nal_length_size):
            if kind in _STRIPPED_NAL_TYPES:
                if kept is None:
                    kept = []
                if keep_from < pos:
                    kept.append(data[keep_from:pos])
                keep_from = nal_end
    except ValueError:
        return data

    if kept is None:
        return data
    if keep_from < len(data):
        kept.append(data[keep_from:])
    return data[:5] + b"".join(kept) if kept else None
