"""Packs the pictures and sound of a Reolink's own protocol into MPEG-TS, the format every reader of a feed gets.

ffmpeg can't do this: the stream has no container, and the camera's time stamps would be lost on the way.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator

from .baichuan import BaichuanError, Picture, Sound

LOG = logging.getLogger(__name__)
PMT_PID, VIDEO_PID, AUDIO_PID = 0x1000, 0x100, 0x101
STREAM_TYPE = {"h264": 0x1B, "h265": 0x24}
AAC = 0x0F
START_US = 1_000_000  # the time stamp of the first picture
MAX_STEP_US = 10_000_000
SOUND_WAIT_S = 3.0  # how long the first picture waits to see whether there is sound
SOUND_CHANGED_S = 10.0  # sound that is gone, or back, for this long has been switched off or on
SOUND_OFF_US = 300_000  # how far the sound may be from the video before it is moved or left out
ADTS_RATES = (96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350)


def crc32(data: bytes) -> bytes:
    """The checksum of MPEG tables. It is not zlib's: the bits go the other way."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = (crc << 1 ^ (0x04C11DB7 if crc & 0x80000000 else 0)) & 0xFFFFFFFF
    return crc.to_bytes(4, "big")


def _table(table_id: int, body: bytes) -> bytes:
    section = bytes([table_id]) + (0xB000 | len(body) + 9).to_bytes(2, "big") + b"\x00\x01\xc1\x00\x00" + body
    return b"\x00" + section + crc32(section)


def _time(prefix: int, ticks: int) -> bytes:
    """A 33-bit time in the five bytes of a PES header."""
    return bytes([prefix << 4 | ticks >> 29 & 0x0E | 1, ticks >> 22 & 0xFF, ticks >> 14 & 0xFE | 1, ticks >> 7 & 0xFF,
                  ticks << 1 & 0xFE | 1])


def adts_frames(data: bytes) -> Iterator[tuple[bytes, int, int]]:
    """The AAC frames in `data`, each with its sample rate and channel count. Stops at anything else."""
    pos = 0
    while pos + 7 <= len(data) and data[pos] == 0xFF and data[pos + 1] & 0xF6 == 0xF0:
        size = (data[pos + 3] & 3) << 11 | data[pos + 4] << 3 | data[pos + 5] >> 5
        rate = data[pos + 2] >> 2 & 15
        if size < 8 or pos + size > len(data) or rate >= len(ADTS_RATES):
            return
        yield data[pos:pos + size], ADTS_RATES[rate], (data[pos + 2] & 1) << 2 | data[pos + 3] >> 6
        pos += size


class TsMuxer:
    """pack() turns one picture or piece of sound into whole TS packets.

    The tables say whether there is sound. It has to be true: a reader's ffmpeg gives no video either while it waits for
    sound that was announced. So this first looks whether sound arrives, and ends the connection if that changes.
    """

    def __init__(self, audio_rate: int | None) -> None:
        self.audio_rate = audio_rate  # only mono sound of this rate is passed on; None: no sound
        self.counters = {0: 0, PMT_PID: 0, VIDEO_PID: 0, AUDIO_PID: 0}
        self.codec: str | None = None
        self.stamp = 0
        self.arrived = 0.0
        self.video_us: int | None = None
        self.sound_us: float | None = None
        self.refused_sound = False
        self.has_sound = None if audio_rate else False  # None: not known yet
        self.held: list[tuple[Picture | Sound, float]] = []
        self.began: float | None = None
        self.heard: tuple[float, float] | None = None  # when usable sound began, and when it last arrived

    def pack(self, media: Picture | Sound, at: float) -> bytes:
        """`at` is when it arrived, in seconds on a steady clock."""
        if self.audio_rate is not None:
            self._listen(media, at)
            if self.has_sound is None:
                self.held.append((media, at))
                return b""
        ready, self.held = [*self.held, (media, at)], []
        return b"".join(self._sound(m.data) if isinstance(m, Sound) else self._picture(m, t) for m, t in ready)

    def _listen(self, media: Picture | Sound, at: float) -> None:
        self.began = at if self.began is None else self.began
        if isinstance(media, Sound):
            if self._usable(media.data):
                since = self.heard[0] if self.heard and at - self.heard[1] < 1 else at
                self.heard = since, at
            elif not self.refused_sound:
                self.refused_sound = True
                LOG.warning("The camera's sound on port 9000 is not %d Hz mono AAC, so it is left out", self.audio_rate)
        if self.has_sound is None:
            if self.heard or at - self.began > SOUND_WAIT_S:
                self.has_sound = self.heard is not None
        elif self.has_sound and self.heard and at - self.heard[1] > SOUND_CHANGED_S:
            raise BaichuanError("the camera's sound stopped, so the stream starts again without it")
        elif not self.has_sound and self.heard and self.heard[1] - self.heard[0] > SOUND_CHANGED_S:
            raise BaichuanError("the camera has sound now, so the stream starts again with it")

    def _usable(self, data: bytes) -> bool:
        return next(((rate, channels) for _, rate, channels in adts_frames(data)), None) == (self.audio_rate, 1)

    def _picture(self, picture: Picture, at: float) -> bytes:
        if picture.codec not in STREAM_TYPE or (self.codec is None and not picture.key):
            return b""
        if self.video_us is None:
            self.video_us = START_US
        else:
            step = (picture.stamp - self.stamp) & 0xFFFFFFFF  # the camera's 32 bits start again every 71.6 minutes
            if not 0 < step <= MAX_STEP_US:  # its clock was set: go by the arrival times for once
                step = min(max(1000, round((at - self.arrived) * 1_000_000)), MAX_STEP_US)
            self.video_us += step
        self.stamp, self.arrived = picture.stamp, at
        tables = b""
        if picture.key:
            self.codec = picture.codec
            tables = self._tables()
        ticks = self._ticks(self.video_us)
        # PCR and the mark for a picture that a reader can start at.
        adaptation = bytes([0x50 if picture.key else 0x10]) + (ticks << 15 | 0x7E00).to_bytes(6, "big")
        return tables + self._pes(VIDEO_PID, 0xE0, ticks, picture.data, adaptation)

    def _sound(self, data: bytes) -> bytes:
        """Sound has no time stamps: it is placed by its length, and kept near the pictures it arrives with."""
        if not self.has_sound or self.video_us is None:
            return b""
        out = b""
        for frame, rate, channels in adts_frames(data):
            if (rate, channels) != (self.audio_rate, 1):
                break
            off = 0.0 if self.sound_us is None else self.video_us - self.sound_us
            if self.sound_us is None or off > SOUND_OFF_US:
                self.sound_us = float(self.video_us)
            elif off < -SOUND_OFF_US:
                continue  # too much sound: leave some out until the video has caught up
            out += self._pes(AUDIO_PID, 0xC0, self._ticks(round(self.sound_us)), frame, b"\x40")
            self.sound_us += 1024 * 1_000_000 / rate + min(max(off / 50, -1000), 1000)
        return out

    @staticmethod
    def _ticks(us: int) -> int:
        return us * 9 // 100 & 0x1FFFFFFFF

    def _tables(self) -> bytes:
        streams = bytes([STREAM_TYPE[self.codec or ""]]) + (0xE000 | VIDEO_PID).to_bytes(2, "big") + b"\xf0\x00"
        if self.has_sound:
            streams += bytes([AAC]) + (0xE000 | AUDIO_PID).to_bytes(2, "big") + b"\xf0\x00"
        pat = _table(0, b"\x00\x01" + (0xE000 | PMT_PID).to_bytes(2, "big"))
        pmt = _table(2, (0xE000 | VIDEO_PID).to_bytes(2, "big") + b"\xf0\x00" + streams)
        return b"".join(self._header(pid, True, 0x10) + table.ljust(184, b"\xff")
                        for pid, table in ((0, pat), (PMT_PID, pmt)))

    def _header(self, pid: int, first: bool, control: int) -> bytes:
        count = self.counters[pid]
        self.counters[pid] = count + 1 & 15
        return bytes([0x47, (0x40 if first else 0) | pid >> 8, pid & 0xFF, control | count])

    def _pes(self, pid: int, stream_id: int, ticks: int, data: bytes, adaptation: bytes) -> bytes:
        size = len(data) + 8
        pes = (b"\x00\x00\x01" + bytes([stream_id]) + (size if size <= 0xFFFF else 0).to_bytes(2, "big")
               + b"\x80\x80\x05" + _time(2, ticks) + data)
        room = 183 - len(adaptation)
        if len(pes) < room:
            adaptation = adaptation.ljust(183 - len(pes), b"\xff")
            room = len(pes)
        out = [self._header(pid, True, 0x30) + bytes([len(adaptation)]) + adaptation + pes[:room]]
        whole_end = room + (len(pes) - room) // 184 * 184
        out += [self._header(pid, False, 0x10) + pes[at:at + 184] for at in range(room, whole_end, 184)]
        if rest := pes[whole_end:]:
            fill = 183 - len(rest)
            stuffing = bytes([fill]) + (b"\x00" + b"\xff" * (fill - 1) if fill else b"")
            out.append(self._header(pid, False, 0x30) + stuffing + rest)
        return b"".join(out)
