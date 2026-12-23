"""Plain FLV from ffmpeg -> the "extendedFlv" that Protect ingests.

Adapted from g6emu's stream.py (Apache-2.0; modified). Its framing follows Keystone's aiport_flv.py (Apache-2.0) and
the clock-sync parts of reolink-unifi-protect's clock_sync.py and hevc_flv.py (MIT, see NOTICE).

- FLV header flags byte = 7;
- every tag is followed by its previous-tag size and a 16-byte trailer (clock rate u32, composition offset u32,
  decode timestamp u64 in that clock);
- onMetaData is the AMF0 object a real camera sends (streamName, channelId, streamId, ...);
- H.264 uses legacy AVC tags with one SPS/PPS and no SEI/AUD units; H.265 uses codec id 8 (hevc.py);
- an onClockSync script tag every few seconds ties stream time to wall-clock time.
"""

from __future__ import annotations

import struct
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from .avc import normalize_avc_sequence_header, strip_avc_aux_nalus
from .hevc import transform_video

AUDIO, VIDEO, SCRIPT = 0x08, 0x09, 0x12
AUDIO_RATE = 16_000  # AAC-LC 16 kHz mono, what real UniFi cameras send
CLOCKRATE = {VIDEO: 90_000, AUDIO: AUDIO_RATE, SCRIPT: 1_000}
CLOCK_SYNC_INTERVAL_S = 5.0
TS_WRAP_MS = round((1 << 33) / 90)
CLOCK_WINDOW_S = 60
STAMPS_BACK_MS = 5000
TRAILER = struct.Struct(">IIq")
OUT_HEADER = b"FLV\x01\x07\x00\x00\x00\x09" + bytes(4)


@dataclass(frozen=True)
class Tag:
    """How Protect files a stream: the onMetaData fields that come from ChangeVideoSettings."""

    stream_name: str
    channel_id: int  # streamOrdinal
    stream_id: int
    has_audio: bool


def _key(name: str) -> bytes:
    raw = name.encode()
    return struct.pack(">H", len(raw)) + raw


def _value(value: object) -> bytes:
    if isinstance(value, bool):
        return b"\x01" + bytes([value])
    if isinstance(value, int | float):
        return b"\x00" + struct.pack(">d", float(value))
    return b"\x02" + _key(str(value))


def script_payload(name: str, fields: dict[str, object]) -> bytes:
    return _value(name) + b"\x03" + b"".join(_key(k) + _value(v) for k, v in fields.items()) + b"\x00\x00\x09"


def metadata(tag: Tag) -> bytes:
    audio = {"audioBandwidth": 32000, "audioChannels": 1, "audioFrequency": AUDIO_RATE} if tag.has_audio else {}
    return script_payload("onMetaData", {
        **audio, "channelId": tag.channel_id, "extendedFormat": True, "hasAudio": tag.has_audio, "hasVideo": True,
        "streamId": tag.stream_id, "streamName": tag.stream_name})


def build_tag(tag_type: int, payload: bytes, ts_ms: int) -> bytes:
    ts = max(0, ts_ms) & 0xFFFFFFFF
    size, rate = len(payload), CLOCKRATE[tag_type]
    header = (bytes([tag_type]) + size.to_bytes(3, "big") + (ts & 0xFFFFFF).to_bytes(3, "big")
              + bytes([ts >> 24, 0, 0, 0]))
    return header + payload + struct.pack(">I", 11 + size) + TRAILER.pack(rate, 0, ts * rate // 1000)


class StreamClock:
    """When the pictures were taken, on the wall clock.

    A camera can hold its video back, and not always equally long: 0.2 to 1 s on a Reolink's RTSP. So a picture's
    arrival says little, but its time stamp is steady. The pictures that were held up least, over the last minute, tie
    the two.
    """

    def __init__(self, now: Callable[[], float], steady: Callable[[], float]) -> None:
        self.now, self.steady = now, steady
        self.least: deque[tuple[int, float]] = deque()  # (second, the smallest delay in it), oldest first
        self.delay: float | None = None

    def arrived(self, ts: int) -> None:
        at = self.steady()
        delay, second = at * 1000 - ts, int(at)
        if self.delay is not None and delay - self.delay > STAMPS_BACK_MS:
            self.least.clear()  # the time stamps themselves went back
        if self.least and self.least[-1][0] == second:
            self.least[-1] = second, min(delay, self.least[-1][1])
        else:
            self.least.append((second, delay))
        while self.least[0][0] < second - CLOCK_WINDOW_S:
            self.least.popleft()
        self.delay = min(found for _, found in self.least)

    def wall_ms(self, ts: int) -> float:
        return ts + (self.delay or 0.0) + (self.now() - self.steady()) * 1000


class FlvRewriter:
    """Incremental converter: feed() takes any slice of ffmpeg's output and returns what to send."""

    def __init__(self, tag: Tag, now: Callable[[], float] = time.time,
                 steady: Callable[[], float] = time.monotonic) -> None:
        self.tag, self.now = tag, now
        self.times = StreamClock(now, steady)
        self.synced: float | None = None  # wall clock minus stream clock, as last sent
        self.buf = bytearray()
        self.header_done = False
        self.last_sync: float | None = None
        self.last_ts: int | None = None
        self.stream_ms = 0  # without the places where ffmpeg's times start again
        self.nal_length_size = 4
        self.hevc_state: dict[str, bool] = {}
        self.clock: tuple[int, float] | None = None  # latest (stream ms, wall ms): dates smart detections later

    def _video(self, payload: bytes) -> list[bytes]:
        if payload and payload[0] & 0x80:  # ffmpeg's Enhanced-RTMP H.265
            return transform_video(payload, self.hevc_state)
        if payload[:2] == b"\x17\x00":  # AVC sequence header
            if len(payload) >= 10 and payload[5] == 0x01:
                self.nal_length_size = (payload[9] & 0x03) + 1
            return [normalize_avc_sequence_header(payload)]
        cleaned = strip_avc_aux_nalus(payload, nal_length_size=self.nal_length_size)
        return [] if cleaned is None else [cleaned]

    def _sync_due(self, now: float, difference: float) -> bool:
        if self.last_sync is None or self.synced is None or not 0 <= now - self.last_sync < CLOCK_SYNC_INTERVAL_S:
            return True
        return now - self.last_sync >= 1 and abs(difference - self.synced) > 100  # the first ones can be well off

    def _step(self, ts: int) -> int:
        """How far the stream went on since the last tag."""
        if self.last_ts is None:
            return ts
        step = (ts - self.last_ts + (1 << 30)) % (1 << 31) - (1 << 30)  # ffmpeg's 31 bits start again after 24.8 days
        if abs(step) > 1 << 26:
            # After 26.5 hours the 33 bits of the MPEG-TS feed start again, and ffmpeg then adds that time again. Both
            # can also happen at once.
            step -= TS_WRAP_MS if step > 0 else -TS_WRAP_MS
        return step

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = bytearray()
        if not self.header_done:
            if len(self.buf) < 13:
                return b""
            if self.buf[:3] != b"FLV":
                raise ValueError("ffmpeg's output is not FLV")
            del self.buf[:13]
            out += OUT_HEADER
            self.header_done = True
        while len(self.buf) >= 15:
            size = int.from_bytes(self.buf[1:4], "big")
            if len(self.buf) < 15 + size:
                break
            tag_type = self.buf[0]
            ts = int.from_bytes(self.buf[4:7], "big") | self.buf[7] << 24
            self.stream_ms += self._step(ts)
            self.last_ts = ts
            ts = max(0, self.stream_ms)
            payload = bytes(self.buf[11:11 + size])
            del self.buf[:15 + size]
            if tag_type == SCRIPT:
                bodies = [metadata(self.tag)] if b"onMetaData" in payload else []
            elif tag_type == VIDEO:
                bodies = self._video(payload)
            else:
                # When it copies AAC, ffmpeg first writes a sequence header without the codec configuration, and the
                # real one after it. Protect would take the empty one as the audio format, so it is left out.
                empty_config = payload[1:2] == b"\x00" and len(payload) < 4
                bodies = [payload] if tag_type == AUDIO and not empty_config else []
            if not bodies:
                continue
            now = self.now()
            if tag_type == VIDEO or (tag_type == AUDIO and self.times.delay is None):
                self.times.arrived(ts)
            wall = self.times.wall_ms(ts)
            if tag_type != SCRIPT and self._sync_due(now, wall - ts):
                out += build_tag(SCRIPT, script_payload("onClockSync", {
                    "streamClock": ts, "streamClockBase": 0, "wallClock": wall}), ts)
                self.last_sync, self.synced = now, wall - ts
            if tag_type == VIDEO:
                self.clock = (ts, wall)
            for body in bodies:
                out += build_tag(tag_type, body, ts)
        return bytes(out)
