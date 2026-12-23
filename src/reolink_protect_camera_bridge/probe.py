"""Reads a stream's codec, size and frame rate with ffprobe, so nothing about the camera is hardcoded."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import shutil
from dataclasses import dataclass, replace
from fractions import Fraction
from typing import Any

from .config import StreamOverride
from .flv import AUDIO_RATE
from .redact import error_tail

PROBE_S = 10  # long enough to see two keyframes up to 5 s apart
MAX_OUTPUT = 4 << 20
CODECS = {"h264": "h264", "hevc": "h265"}


class ProbeError(RuntimeError):
    pass


@dataclass(frozen=True)
class StreamInfo:
    codec: str  # h264 or h265, as Protect names them
    width: int
    height: int
    fps: int
    has_audio: bool = False
    keyframe_s: float | None = None  # None: fewer than two keyframes seen while probing
    audio_fits: bool = False  # already what Protect expects, so it can be copied


# The camera's address holds its login, and any user on the host can read a command line. So ffmpeg and ffprobe get the
# address on stdin instead, as a one-line playlist for the concat demuxer.
CAMERA_INPUT = ["-f", "concat", "-safe", "0", "-protocol_whitelist", "pipe,rtsp,rtp,udp,tcp", "-i", "pipe:0"]


def camera_script(url: str) -> bytes:
    """What to write to stdin for CAMERA_INPUT."""
    if re.search(r"[\s'\\]", url):
        raise ValueError("a camera address can't hold spaces, quotes or backslashes; they must be percent-encoded")
    return f"ffconcat version 1.0\nfile '{url}'\noption rtsp_transport tcp\noption timeout 10000000\n".encode()


def _rate(value: object) -> float:
    try:
        return float(Fraction(str(value)))
    except (ValueError, ZeroDivisionError):
        return 0.0


def parse_probe(data: dict[str, Any], override: StreamOverride = StreamOverride()) -> StreamInfo:
    streams = data.get("streams") or []
    video = next((s for s in streams if s.get("codec_type") == "video"), None)
    if video is None:
        raise ProbeError("no video stream found")
    codec = override.codec or CODECS.get(str(video.get("codec_name")))
    if codec is None:
        raise ProbeError(f"unsupported video codec {video.get('codec_name')!r}; only H.264 and H.265 can be copied")
    # avg_frame_rate is 0/0 on some RTSP streams and r_frame_rate can be a clock rate: take the first sane one.
    rates = (_rate(video.get("avg_frame_rate")), _rate(video.get("r_frame_rate")))
    fps = override.fps or next((round(r) for r in rates if 0.5 < r <= 120), 0)
    width, height = override.width or int(video.get("width") or 0), override.height or int(video.get("height") or 0)
    if not (width and height and fps):
        raise ProbeError(f"incomplete stream details ({width}x{height} at {fps} fps); set them under overrides")
    audio = next((s for s in streams if s.get("codec_type") == "audio"), None)
    return StreamInfo(codec, width, height, fps, audio is not None, keyframe_interval(data.get("packets") or []),
                      audio is not None and _fits(audio))


def _fits(audio: dict[str, Any]) -> bool:
    """Whether this is AAC-LC, 16 kHz, mono: what real UniFi cameras send."""
    return (audio.get("codec_name"), audio.get("profile"), str(audio.get("sample_rate")), audio.get("channels")) == (
        "aac", "LC", str(AUDIO_RATE), 1)


def keyframe_interval(packets: list[dict[str, Any]]) -> float | None:
    """The longest gap between video keyframes."""
    times = [float(p["pts_time"]) for p in packets
             if p.get("codec_type") == "video" and "K" in str(p.get("flags")) and "pts_time" in p]
    gaps = [later - earlier for earlier, later in zip(times, times[1:], strict=False)]
    return round(max(gaps), 2) if gaps else None


def discard(proc: asyncio.subprocess.Process) -> None:
    """Kills a program and closes its pipes. asyncio reports an exit only once all output is read, so without closing
    them a wait for the exit could last forever."""
    with contextlib.suppress(ProcessLookupError):
        proc.kill()
    proc._transport.close()  # ty: ignore[missing-attribute]


async def kill(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        discard(proc)
        await proc.wait()


async def _read(stream: asyncio.StreamReader) -> bytes:
    data = bytearray()
    while chunk := await stream.read(1 << 16):
        data += chunk
        if len(data) > MAX_OUTPUT:
            raise ProbeError("the camera made ffprobe report too much")
    return bytes(data)


async def probe(url: str, override: StreamOverride = StreamOverride(), *, timeout_s: float = 45) -> StreamInfo:
    """Watches the stream for PROBE_S over one connection, which is closed again before this returns."""
    proc = await asyncio.create_subprocess_exec(
        shutil.which("ffprobe") or "ffprobe", "-v", "error", *CAMERA_INPUT,
        "-read_intervals", f"%+{PROBE_S}", "-show_entries",
        "stream=codec_type,codec_name,width,height,avg_frame_rate,r_frame_rate,profile,sample_rate,channels"
        ":packet=codec_type,pts_time,flags", "-of", "json",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        assert proc.stdin and proc.stdout and proc.stderr
        async with asyncio.timeout(timeout_s):
            with contextlib.suppress(ConnectionError):
                proc.stdin.write(camera_script(url))
                await proc.stdin.drain()
            proc.stdin.close()
            out, err = await asyncio.gather(_read(proc.stdout), _read(proc.stderr))
            await proc.wait()
    except TimeoutError:
        raise ProbeError("ffprobe timed out") from None
    finally:
        await kill(proc)
    if proc.returncode:
        raise ProbeError(error_tail(err) or "ffprobe failed")
    return parse_probe(json.loads(out), override)


def as_h265(info: StreamInfo) -> StreamInfo:
    return replace(info, codec="h265")
