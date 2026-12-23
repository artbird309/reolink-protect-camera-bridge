"""Pushes the camera's streams to Protect. Adapted from g6emu's stream.py (Apache-2.0); modified.

The main stream is always copied. The sub stream is copied too, unless `reencode_sub_h265` is on.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from .baichuan import BaichuanClient
from .feed import STALL_S, Feed, feed_input, ffmpeg, ffmpeg_reading
from .flv import FlvRewriter, Tag
from .probe import StreamInfo, as_h265
from .reolink_feed import ReolinkFeed
from .settings import CHANNELS

LOG = logging.getLogger(__name__)
X265 = ["-c:v", "libx265", "-preset", "ultrafast", "-tune", "zerolatency", "-pix_fmt", "yuv420p",
        "-x265-params", "bframes=0:repeat-headers=1:log-level=error"]
# Without this, ffmpeg takes uneven audio stamps for breaks in the clock and moves the stream forward each time: on a
# Reolink the video ran 7 to 11% fast, away from the detections.
KEEP_TIMES = ["-copyts", "-start_at_zero"]
REREQUEST_GRACE_S = 30.0  # Protect repeats a request while a stream starts; don't restart on each repeat
CAMERA_BUFFERS = {("127.0.0.1", 7448), ("127.0.0.1", 7449)}  # a real camera's idle destinations


def parse_destination(dest: object, controller: str, port: int) -> tuple[str, int] | None:
    """`tcp://host:7550?...` -> (host, port), only for the configured controller and port. Otherwise None."""
    try:
        parts = urlsplit(str(dest))
        found = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme != "tcp" or found in CAMERA_BUFFERS:
        return None  # not streaming: file:///dev/null or the camera's own buffers
    if found != (controller, port):
        LOG.warning("Refused a stream destination that is not the controller's: %s:%s", *found)
        return None
    return controller, port


class Source:
    """The camera: its shared feeds, and what each Protect channel gets from them."""

    def __init__(self, main_url: str, main: StreamInfo, sub_url: str | None = None, sub: StreamInfo | None = None,
                 *, reencode_sub_h265: bool = False, audio: str = "auto",
                 reolink: Callable[[], BaichuanClient] | None = None) -> None:
        if reolink:  # its sound is passed on as it is, or not at all
            main = replace(main, has_audio=main.audio_fits)
            sub = sub and replace(sub, has_audio=sub.audio_fits)

        def feed(url: str, label: str, info: StreamInfo) -> Feed:
            if reolink:
                return ReolinkFeed(reolink(), label, sound=info.has_audio and audio != "none")
            return Feed(url, label, "copy" if audio == "auto" and info.audio_fits else
                        "none" if audio == "none" else "convert")

        self.main_feed, self.main = feed(main_url, "main", main), main
        self.sub_feed, self.sub = (feed(sub_url, "sub", sub), sub) if sub_url and sub else (self.main_feed, main)
        self.reencode_sub = reencode_sub_h265 and self.sub_feed is not self.main_feed and self.sub.codec != "h265"
        self.audio = audio
        self.has_audio = self.main.has_audio and audio != "none"

    def feed_for(self, channel: str) -> Feed:
        return self.main_feed if channel == "video1" else self.sub_feed

    def has_audio_on(self, channel: str) -> bool:
        return self.audio != "none" and self.info_for(channel).has_audio

    def info_for(self, channel: str) -> StreamInfo:
        """What Protect receives on this channel."""
        if channel == "video1":
            return self.main
        return as_h265(self.sub) if self.reencode_sub else self.sub

    def copies(self, channel: str) -> bool:
        return channel == "video1" or not self.reencode_sub

    def command(self, channel: str) -> list[str]:
        video = ["-c:v", "copy"] if self.copies(channel) else [*X265, "-g", str(2 * self.sub.fps)]
        return [ffmpeg(), "-nostdin", "-loglevel", "error", *KEEP_TIMES, *feed_input(1.0), "-map", "0:v:0", "-map",
                "0:a:0?", *video, "-c:a", "copy", "-bsf:a", "aac_adtstoasc", "-f", "flv", "-flvflags",
                "no_duration_filesize", "-"]

    async def snapshot(self, max_width: int = 1920) -> bytes | None:
        command = [ffmpeg(), "-nostdin", "-loglevel", "error", *feed_input(0.5), "-an", "-vf",
                   f"scale='min({max_width},iw)':-2", "-frames:v", "1", "-f", "mjpeg", "-q:v", "4", "-"]
        async with ffmpeg_reading(command, self.main_feed) as (stdout, tail):
            try:
                jpeg = await asyncio.wait_for(stdout.read(), 15)
            except TimeoutError:
                LOG.warning("Snapshot timed out")
                return None
            if not jpeg:
                LOG.warning("Snapshot failed: %s", await tail.text())
            return jpeg or None

    async def close(self) -> None:
        await self.main_feed.close()
        await self.sub_feed.close()


@dataclass(frozen=True)
class Target:
    dest: tuple[str, int]
    tag: Tag


class StreamPusher:
    """One channel: feed -> ffmpeg -> FlvRewriter -> TCP, restarted until stopped."""

    def __init__(self, source: Source, channel: str, target: Target, source_ip: str,
                 now: Callable[[], float] = time.time) -> None:
        self.now = now
        self.source, self.channel, self.target, self.source_ip = source, channel, target, source_ip
        self.rewriter: FlvRewriter | None = None
        self.started_at = time.monotonic()
        self.task = asyncio.create_task(self._run_forever(), name=f"stream-{channel}")

    async def stop(self) -> None:
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)

    async def _run_forever(self) -> None:
        backoff = 2.0
        while True:
            started = time.monotonic()
            try:
                await self._run_once()
            except (OSError, ValueError) as exc:  # TimeoutError and ConnectionError are OSErrors
                LOG.warning("%s stream failed: %s", self.channel, str(exc) or "timed out")
            except Exception:
                LOG.exception("%s stream failed unexpectedly", self.channel)
            backoff = 2.0 if time.monotonic() - started > 60 else backoff
            LOG.info("%s stream restarting in %.0f s", self.channel, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)

    @staticmethod
    async def _drain_back_channel(reader: asyncio.StreamReader) -> None:
        """Protect sends short messages back down the socket; read them until it closes."""
        with contextlib.suppress(OSError):
            while await reader.read(4096):
                pass

    async def _run_once(self) -> None:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(*self.target.dest, local_addr=(self.source_ip, 0)), 5)
        back_channel = asyncio.create_task(self._drain_back_channel(reader))
        try:
            async with ffmpeg_reading(self.source.command(self.channel),
                                      self.source.feed_for(self.channel)) as (stdout, tail):
                info = self.source.info_for(self.channel)
                LOG.info("%s -> %s:%d as %s: %s %dx%d@%d, %s", self.channel, *self.target.dest,
                         self.target.tag.stream_name, info.codec, info.width, info.height, info.fps,
                         "copied" if self.source.copies(self.channel) else "RE-ENCODED")
                rewriter = self.rewriter = FlvRewriter(self.target.tag, self.now)
                sent, first = 0, None
                try:
                    while chunk := await asyncio.wait_for(stdout.read(65536), STALL_S * 1.5):
                        if out := rewriter.feed(chunk):
                            first = first or time.monotonic()
                            writer.write(out)
                            sent += len(out)
                            await asyncio.wait_for(writer.drain(), STALL_S)
                        if back_channel.done():
                            raise ConnectionError("socket closed")
                except ConnectionError as exc:
                    lasted = time.monotonic() - first if first else 0.0
                    raise ConnectionError(f"Protect hung up {lasted:.1f} s after the first data, {sent} bytes sent "
                                          f"({exc})") from None
                raise OSError(f"ffmpeg ended: {await tail.text() or 'no more input'}")
        finally:
            self.rewriter = None
            back_channel.cancel()
            writer.close()
            try:
                with contextlib.suppress(OSError):
                    await asyncio.wait_for(writer.wait_closed(), 2)
            finally:
                writer.transport.abort()  # if it is still waiting to send the rest


class StreamManager:
    """Follows the destinations in ChangeVideoSettings: starts, restarts and stops each channel."""

    def __init__(self, source: Source, *, controller: str, port: int, source_ip: str,
                 now: Callable[[], float] = time.time) -> None:
        self.now = now  # wall clock, corrected to Protect's: events are dated with the same one
        self.source, self.controller, self.port, self.source_ip = source, controller, port, source_ip
        self.pushers: dict[str, StreamPusher] = {}
        self._requested: dict[str, dict[str, Any]] = {}

    def note_requests(self, requests: dict[str, dict[str, Any]]) -> None:
        """Say so, once per change, when Protect asks for a codec or size that the copied stream doesn't have."""
        for channel, wanted in requests.items():
            info = self.source.info_for(channel)
            actual = {"type": info.codec, "width": info.width, "height": info.height}
            different = {key: value for key, value in wanted.items() if value != actual[key]}
            if different and self._requested.get(channel) != different:
                LOG.warning("STREAM MISMATCH on %s: Protect asked for %s; still sending %s %dx%d", channel, different,
                            info.codec, info.width, info.height)
            if wanted:
                self._requested[channel] = different

    def _target(self, channel: str, cfg: dict[str, Any]) -> Target | None:
        serializer = cfg.get("avSerializer")
        if not isinstance(serializer, dict):
            return None
        destinations, parameters = serializer.get("destinations"), serializer.get("parameters")
        name = parameters.get("streamName") if isinstance(parameters, dict) else None
        if not isinstance(destinations, list) or not destinations or not isinstance(name, str) or not name:
            return None
        dest = parse_destination(destinations[0], self.controller, self.port)
        return dest and Target(dest, Tag(name, cfg["streamOrdinal"], cfg["streamId"],
                                         self.source.has_audio_on(channel)))

    async def apply(self, video: dict[str, Any], requested: set[str]) -> None:
        """`video` holds the settings of every channel, `requested` the ones whose destination was in this message."""
        for channel in CHANNELS:
            target, current = self._target(channel, video[channel]), self.pushers.get(channel)
            if current is not None:
                recent = time.monotonic() - current.started_at < REREQUEST_GRACE_S
                if target == current.target and (recent or channel not in requested):
                    continue
                # Gone, moved, or a late repeat: then Protect lost the stream and waits for a new connection.
                await current.stop()
                del self.pushers[channel]
                LOG.info("%s %s by Protect", channel, "restarted" if target else "stopped")
            if target is not None:
                self.pushers[channel] = StreamPusher(self.source, channel, target, self.source_ip, self.now)

    def stream_ms(self, wall_ms: int) -> int | None:
        """The main stream's own clock at `wall_ms`, so an event can be placed on the video."""
        pusher = self.pushers.get("video1")
        clock = pusher.rewriter.clock if pusher and pusher.rewriter else None
        return None if clock is None else int(clock[0] + wall_ms - clock[1])

    async def stop_all(self) -> None:
        await asyncio.gather(*(pusher.stop() for pusher in self.pushers.values()))
        self.pushers.clear()
