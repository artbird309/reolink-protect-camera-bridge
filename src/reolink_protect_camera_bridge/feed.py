"""One camera connection per stream, shared by every reader. Adapted from g6emu's stream.py (Apache-2.0); modified."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shutil
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass

from .flv import AUDIO_RATE
from .probe import CAMERA_INPUT, camera_script, discard
from .redact import error_tail
from .retry import LoginGuard, rtsp_refused

LOG = logging.getLogger(__name__)
RETRY_S, RETRY_MAX_S = 2.0, 60.0  # wait before reconnecting, doubled after each failure
BUSY_RETRY_S = 20.0  # at least this long after a 503: a camera at its viewer limit needs time to free a session
HEALTHY_S = 60.0  # a connection that lasted this long resets the wait
LINGER_S = 10.0  # keep the connection this long after its last reader leaves, for quick restarts
STALL_S = 20.0  # no data for this long means the stream is dead, even if the connection is still open
QUEUE_CHUNKS = 512  # at most 32 MB per reader; one that falls this far behind is cut off and restarts
TS_PACKET = 188
Queue = asyncio.Queue[bytes | None]


def feed_input(look_s: float) -> list[str]:
    """Each reader's ffmpeg gets the feed as MPEG-TS on stdin, starting at a keyframe.

    ffmpeg looks at the first `look_s` seconds. A stream with audio fails to start if none arrives by then.
    """
    return ["-f", "mpegts", "-probesize", "10000000", "-analyzeduration", str(int(look_s * 1_000_000)), "-i", "pipe:0"]


def ffmpeg() -> str:
    return shutil.which("ffmpeg") or "ffmpeg"


class StderrTail:
    """Reads a process's stderr all the time, so a chatty ffmpeg never blocks on a full pipe."""

    def __init__(self, stream: asyncio.StreamReader) -> None:
        self.data = b""
        self.task = asyncio.create_task(self._read(stream))

    async def _read(self, stream: asyncio.StreamReader) -> None:
        while chunk := await stream.read(4096):
            self.data = (self.data + chunk)[-65536:]

    async def text(self) -> str:
        """The last error output. Call it after the process has closed its output."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(asyncio.shield(self.task), 2)
        return error_tail(self.data)


async def stop_ffmpeg(proc: asyncio.subprocess.Process, stderr: StderrTail, grace_s: float = 3.0) -> None:
    """End ffmpeg gracefully. One that reads the camera then sends an RTSP TEARDOWN, which frees the session at once.

    Its stdout is drained meanwhile: asyncio reports an exit only once the pipes close.
    """
    assert (stdout := proc.stdout) is not None

    async def finish() -> None:
        while await stdout.read(65536):
            pass
        await proc.wait()

    try:
        for signal in (proc.terminate, proc.kill):
            with contextlib.suppress(ProcessLookupError):
                signal()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(finish(), grace_s)
                return
    except asyncio.CancelledError:
        discard(proc)
        raise
    finally:
        stderr.task.cancel()


class TsJoiner:
    """Splits an MPEG-TS byte stream into whole packets and finds where a new reader can join.

    A reader that starts mid-GOP cannot be stream-copied, so it starts at a packet marked as a random access
    point (a keyframe with its parameter sets), preceded by the latest PAT and PMT.
    """

    def __init__(self) -> None:
        self.rest = self.pat = self.pmt = b""
        self.pmt_pid = self.video_pid = -1

    def packets(self, data: bytes) -> tuple[bytes, list[bytes]]:
        """The whole packets in what has arrived so far: as one block, and one by one."""
        data = self.rest + data
        if data[:1] != b"\x47":  # resync on the sync byte, or drop everything if there is none
            start = data.find(b"\x47")
            data = data[start:] if start > 0 else b""
        cut = len(data) - len(data) % TS_PACKET
        self.rest = data[cut:]
        packets = [data[i:i + TS_PACKET] for i in range(0, cut, TS_PACKET)]
        for packet in packets:
            pid = self._pid(packet, 1)
            try:
                if pid == 0:
                    section = self._section(packet)  # the first program's PMT PID is at +10
                    self.pmt_pid, self.pat = self._pid(section, 10), packet
                elif pid == self.pmt_pid:
                    self.video_pid, self.pmt = self._find_video(self._section(packet)), packet
            except IndexError:
                LOG.debug("Ignored a malformed PAT or PMT")
        return data[:cut], packets

    @staticmethod
    def _pid(data: bytes, at: int) -> int:
        return (data[at] & 0x1F) << 8 | data[at + 1]

    @staticmethod
    def _section(packet: bytes) -> bytes:
        control = packet[3] >> 4 & 3
        payload = packet[4 + (1 + packet[4] if control & 2 else 0):] if control & 1 else b""
        return payload[1 + payload[0]:]

    @classmethod
    def _find_video(cls, section: bytes) -> int:
        """The PID of the first H.264 or H.265 stream (audio is marked as random access too)."""
        end = min(len(section), 3 + ((section[1] & 0x0F) << 8 | section[2])) - 4  # minus the CRC
        at = 12 + ((section[10] & 0x0F) << 8 | section[11])
        while at + 5 <= end:
            if section[at] in (0x1B, 0x24):
                return cls._pid(section, at + 1)
            at += 5 + ((section[at + 3] & 0x0F) << 8 | section[at + 4])
        return -1

    def is_video(self, data: bytes, at: int) -> bool:
        return self._pid(data, at + 1) == self.video_pid

    def keyframe(self, packet: bytes) -> bool:
        return self._pid(packet, 1) == self.video_pid and bool(packet[3] & 0x20 and packet[4] and packet[5] & 0x40)


@dataclass(frozen=True)
class Ending:
    reason: str
    refused: bool = False  # the camera didn't accept the login
    busy: bool = False


class Feed:
    """One camera connection, opened by the first reader and closed LINGER_S after the last one leaves.

    This one reads RTSP; ReolinkFeed reads port 9000. ffmpeg copies the video, with parameter sets repeated on
    keyframes. Audio is copied, converted to what Protect expects, or left out. When the connection ends every reader
    gets None, and restarts, which opens it again.

    Never two connections at once, not even while one is closing: Reolink allows only two viewers of a main stream,
    and Protect's own ONVIF entry can be the other one.
    """

    def __init__(self, url: str, label: str, audio: str = "convert") -> None:
        self.url, self.label = url, label  # only the label is logged
        self.audio = audio  # copy, convert or none
        self.readers: set[Queue] = set()
        self.joining: set[Queue] = set()  # waiting for the next keyframe
        self.task: asyncio.Task[None] | None = None
        self.lock = asyncio.Lock()  # held from before the connection opens until it has closed
        self.retry_s = RETRY_S
        self.not_before = 0.0
        self.login = LoginGuard()

    def command(self) -> list[str]:
        # pes_payload_size 0: send each audio frame at once, not in blocks that a new reader has to wait for.
        # copyinkf: a Reolink doesn't mark its audio packets as keyframes, and ffmpeg then copies none of them.
        audio = {"copy": ["-map", "0:a:0?", "-c:a", "copy", "-copyinkf:a"], "none": ["-an"],
                 "convert": ["-map", "0:a:0?", "-c:a", "aac", "-ar", str(AUDIO_RATE), "-ac", "1", "-b:a", "32k"]}
        return [ffmpeg(), "-nostdin", "-loglevel", "error", *CAMERA_INPUT, "-map", "0:v:0", "-c:v", "copy",
                "-bsf:v", "dump_extra=freq=keyframe", *audio[self.audio], "-pes_payload_size", "0", "-f", "mpegts",
                "-"]

    def subscribe(self) -> Queue:
        queue: Queue = asyncio.Queue(maxsize=QUEUE_CHUNKS)
        self.readers.add(queue)
        self.joining.add(queue)
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._run(), name=f"feed-{self.label}")
        return queue

    def unsubscribe(self, queue: Queue) -> None:
        self.readers.discard(queue)
        self.joining.discard(queue)

    async def close(self) -> None:
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    def _split(self, joiner: TsJoiner, chunk: bytes) -> tuple[bytes, dict[Queue, bytes]]:
        """This chunk's whole packets, and for each reader joining in it, its part from the keyframe on."""
        data, packets = joiner.packets(chunk)
        if self.joining and joiner.pat and joiner.pmt:
            for i, packet in enumerate(packets):
                if joiner.keyframe(packet):
                    starts = dict.fromkeys(self.joining, joiner.pat + joiner.pmt + b"".join(packets[i:]))
                    self.joining.clear()
                    return data, starts
        return data, {}

    @staticmethod
    def _end(queue: Queue) -> None:
        """Tell a reader the feed is over: after what it has queued, or at once if its queue is full."""
        if queue.full():
            while not queue.empty():
                queue.get_nowait()
        queue.put_nowait(None)

    def _deliver(self, data: bytes, starts: dict[Queue, bytes]) -> None:
        for queue in list(self.readers):
            part = starts.get(queue, b"" if queue in self.joining else data)
            if not part:
                continue
            if queue.full():
                LOG.warning("A reader of the %s feed fell behind; cutting it off", self.label)
                self.unsubscribe(queue)
                self._end(queue)
            else:
                queue.put_nowait(part)

    async def _run(self) -> None:
        try:
            async with self.lock:
                await asyncio.sleep(max(0.0, self.not_before - time.monotonic()))
                await self._stream()
        except Exception:
            LOG.exception("The %s feed failed", self.label)
        finally:
            self._finish()

    def _finish(self) -> None:
        """Send every reader away. The next subscribe() starts a new task."""
        if self.task is asyncio.current_task():
            for queue in self.readers:
                self._end(queue)
            self.readers.clear()
            self.joining.clear()
            self.task = None

    async def _stream(self) -> None:
        """One connection, and how long to wait before the next one."""
        opened = time.monotonic()
        ending = await self._connect()
        if ending is None:
            return
        if time.monotonic() - opened > HEALTHY_S:
            self.retry_s = RETRY_S
            self.login.accepted()
        wait = max(self.retry_s, BUSY_RETRY_S) if ending.busy else self.retry_s
        wait = self.login.wait(ending.refused, wait)
        self.not_before, self.retry_s = time.monotonic() + wait, min(self.retry_s * 2, RETRY_MAX_S)
        LOG.warning("The %s feed ended: %s; not reconnecting for %.0f s", self.label, ending.reason, wait)

    async def _connect(self) -> Ending | None:
        """One connection, from opening to ffmpeg's exit. None: nobody needed it any more."""
        proc = await asyncio.create_subprocess_exec(
            *self.command(), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
        assert proc.stdin is not None and (stdout := proc.stdout) is not None and proc.stderr is not None
        tail = StderrTail(proc.stderr)
        proc.stdin.write(camera_script(self.url))  # a few hundred bytes: always fits the pipe
        proc.stdin.close()
        LOG.info("Camera connection opened: %s", self.label)
        try:
            failure = await self._read(lambda: stdout.read(65536))
            if failure == "":
                failure = await tail.text() or "end of stream"
            self._finish()
        finally:
            await stop_ffmpeg(proc, tail)
            LOG.info("Camera connection closed: %s", self.label)
        if failure is None:
            return None
        return Ending(failure, rtsp_refused(failure), "5XX Server Error" in failure or "503" in failure)

    async def _read(self, more: Callable[[], Awaitable[bytes]]) -> str | None:
        """Hand out the stream until it fails (returns why, or "" if it just ended) or nobody has read it for LINGER_S
        (returns None)."""
        joiner, idle_since = TsJoiner(), time.monotonic()
        video_at = idle_since
        while True:
            try:
                chunk = await asyncio.wait_for(more(), STALL_S)
            except TimeoutError:
                return "no data"
            if not chunk:
                return ""
            data, starts = self._split(joiner, chunk)
            self._deliver(data, starts)
            # Sound can go on without video, for example after the camera's clock was set back.
            if any(joiner.is_video(data, at) for at in range(0, len(data), TS_PACKET)):
                video_at = time.monotonic()
            elif time.monotonic() - video_at > STALL_S:
                return "no video"
            if self.readers:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since > LINGER_S:
                return None


async def _pump(queue: Queue, stdin: asyncio.StreamWriter) -> None:
    """Copy a feed into one reader's ffmpeg; closing its stdin when the feed ends makes it exit."""
    try:
        while (chunk := await queue.get()) is not None:
            stdin.write(chunk)
            await stdin.drain()
    except ConnectionError:
        pass
    finally:
        stdin.close()


@contextlib.asynccontextmanager
async def ffmpeg_reading(command: list[str],
                         feed: Feed) -> AsyncGenerator[tuple[asyncio.StreamReader, StderrTail], None]:
    """Run ffmpeg on a feed; yields its stdout and error tail, and always stops it afterwards."""
    proc = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    tail, queue = StderrTail(proc.stderr), feed.subscribe()
    pump = asyncio.create_task(_pump(queue, proc.stdin))
    try:
        yield proc.stdout, tail
    finally:
        feed.unsubscribe(queue)
        pump.cancel()
        await stop_ffmpeg(proc, tail)
