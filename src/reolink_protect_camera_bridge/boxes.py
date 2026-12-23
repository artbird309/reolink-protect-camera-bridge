"""Follows the objects a Reolink camera boxes, and keeps the best picture of each.

The camera renumbers one person every second or so and now and then calls them an animal, so its own numbers and kinds
are only hints: objects are followed by where they are.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .baichuan import KINDS, BaichuanClient, BaichuanError, BaichuanLoginError, Box, Picture, decode_boxes
from .feed import ffmpeg
from .probe import kill
from .retry import LoginGuard

LOG = logging.getLogger(__name__)
Rect = tuple[float, float, float, float]  # x, y, width, height as fractions of the picture
LIVING = ("person", "animal")
LOST_MS = 3000  # longer gaps start a new track
SPEED = 0.6  # picture heights per second an object may move while the camera misses it
MAX_GROWTH = 5  # how much larger or smaller the same object's box may be the next time
STILL_MS = 8000
NEVER_MOVED_MS = 30_000
MAX_GROUP = 150
MAX_GROUP_BYTES = 8 << 20
MAX_PICTURE = 2 << 20
MAX_SHOT_BYTES = 64 << 20  # all close-ups together
MAX_OBJECTS = 32  # in one picture
MARGIN = 0.15
SMALLEST = 0.12  # of the picture's height
RETRY_S = (10.0, 60.0)


def overlap(a: Rect, b: Rect) -> float:
    """Shared area as a part of the area both cover together."""
    width = min(a[0] + a[2], b[0] + b[2]) - max(a[0], b[0])
    height = min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1])
    if width <= 0 or height <= 0:
        return 0.0
    shared = width * height
    return shared / (a[2] * a[3] + b[2] * b[3] - shared)


@dataclass(frozen=True)
class Shot:
    """A picture of an object: the encoded video from the last key picture up to it, decoded only if it is needed."""

    score: float
    codec: str
    video: tuple[bytes, ...]
    rect: Rect
    ms: int


@dataclass
class Track:
    number: int
    rect: Rect
    first_ms: int
    last_ms: int
    confidence: int
    kinds: Counter[str]
    anchor: Rect
    anchor_ms: int
    moved: bool = False
    shot: Shot | None = None

    @property
    def living(self) -> bool:
        return self.kinds.most_common(1)[0][0] in LIVING

    def interesting(self, now_ms: int) -> bool:
        """False for what is just part of the scene: parked cars, and things mistaken for a person."""
        if self.living:
            return self.moved or now_ms - self.first_ms < NEVER_MOVED_MS
        return self.moved and now_ms - self.anchor_ms < STILL_MS


@dataclass
class Follower:
    aspect: float = 16 / 9
    tracks: list[Track] = field(default_factory=list)
    count: int = 0

    def update(self, boxes: Iterable[Box], now_ms: int) -> list[Track]:
        """Takes the boxes of one picture; returns the tracks seen in it."""
        self.tracks = [track for track in self.tracks if abs(now_ms - track.last_ms) <= LOST_MS]  # abs: clocks jump
        found: list[tuple[Rect, str, int]] = []
        for box in sorted(boxes, key=lambda b: -b.confidence):
            # On the firmware seen so far (Duo Floodlight) `inner` is the kind and `outer` just numbers the copies.
            kind = KINDS.get(box.inner) or KINDS.get(box.outer)
            rect = (box.x, box.y, box.width, box.height)
            if len(found) == MAX_OBJECTS:
                break
            if kind and all(overlap(rect, other) < 0.5 or (kind in LIVING) != (k in LIVING) for other, k, _ in found):
                found.append((rect, kind, box.confidence))
        seen: list[Track] = []
        for rect, kind, confidence in found:
            free = [t for t in self.tracks if t not in seen and t.living == (kind in LIVING)]
            near = [t for t in free if self._could_be(t, rect, now_ms)]
            track = min(near, key=lambda t: self._distance(t.rect, rect), default=None)
            if track is None:
                self.count += 1
                track = Track(self.count, rect, now_ms, now_ms, confidence, Counter(), rect, now_ms)
                self.tracks.append(track)
            track.rect, track.last_ms, track.confidence = rect, now_ms, confidence
            track.kinds[kind] += confidence
            if overlap(track.anchor, rect) < 0.6:
                track.anchor, track.anchor_ms, track.moved = rect, now_ms, True
            seen.append(track)
        self.tracks = sorted(self.tracks, key=lambda t: t.last_ms)[-2 * MAX_OBJECTS:]
        return seen

    def _distance(self, a: Rect, b: Rect) -> float:
        dx = (a[0] + a[2] / 2 - b[0] - b[2] / 2) * self.aspect
        dy = a[1] + a[3] / 2 - b[1] - b[3] / 2
        return (dx * dx + dy * dy) ** 0.5

    def _could_be(self, track: Track, rect: Rect, now_ms: int) -> bool:
        """Near enough for the time that passed, and of a similar size."""
        small, large = sorted((track.rect[2] * track.rect[3], rect[2] * rect[3]))
        reach = 0.5 * max(track.rect[3], rect[3]) + SPEED * (now_ms - track.last_ms) / 1000
        return small * MAX_GROWTH >= large and self._distance(track.rect, rect) <= reach


class BoxFeed:
    """Keeps the camera's own stream open and follows what it boxes."""

    def __init__(self, client: BaichuanClient, aspect: float, stream: str = "sub", late: int = 0) -> None:
        self.client, self.stream = client, stream
        self.late = late  # a box shows where the object was this many pictures earlier
        self.follower = Follower(aspect)
        self.group: list[bytes] = []  # the encoded pictures since the last key picture
        self.previous: list[bytes] = []  # and those before it

    def current(self, now_ms: int, max_age_ms: int = 1000) -> list[Track]:
        return [t for t in self.follower.tracks if abs(now_ms - t.last_ms) <= max_age_ms and t.interesting(now_ms)]

    def forget_shots(self, before_ms: int) -> None:
        """So that a car that leaves isn't shown arriving, hours ago."""
        for track in self.follower.tracks:
            if track.shot and track.shot.ms < before_ms:
                track.shot = None

    async def run(self, now_ms: Callable[[], int]) -> None:
        delay, login = RETRY_S[0], LoginGuard()
        while True:
            wait = delay
            try:
                async with self.client, contextlib.aclosing(self.client.pictures(self.stream)) as pictures:
                    LOG.info("Reading the camera's boxes")
                    async for picture in pictures:
                        delay = wait = RETRY_S[0]
                        login.accepted()
                        self.take(picture, now_ms())
            except (BaichuanError, EOFError, OSError) as exc:
                wait = login.wait(isinstance(exc, BaichuanLoginError), wait)
                LOG.warning("The camera's boxes stopped: %s; retrying in %.0f s", str(exc) or type(exc).__name__, wait)
            except Exception:
                LOG.exception("The camera's boxes stopped; retrying in %.0f s", wait)
            self.group, self.previous = [], []
            await asyncio.sleep(wait)
            delay = min(delay * 3, RETRY_S[1])

    def take(self, picture: Picture, now_ms: int) -> None:
        if len(picture.data) > MAX_PICTURE:
            self.group = []
        elif picture.key:
            self.previous, self.group = self.group, [picture.data]
        elif self.group and len(self.group) < MAX_GROUP and (
                sum(map(len, self.group)) + len(picture.data) <= MAX_GROUP_BYTES):
            self.group.append(picture.data)
        else:
            self.group = []
        for track in self.follower.update(decode_boxes(picture.header), now_ms):
            x, y, width, height = track.rect
            cut_off = x < 0.005 or y < 0.005 or x + width > 0.995 or y + height > 0.995
            score = track.confidence * (width * height) ** 0.5 * (0.5 if cut_off else 1)
            if track.interesting(now_ms) and (track.shot is None or score > track.shot.score * 1.1) and (
                    video := self._boxed_video()):
                track.shot = Shot(score, picture.codec, tuple(video), track.rect, now_ms)
                self._limit_shots()

    def _limit_shots(self) -> None:
        shots = [(track.shot, track) for track in self.follower.tracks if track.shot]
        total = 0
        for shot, track in sorted(shots, key=lambda found: found[0].ms, reverse=True):
            total += sum(map(len, shot.video))
            if total > MAX_SHOT_BYTES:
                track.shot = None

    def _boxed_video(self) -> list[bytes]:
        """The encoded video up to the picture that the newest boxes really belong to, or nothing if that is gone."""
        if len(self.group) > self.late:
            return self.group[:len(self.group) - self.late]
        missing = self.late - len(self.group)
        return self.previous[:len(self.previous) - missing] if self.group and len(self.previous) > missing else []


def crop_area(rect: Rect, aspect: float) -> Rect:
    """The box with some room around it, no smaller than is useful, and inside the picture."""
    height = min(1.0, max(rect[3] * (1 + 2 * MARGIN), SMALLEST))
    width = min(1.0, max(rect[2] * (1 + 2 * MARGIN), SMALLEST / aspect, height / aspect / 2))
    x = min(max(0.0, rect[0] + rect[2] / 2 - width / 2), 1 - width)
    y = min(max(0.0, rect[1] + rect[3] / 2 - height / 2), 1 - height)
    return x, y, width, height


async def crop(shot: Shot, aspect: float) -> bytes | None:
    """A JPEG of the object."""
    x, y, width, height = crop_area(shot.rect, aspect)
    process = await asyncio.create_subprocess_exec(
        ffmpeg(), "-nostdin", "-loglevel", "error", "-f", "hevc" if shot.codec == "h265" else "h264", "-i", "pipe:0",
        "-vf", f"select=eq(n\\,{len(shot.video) - 1}),crop=iw*{width:.5f}:ih*{height:.5f}:iw*{x:.5f}:ih*{y:.5f}",
        "-frames:v", "1", "-f", "mjpeg", "-q:v", "3", "-",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        async with asyncio.timeout(10):
            jpeg, errors = await process.communicate(b"".join(shot.video))
    except TimeoutError:
        LOG.warning("Cutting out the object took too long")
        return None
    finally:
        await kill(process)
    if not jpeg:
        LOG.warning("Could not cut out the object: %s", errors.decode(errors="replace")[-200:].strip())
    return jpeg or None
