"""The camera's own person, vehicle and animal detections, passed to Protect as smart detections.

ONVIF says when: it follows the camera's own zones, masks and sensitivity. It doesn't say where. With a BoxFeed the
boxes come from the camera's own stream. Without one, or while it has nothing, an object gets a box around the whole
picture and counts for every zone that allows its kind.

The message fields follow reolink-unifi-protect (MIT, see NOTICE), which took them from a real G5.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import aiohttp

from .boxes import LIVING, BoxFeed, Rect, Shot, Track, crop
from .events import EventSink
from .onvif import Event, OnvifClient, OnvifError, OnvifLoginError
from .retry import LoginGuard

LOG = logging.getLogger(__name__)
KINDS = {"PeopleDetect": "person", "VehicleDetect": "vehicle", "DogCatDetect": "animal"}  # Reolink's names
COLORS = {"person": "red", "vehicle": "cyan", "animal": "white"}
WHOLE_PICTURE: Rect = (0.0, 0.0, 1.0, 1.0)
CONFIDENCE = 90  # for when the camera gives none
ZONE_LEVEL = 80
HOLD_S = 15.0  # reports flicker: the gaps within one visit were up to 11 s
UPDATE_S = 1 / 3  # real UniFi cameras: every 0.3 to 0.45 s
BOX_WAIT_S = 1.5  # how long an event waits for a box before it goes out without one
MAX_EVENT_S = 300.0  # what a real camera is told; something that stays longer starts no new event until it left
MAX_OBJECTS = 4  # of one kind in one event
RETRY_S = 10.0
MAX_RETRY_S = 60.0
PICTURE_RETRY_S = 5.0
FRESH_MS = 5000  # an older close-up belongs to an earlier event


def open_history(path: Path) -> logging.Logger:
    """One JSON line per camera report and per start and end of an event, to judge timings by later. At most 10 MB."""
    logger = logging.Logger("detections")
    handler = RotatingFileHandler(path, maxBytes=5_000_000, backupCount=1, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def jpeg_size(jpeg: bytes) -> tuple[int, int]:
    """Width and height from the first frame header; (0, 0) if there is none."""
    pos = 2
    while pos + 9 <= len(jpeg) and jpeg[pos] == 0xFF:
        marker = jpeg[pos + 1]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            return int.from_bytes(jpeg[pos + 7:pos + 9], "big"), int.from_bytes(jpeg[pos + 5:pos + 7], "big")
        pos += 2 + int.from_bytes(jpeg[pos + 2:pos + 4], "big")
    return 0, 0


def thousandths(rect: Rect) -> list[int]:
    return [round(value * 1000) for value in rect]


def inside(x: float, y: float, corners: list[float]) -> bool:
    """Whether a point is in the shape with these corners (x1, y1, x2, y2, ...)."""
    found = False
    points = list(zip(corners[::2], corners[1::2], strict=False))
    for (x1, y1), (x2, y2) in zip(points, points[1:] + points[:1], strict=True):
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            found = not found
    return found


@dataclass
class Seen:
    """One object in an event."""

    kind: str
    tracker: int
    first_ms: int
    rect: Rect | None = None
    confidence: int = CONFIDENCE
    track: int = 0
    last_ms: int = 0  # when the camera last boxed it
    sent_ms: int = 0  # the last_ms Protect already has
    shot: Shot | None = None
    zones: set[int] = field(default_factory=set)  # every zone it has been in: without any, Protect isn't told


@dataclass
class Visit:
    """One Protect event: everything the camera saw until it was quiet for a while."""

    number: int
    started: float
    started_ms: int
    last_active: float
    kinds: dict[str, float] = field(default_factory=dict)  # when the camera first reported each
    objects: list[Seen] = field(default_factory=list)
    picture: bytes = b""  # the whole view
    picture_ms: int = 0
    picture_tried: float = 0.0
    announced: bool = False
    updates: int = 0


class CameraDetections:
    def __init__(self, client: OnvifClient, history: logging.Logger | None = None, *, boxes: BoxFeed | None = None,
                 hold_s: float = HOLD_S, update_s: float = UPDATE_S,
                 max_event_s: float = MAX_EVENT_S, retry_s: float = RETRY_S,
                 event_names: dict[str, str] | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 cut: Callable[[Shot, float], Awaitable[bytes | None]] = crop) -> None:
        self.client, self.history, self.boxes = client, history, boxes
        self.hold_s = max(hold_s, BOX_WAIT_S + 2 * update_s) if boxes else hold_s
        self.update_s, self.max_event_s, self.retry_s = update_s, max_event_s, retry_s
        self.clock, self.cut = clock, cut
        self.kinds = KINDS | (event_names or {})
        self.active: dict[str, str] = {}  # the camera's events that are on, and the kind of each
        self.known: dict[str, bool] = {}  # what the camera last said about each, also before a lost subscription
        self.visit: Visit | None = None
        self.unsent: deque[dict[str, Any]] = deque(maxlen=16)  # ends of events that Protect doesn't have yet
        self.number = 0
        self.moving: tuple[int, int] | None = None  # event number and start of a plain motion event
        self.motion_end: dict[str, Any] | None = None  # kept until Protect has it
        self.motion = False  # what the camera says now
        self.motion_on: bool | None = None  # what Protect last asked for
        self.tracker = int(time.time()) % 1_000_000 * 100  # tracker ids must not repeat after a restart
        self.pictures: set[asyncio.Task[None]] = set()

    async def run(self, sink: EventSink) -> None:
        jobs = [asyncio.create_task(self._tick_forever(sink))]
        if self.boxes is not None:
            jobs.append(asyncio.create_task(self.boxes.run(sink.now_ms)))
        delay, login = self.retry_s, LoginGuard()
        try:
            async with self.client:
                while True:
                    wait = delay
                    try:
                        await self.client.sync_clock()
                        async with contextlib.aclosing(self.client.events()) as events:
                            LOG.info("Listening to the camera's own detections")
                            async for event in events:
                                delay = wait = self.retry_s
                                login.accepted()
                                self.report(sink, event)
                    except Exception as exc:  # whatever the camera sends, the video must go on
                        wait = login.wait(isinstance(exc, OnvifLoginError), wait)
                        LOG.warning("The camera's detections stopped: %s; retrying in %.0f s",
                                    str(exc) or type(exc).__name__, wait,
                                    exc_info=not isinstance(exc, (OnvifError, aiohttp.ClientError, OSError)))
                    self.active.clear()  # unknown until we are subscribed again
                    self.motion = False
                    await asyncio.sleep(wait)
                    delay = min(delay * 3, MAX_RETRY_S)
        finally:
            jobs += self.pictures
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
            with contextlib.suppress(Exception):
                async with asyncio.timeout(2):
                    await self._end_all(sink)

    async def _end_all(self, sink: EventSink) -> None:
        """Stopping: Protect should not wait for the end of anything."""
        if self.visit is not None and self.visit.announced:
            self.visit.picture = b""  # nobody will be there to hand it over
            self.unsent.append(self._leave(sink, self.visit, {}))
        await self._send_ends(sink)
        if self.moving is not None:
            self.motion = False
            await self.tick_motion(sink)

    def record(self, **entry: object) -> None:
        if self.history is not None:
            now = datetime.now().astimezone().isoformat(timespec="milliseconds")
            self.history.info(json.dumps({"time": now, **entry}))

    def report(self, sink: EventSink, event: Event) -> None:
        self.record(camera=event.rule, on=event.active, operation=event.operation)
        if event.rule == "MotionAlarm" and event.active is not None:
            self.motion = event.active
        kind = self.kinds.get(event.rule)
        if kind is None or event.active is None:
            return
        before, self.known[event.rule] = self.known.get(event.rule), event.active
        if not event.active:
            self.active.pop(event.rule, None)
            return
        if event.operation == "Initialized" and before is not False and (
                self.visit is None or kind not in self.visit.kinds):
            return  # already there when we first subscribed, such as a parked car
        if kind not in (sink.settings().get("enableSmartDetect") or []):
            LOG.info("The camera saw: %s (off for this camera in Protect)", kind)
            return
        self.active[event.rule] = kind
        now = self.clock()
        if self.visit is None:
            self.number += 1
            self.visit = Visit(self.number, now, sink.now_ms(), now)
            if self.boxes is not None:
                self.boxes.forget_shots(sink.now_ms() - FRESH_MS)
        self.visit.last_active = now
        if kind not in self.visit.kinds:
            LOG.info("The camera saw: %s", kind)
            self.visit.kinds[kind] = now
        self._take_picture(sink, self.visit)

    def _take_picture(self, sink: EventSink, visit: Visit) -> None:
        if self.pictures:
            return  # one at a time: each is a process decoding the main stream
        visit.picture_tried = self.clock()
        task = asyncio.create_task(self._picture(sink, visit))
        self.pictures.add(task)
        task.add_done_callback(self.pictures.discard)

    async def _picture(self, sink: EventSink, visit: Visit) -> None:
        try:
            jpeg = await sink.picture()
        except Exception as exc:  # a background task: nothing else would report it
            LOG.warning("No picture for the detection: %s: %s", type(exc).__name__, exc)
            return
        # Taking one needs a second or so. A later one is better only if something was still there by then.
        if jpeg and (not visit.picture or self.active):
            visit.picture, visit.picture_ms = jpeg, sink.now_ms()

    async def _tick_forever(self, sink: EventSink) -> None:
        while True:
            for job in (self.tick, self.tick_motion):
                try:
                    await job(sink)
                except (aiohttp.ClientError, ConnectionError) as exc:
                    LOG.warning("Could not send a detection: %s", str(exc) or type(exc).__name__)
                except Exception:
                    LOG.exception("Could not send a detection")
            await asyncio.sleep(self.update_s)

    async def tick(self, sink: EventSink) -> None:
        if self.unsent:
            await self._send_ends(sink)
            if not self.unsent:
                LOG.info("Protect is back and has the end of the last event")
        visit = self.visit
        if visit is None:
            return
        now, now_ms = self.clock(), sink.now_ms()
        visible = self._follow(visit, now_ms)
        if self.active and not visit.picture and now - visit.picture_tried >= PICTURE_RETRY_S:
            self._take_picture(sink, visit)
        if self.active or visible:
            visit.last_active = now
        too_long = now - visit.started > self.max_event_s
        if too_long or (now - visit.last_active > self.hold_s and not self.pictures):
            self.visit = None
            self.active.clear()
            await self._end(sink, visit, now, too_long)
            return
        wait = BOX_WAIT_S if self.boxes else 0.0
        boxed = {seen.kind for seen in visit.objects}
        if any(seen.rect and seen.kind == "person" for seen in visit.objects):
            boxed.add("animal")  # the camera mixes these up. Not the other way round: that could hide a person.
        late = [kind for kind, since in visit.kinds.items() if kind not in boxed and now - since >= wait]
        visible = [seen for seen in visible if seen.last_ms != seen.sent_ms]  # an old box again would trail behind
        # Objects without a box follow the camera's on and off.
        visible += [seen for seen in visit.objects if seen.rect is None and seen.kind in self.active.values()]
        visible += [self._new(visit, kind, now_ms) for kind in late]
        for seen in visit.objects:
            seen.zones.update(self._zones(sink, seen))
        visible = [seen for seen in visible if seen.zones]
        if not visit.announced:
            ready = [seen for seen in visit.objects if seen.zones]
            if ready and not self.unsent:
                visit.announced = await sink.send_smart_detect(self._live(sink, visit, "enter", ready))
            if visit.announced:
                self._mark_sent(ready)
                self.record(protect="enter", event=visit.number, kinds=sorted({seen.kind for seen in ready}),
                            boxes=[thousandths(seen.rect) for seen in ready if seen.rect])
        elif visible:
            visit.updates += 1
            if await sink.send_smart_detect(self._live(sink, visit, "moving", visible)):
                self._mark_sent(visible)

    @staticmethod
    def _mark_sent(objects: list[Seen]) -> None:
        for seen in objects:
            seen.sent_ms = seen.last_ms

    def _new(self, visit: Visit, kind: str, now_ms: int) -> Seen:
        self.tracker += 1
        seen = Seen(kind, self.tracker, now_ms)
        visit.objects.append(seen)
        return seen

    def _follow(self, visit: Visit, now_ms: int) -> list[Seen]:
        """Links what the camera boxes now to the objects of this event. Returns the objects in view."""
        if self.boxes is None:
            return []
        tracks = self.boxes.current(now_ms)
        shown = {track.number for track in tracks}
        visible = []
        for track in sorted(tracks, key=lambda t: t.number):
            kind = self._kind(visit, track)
            if kind is None:
                continue
            same = [seen for seen in visit.objects if seen.kind == kind]
            seen = next((s for s in same if s.track == track.number), None)
            if seen is None:  # the same one again if an earlier one is gone: better than a new object every few seconds
                seen = next((s for s in same if s.track not in shown), None)
            if seen is None:
                if len(same) >= MAX_OBJECTS:
                    continue
                seen = self._new(visit, kind, now_ms)
            seen.track, seen.rect, seen.confidence = track.number, track.rect, track.confidence
            seen.last_ms = track.last_ms
            if track.shot and (seen.shot is None or track.shot.score > seen.shot.score):
                seen.shot = track.shot
            visible.append(seen)
        return visible

    @staticmethod
    def _kind(visit: Visit, track: Track) -> str | None:
        """What the camera reported decides the kind; its boxes mix up people and animals."""
        if not track.living:
            return "vehicle" if "vehicle" in visit.kinds else None
        reported = [kind for kind in LIVING if kind in visit.kinds]
        if len(reported) < 2:
            return reported[0] if reported else None
        return track.kinds.most_common(1)[0][0]

    async def _end(self, sink: EventSink, visit: Visit, now: float, too_long: bool) -> None:
        seconds = round(now - visit.started, 1)
        kinds = sorted({seen.kind for seen in visit.objects} or set(visit.kinds))
        crops: dict[int, bytes] = {}
        if visit.announced:
            # Already now, in case we are stopped while cutting. Nobody could hand over its pictures then, so without.
            picture, visit.picture = visit.picture, b""
            self.unsent.append(self._leave(sink, visit, crops))
            visit.picture = picture
            for seen in visit.objects:
                if seen.zones and (jpeg := await self._close_up(seen)):
                    crops[seen.tracker] = jpeg
            self.unsent[-1] = self._leave(sink, visit, crops)
            await self._send_ends(sink)
            LOG.info("Smart detection %s: %s, %.0f s, %d updates, %d close-ups",
                     "ended, waiting for Protect" if self.unsent else "sent", ", ".join(kinds), seconds, visit.updates,
                     len(crops))
        elif visit.objects and not any(seen.zones for seen in visit.objects):
            LOG.info("Not sent: %s, outside the zones in Protect", ", ".join(kinds))
        else:
            LOG.warning("Smart detection lost: Protect was not connected")
        self.record(protect="leave", event=visit.number, kinds=kinds, too_long=too_long, seconds=seconds,
                    quiet_s=round(now - visit.last_active, 1), sent=visit.announced, updates=visit.updates,
                    objects=len(visit.objects), crops=len(crops))

    async def _close_up(self, seen: Seen) -> bytes | None:
        if seen.shot is None or self.boxes is None:
            return None
        try:
            return await self.cut(seen.shot, self.boxes.follower.aspect)
        except Exception as exc:  # the end of the event matters more
            LOG.warning("No close-up: %s: %s", type(exc).__name__, exc)
            return None

    async def _send_ends(self, sink: EventSink) -> None:
        """Protect gets the end of every event it got the start of, even if it was away for a while. Only an end sent in
        the seconds before we notice that a connection is dead is lost."""
        while self.unsent:
            payload = self.unsent[0]
            try:
                if not await sink.send_smart_detect(payload):
                    return
            except (aiohttp.ClientError, ConnectionError):
                return
            self.unsent.popleft()

    async def tick_motion(self, sink: EventSink) -> None:
        """Plain motion, while it is switched on for this camera in Protect."""
        settings = sink.motion_settings()
        enabled = settings.get("enable") is True
        if enabled != self.motion_on:
            self.motion_on = enabled
            LOG.info("Motion events are %s in Protect", "on" if enabled else "off")
        if self.motion and enabled and self.moving is None:
            self.number += 1
            start = sink.now_ms()
            if await sink.send_motion(self._clocks(sink, start) | self._motion(self.number, "start")):
                self.moving = self.number, start
                self.record(protect="motion start", event=self.number)
        elif not (self.motion and enabled) and self.moving is not None:
            number, start = self.moving
            if self.motion_end is None:
                self.motion_end = (self._clocks(sink, sink.now_ms()) | self._motion(number, "stop")
                                   | {"clockBestWall": start})
            if await sink.send_motion(self.motion_end):
                self.moving = None
                self.record(protect="motion stop", event=number)
        elif self.moving is not None:
            self.motion_end = None  # it moves again
        if self.moving is None:
            self.motion_end = None

    @staticmethod
    def _motion(number: int, edge: str) -> dict[str, Any]:
        return {"edgeType": edge, "eventId": number, "eventType": "motion", "levels": {"0": 47}, "motionHeatmap": "",
                "motionSnapshot": ""}

    def _clocks(self, sink: EventSink, wall: int) -> dict[str, int]:
        stream = sink.stream_ms(wall)
        if stream is None:  # no video going out: any steady clock will do
            stream = max(0, int(self.clock() * 1000) - (sink.now_ms() - wall))
        return {"clockWall": wall, "clockBestWall": wall, "clockStream": stream, "clockStreamRate": 1000,
                "clockMonotonic": stream, "clockBestMonotonic": stream}

    def _payload(self, sink: EventSink, visit: Visit, edge: str, objects: list[Seen]) -> dict[str, Any]:
        zones = sorted({zone for seen in objects
                        for zone in (self._zones(sink, seen) if edge == "moving" else seen.zones)})
        wall = visit.started_ms if edge == "enter" else sink.now_ms()
        if edge == "moving" and all(seen.rect for seen in objects):
            wall = max(seen.last_ms for seen in objects)  # when the camera saw it, not when we send it
        return {
            **self._clocks(sink, wall),
            **self._motion(visit.number, edge),
            "objectTypes": sorted({seen.kind for seen in objects}),
            "zonesStatus": {str(zone): {"level": ZONE_LEVEL, "status": edge} for zone in zones},
            "displayTimeoutMSec": int(self.update_s * 2000), "descriptors": [], "smartDetectSnapshot": "",
            "smartDetectSnapshots": [], "smartDetectSnapshotFullFoV": "", "smartDetectSnapshotFullFoVWidth": 0,
            "smartDetectSnapshotFullFoVHeight": 0,
        }

    def _live(self, sink: EventSink, visit: Visit, edge: str, objects: list[Seen]) -> dict[str, Any]:
        payload = self._payload(sink, visit, edge, objects)
        payload["descriptors"] = [{
            "trackerID": seen.tracker, "name": "", "confidenceLevel": seen.confidence,
            "coord": thousandths(seen.rect or WHOLE_PICTURE), "objectType": seen.kind,
            "zones": sorted(seen.zones) if edge == "enter" else self._zones(sink, seen),
            "lines": [], "loiterZones": [], "intelligenceZones": [], "secondLensZones": [], "stationary": False,
            "attributes": None, "coord3d": [-1, -1], "boxColor": COLORS[seen.kind], "firstShownTimeMs": seen.first_ms,
            "idleSinceTimeMs": 0, "tag": "",
        } for seen in objects]
        return payload

    def _leave(self, sink: EventSink, visit: Visit, crops: dict[int, bytes]) -> dict[str, Any]:
        """The end of the event names its pictures; Protect asks for them right after."""
        objects = [seen for seen in visit.objects if seen.zones]
        payload = self._payload(sink, visit, "leave", objects)
        attributes = {}
        for seen in sorted(objects, key=lambda s: -(s.shot.score if s.shot else 0)):
            jpeg, taken = crops.get(seen.tracker), seen.shot.ms if seen.shot else 0
            if jpeg is None:
                jpeg, taken = visit.picture, visit.picture_ms
            if not jpeg:
                continue
            name = f"smartdetectsnap_zone_{seen.tracker}_{taken}.jpg"
            sink.add_snapshot(name, jpeg)
            width, height = jpeg_size(jpeg)
            area = thousandths(seen.shot.rect if seen.shot and seen.tracker in crops else WHOLE_PICTURE)
            payload["smartDetectSnapshots"].append({
                "trackerID": seen.tracker, "clockBestWall": taken,
                "clockBestMonotonic": sink.stream_ms(taken) or payload["clockStream"],
                "confidenceLevel": seen.confidence, "coord": area, "framingRect": area, "reVerifyEligible": False,
                "smartDetectSnapshot": name, "smartDetectSnapshotName": name, "smartDetectSnapshotType": seen.kind,
                "smartDetectSnapshotWidth": width, "smartDetectSnapshotHeight": height,
            })
            attributes[str(seen.tracker)] = {"objectType": seen.kind, "zone": sorted(seen.zones)}
        if attributes:
            best = payload["smartDetectSnapshots"][0]
            payload |= {"clockBestWall": best["clockBestWall"], "smartDetectSnapshot": best["smartDetectSnapshot"],
                        "trackerIDAttrMap": attributes}
        if visit.picture:
            name = f"smartdetectsnap_zone_fullfov_{visit.number}_{visit.picture_ms}.jpg"
            sink.add_snapshot(name, visit.picture)
            width, height = jpeg_size(visit.picture)
            payload |= {"smartDetectSnapshotFullFoV": name, "smartDetectSnapshotFullFoVWidth": width,
                        "smartDetectSnapshotFullFoVHeight": height}
        return payload

    @staticmethod
    def _zones(sink: EventSink, seen: Seen) -> list[int]:
        """The zones in Protect that allow this kind and that its box touches, or all of them without a box."""
        zones = sink.settings().get("zones")
        allowed = {int(number): zone.get("coord") for number, zone in (zones if isinstance(zones, dict) else {}).items()
                   if str(number).isdigit() and isinstance(zone, dict) and seen.kind in (zone.get("objectTypes") or [])}
        if seen.rect is None:
            return sorted(allowed) if zones else [1]
        if not isinstance(zones, dict) or not zones:
            return [1]
        x, y, width, height = (value * 1000 for value in seen.rect)
        points = [(x + width * i / 6, y + height * j / 6) for i in range(1, 6) for j in range(1, 6)]
        return sorted(number for number, corners in allowed.items() if not isinstance(corners, list) or len(corners) < 6
                      or any(inside(px, py, corners) for px, py in points))
