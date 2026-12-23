"""What a source of smart detections gets to work with. detections.py is the one there is so far."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

MAX_SNAPSHOTS = 64


class EventSource(Protocol):
    async def run(self, sink: EventSink) -> None: ...


class EventSink:
    def __init__(self, send: Callable[[str, dict[str, Any]], Awaitable[Any]], now_ms: Callable[[], int],
                 stream_ms: Callable[[int], int | None], settings: Callable[[], dict[str, Any]],
                 picture: Callable[[], Awaitable[bytes | None]],
                 motion_settings: Callable[[], dict[str, Any]]) -> None:
        self._send = send
        self.now_ms = now_ms  # wall clock, corrected to Protect's
        self.stream_ms = stream_ms  # wall ms -> the main stream's own clock, or None while it isn't streaming
        self.settings = settings  # Protect's current zones and enabled types for this camera
        self.motion_settings = motion_settings  # the same for plain motion
        self.picture = picture  # a JPEG of the main stream, now
        self._snapshots: OrderedDict[str, bytes] = OrderedDict()

    async def send_smart_detect(self, payload: dict[str, Any]) -> bool:
        """Returns False if Protect isn't connected or not ready for events yet."""
        return bool(await self._send("EventSmartDetect", payload))

    async def send_motion(self, payload: dict[str, Any]) -> bool:
        return bool(await self._send("EventAnalytics", payload))

    def add_snapshot(self, filename: str, jpeg: bytes) -> None:
        """Keep a picture that an event names; Protect fetches it after the event's leave."""
        self._snapshots[filename] = jpeg
        while len(self._snapshots) > MAX_SNAPSHOTS:
            self._snapshots.popitem(last=False)

    def snapshot(self, filename: str) -> bytes | None:
        return self._snapshots.get(filename)
