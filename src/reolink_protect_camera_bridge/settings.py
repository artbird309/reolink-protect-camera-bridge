"""The camera's Change*Settings state: a recorded template, the probed stream facts, and Protect's changes.

Partly adapted from g6emu's device.py (Apache-2.0); modified.
"""

from __future__ import annotations

import copy
import json
from importlib import resources
from typing import Any

from .probe import StreamInfo

CHANNELS = ("video1", "video2", "video3")


ZONED = ("ChangeSmartDetectSettings", "ChangeSmartMotionSettings")


def deep_merge(target: dict[str, Any], change: dict[str, Any]) -> None:
    for key, value in change.items():
        if isinstance(target.get(key), dict):
            if isinstance(value, dict):
                deep_merge(target[key], value)
            # null, or anything else, in place of a whole section is ignored: it must not delete the section
        else:
            target[key] = copy.deepcopy(value)


class Settings:
    """Sections keyed by their RPC name. Protect's changes are stored, but size, frame rate and codec always
    stay what the camera really sends: they are facts about a copied stream, not settings we can apply."""

    def __init__(self, *, mac: str, name: str, streams: dict[str, StreamInfo], has_audio: bool) -> None:
        text = (resources.files(__package__) / "data" / "settings.json").read_text()
        self.sections: dict[str, dict[str, Any]] = json.loads(text.replace("{MAC}", mac))
        self.sections["ChangeDeviceSettings"]["name"] = name
        self.sections["ChangeOverlaySettings"]["cameraName"] = name
        self.streams = streams
        self.sections["ChangeVideoSettings"]["audio"]["enabled"] = has_audio
        self._apply_facts()

    def _apply_facts(self) -> None:
        section = self.sections["ChangeVideoSettings"]
        video, main = section["video"], self.streams["video1"]
        video["hallwayMode"] = 0
        section["chip"]["vin0"].update(width=main.width, height=main.height, vinFps=main.fps)
        video["mjpg1"].update(width=main.width, height=main.height)
        for ordinal, name in enumerate(CHANNELS):
            info = self.streams[name]
            video[name].update(width=info.width, height=info.height, fps=info.fps, maxFps=info.fps, type=info.codec,
                               validFpsValues=[info.fps], streamOrdinal=ordinal, streamId=1 << ordinal)

    def merge(self, section: str, change: dict[str, Any]) -> dict[str, Any]:
        deep_merge(self.sections[section], change)
        if section in ZONED and isinstance(change.get("zones"), dict):  # a full list: a zone left out was deleted
            self.sections[section]["zones"] = copy.deepcopy(change["zones"])
        if section == "ChangeVideoSettings":
            self._apply_facts()
        return copy.deepcopy(self.sections[section])

    @property
    def video(self) -> dict[str, Any]:
        return self.sections["ChangeVideoSettings"]["video"]


def stream_requests(change: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The codec and size a ChangeVideoSettings payload asks for, per channel."""
    video = change.get("video")
    if not isinstance(video, dict):
        return {}
    return {name: {key: cfg[key] for key in ("type", "width", "height") if cfg.get(key)}
            for name in CHANNELS if isinstance(cfg := video.get(name), dict)}
