"""YAML configuration. The camera password is never part of it: only where to read it from."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from .redact import register_secret


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class StreamOverride:
    """Values that replace what ffprobe reports for one stream."""

    codec: str | None = None
    width: int | None = None
    height: int | None = None
    fps: int | None = None


@dataclass(frozen=True)
class Config:
    name: str
    bind_ip: str | None  # source address towards the console, and what Protect is told; None: found at start
    controller: str
    main_url: str = field(repr=False)
    sub_url: str | None = field(repr=False, default=None)
    token_file: Path | None = None  # set: adopt with a token and listen on nothing. None: click-to-adopt
    profile: str = "uvc-g6-180"
    firmware: str | None = None  # replaces the profile's version
    state_dir: Path = Path("/state")
    main_override: StreamOverride = StreamOverride()
    sub_override: StreamOverride = StreamOverride()
    reencode_sub_h265: bool = False
    control_port: int = 7442
    stream_port: int = 7550
    snapshot_ports: tuple[int, ...] = (7444, 6666)
    fingerprints: dict[int, bytes] = field(default_factory=dict)  # console port -> SHA-256; others: first use
    announce_port: int | None = None
    log_level: str = "info"
    camera_host: str = ""
    onvif_port: int = 8000
    baichuan_port: int = 9000
    detections: bool = False
    boxes: bool = False
    reolink_video: bool = False  # take video and sound from port 9000 instead of RTSP
    audio: str = "auto"  # auto, convert or none
    event_names: dict[str, str] = field(default_factory=dict)  # further ONVIF events, and what each one means
    event_hold_s: float = 15.0  # an event ends this long after the camera last saw anything
    updates_per_second: float = 3.0  # how often Protect gets new boxes, if the camera has new ones
    boxes_late: int = 0  # how many pictures the camera's boxes trail behind its video
    camera_login: tuple[str, str] | None = field(repr=False, default=None)  # username, password


def _keys(section: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(section, dict):
        raise ConfigError(f"{where} must be a mapping")
    if unknown := set(section) - allowed:
        raise ConfigError(f"unknown {where} settings: {', '.join(sorted(map(str, unknown)))}")
    return section


def _number(camera: dict[str, Any], name: str, default: float, low: float, high: float) -> float:
    value = camera.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not low <= value <= high:
        raise ConfigError(f"camera.{name} must be a number from {low} to {high}")
    return float(value)


def _whole(section: dict[str, Any], where: str, name: str, default: int, low: int, high: int) -> int:
    value = section.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigError(f"{where}.{name} must be a whole number from {low} to {high}")
    return value


def _port(section: dict[str, Any], where: str, name: str, default: int) -> int:
    return _whole(section, where, name, default, 1, 65535)


def _ipv4(value: object, name: str) -> str:
    try:
        address = ipaddress.IPv4Address(str(value))
    except ValueError:
        raise ConfigError(f"{name} is required and must be an IPv4 address") from None
    if address.is_unspecified or address.is_multicast:
        raise ConfigError(f"{name} must be one specific address")
    return str(address)


def _password(camera: dict[str, Any]) -> str:
    """The password exactly as typed: only a trailing newline is removed, and nothing needs escaping."""
    env, file = camera.get("password_env"), camera.get("password_file")
    if bool(env) == bool(file):
        raise ConfigError("camera needs exactly one of password_file or password_env")
    if env:
        value = os.environ.get(str(env), "")
    else:
        try:
            value = Path(str(file)).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read camera.password_file: {exc.strerror}") from None
        value = value.removesuffix("\n").removesuffix("\r")
    if not value:
        raise ConfigError("the camera password is empty")
    return value


def _url(camera: dict[str, Any], path: object) -> str:
    host = str(camera.get("host") or "")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ConfigError("camera.host is required: a host name or IPv4 address, without rtsp:// or a login")
    login = ""
    if username := str(camera.get("username") or ""):
        password = _password(camera)
        register_secret(password)
        login = f"{quote(username, safe='')}:{quote(password, safe='')}@"
    return f"rtsp://{login}{host}:{_port(camera, 'camera', 'port', 554)}/{str(path).lstrip('/')}"


def _override(overrides: dict[str, Any], name: str) -> StreamOverride:
    raw = _keys(overrides.get(name) or {}, {"codec", "width", "height", "fps"}, f"overrides.{name}")
    if raw.get("codec") not in (None, "h264", "h265"):
        raise ConfigError(f"overrides.{name}.codec must be h264 or h265")
    return StreamOverride(raw.get("codec"), *(_whole(raw, f"overrides.{name}", k, 0, 1, 16384) if raw.get(k) else None
                                              for k in ("width", "height", "fps")))


def _adoption(raw: dict[str, Any]) -> Path | None:
    adoption = _keys(raw.get("adoption") or {}, {"mode", "token_file"}, "adoption")
    mode = adoption.get("mode") or "token"
    if mode not in ("token", "discover"):
        raise ConfigError("adoption.mode must be token or discover")
    if mode == "discover":
        if not raw.get("bind_ip"):
            raise ConfigError("adoption.mode discover needs bind_ip")
        return None
    if raw.get("announce_port"):
        raise ConfigError("announce_port only applies to adoption.mode discover")
    return Path(str(adoption.get("token_file") or "/run/secrets/adoption_token"))


def _version(value: object) -> str | None:
    if value is None:
        return None
    if not re.fullmatch(r"\d+\.\d+\.\d+", str(value)):
        raise ConfigError("firmware must look like 5.5.45")
    return str(value)


def _event_names(value: object) -> dict[str, str]:
    """{person: [HumanDetect]} -> {"HumanDetect": "person"}"""
    names: dict[str, str] = {}
    for kind, listed in _keys(value or {}, {"person", "vehicle", "animal"}, "camera.event_names").items():
        if not isinstance(listed, list) or not all(isinstance(n, str) and re.fullmatch(r"[\w.-]+", n) for n in listed):
            raise ConfigError(f"camera.event_names.{kind} must be a list of names, such as [HumanDetect]")
        for name in listed:
            if names.setdefault(name, kind) != kind:
                raise ConfigError(f"camera.event_names: {name} is listed twice")
    return names


def _snapshot_ports(value: object) -> tuple[int, ...]:
    if not isinstance(value, list) or not all(type(port) is int and 1 <= port <= 65535 for port in value):
        raise ConfigError("console.snapshot_ports must be a list of ports, such as [7444, 6666]")
    return tuple(value)


def _fingerprints(raw: object) -> dict[int, bytes]:
    if not isinstance(raw, dict) or not all(type(port) is int for port in raw):
        raise ConfigError('console.fingerprints must look like {7442: "<sha256>"}')
    pins = {}
    for port, value in raw.items():
        digest = str(value).replace(":", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ConfigError(f"console.fingerprints.{port} must be a SHA-256 fingerprint (64 hex digits)")
        pins[port] = bytes.fromhex(digest)
    return pins


def parse(raw: Any) -> Config:
    _keys(raw, {"name", "bind_ip", "controller", "adoption", "camera", "profile", "firmware", "state_dir",
                "overrides", "reencode_sub_h265", "console", "announce_port", "log_level"}, "config")
    camera = _keys(raw.get("camera") or {}, {"host", "port", "onvif_port", "baichuan_port", "main_path", "sub_path",
                                             "username", "password_file", "password_env", "detections", "boxes",
                                             "updates_per_second", "event_hold_s", "audio", "boxes_late",
                                             "video", "type", "event_names"},
                   "camera")
    if not camera.get("main_path"):
        raise ConfigError("camera.main_path is required")
    if camera.get("type", "reolink") not in ("reolink", "generic"):
        raise ConfigError("camera.type must be reolink or generic")
    reolink = camera.get("type", "reolink") == "reolink"  # sets the defaults of detections, boxes and video
    if reolink and not camera.get("username"):
        raise ConfigError("a Reolink needs camera.username; for another brand, set camera.type: generic")
    detections = camera.get("detections") or ("onvif" if reolink else "none")
    if detections not in ("none", "onvif"):
        raise ConfigError("camera.detections must be none or onvif")
    if detections == "onvif" and not camera.get("username"):
        raise ConfigError("camera.detections onvif needs camera.username")
    boxes = camera.get("boxes") or ("reolink" if reolink and detections == "onvif" else "none")
    if boxes not in ("none", "reolink"):
        raise ConfigError("camera.boxes must be none or reolink")
    if detections == "none" and boxes != "none":
        raise ConfigError("camera.boxes needs camera.detections: onvif")
    audio = camera.get("audio", "auto")
    if audio not in ("auto", "convert", "none"):
        raise ConfigError("camera.audio must be auto, convert or none")
    video = camera.get("video") or ("reolink" if reolink else "rtsp")
    if video not in ("rtsp", "reolink"):
        raise ConfigError("camera.video must be rtsp or reolink")
    if video == "reolink" and not camera.get("username"):
        raise ConfigError("camera.video reolink needs camera.username")
    for name, stream in (("main_path", "main"), ("sub_path", "sub")):
        path = str(camera.get(name) or "")
        if video == "reolink" and path and not re.fullmatch(rf"/?(h26[45])?Preview_01_{stream}", path, re.IGNORECASE):
            raise ConfigError(f"camera.video reolink only sends the camera's first picture: camera.{name} must be "
                              f"Preview_01_{stream}. For another path, set camera.video: rtsp")
    if video == "reolink" and audio == "convert":
        raise ConfigError("camera.audio convert needs camera.video: rtsp")
    overrides = _keys(raw.get("overrides") or {}, {"main", "sub"}, "overrides")
    console = _keys(raw.get("console") or {}, {"control_port", "stream_port", "snapshot_ports", "fingerprints"},
                    "console")
    if raw.get("reencode_sub_h265") and not camera.get("sub_path"):
        raise ConfigError("reencode_sub_h265 needs camera.sub_path: the main stream is never re-encoded")
    return Config(
        name=str(raw.get("name") or "Camera"),
        bind_ip=_ipv4(raw["bind_ip"], "bind_ip") if raw.get("bind_ip") else None,
        controller=_ipv4(raw.get("controller"), "controller"),
        main_url=_url(camera, camera["main_path"]),
        sub_url=_url(camera, camera["sub_path"]) if camera.get("sub_path") else None,
        token_file=_adoption(raw),
        profile=str(raw.get("profile") or "uvc-g6-180"),
        firmware=_version(raw.get("firmware")),
        state_dir=Path(str(raw.get("state_dir") or "/state")),
        main_override=_override(overrides, "main"),
        sub_override=_override(overrides, "sub"),
        reencode_sub_h265=bool(raw.get("reencode_sub_h265", False)),
        control_port=_port(console, "console", "control_port", 7442),
        stream_port=_port(console, "console", "stream_port", 7550),
        snapshot_ports=_snapshot_ports(console.get("snapshot_ports") or [7444, 6666]),
        fingerprints=_fingerprints(console.get("fingerprints") or {}),
        announce_port=_port(raw, "config", "announce_port", 0) if raw.get("announce_port") else None,
        log_level=str(raw.get("log_level") or "info"),
        camera_host=str(camera["host"]),
        onvif_port=_port(camera, "camera", "onvif_port", 8000),
        baichuan_port=_port(camera, "camera", "baichuan_port", 9000),
        detections=detections == "onvif",
        boxes=boxes == "reolink",
        reolink_video=video == "reolink",
        audio=audio,
        updates_per_second=_number(camera, "updates_per_second", 3, 1, 10),
        event_names=_event_names(camera.get("event_names")),
        event_hold_s=_number(camera, "event_hold_s", 15, 2, 120),
        boxes_late=_whole(camera, "camera", "boxes_late", 0, 0, 15),
        camera_login=(str(camera["username"]), _password(camera)) if camera.get("username") else None,
    )


def load(path: Path) -> Config:
    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)  # not the text itself: it may hold a password
        raise ConfigError(f"{path.name} is not valid YAML" + (f", line {mark.line + 1}" if mark else "")) from None
    return parse(raw)
