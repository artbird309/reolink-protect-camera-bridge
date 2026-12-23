"""Command line: `run` starts the bridge; `check` only probes the camera and prints what Protect would be told;
`listen` only logs the camera's own ONVIF events; `boxes` only logs the boxes in a Reolink camera's own stream."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ctypes
import json
import logging
import os
import signal
import socket
from collections.abc import Coroutine
from dataclasses import replace
from pathlib import Path

import aiohttp

from . import config as config_module
from . import identity, profiles
from .baichuan import STREAMS, BaichuanClient, BaichuanError, watch
from .boxes import BoxFeed
from .config import Config, StreamOverride
from .detections import CameraDetections, open_history
from .device import Device
from .flv import AUDIO_RATE
from .onvif import OnvifClient, OnvifError
from .onvif import listen as listen_onvif
from .probe import ProbeError, StreamInfo, probe
from .redact import redact, setup_logging
from .retry import LoginGuard, rtsp_refused
from .settings import CHANNELS
from .stream import Source

LOG = logging.getLogger(__name__)
MAX_KEYFRAME_S = 4.0


async def _probe(url: str, override: StreamOverride, label: str, *, retry: bool) -> StreamInfo:
    delay, login = 5.0, LoginGuard()
    while True:
        try:
            info = await probe(url, override)
        except ProbeError as exc:
            if not retry:
                raise
            LOG.warning("Cannot read the %s stream (%s); retrying in %.0f s", label, exc,
                        wait := login.wait(rtsp_refused(str(exc)), delay))
            await asyncio.sleep(wait)
            delay = min(delay * 2, 60.0)
        else:
            LOG.info("Camera %s stream: %s %dx%d@%d, audio=%s, keyframes every %s s", label, info.codec, info.width,
                     info.height, info.fps, info.has_audio, info.keyframe_s or "?")
            if info.keyframe_s is None or info.keyframe_s > MAX_KEYFRAME_S:
                LOG.warning("Camera %s stream: keyframes are %s apart. Live view starts slowly and recordings can be "
                            "choppy above about %.0f s; lower the I-frame interval on the camera", label,
                            f"{info.keyframe_s} s" if info.keyframe_s else "more than about 5 s", MAX_KEYFRAME_S)
            return info


def local_ip(towards: str) -> str:
    """The address this host reaches `towards` from. No packet is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((towards, 9))
        return sock.getsockname()[0]


async def watch_address(towards: str, address: str, every_s: float = 30) -> None:
    """Ends the service when the host gets another address, because everything is bound to the old one. Docker
    starts it again."""
    while True:
        await asyncio.sleep(every_s)
        with contextlib.suppress(OSError):  # no network at the moment
            if (now := local_ip(towards)) != address:
                break
    raise OSError(f"this host's address changed from {address} to {now}; restarting")


def clock_synchronised() -> bool | None:
    """Whether the kernel's clock is disciplined by NTP (containers share it). None if it can't be read."""
    try:
        state = ctypes.CDLL(None, use_errno=True).adjtimex(ctypes.create_string_buffer(512))
    except (OSError, AttributeError):
        return None
    return None if state < 0 else state != 5  # TIME_ERROR


def baichuan_client(config: Config) -> BaichuanClient:
    assert config.camera_login is not None
    return BaichuanClient(config.camera_host, config.baichuan_port, *config.camera_login)


async def open_source(config: Config, *, retry: bool) -> Source:
    main = await _probe(config.main_url, config.main_override, "main", retry=retry)
    sub = await _probe(config.sub_url, config.sub_override, "sub", retry=retry) if config.sub_url else None
    source = Source(config.main_url, main, config.sub_url, sub, reencode_sub_h265=config.reencode_sub_h265,
                    audio=config.audio, reolink=(lambda: baichuan_client(config)) if config.reolink_video else None)
    if config.reolink_video and config.audio != "none" and main.has_audio and not main.audio_fits:
        LOG.warning("The camera's sound is not %d Hz mono AAC, so it is left out; camera.video: rtsp can convert it",
                    AUDIO_RATE)
    if source.has_audio:
        LOG.info("Audio: main %s, sub %s", source.main_feed.audio, source.sub_feed.audio)
    else:
        LOG.info("Audio: off")
    return source


async def check(config: Config) -> None:
    source, profile = await open_source(config, retry=False), profiles.load(config.profile)
    print(json.dumps({
        "profile": {"model": profile.model, "sysid": f"0x{profile.sysid:04x}",
                    "firmware": config.firmware or profile.firmware},
        "channels": {name: {**vars(source.info_for(name)), "copied": source.copies(name)} for name in CHANNELS},
    }, indent=2))


async def run(config: Config) -> None:
    profile = profiles.load(config.profile)
    if clock_synchronised() is False:
        LOG.warning("The host clock is not synchronised by NTP; Protect drops video whose clock is off")
    found_ip = config.bind_ip is None
    address = config.bind_ip or local_ip(config.controller)
    config = replace(config, bind_ip=address)
    if config.detections and not profile.features.get("smartDetectTypes"):
        LOG.warning("%s has no smart detections, so Protect will ignore the camera's: use another profile, or "
                    "detections: none", profile.model)
    source = await open_source(config, retry=True)  # nothing is advertised until the camera has been read
    device = Device(config, profile, identity.load_or_create(config.state_dir), source, detections(config, source))
    jobs = [asyncio.create_task(device.run())]
    if found_ip:
        jobs.append(asyncio.create_task(watch_address(config.controller, address)))
    try:
        await next(asyncio.as_completed(jobs))
    finally:
        for job in jobs:
            job.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)


def detections(config: Config, source: Source) -> CameraDetections | None:
    if not config.detections or config.camera_login is None:
        return None
    config.state_dir.mkdir(parents=True, exist_ok=True)
    boxes = None
    if config.boxes:
        boxes = BoxFeed(baichuan_client(config), source.main.width / source.main.height, late=config.boxes_late)
    return CameraDetections(OnvifClient(config.camera_host, config.onvif_port, *config.camera_login),
                            open_history(config.state_dir / "detections.jsonl"), boxes=boxes,
                            hold_s=config.event_hold_s, update_s=1 / config.updates_per_second,
                            event_names=config.event_names)


async def listen(config: Config, seconds: float) -> None:
    if config.camera_login is None:
        raise ValueError("listen needs camera.username and a password")
    await listen_onvif(OnvifClient(config.camera_host, config.onvif_port, *config.camera_login), seconds)


async def show_boxes(config: Config, seconds: float, stream: str) -> None:
    if config.camera_login is None:
        raise ValueError("boxes needs camera.username and a password")
    await watch(baichuan_client(config), seconds, stream)


async def _until_signal(job: Coroutine[None, None, None]) -> None:
    task = asyncio.ensure_future(job)
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, task.cancel)
    with contextlib.suppress(asyncio.CancelledError):
        await task


def main() -> None:
    parser = argparse.ArgumentParser(prog="reolink-protect-camera-bridge", description=__doc__)
    parser.add_argument("command", choices=("run", "check", "listen", "boxes"))
    parser.add_argument("--stream", choices=tuple(STREAMS), default="sub", help="which stream `boxes` reads")
    parser.add_argument("--seconds", type=float, default=600, help="how long `listen` and `boxes` run")
    parser.add_argument("--config", type=Path, default=Path("/config/config.yaml"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        config = config_module.load(args.config)
        setup_logging(config.log_level)
        jobs = {"run": lambda: run(config), "check": lambda: check(config),
                "listen": lambda: listen(config, args.seconds),
                "boxes": lambda: show_boxes(config, args.seconds, args.stream)}
        asyncio.run(_until_signal(jobs[args.command]()))
    except (OSError, aiohttp.ClientError, ValueError, ProbeError, OnvifError, BaichuanError, EOFError) as exc:
        raise SystemExit(f"error: {redact(str(exc)) or type(exc).__name__}") from None
