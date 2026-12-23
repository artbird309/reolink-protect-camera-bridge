"""The emulated camera: discovery, HTTPS API, control link and streams around one shared state.

Adapted from g6emu's device.py (Apache-2.0); modified.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any
from urllib.parse import urlsplit

from aiohttp import web

from . import discovery, tls
from .avclient import AvClient
from .config import Config
from .events import EventSink, EventSource
from .identity import Identity
from .mgmt import MgmtApi
from .profiles import Profile
from .settings import CHANNELS, Settings
from .stream import Source, StreamManager

LOG = logging.getLogger(__name__)
FIRMWARE_REBOOT_S = 20.0
PROTOCOL_VERSION = 67


class Device:
    def __init__(self, config: Config, profile: Profile, identity: Identity, source: Source,
                 event_source: EventSource | None = None, *, https_port: int = 443,
                 discovery_port: int = discovery.PORT) -> None:
        self.config, self.profile, self.identity = config, profile, identity
        if config.bind_ip is None:
            raise ValueError("the device needs its own address")
        self.address = config.bind_ip
        self.event_source = event_source
        self.https_port, self.discovery_port = https_port, discovery_port  # Protect always uses the defaults
        profile.firmware = identity.firmware_for(profile, config.firmware)
        self.started = time.monotonic()
        self.rebooting_until = 0.0
        self.wake = asyncio.Event()
        self.settings = Settings(mac=identity.mac, name=config.name, has_audio=source.has_audio,
                                 streams={name: source.info_for(name) for name in CHANNELS})
        self.streams = StreamManager(source, controller=config.controller, port=config.stream_port,
                                     source_ip=self.address, now=lambda: self.client.now_ms() / 1000)
        self.cert, self.key = tls.ensure_certificate(config.state_dir, identity.mac, self.address)
        self.console = tls.Console(config.state_dir, config.controller, self.address, self.cert, self.key,
                                   config.fingerprints, (config.control_port, *config.snapshot_ports))
        self.client = AvClient(self)
        self.sink = EventSink(self.client.send_event, self.client.now_ms, self.streams.stream_ms,
                              lambda: self.settings.sections["ChangeSmartDetectSettings"], source.snapshot,
                              lambda: self.settings.sections["ChangeSmartMotionSettings"])

    def uptime(self) -> int:
        return max(1, int(time.monotonic() - self.started))

    def features(self) -> dict[str, Any]:
        """The model's flags, plus what depends on the real camera: its codecs and whether it has audio."""
        source = self.streams.source
        codecs = {"h264", *(source.info_for(name).codec for name in CHANNELS)}
        return {**self.profile.features, "videoCodecs": sorted(codecs), "mic": source.has_audio,
                "audioCodecs": ["aac"] if source.has_audio else []}

    def hello(self) -> dict[str, Any]:
        profile, mac = self.profile, self.identity.mac
        return {
            "connectionHost": self.config.controller,
            "connectionSecurePort": self.config.control_port, "fwVersion": profile.firmware,
            "semver": f"v{profile.firmware}", "firmwareBuild": profile.firmware_build, "sysid": profile.sysid,
            "platform": profile.platform, "hwrev": profile.hwrev, "ip": self.address, "mac": mac,
            "hwaddr": ":".join(mac[i:i + 2] for i in range(0, 12, 2)).lower(), "model": profile.model,
            "lensmodel": profile.model, "name": self.config.name, "cameraName": self.config.name,
            "protocolVersion": PROTOCOL_VERSION, "rebootTimeoutSec": 30, "upgradeTimeoutSec": 150,
            "uptime": self.uptime(), "features": self.features(), **profile.hello_extra,
        }

    def status(self) -> dict[str, Any]:
        mac = self.identity.mac
        return {
            "board": {"hwaddr": mac, "mac": ":".join(mac[i:i + 2] for i in range(0, 12, 2)),
                      "name": self.profile.model, "maxTimeoutFwUpdate": 150, "maxTimeoutReboot": 30},
            "controller": {"controllerName": "", "host": self.config.controller, "port": 0, "uri": "",
                           "state": "CONNECTED" if self.identity.adopted else "WAITING_FOR_CONTROLLER_ADDRESS"},
            "device": {"firstTimeUse": False, "language": "en-US"},
            "features": {"ledIr": 0, "ledStatus": 0, "mic": int(self.streams.source.has_audio), "speaker": 0,
                         "sdmmc": 0, "wifi": 0},
            "fw": {"protocolVer": PROTOCOL_VERSION, "version": self.profile.full_firmware},
            "hostName": self.config.name,
            "network": {"ip": self.address, "nic": "eth0"},
            "system": {"cpu": 0, "loadavg": 0.1, "uptime": self.uptime()},
        }

    def install_firmware(self, uri: str) -> bool:
        """Report the version in Protect's update URL from now on. Nothing is downloaded or flashed."""
        match = re.search(r"[/.-]v?(\d+\.\d+\.\d+)(?=[./-]|$)", urlsplit(uri).path)
        if match is None:
            LOG.warning("Staying on firmware %s: Protect's link names no version. Its Revert button sends such a link "
                        "and isn't supported", self.profile.firmware)
            return False
        self.profile.firmware = self.identity.firmware = match.group(1)
        self.identity.firmware_model = self.profile.name
        self.identity.save()
        self.rebooting_until = time.monotonic() + FIRMWARE_REBOOT_S
        LOG.info("Protect sent firmware %s: reporting it from now on (nothing was installed)", match.group(1))
        return True

    async def factory_reset(self) -> None:
        LOG.info("Factory reset by Protect: forgetting the console")
        await self.streams.stop_all()
        self.identity.reset()
        self.identity.save()
        self.console.forget()

    async def run(self) -> None:
        responder = discovery.Responder(
            self.profile, self.identity, ip=self.address, hostname=self.config.name,
            controller=self.config.controller, port=self.discovery_port,
            is_online=lambda: time.monotonic() >= self.rebooting_until)
        runner = web.AppRunner(MgmtApi(self).app(), access_log=None)
        tasks: list[asyncio.Task[Any]] = []
        listening = self.config.token_file is None  # with a token, the camera only dials out
        try:
            if listening:
                await runner.setup()
                await web.TCPSite(runner, self.address, self.https_port,
                                  ssl_context=tls.server_context(self.cert, self.key)).start()
                await responder.start()
            LOG.info("Ready as %s (MAC %s) from %s, %s, adopted=%s", self.profile.model, self.identity.mac,
                     self.address, "waiting for Adopt in Protect" if listening else "adopting with a token",
                     self.identity.adopted)
            jobs = [self.client.run_forever(), self._announce(responder)]
            if self.event_source is not None:
                jobs.append(self.event_source.run(self.sink))
            tasks = [asyncio.create_task(job) for job in jobs]
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for task in done:
                task.result()
        finally:
            for task in reversed(tasks):  # detections first: they still tell Protect that an open event has ended
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            await asyncio.gather(*tasks, return_exceptions=True)
            responder.close()
            await self.streams.stop_all()
            await self.streams.source.close()
            await runner.cleanup()

    async def _announce(self, responder: discovery.Responder) -> None:
        while self.config.announce_port:
            if not self.identity.adopted:
                responder.announce(self.config.announce_port)
            await asyncio.sleep(30)
