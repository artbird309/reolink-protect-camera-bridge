"""Control link to Protect: wss://<controller>:7442/camera/1.0/ws.

Adapted from g6emu's avclient.py, which follows Keystone's aiport.py (both Apache-2.0); modified.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import time
import zlib
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import aiohttp

from .adoption_token import read_token
from .settings import stream_requests

if TYPE_CHECKING:
    from .device import Device

LOG = logging.getLogger(__name__)
STABLE_LINK_S = 30.0
MAX_MESSAGE = 4 << 20  # bytes, after decompression
MAX_ROUND_TRIP_MS = 1000
GREETING_S = 10.0  # events wait for Protect's greeting, but no longer than this
SMART_SNAPSHOTS = ("smartDetectZoneSnapshot", "smartDetectZoneSnapshotFullFoV")
# RPCs acknowledged by echoing the payload back, as Keystone's AI Port does.
ECHO_RPCS = {
    "NetworkStatus", "StopService", "ChangeOsdSettings", "ChangeAnalyticsSettings", "ChangeEnhancedMotionSettings",
    "AudioAgentChangeTuning", "ManageRecording", "EnableLogging", "StopLogging", "SetTimezone", "ResetIspSettings",
}


def as_int(value: object) -> int:
    return int(value) if isinstance(value, int | float) else 0


def parse_message(data: str | bytes) -> dict[str, Any] | None:
    """A JSON object from a text or zlib-compressed frame; None for anything else."""
    try:
        if isinstance(data, bytes) and data[:1] == b"\x78":
            stream = zlib.decompressobj()
            data = stream.decompress(data, MAX_MESSAGE)
            if stream.unconsumed_tail:
                LOG.warning("Ignored a message that decompresses to more than %d bytes", MAX_MESSAGE)
                return None
        parsed = json.loads(data)
    except (ValueError, zlib.error, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


class AvClient:
    def __init__(self, device: Device) -> None:
        self.device = device
        self.ws: aiohttp.ClientWebSocketResponse | None = None
        self.msg_id = 0
        self.clock_offset_ms = 0
        self.ready_at = 0.0
        self.pending_sync: dict[int, int] = {}
        self.tasks: set[asyncio.Task[None]] = set()
        self.token: str | None = None  # what this connection presented; None once adopted
        self.retry_with_token = False  # adopted, but the console refused us without a token

    def now_ms(self) -> int:
        """Wall clock corrected by the time sync with Protect."""
        return int(time.time() * 1000) + self.clock_offset_ms

    async def run_forever(self) -> None:
        backoff, device = 2.0, self.device
        while True:
            if device.config.token_file is None:
                while not (device.identity.adopted or device.identity.token):
                    await device.wake.wait()
                    device.wake.clear()
            await asyncio.sleep(max(0.0, device.rebooting_until - time.monotonic()))
            started = time.monotonic()
            try:
                await self.connect_once()
            except aiohttp.ServerFingerprintMismatch:
                LOG.error("The console's certificate does not match the pinned one; nothing was sent. If the console "
                          "was replaced or reset, delete console-*.sha256 in the state directory, or correct "
                          "console.fingerprints")
            except aiohttp.WSServerHandshakeError as exc:
                self._refused(exc.status)
            except (aiohttp.ClientError, OSError, ValueError) as exc:
                LOG.warning("Control link failed: %s", str(exc) or type(exc).__name__)
            except Exception:
                LOG.exception("Control link failed unexpectedly")
            if time.monotonic() - started > STABLE_LINK_S:
                backoff = 2.0
            LOG.info("Retrying the control link in %.0f s", backoff)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(device.wake.wait(), backoff)
            device.wake.clear()
            backoff = min(backoff * 2, 60.0)

    def _refused(self, status: int) -> None:
        if status not in (401, 403):
            LOG.warning("Control link refused: HTTP %d", status)
        elif self.token:
            LOG.error("Protect refused the adoption token (HTTP %d). Tokens expire after about 60 minutes: put a fresh "
                      "one in the token file; it is read again on every attempt", status)
        else:
            LOG.error("Protect refused this camera (HTTP %d). If it was removed in Protect, adopt it again", status)
        # An adopted camera connects without a token, as Keystone and g6emu do. If the console refuses that, alternate
        # with the token, if there still is one: reolink-unifi-protect sends its original token on every reconnect.
        self.retry_with_token = self.device.identity.adopted and not self.token

    def _current_token(self) -> str | None:
        """The token to present now, or None for an adopted camera."""
        config, identity = self.device.config, self.device.identity
        if identity.adopted and not self.retry_with_token:
            return None
        if config.token_file is None:
            return identity.token
        token = read_token(config.token_file)
        if token is None and not identity.adopted:
            raise ValueError(f"no adoption token in {config.token_file}")
        return token

    async def connect_once(self) -> None:
        device, identity, port = self.device, self.device.identity, self.device.config.control_port
        url = f"wss://{device.config.controller}:{port}/camera/1.0/ws"
        self.token = self._current_token()
        if self.token:
            url += f"?token={quote(self.token, safe='')}"
        headers = {
            "camera-mac": identity.mac,
            "camera-model": f"0x{device.profile.sysid:04x}",
            "camera-ip": device.address,
            "camera-firmware": device.profile.firmware,
            "adopted": "false" if self.token else "true",
            "device-id": identity.guid,
        }
        async with (
            await device.console.session(port) as session,
            session.ws_connect(url, protocols=("secure_transfer",), headers=headers, heartbeat=20,
                               ssl=device.console.client_tls, max_msg_size=MAX_MESSAGE) as ws,
        ):
            self.greeting()
            self.ws = ws
            LOG.info("Control link up (%s)", "presenting the adoption token" if self.token else "adopted")
            await self.send("ubnt_avclient_hello", {**device.hello(), "adoptionCode": self.token or ""},
                            response_expected=True)
            jobs = [asyncio.create_task(self._time_sync()), asyncio.create_task(device.console.pin_others())]
            try:
                async for frame in ws:
                    if frame.type not in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                        continue
                    if (message := parse_message(frame.data)) is None:
                        LOG.warning("Ignored a message that is not a JSON object")
                    elif await self._handle_safely(message):
                        break
            finally:
                for job in jobs:
                    job.cancel()
                self.ws = None
                self.retry_with_token = False
                LOG.info("Control link closed (code %s)", ws.close_code)

    async def _handle_safely(self, message: dict[str, Any]) -> bool:
        """One bad message is logged and skipped; only a lost connection ends the link."""
        try:
            return await self.handle(message)
        except (aiohttp.ClientError, ConnectionError):
            raise
        except Exception:
            LOG.exception("Could not process %r", message.get("functionName"))
            return False

    async def send(self, function: str, payload: dict[str, Any], *, response_expected: bool = False,
                   in_response_to: int = 0) -> int:
        if self.ws is None or self.ws.closed:
            return 0
        self.msg_id += 1
        message_id = self.msg_id
        stamp = datetime.fromtimestamp(self.now_ms() / 1000, tz=UTC).isoformat(timespec="milliseconds")
        await self.ws.send_str(json.dumps({
            "from": "ubnt_avclient", "to": "UniFiVideo", "responseExpected": response_expected,
            "functionName": function, "payload": payload, "messageId": message_id, "inResponseTo": in_response_to,
            "timeStamp": stamp.replace("+00:00", "Z")}, separators=(",", ":")))
        return message_id

    def greeting(self) -> None:
        self.ready_at = time.monotonic() + GREETING_S

    def greeted(self) -> None:
        self.ready_at = 0.0

    async def send_event(self, function: str, payload: dict[str, Any]) -> int:
        """Returns 0, for "try again later", until Protect has greeted us, or GREETING_S has passed."""
        return 0 if time.monotonic() < self.ready_at else await self.send(function, payload)

    async def _time_sync(self) -> None:
        with contextlib.suppress(ConnectionError, aiohttp.ClientError):
            while True:
                await asyncio.sleep(30)
                sent = int(time.time() * 1000)
                if message_id := await self.send("ubnt_avclient_timeSync", {}, response_expected=True):
                    self.pending_sync = {message_id: sent}

    def _response(self, function: str, payload: dict[str, Any], message_id: int) -> None:
        if function == "ubnt_avclient_timeSync" and message_id in self.pending_sync:
            t0, t3 = self.pending_sync.pop(message_id), int(time.time() * 1000)
            t1, t2 = as_int(payload.get("t1")), as_int(payload.get("t2"))
            # A reply that was held up would look like a clock that is off, and the video is dated with it too.
            if t1 and t2 and -2 <= (t3 - t0) - (t2 - t1) <= MAX_ROUND_TRIP_MS:
                self.clock_offset_ms = ((t1 - t0) + (t2 - t3)) // 2
        elif function == "ubnt_avclient_hello":
            LOG.info("Hello acknowledged by %s %s", payload.get("controllerName"), payload.get("controllerVersion"))

    async def handle(self, message: dict[str, Any]) -> bool:
        """Process one message. Returns True when the link must close."""
        function = str(message.get("functionName") or "")
        payload = message["payload"] if isinstance(message.get("payload"), dict) else {}
        if in_response_to := as_int(message.get("inResponseTo")):
            self._response(function, payload, in_response_to)
            return False
        LOG.debug("Protect -> %s %s", function, sorted(payload))
        reply_to = as_int(message.get("messageId")) if message.get("responseExpected") else None
        if function == "GetRequest":  # decoding and uploading a picture takes seconds: don't hold up the link
            task = asyncio.create_task(self._answer_snapshot(payload, reply_to))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            return False
        reply, close = self.dispatch(function, payload)
        if reply_to is not None:
            await self.send(function, reply, in_response_to=reply_to)
        if function == "ubnt_avclient_paramAgreement":
            self.greeted()
        if function == "ChangeVideoSettings":
            self.device.streams.note_requests(stream_requests(payload))
            video = payload.get("video")
            requested = {name for name, wanted in (video if isinstance(video, dict) else {}).items()
                         if isinstance(wanted, dict) and "avSerializer" in wanted}
            await self.device.streams.apply(self.device.settings.video, requested)
        elif function == "factoryReset":
            await self.device.factory_reset()
        return close

    def dispatch(self, function: str, payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        device, identity = self.device, self.device.identity
        if function == "ubnt_avclient_paramAgreement":
            if not identity.adopted:
                identity.adopted, identity.token = True, None
                identity.save()
                LOG.info("Adopted by Protect")
            return {"authToken": secrets.token_hex(16), "features": device.features()}, False
        if function == "UpdateUsernamePassword":
            username, password = payload.get("username"), payload.get("password")
            if isinstance(username, str) and isinstance(password, str) and username and password:
                identity.set_password(username, password)
                identity.save()
            return {}, False
        if function == "factoryReset":
            return {}, True
        if function == "UpdateFirmwareRequest":
            if not device.install_firmware(str(payload.get("uri") or "")):
                return {"status": "error", "description": "unrecognised firmware URL"}, False
            return {}, True  # the link drops as a camera reboots, then returns on the new version
        if function in device.settings.sections:  # an empty payload asks for the current settings
            return device.settings.merge(function, payload), False
        if function in ECHO_RPCS:
            return payload, False
        if function == "GetSystemStats":
            return {"cpu": {"averageLoad": 0.1}, "memory": {"used": 256 << 20, "total": 1 << 30},
                    "uptime": device.uptime()}, False
        LOG.info("Unhandled request %s with keys %s; answered with {}", function, sorted(payload))
        return {}, False

    async def _answer_snapshot(self, payload: dict[str, Any], reply_to: int | None) -> None:
        try:
            status = await self.upload_snapshot(payload)
        except Exception as exc:  # a background task: nothing else would report it
            LOG.warning("Snapshot upload failed: %s: %s", type(exc).__name__, exc)
            status = 500
        if reply_to is not None:
            ok = 200 <= status < 300
            with contextlib.suppress(ConnectionError, aiohttp.ClientError):
                await self.send("GetRequest", {"status": "ok" if ok else "error", "statusCode": 200 if ok else status},
                                in_response_to=reply_to)

    async def upload_snapshot(self, payload: dict[str, Any]) -> int:
        """Protect asks for a picture and names the URL to POST it to; only the controller's own is accepted."""
        uri, what, config = str(payload.get("uri") or ""), payload.get("what"), self.device.config
        filename = str(payload.get("filename") or "snapshot.jpg")
        parts = urlsplit(uri)
        if parts.scheme != "https" or parts.hostname != config.controller or parts.port not in config.snapshot_ports:
            LOG.warning("Refused a snapshot upload to %s://%s:%s", parts.scheme, parts.hostname, parts.port)
            return 403
        if what == "snapshot":
            jpeg = await self.device.streams.source.snapshot()
        else:
            jpeg = self.device.sink.snapshot(filename) if what in SMART_SNAPSHOTS else None
        if not jpeg:
            return 404
        form = aiohttp.FormData()
        form.add_field("payload", jpeg, filename=filename, content_type="image/jpeg")
        console = self.device.console
        async with (
            await console.session(parts.port) as session,
            session.post(uri, data=form, allow_redirects=False, ssl=console.client_tls,
                         timeout=aiohttp.ClientTimeout(total=20)) as response,
        ):
            LOG.info("Snapshot (%d bytes) uploaded: HTTP %d", len(jpeg), response.status)
            return response.status
