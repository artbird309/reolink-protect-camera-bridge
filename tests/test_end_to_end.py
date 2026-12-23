"""The whole service against a fake camera (real RTSP) and a fake Protect, on loopback."""

import asyncio
import hashlib
import json
import logging
import os
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path
from urllib.parse import quote

import aiohttp
import pytest
from aiohttp import web
from extflv import parse, to_annexb
from rtsp_relay import Relay
from test_onvif import FakeCamera, note

from reolink_protect_camera_bridge import cli, config, identity, profiles, redact, tls
from reolink_protect_camera_bridge.detections import CameraDetections
from reolink_protect_camera_bridge.device import Device

pytestmark = pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg is not installed")
CAMERA_IP, CONSOLE, STRANGER = "127.0.0.2", "127.0.0.3", "127.0.0.4"
PASSWORD = "a@b/c:d#e?f%g$h&i!j+k'l\"m\\n"


def ffmpeg(*args):
    subprocess.run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", *map(str, args)], check=True)


@pytest.fixture(scope="session")
def clips(tmp_path_factory):
    folder = tmp_path_factory.mktemp("clips")
    audio = ["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=16000", "-c:a", "aac", "-ac", "1"]
    ffmpeg("-f", "lavfi", "-i", "testsrc2=size=4608x1728:rate=20", *audio, "-t", 6, "-c:v", "libx265", "-preset",
           "ultrafast", "-pix_fmt", "yuv420p", "-b:v", "8M", "-x265-params", "keyint=40:min-keyint=40:bframes=0:log-level=error",
           folder / "main.mp4")
    ffmpeg("-f", "lavfi", "-i", "testsrc2=size=1536x576:rate=10", *audio, "-t", 6, "-c:v", "libx264", "-preset",
           "ultrafast", "-pix_fmt", "yuv420p", "-g", 20, folder / "sub.mp4")
    return folder


def source_units(clip, codec):
    """Every picture NAL unit of a clip, straight from the file."""
    raw = subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", clip, "-c:v", "copy", "-an", "-f", codec, "-"],
                         check=True, capture_output=True).stdout
    units = [u.rstrip(b"\x00") for u in raw.replace(b"\x00\x00\x00\x01", b"\x00\x00\x01").split(b"\x00\x00\x01")]
    return {hashlib.sha256(u).digest() for u in units if u and is_picture(u, codec)}


def is_picture(unit, codec):
    return (unit[0] >> 1 & 0x3F) < 32 if codec == "hevc" else (unit[0] & 0x1F) in (1, 5)


class ProcessWatch(threading.Thread):
    """Looks at every process's command line and environment, as `ps` would, all through a test."""

    def __init__(self):
        super().__init__(daemon=True)
        self.needles = [PASSWORD.encode(), quote(PASSWORD, safe="").encode(), b"viewer:"]
        self.leaks, self.camera_readers, self.done = set(), set(), threading.Event()

    def run(self):
        while not self.done.wait(0.05):
            for folder in Path("/proc").glob("[0-9]*"):
                for name in ("cmdline", "environ"):
                    try:
                        data = (folder / name).read_bytes()
                    except OSError:
                        continue
                    if any(needle in data for needle in self.needles):
                        self.leaks.add((folder.name, name))
                    if name == "cmdline" and b"\0concat\0" in data:
                        self.camera_readers.add(folder.name)

    def stop(self):
        self.done.set()
        self.join()


class FakeProtect:
    def __init__(self, folder):
        cert, key = tls.ensure_certificate(folder, "CONSOLE", CONSOLE)
        self.tls = tls.server_context(cert, key)
        self.digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()
        self.captures: dict[str, bytearray] = {}
        self.connections = 0
        self.links = self.next_id = 0
        self.headers = self.hello = self.ws = None
        self.valid_token = "tok&en"
        self.refused: list[str | None] = []  # tokens of refused connections
        self.accept_tokenless = True
        self.adopted = False
        self.waiting: dict[int, asyncio.Future] = {}
        self.ready = asyncio.Event()
        self.upload = asyncio.Queue()
        self.smart = asyncio.Queue()

    async def start(self):
        app = web.Application(client_max_size=1 << 24)
        app.router.add_get("/camera/1.0/ws", self._ws)
        app.router.add_post("/internal/camera-upload/{id}", self._upload)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, CONSOLE, 0, ssl_context=self.tls)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.sink = await asyncio.start_server(self._sink, CONSOLE, 0)
        self.sink_port = self.sink.sockets[0].getsockname()[1]

    async def _ws(self, request):
        token = request.query.get("token")
        if not (token == self.valid_token or token is None and self.adopted and self.accept_tokenless):
            self.refused.append(token)
            return web.Response(status=403)
        self.links += 1
        self.headers, self.query = request.headers, request.query
        self.peer = request.remote
        self.ws = web.WebSocketResponse(protocols=("secure_transfer",))
        await self.ws.prepare(request)
        async for frame in self.ws:
            message = json.loads(frame.data)
            if message["functionName"] == "ubnt_avclient_hello":
                self.hello = message["payload"]
                self.ready.set()
            elif message["functionName"] == "EventSmartDetect":
                assert message["timeStamp"].endswith("Z") and not message["responseExpected"]
                await self.smart.put(message["payload"])
            elif message["inResponseTo"] in self.waiting:
                self.waiting.pop(message["inResponseTo"]).set_result(message["payload"])
        return self.ws

    async def _upload(self, request):
        part = await (await request.multipart()).next()
        await self.upload.put(await part.read())
        return web.Response()

    async def _sink(self, reader, writer):
        self.connections += 1
        capture = self.captures[f"{self.connections}"] = bytearray()
        try:
            while data := await reader.read(65536):
                capture += data
        except ConnectionError:
            pass
        writer.close()

    async def call(self, function, payload, timeout=20):
        self.next_id += 1
        self.waiting[self.next_id] = future = asyncio.get_running_loop().create_future()
        await self.ws.send_str(json.dumps({"functionName": function, "payload": payload, "messageId": self.next_id,
                                           "inResponseTo": 0, "responseExpected": True}))
        return await asyncio.wait_for(future, timeout)

    async def adopt(self):
        await asyncio.wait_for(self.ready.wait(), 15)
        assert (await self.call("ubnt_avclient_paramAgreement", {}))["authToken"]
        self.adopted = True

    async def drop(self):
        self.ready.clear()
        await self.ws.close()

    async def close(self):
        self.sink.close()
        await self.runner.cleanup()


def by_stream(protect):
    found = {}
    for data in protect.captures.values():
        tags = parse(bytes(data))
        for ordinal in range(3):
            if f"_{ordinal}".encode() + b"\x00\x00\x09" in tags[0].body:
                found[ordinal] = tags
    return found


async def manage(port, source_ip, token="tok&en"):
    connector = aiohttp.TCPConnector(ssl=False, local_addr=(source_ip, 0))
    async with aiohttp.ClientSession(connector=connector) as session, session.post(
            f"https://{CAMERA_IP}:{port}/api/1.2/manage",
            json={"username": "ui", "password": "ui", "mgmt": {"token": token, "protocol": "wss", "username": "x",
                                                                "password": "y", "hosts": [f"{STRANGER}:7442"]}}) as reply:
        return reply.status


@pytest.fixture
async def rig(clips, tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr("reolink_protect_camera_bridge.probe.PROBE_S", 5)
    relay = Relay(f"viewer:{PASSWORD}")
    rtsp_port = await relay.start()
    publishers = [await asyncio.create_subprocess_exec(
        "ffmpeg", "-nostdin", "-loglevel", "error", "-re", "-stream_loop", "-1", "-i", clips / f"{name}.mp4", "-c", "copy",
        "-f", "rtsp", "-rtsp_transport", "tcp", f"rtsp://127.0.0.1:{rtsp_port}/{name}") for name in ("main", "sub")]
    while len(relay.sdp) < 2:
        await asyncio.sleep(0.1)
    watch = ProcessWatch()
    watch.start()
    protect = FakeProtect(tmp_path)
    await protect.start()
    (tmp_path / "pw").write_text(PASSWORD + "\n")
    raw = {"name": "Example", "bind_ip": CAMERA_IP, "controller": CONSOLE, "state_dir": str(tmp_path / "state"),
           "adoption": {"mode": "discover"},
           "camera": {"type": "generic", "host": "127.0.0.1", "port": rtsp_port, "main_path": "main", "sub_path": "sub",
                      "username": "viewer", "password_file": str(tmp_path / "pw")},
           "console": {"control_port": protect.port, "stream_port": protect.sink_port, "snapshot_ports": [protect.port]}}
    tasks = []

    async def start(camera=None, **extra):
        cfg = config.parse({**raw, **extra, "camera": {**raw["camera"], **(camera or {})}})
        source = await cli.open_source(cfg, retry=False)
        with socket.create_server((CAMERA_IP, 0)) as free:
            port = free.getsockname()[1]
        device = Device(cfg, profiles.load(cfg.profile), identity.load_or_create(cfg.state_dir), source,
                        cli.detections(cfg, source), https_port=port, discovery_port=port)
        tasks.append(asyncio.create_task(device.run()))
        await asyncio.sleep(0.5)
        return device

    yield relay, protect, start
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    for proc in publishers:
        proc.kill()
        await proc.wait()
    await protect.close()
    await relay.close()
    redact._secrets.clear()
    watch.stop()
    assert watch.camera_readers or not tasks, "the watch never saw a process that reads the camera"
    assert not watch.leaks, "the camera login was visible in a process's command line or environment"


def destinations(protect, mac, host=CONSOLE, **channel):
    return {"video": {f"video{n + 1}": {**channel, "avSerializer": {
        "destinations": [f"tcp://{host}:{protect.sink_port}?retryInterval=1"],
        "parameters": {"streamName": f"{mac}_{n}"}}} for n in range(3)}}


async def test_adopt_stream_and_snapshot(rig, clips, caplog, tmp_path):
    relay, protect, start = rig
    device = await start()
    assert (device.streams.source.main.width, device.streams.source.main.height) == (4608, 1728)
    assert device.streams.source.main.keyframe_s == pytest.approx(2.0, abs=0.1)
    assert relay.now["main"] == 0, "the probe must have disconnected before the service starts"

    # Adoption: only from the console, and the hosts it names are ignored.
    assert await manage(device.https_port, STRANGER) == 403
    assert protect.links == 0
    assert await manage(device.https_port, CONSOLE) == 200
    await asyncio.wait_for(protect.ready.wait(), 10)
    assert protect.peer == CAMERA_IP and protect.query["token"] == "tok&en"
    assert protect.headers["camera-model"] == "0xa60d" and protect.headers["camera-mac"] == device.identity.mac
    assert protect.hello["sysid"] == 0xA60D and protect.hello["features"]["videoCodecs"] == ["h264", "h265"]
    assert (await protect.call("ubnt_avclient_paramAgreement", {}))["authToken"]
    assert device.identity.adopted
    assert await manage(device.https_port, CONSOLE) == 401  # factory login is gone

    # Bad messages don't end the link.
    for bad in ("[]", "null", "not json", '{"functionName":"ChangeVideoSettings","payload":{"video":null}}',
                '{"functionName":"ChangeVideoSettings","payload":{"video":{"video1":{"avSerializer":{"destinations":5}}}}}',
                '{"functionName":["x"],"payload":7,"messageId":"z","responseExpected":true,"inResponseTo":[]}'):
        await protect.ws.send_str(bad)
    video = (await protect.call("ChangeVideoSettings", {}))["video"]
    assert (video["video1"]["width"], video["video1"]["height"], video["video1"]["type"]) == (4608, 1728, "h265")
    assert protect.links == 1

    # A foreign destination is refused; the console's own gets three streams from two camera connections.
    mac = device.identity.mac
    await protect.call("ChangeVideoSettings", destinations(protect, mac, host=STRANGER))
    assert not device.streams.pushers
    await protect.call("ChangeVideoSettings", destinations(protect, mac, type="h264"))
    await asyncio.sleep(3)
    children = Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()
    commands = " ".join(Path(f"/proc/{pid}/cmdline").read_text() for pid in children)
    assert commands.count("concat") == 2  # one reader per camera stream
    assert "extra=freq=keyframe" in commands
    assert "libx26" not in commands
    await protect.call("GetRequest", {"what": "snapshot", "uri": f"https://{CONSOLE}:{protect.port}/internal/camera-upload/1"})
    jpeg = await asyncio.wait_for(protect.upload.get(), 5)
    for uri in (f"http://{CONSOLE}:{protect.port}/internal/camera-upload/1", f"https://{STRANGER}:{protect.port}/x",
                f"https://{CONSOLE}:1/x", f"https://{CONSOLE}/x"):
        assert (await protect.call("GetRequest", {"what": "snapshot", "uri": uri}))["statusCode"] == 403
    await asyncio.sleep(5)
    await device.streams.stop_all()
    assert (relay.sessions["main"], relay.peak["main"], relay.sessions["sub"], relay.peak["sub"]) == (2, 1, 2, 1)
    assert jpeg[:2] == b"\xff\xd8"

    streams = by_stream(protect)
    assert set(streams) == {0, 1, 2}
    for ordinal, codec, clip, size, fps in ((0, "hevc", "main.mp4", "4608,1728", 20), (1, "h264", "sub.mp4", "1536,576", 10),
                                            (2, "h264", "sub.mp4", "1536,576", 10)):
        tags = streams[ordinal]
        found, units = to_annexb(tags)
        assert found == codec
        pictures = [u for u in units if is_picture(u, codec)]
        assert len(pictures) > 4 * fps
        # Bit-exact: every picture sent to Protect is one of the camera's own, so nothing was re-encoded.
        assert {hashlib.sha256(u.rstrip(b"\x00")).digest() for u in pictures} <= source_units(clips / clip, codec)
        raw = tmp_path / f"out{ordinal}.{codec}"
        raw.write_bytes(b"".join(b"\x00\x00\x00\x01" + u for u in units))
        out = subprocess.run(["ffprobe", "-v", "error", "-count_frames", "-show_entries", "stream=width,height,nb_read_frames",
                              "-of", "csv=p=0", raw], capture_output=True, text=True)
        assert out.stdout.strip().startswith(size) and int(out.stdout.strip().split(",")[2]) > 4 * fps, out
        assert not out.stderr
        times = [t.ts for t in tags if t.kind == 9][1:]
        steps = [b - a for a, b in zip(times, times[1:], strict=False)]
        assert min(steps) >= 0 and max(steps) <= 3000 / fps
        audio = [t.body for t in tags if t.kind == 8]
        # The first audio tag is the one and only sequence header, and it holds the 16 kHz mono configuration.
        assert audio[0][:4] == b"\xaf\x00\x14\x08" and len(audio) > 4
        assert not any(body[1] == 0 for body in audio[1:])
    assert "STREAM MISMATCH on video1" in caplog.text
    formatted = "\n".join(redact.redact(r.getMessage()) for r in caplog.records)
    assert PASSWORD not in caplog.text and "a%40b" not in caplog.text and "tok&en" not in formatted
    assert relay.rejected == 0


async def test_camera_drop_reconnects_without_overlap(rig):
    relay, protect, start = rig
    device = await start()
    await manage(device.https_port, CONSOLE)
    await asyncio.wait_for(protect.ready.wait(), 10)
    await protect.call("ChangeVideoSettings", destinations(protect, device.identity.mac))
    await asyncio.sleep(4)
    before, streams_before = relay.sessions["main"], protect.connections
    relay.drop_readers("main")
    async with asyncio.timeout(25):
        while relay.sessions["main"] == before or protect.connections == streams_before:
            await asyncio.sleep(0.2)
    assert relay.peak["main"] == 1


async def test_reencoding_the_sub_stream_is_opt_in(rig):
    relay, protect, start = rig
    device = await start(reencode_sub_h265=True)
    await manage(device.https_port, CONSOLE)
    await asyncio.wait_for(protect.ready.wait(), 10)
    await protect.call("ChangeVideoSettings", destinations(protect, device.identity.mac))
    await asyncio.sleep(8)
    await device.streams.stop_all()
    streams = by_stream(protect)
    assert [to_annexb(streams[n])[0] for n in range(3)] == ["hevc"] * 3


async def test_wrong_console_certificate_gets_nothing(rig, caplog):
    _, protect, start = rig
    device = await start(console={"control_port": protect.port, "fingerprints": {protect.port: "00" * 32}})
    await manage(device.https_port, CONSOLE)
    await asyncio.sleep(1.5)
    assert protect.links == 0 and "does not match the pinned one" in caplog.text


async def test_certificate_is_pinned_on_first_use(rig):
    _, protect, start = rig
    device = await start()
    assert await device.console.fingerprint(protect.port) == protect.digest
    (device.config.state_dir / f"console-{protect.port}.sha256").write_text("11" * 32)
    async with await device.console.session(protect.port) as session:
        with pytest.raises(aiohttp.ServerFingerprintMismatch):
            await session.get(f"https://{CONSOLE}:{protect.port}/", ssl=device.console.client_tls)


def listening():
    """Local addresses of this process's listening TCP and all its UDP sockets."""
    mine = set()
    for fd in Path("/proc/self/fd").iterdir():
        try:
            mine.add(os.readlink(fd))
        except OSError:
            pass
    found = set()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for row in Path(f"/proc/net/{proto}").read_text().splitlines()[1:]:
            cells = row.split()
            if f"socket:[{cells[9]}]" in mine and (proto.startswith("udp") or cells[3] == "0A"):
                found.add((proto, cells[1]))
    return found


async def test_token_mode_adopts_without_listening(rig, tmp_path, caplog):
    relay, protect, start = rig
    token_file = tmp_path / "token"
    before = listening()
    assert before, "the check must be able to see the fake console's sockets"
    device = await start(adoption={"mode": "token", "token_file": str(token_file)})
    await asyncio.sleep(1)
    assert listening() == before
    assert "no adoption token in" in caplog.text and protect.links == 0

    token_file.write_text("expired-token\n")
    async with asyncio.timeout(15):
        while not protect.refused:
            await asyncio.sleep(0.1)
    await asyncio.sleep(0.3)
    assert "Protect refused the adoption token (HTTP 403). Tokens expire" in caplog.text

    token_file.write_text(json.dumps({"mgmt": {"token": "tok&en", "hosts": [STRANGER]}}))
    await protect.adopt()
    assert protect.hello["adoptionCode"] == "tok&en" and protect.headers["adopted"] == "false"
    await protect.call("ChangeVideoSettings", destinations(protect, device.identity.mac))
    await asyncio.sleep(3)
    assert protect.connections == 3 and listening() == before

    # The token has expired and its file is gone: an adopted camera comes back without it.
    protect.valid_token = None
    token_file.unlink()
    await protect.drop()
    await asyncio.wait_for(protect.ready.wait(), 15)
    assert "token" not in protect.query and protect.headers["adopted"] == "true"
    assert identity.load_or_create(device.config.state_dir).adopted
    text = "\n".join(redact.redact(r.getMessage()) for r in caplog.records)
    assert "expired-token" not in text and "tok&en" not in text and "tok%26en" not in text


async def test_adopted_camera_falls_back_to_the_token(rig, tmp_path):
    _, protect, start = rig
    (tmp_path / "token").write_text("tok&en")
    await start(adoption={"token_file": str(tmp_path / "token")})
    await protect.adopt()
    protect.accept_tokenless = False
    await protect.drop()
    await asyncio.wait_for(protect.ready.wait(), 20)
    assert None in protect.refused and protect.query["token"] == "tok&en"


async def test_token_mode_keeps_the_certificate_pin(rig, tmp_path, caplog):
    _, protect, start = rig
    (tmp_path / "token").write_text("tok&en")
    await start(adoption={"token_file": str(tmp_path / "token")},
                console={"control_port": protect.port, "fingerprints": {protect.port: "00" * 32}})
    await asyncio.sleep(1.5)
    assert protect.links == 0 and not protect.refused and "does not match the pinned one" in caplog.text


async def test_nothing_reaches_the_console_before_the_probe_succeeds(rig, tmp_path):
    relay, protect, _ = rig
    (tmp_path / "token").write_text("tok&en")
    cfg = config.parse({"name": "x", "bind_ip": CAMERA_IP, "controller": CONSOLE, "state_dir": str(tmp_path / "s2"),
                        "adoption": {"token_file": str(tmp_path / "token")},
                        "camera": {"type": "generic", "host": "127.0.0.1", "port": 9, "main_path": "m"},
                        "console": {"control_port": protect.port}})
    task = asyncio.create_task(cli.run(cfg))
    await asyncio.sleep(3)
    assert not task.done() and protect.links == 0 and not protect.refused
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_camera_detection_reaches_protect_with_its_picture(rig, monkeypatch):
    _, protect, start = rig
    monkeypatch.setattr(CameraDetections.__init__, "__kwdefaults__",
                        {**CameraDetections.__init__.__kwdefaults__, "hold_s": 2})
    camera = FakeCamera(PASSWORD)
    camera.batches = [note("PeopleDetect", "false", "Initialized")]
    port = await camera.start()
    try:
        device = await start(camera={"detections": "onvif", "onvif_port": port})
        await manage(device.https_port, CONSOLE)
        await protect.adopt()
        await protect.call("ChangeVideoSettings", destinations(protect, device.identity.mac))
        while device.streams.stream_ms(0) is None:
            await asyncio.sleep(0.1)
        camera.batches += [note("PeopleDetect", "true"), note("PeopleDetect", "false")]
        messages = []
        while not messages or messages[-1]["edgeType"] != "leave":
            messages.append(await asyncio.wait_for(protect.smart.get(), 30))
        assert messages[0]["edgeType"] == "enter" and messages[0]["objectTypes"] == ["person"]
        assert abs(messages[0]["clockStream"] - device.streams.stream_ms(messages[0]["clockWall"])) < 1000
        uri = f"https://{CONSOLE}:{protect.port}/internal/camera-upload/7"
        for what, name in (("smartDetectZoneSnapshot", messages[-1]["smartDetectSnapshots"][0]["smartDetectSnapshot"]),
                           ("smartDetectZoneSnapshotFullFoV", messages[-1]["smartDetectSnapshotFullFoV"])):
            assert (await protect.call("GetRequest", {"what": what, "filename": name, "uri": uri}))["statusCode"] == 200
            assert (await protect.upload.get())[:2] == b"\xff\xd8"
    finally:
        await camera.runner.cleanup()
