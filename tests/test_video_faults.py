"""Faults on the way from the camera to Protect: lost video, jumping clocks, stuck connections, damaged files."""

import asyncio
import contextlib
import json
import struct
import time

import pytest

from reolink_protect_camera_bridge import cli, config, discovery, feed, flv, identity, profiles, stream, tlv
from reolink_protect_camera_bridge.device import Device
from reolink_protect_camera_bridge.feed import Feed, StderrTail, stop_ffmpeg
from reolink_protect_camera_bridge.flv import AUDIO, VIDEO, FlvRewriter, Tag
from reolink_protect_camera_bridge.probe import StreamInfo
from reolink_protect_camera_bridge.stream import Source, StreamManager, StreamPusher, Target

MAIN = StreamInfo("h265", 4608, 1728, 20, True)
SUB = StreamInfo("h264", 1536, 576, 10, False)


def video_settings(port=7550):
    return {f"video{n + 1}": {"streamOrdinal": n, "streamId": n + 1, "avSerializer": {
        "destinations": [f"tcp://127.0.0.1:{port}?retryInterval=1"], "parameters": {"streamName": f"M_{n}"}}}
            for n in range(3)}


@pytest.fixture
async def manager(monkeypatch):
    async def idle(self):
        await asyncio.sleep(3600)

    monkeypatch.setattr(StreamPusher, "_run_forever", idle)
    found = StreamManager(Source("rtsp://a", MAIN, "rtsp://b", SUB), controller="127.0.0.1", port=7550,
                          source_ip="127.0.0.1")
    yield found
    await found.stop_all()


async def test_only_channels_protect_asks_for_are_restarted(manager):
    settings = video_settings()
    await manager.apply(settings, set(settings))
    first = dict(manager.pushers)
    for pusher in first.values():
        pusher.started_at -= 60
    await manager.apply(settings, set())  # a bit rate, the volume, or just a question
    assert manager.pushers == first
    await manager.apply(settings, {"video1"})  # a late repeat: Protect lost that stream
    assert manager.pushers["video1"] is not first["video1"] and manager.pushers["video2"] is first["video2"]
    settings["video2"]["avSerializer"]["destinations"] = ["file:///dev/null"]
    await manager.apply(settings, {"video2"})
    assert set(manager.pushers) == {"video1", "video3"}


async def test_each_channel_says_if_it_has_sound(manager):
    await manager.apply(video_settings(), {"video1", "video2", "video3"})
    assert [manager.pushers[f"video{n}"].target.tag.has_audio for n in (1, 2, 3)] == [True, False, False]


def ts_packet(pid, payload=b"", start=False):
    return bytes([0x47, (0x40 if start else 0) | pid >> 8, pid & 0xFF, 0x10]) + payload.ljust(184, b"\xff")


async def test_a_feed_with_sound_but_no_video_is_ended(monkeypatch):
    monkeypatch.setattr(feed, "STALL_S", 0.5)
    pat = ts_packet(0, b"\0" + bytes.fromhex("00b00d0001c10000 0001f000 00000000".replace(" ", "")), True)
    pmt = ts_packet(0x1000, b"\0" + bytes.fromhex("02b0170001c10000e100f000 24e100f000 0fe101f000 00000000".replace(" ", "")), True)
    reader, source = asyncio.StreamReader(), Feed("rtsp://a", "main")
    source.readers.add(asyncio.Queue(1000))

    async def camera():
        for n in range(200):
            reader.feed_data((pat + pmt if n == 0 else b"") + (ts_packet(0x100) if n < 10 else b"") + ts_packet(0x101))
            await asyncio.sleep(0.05)

    job, started = asyncio.create_task(camera()), asyncio.get_running_loop().time()
    assert await asyncio.wait_for(source._read(lambda: reader.read(65536)), 5) == "no video"
    assert asyncio.get_running_loop().time() - started > 0.9, "not while there was video"
    job.cancel()


def tag(kind, ts, payload=b"\x27\x01\0\0\0\0\0\0\1\x65"):
    return (bytes([kind]) + len(payload).to_bytes(3, "big") + (ts & 0xFFFFFF).to_bytes(3, "big") + bytes([ts >> 24, 0, 0, 0])
            + payload + struct.pack(">I", 11 + len(payload)))


def test_the_clock_is_sent_again_when_it_steps_back():
    now = [10_000.0]
    rewriter = FlvRewriter(Tag("x", 0, 1, True), now=lambda: now[0])
    rewriter.feed(b"FLV\1\5\0\0\0\x09\0\0\0\0")
    assert b"onClockSync" in rewriter.feed(tag(VIDEO, 0))
    now[0] -= 3600
    assert b"onClockSync" in rewriter.feed(tag(VIDEO, 50))
    assert b"onClockSync" not in rewriter.feed(tag(VIDEO, 100))


def test_the_stream_clock_goes_on_after_24_days():
    rewriter = FlvRewriter(Tag("x", 0, 1, True), now=lambda: 1.0)
    rewriter.feed(b"FLV\1\5\0\0\0\x09\0\0\0\0" + tag(VIDEO, 0x7FFFFFF0))
    rewriter.feed(tag(VIDEO, 20) + tag(AUDIO, 0x7FFFFFFF, b"\xaf\1abcd") + tag(VIDEO, 60))
    assert rewriter.clock[0] == (1 << 31) + 60
    assert flv.build_tag(VIDEO, b"x", (1 << 31) + 60)[4:8] == bytes([0, 0, 60, 0x80])


async def test_video_is_dated_with_protects_clock(manager):
    manager.now = lambda: 5003.0  # ours is 3 s behind
    await manager.apply(video_settings(), {"video1"})
    assert manager.pushers["video1"].now() == 5003.0


async def test_a_console_that_stops_reading_leaves_no_socket(monkeypatch):
    @contextlib.asynccontextmanager
    async def reading(command, source):
        async def read(size):
            await asyncio.sleep(0)
            return bytes(size)
        yield type("Out", (), {"read": staticmethod(read)}), None

    class Raw:
        def __init__(self, tag, now=None):
            self.clock = None

        def feed(self, chunk):
            return chunk

    monkeypatch.setattr(stream, "STALL_S", 0.3)
    monkeypatch.setattr(stream, "ffmpeg_reading", reading)
    monkeypatch.setattr(stream, "FlvRewriter", Raw)
    writers, opened = [], asyncio.open_connection

    async def connect(*args, **options):
        reader, writer = await opened(*args, **options)
        writers.append(writer)
        return reader, writer

    held = []

    def hold(reader, writer):
        writer.transport.pause_reading()
        held.append((reader, writer))

    server = await asyncio.start_server(hold, "127.0.0.1", 0)
    monkeypatch.setattr(stream.asyncio, "open_connection", connect)
    pusher = StreamPusher(Source("rtsp://a", MAIN), "video1",
                          Target(("127.0.0.1", server.sockets[0].getsockname()[1]), Tag("x", 0, 1, True)), "127.0.0.1")
    await asyncio.sleep(3.2)
    await pusher.stop()
    assert writers and all(w.transport.get_extra_info("socket").fileno() == -1 for w in writers)
    for _, writer in held:
        writer.close()
    server.close()


async def test_cancelled_cleanup_still_kills_ffmpeg():
    proc = await asyncio.create_subprocess_exec("sh", "-c", "trap '' TERM; echo ready; while :; do sleep 0.1; done",
                                                stdout=-1, stderr=-1)
    await proc.stdout.readline()
    job = asyncio.create_task(stop_ffmpeg(proc, StderrTail(proc.stderr), 30))
    await asyncio.sleep(0.1)
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)
    await asyncio.wait_for(proc.wait(), 3)


def test_a_failed_adoption_can_be_tried_again(tmp_path):
    ident = identity.load_or_create(tmp_path / "s")
    ident.set_password("new", "secret")
    assert ident.check_password("ui", "ui") and ident.check_password("new", "secret")
    ident.adopted = True
    assert not ident.check_password("ui", "ui")


def test_a_damaged_identity_is_named(tmp_path):
    (tmp_path / "identity.json").write_text("")
    with pytest.raises(ValueError, match="identity.json"):
        identity.load_or_create(tmp_path)


def test_state_files_are_replaced_whole(tmp_path, monkeypatch):
    ident = identity.load_or_create(tmp_path / "s")
    before = ident.path.read_text()
    monkeypatch.setattr(identity.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disk full")))
    ident.firmware = "9.9.9"
    with pytest.raises(OSError, match="disk full"):
        ident.save()
    assert ident.path.read_text() == before and json.loads(before)


async def test_a_new_address_of_the_host_restarts_the_service(monkeypatch):
    answers = iter(["192.0.2.5", OSError("network down"), "192.0.2.5", "192.0.2.9"])

    def local_ip(towards):
        answer = next(answers)
        if isinstance(answer, OSError):
            raise answer
        return answer

    monkeypatch.setattr(cli, "local_ip", local_ip)
    with pytest.raises(OSError, match=r"192.0.2.5 to 192.0.2.9"):
        await asyncio.wait_for(cli.watch_address("192.0.2.1", "192.0.2.5", every_s=0), 2)


def make_device(tmp_path):
    settings = config.parse({"controller": "127.0.0.1", "state_dir": str(tmp_path), "bind_ip": "127.0.0.1",
                             "camera": {"type": "generic", "host": "192.0.2.2", "main_path": "m"}})
    return Device(settings, profiles.load(settings.profile), identity.load_or_create(tmp_path),
                  Source("rtsp://a", MAIN, "rtsp://b", SUB))


async def test_a_bit_rate_from_protect_does_not_restart_the_video(tmp_path, monkeypatch):
    async def idle(self):
        await asyncio.sleep(3600)

    monkeypatch.setattr(StreamPusher, "_run_forever", idle)
    device = make_device(tmp_path)

    async def change(video):
        await device.client.handle({"functionName": "ChangeVideoSettings", "payload": {"video": video}})

    await change({name: {"avSerializer": cfg["avSerializer"]} for name, cfg in video_settings().items()})
    first = dict(device.streams.pushers)
    assert len(first) == 3
    for pusher in first.values():
        pusher.started_at -= 60
    await change({"video2": {"bitRateVbrMax": 5}})
    assert device.streams.pushers == first
    await change({"video2": {"avSerializer": video_settings()["video2"]["avSerializer"]}})
    assert device.streams.pushers["video2"] is not first["video2"]
    await device.streams.stop_all()


async def test_the_video_carries_protects_time(tmp_path, monkeypatch):
    made = []

    class Rewriter(FlvRewriter):
        def __init__(self, *args):
            super().__init__(*args)
            made.append(self)

    @contextlib.asynccontextmanager
    async def reading(command, source):
        yield type("Out", (), {"read": staticmethod(lambda size: asyncio.sleep(3600))}), None

    monkeypatch.setattr(stream, "FlvRewriter", Rewriter)
    monkeypatch.setattr(stream, "ffmpeg_reading", reading)
    device = make_device(tmp_path)
    server = await asyncio.start_server(lambda r, w: made.append((r, w)), "127.0.0.1", 0)
    device.streams.port = server.sockets[0].getsockname()[1]
    device.client.clock_offset_ms = 60_000
    await device.streams.apply(video_settings(device.streams.port), {"video1"})
    await asyncio.sleep(0.2)
    rewriters = [found for found in made if isinstance(found, Rewriter)]
    assert rewriters and all(abs(r.now() - time.time() - 60) < 1 for r in rewriters)
    await device.streams.stop_all()
    server.close()


def test_a_late_answer_does_not_move_the_clock(tmp_path):
    client = make_device(tmp_path).client
    now = int(time.time() * 1000)
    client.pending_sync = {1: now - 3000}
    client._response("ubnt_avclient_timeSync", {"t1": now - 3000, "t2": now - 3000}, 1)
    assert client.clock_offset_ms == 0
    client.pending_sync = {2: now}
    client._response("ubnt_avclient_timeSync", {"t1": now + 5000, "t2": now + 5000}, 2)
    assert abs(client.clock_offset_ms - 5000) < 100


def test_the_stream_clock_goes_on_after_26_hours():
    """With sound, ffmpeg's times leap by 26.5 hours when the MPEG-TS clock starts again."""
    rewriter = FlvRewriter(Tag("x", 0, 1, True), now=lambda: 1.0)
    wrap = flv.TS_WRAP_MS
    rewriter.feed(b"FLV\1\5\0\0\0\x09\0\0\0\0" + tag(VIDEO, wrap - 50))
    seen = []
    for kind, ts in ((VIDEO, 2 * wrap + 16), (AUDIO, 2 * wrap + 30), (AUDIO, wrap - 10), (VIDEO, 2 * wrap + 82)):
        rewriter.feed(tag(kind, ts, *([b"\xaf\1abcd"] if kind == AUDIO else [])))
        seen.append(rewriter.clock[0] - wrap)
    assert seen == [16, 16, 16, 82]


async def test_protect_can_update_and_reset_the_camera(tmp_path):
    device = make_device(tmp_path)
    device.identity.adopted = True
    device.identity.set_password("a", "b")
    (tmp_path / "console-7442.sha256").write_text("ab" * 32)
    revert = "https://192.0.2.1:7444/internal/update-by-url?mac=28704E000001&token=x"  # what Protect's Revert sends
    assert not device.install_firmware(revert) and device.identity.firmware is None
    assert device.install_firmware("https://192.0.2.1/uvc.s5l.v9.8.7.bin")
    assert identity.load_or_create(tmp_path).firmware == device.profile.firmware == "9.8.7"
    await device.client.handle({"functionName": "factoryReset", "payload": {}})
    kept = identity.load_or_create(tmp_path)
    assert (kept.adopted, kept.credential, kept.mac) == (False, None, device.identity.mac)
    assert not list(tmp_path.glob("console-*"))


def test_discovery_answers_only_the_console(tmp_path):
    device, sent = make_device(tmp_path), []
    responder = discovery.Responder(device.profile, device.identity, ip="127.0.0.1", hostname="x", controller="192.0.2.1")
    responder.transports.append(type("Out", (), {"sendto": lambda self, data, to: sent.append(to)})())
    query = tlv.HEADER.pack(1, 0, 0)
    responder.datagram_received(query, ("192.0.2.66", 10001))
    responder.datagram_received(b"junk", ("192.0.2.1", 10001))
    assert sent == []
    responder.datagram_received(query, ("192.0.2.1", 10001))
    assert sent == [("192.0.2.1", 10001)]


def test_both_clocks_starting_again_at_once():
    """2^32 ms is exactly 45 times the MPEG-TS clock, so after 25.4 days ffmpeg's times can leap for both reasons."""
    rewriter = FlvRewriter(Tag("x", 0, 1, True), now=lambda: 1.0)
    rewriter.feed(b"FLV\1\5\0\0\0\x09\0\0\0\0" + tag(VIDEO, 2147483519))
    rewriter.feed(tag(VIDEO, 95443655))
    assert rewriter.clock[0] - 2147483519 == (95443655 + (1 << 31) - 2147483519) - flv.TS_WRAP_MS
    assert 0 < rewriter.clock[0] - 2147483519 < 100
