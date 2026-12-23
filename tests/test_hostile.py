"""Bad data from the camera or the network must not stop, freeze or bloat the bridge."""

import asyncio
import logging
import struct
import time

import pytest
from test_boxes import ASPECT
from test_detections import Rig
from test_onvif import PASSWORD, camera, envelope  # noqa: F401

from reolink_protect_camera_bridge import baichuan, boxes, probe, redact, tls
from reolink_protect_camera_bridge.baichuan import Picture, decode_boxes
from reolink_protect_camera_bridge.boxes import BoxFeed
from reolink_protect_camera_bridge.detections import CameraDetections
from reolink_protect_camera_bridge.onvif import OnvifClient, OnvifError, parse_xml

START = bytes.fromhex("ff010001 0b000108".replace(" ", ""))


def tlv(kind, value):
    return bytes([kind]) + struct.pack("<H", len(value)) + value


def lz4_zeros(before, count):
    """An LZ4 frame that unpacks to `before` and then `count` copies of its last byte."""
    more, rest = divmod(count - 4 - 15, 255)
    block = bytes([0xF0 | 15]) + bytes([255] * ((len(before) - 15) // 255)) + bytes([(len(before) - 15) % 255]) + before
    block += b"\1\0" + b"\xff" * more + bytes([rest, 0x00])
    return baichuan.LZ4 + b"\x40\x40\x00" + struct.pack("<I", len(block)) + block + bytes(4)


async def test_no_answer_of_the_camera_ends_the_service(camera, monkeypatch):  # noqa: F811
    fake, port = camera

    async def clock(self):
        raise RecursionError("something nobody thought of")

    monkeypatch.setattr(OnvifClient, "sync_clock", clock)
    source = CameraDetections(OnvifClient("127.0.0.1", port, "viewer", PASSWORD), retry_s=0.05)
    job = asyncio.create_task(source.run(Rig().sink))
    await asyncio.sleep(0.3)
    assert not job.done()
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)


async def test_an_impossible_clock_is_a_normal_error(monkeypatch):
    async def call(self, *args, **options):
        return parse_xml(envelope("<tt:UTCDateTime><tt:Year>99999999999999999999</tt:Year></tt:UTCDateTime>").encode())

    monkeypatch.setattr(OnvifClient, "call", call)
    with pytest.raises(OnvifError):
        await OnvifClient("127.0.0.1", 1, "a", "b").sync_clock()


@pytest.mark.parametrize("raw", [b'<?xml version="1.0" encoding="bogus"?><a/>',
                                 '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'.encode("utf-16"),
                                 b'<!DOCTYPE a><a/>'])
def test_strange_xml_is_refused(raw):
    with pytest.raises(OnvifError):
        parse_xml(raw)


def test_a_small_header_cannot_freeze_the_bridge():
    follower = BoxFeed(None, ASPECT).follower
    many = b"".join(tlv(1, tlv(1, tlv(4, struct.pack("<5H", i % 800, i // 800, i % 800 + 5, i // 800 + 5, 90))))
                    for i in range(3000))
    inner = tlv(255, tlv(2, tlv(2, lz4_zeros(bytes(20), 60_000))))
    nested = tlv(255, tlv(2, tlv(2, lz4_zeros(inner * 20, 200_000))))
    for header in (START + many, START + nested * 30):
        started = time.monotonic()
        for _ in range(3):
            follower.update(decode_boxes(header), 1000)
        assert time.monotonic() - started < 1


def test_large_pictures_do_not_pile_up():
    feed = BoxFeed(None, ASPECT, late=3)
    for number in range(100):
        feed.take(Picture(number % 50 == 0, b"", "h264", bytes(1 << 20)), number * 66)
    assert sum(map(len, feed.group)) + sum(map(len, feed.previous)) <= 2 * boxes.MAX_GROUP_BYTES


@pytest.mark.parametrize("command", ["yes '{\"packets\": 1}'", "head -c 50000000 /dev/zero"])
async def test_endless_probe_output_is_cut_off(tmp_path, monkeypatch, command):
    program = tmp_path / "ffprobe"
    program.write_text(f"#!/bin/sh\nexec {command}\n")
    program.chmod(0o700)
    monkeypatch.setattr(probe.shutil, "which", lambda name: str(program))
    started = time.monotonic()
    with pytest.raises(probe.ProbeError, match="too much"):
        await asyncio.wait_for(probe.probe("rtsp://192.0.2.1/x"), 10)
    assert time.monotonic() - started < 5


def test_log_lines_cannot_be_forged():
    record = logging.LogRecord("x", logging.INFO, "", 0, "Refused %s", ("/\n2026 INFO Adopted by Protect\x1b[2J",), None)
    line = redact.RedactingFormatter("%(message)s").format(record)
    assert "\n" not in line and "\x1b" not in line and "Adopted" in line


async def test_a_damaged_pin_is_named(tmp_path):
    cert, key = tls.ensure_certificate(tmp_path, "28704E000001", "127.0.0.1")
    console = tls.Console(tmp_path, "127.0.0.1", "127.0.0.1", cert, key, {}, (7442,))
    (tmp_path / "console-7442.sha256").write_text("")
    with pytest.raises(ValueError, match="console-7442.sha256"):
        await console.fingerprint(7442)


async def test_every_port_is_pinned_at_the_first_contact(tmp_path):
    """So nobody who shows up later can be the first on another port."""
    cert, key = tls.ensure_certificate(tmp_path, "28704E000001", "127.0.0.1")
    servers = [await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=tls.server_context(cert, key))
               for _ in range(3)]
    first, second, third = (s.sockets[0].getsockname()[1] for s in servers)
    console = tls.Console(tmp_path, "127.0.0.1", "127.0.0.1", cert, key, {}, (first, second, 1, third))
    results = await asyncio.gather(*(console.fingerprint(first) for _ in range(3)))
    assert len(set(results)) == 1
    assert [p.name for p in tmp_path.glob("console-*")] == [f"console-{first}.sha256"], "not before it was checked"
    damaged = tmp_path / f"console-{second}.sha256"
    damaged.write_text("")
    await console.pin_others()  # one port is damaged, one is closed
    assert (tmp_path / f"console-{third}.sha256").is_file() and damaged.read_text() == ""
    assert await console.fingerprint(first) == results[0]
    for server in servers:
        server.close()


async def test_a_silent_port_does_not_hold_up_a_known_one(tmp_path):
    cert, key = tls.ensure_certificate(tmp_path, "28704E000001", "127.0.0.1")
    held = []
    silent = await asyncio.start_server(lambda r, w: held.append((r, w)), "127.0.0.1", 0)
    port = silent.sockets[0].getsockname()[1]
    (tmp_path / "console-7442.sha256").write_text("ab" * 32)
    console = tls.Console(tmp_path, "127.0.0.1", "127.0.0.1", cert, key, {}, (port, 7442))
    job = asyncio.create_task(console.pin_others())
    await asyncio.sleep(0.1)
    assert await asyncio.wait_for(console.fingerprint(7442), 0.5) == bytes.fromhex("ab" * 32)
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)
    for _, writer in held:
        writer.close()
    silent.close()


async def test_many_small_pictures_in_one_message_leave_room_for_the_rest(monkeypatch):
    def box(x, y):
        return tlv(1, tlv(1, tlv(4, struct.pack("<5H", x, y, x + 9, y + 9, 90))))

    header = START + b"".join(box(20 * i, 20) for i in range(30)) + box(20, 200) * 3000
    picture = b"00dcH264" + struct.pack("<II", 4, len(header)) + bytes(8) + header + bytes(8)
    client = baichuan.BaichuanClient("192.0.2.1", 9000, "a", "b")

    class Message:
        command, status, payload = baichuan.VIDEO, 200, picture * 60

    async def nothing(*args, **options):
        pass

    async def answer(*args, **options):
        return Message

    monkeypatch.setattr(client, "_send", nothing)
    monkeypatch.setattr(client, "_plain", lambda message: message.payload)
    monkeypatch.setattr(client, "_receive", answer, raising=False)
    monkeypatch.setattr(client, "_answer", answer)
    follower, longest, done = BoxFeed(None, ASPECT).follower, 0.0, asyncio.Event()

    async def other():
        nonlocal longest
        last = time.monotonic()
        while not done.is_set() or longest == 0:
            await asyncio.sleep(0)
            longest, last = max(longest, time.monotonic() - last), time.monotonic()

    job, count = asyncio.create_task(other()), 0
    await asyncio.sleep(0)
    async for found in client.pictures("sub"):
        follower.update(decode_boxes(found.header), 1000)
        count += 1
        if count == 60:
            break
    done.set()
    await job
    assert longest < 0.1


def test_close_ups_do_not_pile_up():
    feed = BoxFeed(None, ASPECT)
    for number in range(64):
        rect = (0.1, 0.1, 0.1, 0.1)
        feed.follower.tracks.append(boxes.Track(number, rect, 0, 0, 80, boxes.Counter(), rect, 0,
                                                shot=boxes.Shot(1, "h264", (bytes(2 << 20),), rect, number)))
    feed._limit_shots()
    kept = [t.number for t in feed.follower.tracks if t.shot]
    assert kept == list(range(32, 64)), "the newest"
    feed.take(Picture(True, b"", "h264", bytes(3 << 20)), 1)
    assert feed.group == []
