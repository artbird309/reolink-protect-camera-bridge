"""The Reolink box reader, against a real sample and a small fake camera."""

import asyncio
import logging
import os
import struct

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from reolink_protect_camera_bridge import baichuan
from reolink_protect_camera_bridge.baichuan import (
    BaichuanClient,
    BaichuanError,
    MediaReader,
    Picture,
    Sound,
    decode_boxes,
    digest,
    watch,
)

# A person at 189,267-332,296 of 896x480 with 34% confidence, as the Reolink app read it. From nodelink-js's tests (MIT).
PERSON = bytes.fromhex(
    "ffb400010b00010800057c864ff000000002a3000104006c7a342002990004224d186440a786000000f009016d00032a00010800a5b8854ff000"
    "0000050800d17d9d000100ff070304008003e001040a00bd000b014c0128012200011d2d000b1f0220000d4f7100032e43000b27040e70004f62"
    "65000274002d4f0360000397000c0f63002d50040b00fc08340101020011056e0031057c865201f0030208000cf03a0100000000030400000000"
    "00000000004995ebbafb040001010000f9040001010000000000")
PASSWORD = "p&ss<word>"


def picture(tag, header, body):
    return tag + b"H264" + struct.pack("<IIII", len(body), len(header), 7, 0) + header + body + bytes(-len(body) % 8)


def test_real_person_sample():
    boxes = decode_boxes(PERSON)
    assert boxes
    for box in boxes:
        assert (round(box.x * 896), round(box.y * 480)) == (189, 267)
        assert (round((box.x + box.width) * 896), round((box.y + box.height) * 480)) == (332, 296)
        assert box.confidence == 34
    assert decode_boxes(bytes(8) + PERSON) == boxes, "key pictures have eight more bytes in front"


def test_damaged_headers_never_raise():
    for cut in range(len(PERSON)):
        decode_boxes(PERSON[:cut])
        decode_boxes(PERSON[:cut] + b"\xff" + PERSON[cut + 1:])
        decode_boxes(PERSON[:cut] + os.urandom(40))


def test_aes_matches_a_known_vector(monkeypatch):
    # NIST SP 800-38A, F.3.13 CFB128-AES128
    monkeypatch.setattr(baichuan, "IV", bytes(range(16)))
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    secret = bytes.fromhex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
    assert baichuan.encrypt(plain, key) == secret and baichuan.decrypt(secret, key) == plain
    for size in (0, 1, 15, 17):
        assert baichuan.decrypt(baichuan.encrypt(plain[:size], key), key) == plain[:size]
    assert Cipher(algorithms.AES(key), modes.ECB())


def test_stream_in_any_pieces():
    stream = (b"1001" + bytes(28) + picture(b"00dc", bytes(8) + PERSON, b"k" * 901) + b"05wb" + struct.pack("<HH", 13, 13)
              + b"a" * 16 + b"garbage" + picture(b"01dc", PERSON, b"p" * 77) + picture(b"01dc", b"", b"x" * 40))
    for step in (1, 7, 100, 5000):
        reader = MediaReader()
        found = [p for pos in range(0, len(stream), step) for p in reader.feed(stream[pos:pos + step])]
        pictures = [p for p in found if isinstance(p, Picture)]
        assert [(p.key, len(p.header), p.stamp) for p in pictures] == [(True, 208, 7), (False, 200, 7), (False, 0, 7)]
        assert [s.data for s in found if isinstance(s, Sound)] == [b"a" * 13]


class FakeReolink:
    """Checks the login and sends one person, as a camera would."""

    def __init__(self, mode="start"):
        self.commands, self.mode = [], mode

    async def start(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def serve(self, reader, writer):
        key = digest(f"NONCE-{PASSWORD}")[:16].encode()

        def send(command, extension, body, status=200, channel=0):
            writer.write(baichuan.MAGIC + struct.pack("<IIBBHHHI", command, len(extension + body), channel, 0, 1, status,
                                                      baichuan.MODERN, len(extension)) + extension + body)

        try:
            assert struct.unpack("<HH", (await reader.readexactly(20))[16:]) == (0xDC12, baichuan.LEGACY)
            hello = baichuan.scramble(b"<Encryption><nonce>NONCE</nonce></Encryption>", 250)
            writer.write(baichuan.MAGIC + struct.pack("<IIBBHHH", 1, len(hello), 250, 0, 0, 0xDD12, 0x6614) + hello)
            while True:
                head = await reader.readexactly(24)
                command, length, channel, stream = struct.unpack("<IIBB", head[4:14])
                offset = int.from_bytes(head[20:], "little")
                data = await reader.readexactly(length)
                self.commands.append(command)
                if command == 1:
                    text = baichuan.scramble(data, channel).decode()
                    assert PASSWORD not in text
                    good = digest("viewerNONCE") in text and digest(f"{PASSWORD}NONCE") in text
                    send(1, b"", baichuan.scramble(b"<?xml ok", 250), 200 if good else 401, 250)
                elif command == 3:
                    assert stream == 1 and b"<channelId>0" in baichuan.decrypt(data[:offset], key)
                    assert b"<streamType>subStream" in baichuan.decrypt(data[offset:], key)
                    send(3, b"", baichuan.encrypt(b"<?xml version='1.0'?><body/>", key))
                    media = picture(b"00dc", bytes(8) + PERSON, b"k" * 3000) + picture(b"01dc", PERSON, b"p" * 50)
                    extension = b"<Extension><binaryData>1</binaryData></Extension>"
                    if self.mode == "start":
                        extension = b"<Extension><encryptLen>1024</encryptLen></Extension>"
                        send(3, baichuan.encrypt(extension, key), baichuan.encrypt(media[:1024], key) + media[1024:])
                    else:  # in two messages, each encrypted on its own or not at all
                        hide = (lambda data: baichuan.encrypt(data, key)) if self.mode == "whole" else bytes
                        send(3, baichuan.encrypt(extension, key), hide(media[:1000]))
                        send(3, b"", hide(media[1000:]))
        except asyncio.IncompleteReadError:
            writer.close()


@pytest.mark.parametrize("mode", ["start", "whole", "plain"])
async def test_watch_finds_the_person(mode, caplog):
    caplog.set_level(logging.INFO)
    camera = FakeReolink(mode)
    port = await camera.start()
    assert await watch(BaichuanClient("127.0.0.1", port, "viewer", PASSWORD), 0.7, "sub") == {"pictures": 2, "with_boxes": 2}
    await asyncio.sleep(0.05)
    assert camera.commands == [1, 3, 4, 2], "the stream is stopped and the session closed"
    assert PASSWORD not in caplog.text
    camera.server.close()


async def test_wrong_password_is_tried_once():
    camera = FakeReolink()
    port = await camera.start()
    with pytest.raises(BaichuanError, match="refused the login"):
        await watch(BaichuanClient("127.0.0.1", port, "viewer", "wrong"), 2, "sub")
    assert camera.commands == [1]
    assert "wrong" not in repr(BaichuanClient("h", 1, "viewer", "wrong"))
    camera.server.close()
