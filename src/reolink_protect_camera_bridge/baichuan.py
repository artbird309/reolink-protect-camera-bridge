"""A Reolink camera's own protocol (port 9000): live video, sound, and boxes around people, vehicles and animals.

The camera puts the boxes in front of every picture of its live video. decode_boxes is adapted from
apocaliss92/nodelink-js (MIT). Protocol facts also come from it, starkillerOG/reolink_aio and reolink-unifi-protect (all
MIT, see NOTICE).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import re
import struct
import time
from collections import Counter
from collections.abc import AsyncGenerator, Iterator
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LOG = logging.getLogger(__name__)
MAGIC = bytes.fromhex("f0debc0a")
XOR_KEY = bytes.fromhex("1f2d3c4b5a6978ff")
IV = b"0123456789abcdef"
LOGIN, LOGOUT, VIDEO, VIDEO_STOP, PING = 1, 2, 3, 4, 93
LEGACY, MODERN = 0x6514, 0x6414
HOST = 250  # the channel byte for messages about the camera itself
STREAMS = {"sub": (256, 1, "subStream"), "ext": (1024, 0, "externStream"), "main": (0, 0, "mainStream")}
MAX_BODY = 8 << 20
MAX_BUFFER = 16 << 20
MAX_UNPACKED = 256 << 10  # for everything in one picture's extra data
MAX_HEADER = 64 << 10
MAX_RAW = 300  # boxes in one picture, copies included
MAX_STEPS = 5000  # and the parts to look at, so that bad data can't keep us busy
TIMEOUT_S = 15
PING_S = 30
KINDS = {1: "person", 2: "vehicle", 3: "animal"}
LZ4 = bytes.fromhex("04224d18")
MARKER = re.compile(rb"\xff.\x00\x01\x0b\x00\x01\x08", re.DOTALL)
MEDIA = re.compile(rb"100[12]|0[01]dc[Hh]26[45]|0[15]wb")
XML = '<?xml version="1.0" encoding="UTF-8" ?>\n'


class BaichuanError(RuntimeError):
    pass


class BaichuanLoginError(BaichuanError):
    pass


def digest(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()[:31].upper()


def scramble(data: bytes, offset: int) -> bytes:
    """The protocol's fixed XOR, used until the login is done. Its own inverse."""
    return bytes(byte ^ XOR_KEY[(offset + i) % 8] ^ offset for i, byte in enumerate(data))


def _blocks(key: bytes, data: bytes) -> bytes:
    aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return aes.update(data) + aes.finalize()


def encrypt(data: bytes, key: bytes) -> bytes:
    """AES-128-CFB, written out because `cryptography` has deprecated its own."""
    out, previous = b"", IV
    for pos in range(0, len(data), 16):
        chunk = data[pos:pos + 16]
        previous = bytes(a ^ b for a, b in zip(chunk, _blocks(key, previous), strict=False))
        out += previous
    return out


def decrypt(data: bytes, key: bytes) -> bytes:
    if not data:
        return b""
    padded = IV + data + bytes(-len(data) % 16)
    stream = _blocks(key, padded[:-16])[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def lz4_unpack(data: bytes, limit: int = MAX_UNPACKED) -> bytes:
    """One LZ4 frame, without checking its checksums."""
    if data[:4] != LZ4:
        raise ValueError("not an LZ4 frame")
    flags = data[4]
    pos = 7 + (8 if flags & 8 else 0) + (4 if flags & 1 else 0)
    out = bytearray()
    while size := int.from_bytes(data[pos:pos + 4], "little"):
        pos += 4
        plain, size = size >> 31, size & 0x7FFFFFFF
        block = data[pos:pos + size]
        if len(block) != size:
            raise ValueError("truncated LZ4 block")
        pos += size + (4 if flags & 16 else 0)
        if plain:
            out += block
        else:
            _lz4_block(block, out, limit)
        if len(out) > limit:
            raise ValueError("LZ4 data is too large")
    return bytes(out)


def _lz4_block(block: bytes, out: bytearray, limit: int) -> None:
    pos = 0

    def length(nibble: int) -> int:
        nonlocal pos
        total = nibble
        while nibble == 15:
            total += block[pos]
            pos += 1
            if block[pos - 1] != 255:
                break
        return total

    while pos < len(block):
        token = block[pos]
        pos += 1
        literals = length(token >> 4)
        out += block[pos:pos + literals]
        pos += literals
        if pos >= len(block):
            return
        back = int.from_bytes(block[pos:pos + 2], "little")
        pos += 2
        count = length(token & 15) + 4
        if not 0 < back <= len(out) or len(out) + count > limit:
            raise ValueError("bad LZ4 match")
        start = len(out) - back
        pattern = bytes(out[start:start + count])
        out += (pattern * (count // len(pattern) + 1))[:count]


@dataclass(frozen=True)
class Box:
    """x, y, width and height are fractions of the picture."""

    x: float
    y: float
    width: float
    height: float
    confidence: int
    outer: int  # this or `inner` is the kind (1 person, 2 vehicle, 3 animal): it differs between firmware versions
    inner: int
    extra: str


def decode_boxes(header: bytes) -> list[Box]:
    """The boxes in the extra data in front of one picture. The camera sends several copies of each."""
    start = next((at for at in (0, 8) if MARKER.match(header, at)), None)
    if start is None or len(header) > MAX_HEADER:
        return []
    raw: list[tuple[int, int, bytes]] = []
    size = [896, 480]
    steps, room = MAX_STEPS, MAX_UNPACKED

    def walk(data: bytes, outer: int, inner: int, depth: int, packed: bool = True) -> None:
        nonlocal steps, room
        pos = 0
        while pos + 3 <= len(data) and depth < 12 and steps and len(raw) < MAX_RAW:
            steps -= 1
            kind, length = data[pos], int.from_bytes(data[pos + 1:pos + 3], "little")
            value = data[pos + 3:pos + 3 + length]
            pos += 3 + length
            if kind == 3 and length == 4:
                width, height = struct.unpack("<HH", value.ljust(4, b"\0"))
                if 64 <= width <= 8192 and 64 <= height <= 8192:
                    size[:] = width, height
                    continue
            if outer and inner and len(value) == length and (kind == 4 and length in (10, 13, 14)
                                                             or kind == 2 and length == 10):
                raw.append((outer, inner, value))
            elif (outer, inner, kind) == (255, 2, 2) and value[:4] == LZ4:
                if packed:  # packed data inside packed data is never real
                    with contextlib.suppress(ValueError, IndexError):
                        plain = lz4_unpack(value, room)
                        room -= len(plain)
                        walk(plain, 0, 0, depth + 1, False)
            elif value:
                walk(value, outer or kind, inner or (kind if outer else 0), depth + 1, packed)

    walk(header[start:], 0, 0, 0)
    width, height = size
    found = []
    for outer, inner, value in raw:
        x1, y1, x2, y2, confidence = struct.unpack("<5H", value[:10])
        if x1 < x2 <= width and y1 < y2 <= height:
            found.append(Box(x1 / width, y1 / height, (x2 - x1) / width, (y2 - y1) / height, confidence, outer, inner,
                             value[10:].hex()))
    return found


@dataclass
class Picture:
    key: bool
    header: bytes
    codec: str
    data: bytes = field(repr=False)
    stamp: int = 0  # when it was taken: microseconds on the camera's clock, 32 bits


@dataclass
class Sound:
    data: bytes = field(repr=False)


class MediaReader:
    """Splits the live stream into sound and pictures, each picture with the extra data in front of it."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def feed(self, data: bytes) -> Iterator[Picture | Sound]:
        self.buffer += data
        if len(self.buffer) > MAX_BUFFER:
            raise BaichuanError("the camera's stream can't be followed")
        while len(self.buffer) >= 24:
            buf = self.buffer
            tag = bytes(buf[:4])
            if tag in (b"1001", b"1002"):
                del buf[:32]
            elif tag in (b"00dc", b"01dc"):  # a key picture, or one that builds on it
                length, extra = struct.unpack_from("<II", buf, 8)
                end = 24 + extra + length + -length % 8
                if extra > MAX_BODY or length > MAX_BODY:
                    self._resync()
                    continue
                if len(buf) < end:
                    return
                yield Picture(tag[:2] == b"00", bytes(buf[24:24 + extra]), bytes(buf[4:8]).decode("latin-1").lower(),
                              bytes(buf[24 + extra:24 + extra + length]), int.from_bytes(buf[16:20], "little"))
                del buf[:end]
            elif tag in (b"05wb", b"01wb"):
                length = int.from_bytes(buf[4:6], "little")
                end = 8 + length + -length % 8
                if len(buf) < end:
                    return
                yield Sound(bytes(buf[8:8 + length]))
                del buf[:end]
            else:
                self._resync()

    def _resync(self) -> None:
        found = MEDIA.search(self.buffer, 1)
        cut = found.start() if found else max(1, len(self.buffer) - 7)
        del self.buffer[:cut]


@dataclass
class Message:
    command: int
    channel: int
    status: int
    extension: bytes
    payload: bytes


@dataclass
class BaichuanClient:
    host: str
    port: int
    username: str
    password: str = field(repr=False)
    key: bytes | None = field(default=None, repr=False)
    number: int = 0
    whole: bool = False  # whether the video messages are encrypted from start to end
    described: int = 0

    async def __aenter__(self) -> BaichuanClient:
        self.key, self.whole = None, False
        async with asyncio.timeout(TIMEOUT_S):
            self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        try:
            await self._login()
        except BaseException:
            self.writer.close()
            raise
        return self

    async def __aexit__(self, *_: object) -> None:
        with contextlib.suppress(OSError, TimeoutError):
            async with asyncio.timeout(3):
                await self._send(LOGOUT, HOST, body=f'{XML}<body>\n<LoginUser version="1.1">\n<userVer>1</userVer>\n'
                                                    "</LoginUser>\n</body>\n")
        self.writer.close()
        with contextlib.suppress(OSError):
            await self.writer.wait_closed()

    async def _send(self, command: int, channel: int, *, extension: str = "", body: str = "", stream: int = 0) -> None:
        self.number = self.number % 0xFFFF + 1
        if self.key:
            parts = [encrypt(text.encode(), self.key) for text in (extension, body)]
        else:
            parts = [scramble(text.encode(), channel) for text in (extension, body)]
        self.writer.write(MAGIC + struct.pack("<IIBBHHHI", command, len(parts[0]) + len(parts[1]), channel, stream,
                                              self.number, 0, MODERN, len(parts[0])) + b"".join(parts))
        await self.writer.drain()

    async def _receive(self) -> Message:
        head = await self.reader.readexactly(20)
        if head[:4] != MAGIC:
            raise BaichuanError("unexpected data from the camera")
        command, length, channel, _, _, status, kind = struct.unpack("<IIBBHHH", head[4:])
        offset = 0
        if kind in (MODERN, 0):
            offset = int.from_bytes(await self.reader.readexactly(4), "little")
        if length > MAX_BODY or offset > length:
            raise BaichuanError("the camera sent an impossible message length")
        data = await self.reader.readexactly(length)
        return Message(command, channel, status, data[:offset], data[offset:])

    async def _answer(self, command: int) -> Message:
        async with asyncio.timeout(TIMEOUT_S):
            while (message := await self._receive()).command != command:
                pass
        return message

    async def _login(self) -> None:
        # 0xdc12 asks for everything encrypted. A Duo Floodlight hangs up on the lighter 0xdc02.
        self.number = 1
        self.writer.write(MAGIC + struct.pack("<IIBBHHH", LOGIN, 0, HOST, 0, self.number, 0xDC12, LEGACY))
        reply = await self._answer(LOGIN)
        text = scramble(reply.extension + reply.payload, reply.channel)
        nonce = re.search(rb"<nonce>([^<]+)</nonce>", text)
        if nonce is None:
            raise BaichuanError("the camera did not start a login")
        salt = nonce[1].decode()
        await self._send(LOGIN, HOST, body=(
            f'{XML}<body>\n<LoginUser version="1.1">\n<userName>{digest(self.username + salt)}</userName>\n'
            f"<password>{digest(self.password + salt)}</password>\n<userVer>1</userVer>\n</LoginUser>\n"
            '<LoginNet version="1.1">\n<type>LAN</type>\n<udpPort>0</udpPort>\n</LoginNet>\n</body>\n'))
        answer = await self._answer(LOGIN)
        if answer.status != 200:
            raise BaichuanLoginError(f"the camera refused the login (status {answer.status})")
        self.key = digest(f"{salt}-{self.password}")[:16].encode()
        LOG.info("Logged in to the camera (encryption 0x%04x)", reply.status)

    async def pictures(self, stream: str = "sub") -> AsyncGenerator[Picture, None]:
        """The pictures of a live stream, without its sound."""
        async with contextlib.aclosing(self.media(stream)) as media:
            async for found in media:
                if isinstance(found, Picture):
                    yield found

    async def media(self, stream: str) -> AsyncGenerator[Picture | Sound, None]:
        """Starts a live stream and yields everything in it, until cancelled or the camera stops."""
        handle, number, name = STREAMS[stream]
        extension = f'{XML}<Extension version="1.1">\n<channelId>0</channelId>\n</Extension>'
        preview = f'{XML}<body>\n<Preview version="1.0">\n<channelId>0</channelId>\n<handle>{handle}</handle>\n'
        await self._send(VIDEO, 0, extension=extension, stream=number,
                         body=f"{preview}<streamType>{name}</streamType>\n</Preview>\n</body>")
        media, pinged = MediaReader(), time.monotonic()
        try:
            while True:
                async with asyncio.timeout(TIMEOUT_S):
                    message = await self._receive()
                if time.monotonic() - pinged > PING_S:
                    pinged = time.monotonic()
                    await self._send(PING, HOST)
                if message.command != VIDEO:
                    continue
                if message.status not in (0, 200, 201):
                    raise BaichuanError(f"the camera refused the {stream} stream (status {message.status})")
                for found in media.feed(self._plain(message)):
                    yield found
                    await asyncio.sleep(0)  # one message can hold many pictures; the rest must go on meanwhile
        finally:
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(3):
                    await self._send(VIDEO_STOP, 0, extension=extension, stream=number,
                                     body=f"{preview}</Preview>\n</body>")

    def _plain(self, message: Message) -> bytes:
        assert self.key is not None
        extension = decrypt(message.extension, self.key)
        if self.described < 3:
            self.described += 1
            LOG.debug("Video message: %d bytes, described as %s", len(message.payload),
                     " ".join(extension.decode(errors="replace").split()) or "nothing")
        if found := re.search(rb"<encryptLen>(\d+)</encryptLen>", extension):
            size = int(found[1])
            return decrypt(message.payload[:size], self.key) + message.payload[size:]
        if message.payload and decrypt(message.payload[:16], self.key).startswith(b"<?xml"):
            return b""  # the answer to our request
        plain = decrypt(message.payload, self.key)
        if MEDIA.match(plain) or MEDIA.match(message.payload):
            self.whole = bool(MEDIA.match(plain))
        return plain if self.whole else message.payload  # the rest of a long picture follows its first message


async def watch(client: BaichuanClient, seconds: float, stream: str) -> dict[str, int]:
    """Logs the boxes the camera sends, at most five times a second, for `seconds`."""
    pictures = with_boxes = 0
    lengths: Counter[int] = Counter()
    logged = reported = time.monotonic()
    sampled: set[int] = set()
    limit = asyncio.timeout(seconds)
    try:
        async with limit, client, contextlib.aclosing(client.pictures(stream)) as source:
            async for picture in source:
                pictures += 1
                if pictures == 1:
                    LOG.info("Receiving the %s stream", stream)
                size = len(picture.header)
                lengths[size] += 1
                boxes, now = decode_boxes(picture.header), time.monotonic()
                if boxes:
                    with_boxes += 1
                    if now - logged >= 0.2:
                        logged = now
                        LOG.info("boxes %s", " | ".join(
                            f"{b.outer}/{b.inner} {b.confidence}% x={b.x:.3f} y={b.y:.3f} w={b.width:.3f} "
                            f"h={b.height:.3f}{' +' + b.extra if b.extra else ''}" for b in boxes))
                elif size not in sampled and len(sampled) < 12:
                    sampled.add(size)
                    LOG.info("no boxes, %d bytes of extra data: %s", size, picture.header[:400].hex())
                if now - reported >= 30:
                    reported = now
                    LOG.info("%d pictures, %d with boxes, extra data sizes %s", pictures, with_boxes,
                             dict(lengths.most_common(6)))
    except TimeoutError:
        if not limit.expired():
            raise BaichuanError("the camera stopped answering") from None
    if not pictures:
        LOG.warning("No pictures arrived")
    LOG.info("Done: %d pictures, %d with boxes, extra data sizes %s", pictures, with_boxes,
             dict(lengths.most_common(10)))
    return {"pictures": pictures, "with_boxes": with_boxes}
