"""A small RTSP-over-TCP relay for tests: ffmpeg publishes to it, and the bridge reads from it like from a camera.

It checks Basic credentials on readers and records how many readers each path has had at once.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
from collections import Counter
from urllib.parse import urlsplit


class Relay:
    def __init__(self, login: str) -> None:
        self.login = login
        self.sdp: dict[str, bytes] = {}
        self.readers: dict[str, set[asyncio.StreamWriter]] = {}
        self.sessions: Counter[str] = Counter()  # paths -> PLAY requests so far
        self.now: Counter[str] = Counter()
        self.peak: Counter[str] = Counter()
        self.rejected = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0, limit=1 << 22)
        return self.server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        self.server.close()
        for writers in self.readers.values():
            for writer in list(writers):
                writer.close()

    def drop_readers(self, path: str) -> None:
        for writer in list(self.readers.get(path, ())):
            writer.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        playing = None
        publishing = None
        try:
            while True:
                first = await reader.readexactly(1)
                if first == b"$":
                    head = await reader.readexactly(3)
                    data = await reader.readexactly(int.from_bytes(head[1:], "big"))
                    if publishing and not head[0] & 1:
                        for out in list(self.readers.get(publishing, ())):
                            out.write(b"$" + head + data)
                    continue
                raw = first + await reader.readuntil(b"\r\n\r\n")
                lines = raw.decode().split("\r\n")
                method, url, _ = lines[0].split(" ", 2)
                headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}
                body = await reader.readexactly(int(headers.get("content-length", 0)))
                path = urlsplit(url).path.strip("/").split("/trackID")[0].split("/streamid")[0]
                extra, payload = [], b""
                if method == "ANNOUNCE":
                    self.sdp[path], publishing = body, path
                elif method == "SETUP":
                    extra = [f"Transport: {headers['transport']}", "Session: 1"]
                elif method == "DESCRIBE":
                    expected = "Basic " + base64.b64encode(self.login.encode()).decode()
                    if headers.get("authorization") != expected:
                        if "authorization" in headers:
                            self.rejected += 1
                        writer.write(f"RTSP/1.0 401 Unauthorized\r\nCSeq: {headers['cseq']}\r\n"
                                     'WWW-Authenticate: Basic realm="t"\r\n\r\n'.encode())
                        continue
                    payload = self.sdp[path]
                    extra = ["Content-Type: application/sdp", f"Content-Base: {url}/", f"Content-Length: {len(payload)}"]
                elif method == "PLAY":
                    playing = path
                    self.sessions[path] += 1
                    self.now[path] += 1
                    self.peak[path] = max(self.peak[path], self.now[path])
                elif method == "OPTIONS":
                    extra = ["Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN"]
                writer.write("\r\n".join(["RTSP/1.0 200 OK", f"CSeq: {headers['cseq']}", "Session: 1", *extra, "", ""])
                             .encode() + payload)
                await writer.drain()
                if method == "PLAY":
                    self.readers.setdefault(path, set()).add(writer)
                if method == "TEARDOWN":
                    return
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if playing:
                self.now[playing] -= 1
                self.readers[playing].discard(writer)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
