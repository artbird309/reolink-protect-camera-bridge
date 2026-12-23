"""A feed that takes the video and sound from a Reolink's own protocol instead of RTSP.

A Reolink holds its RTSP video back, by a varying 0.2 to 1 second on a Duo Floodlight, and stamps it late too. Its own
protocol sends every picture at once, with the time it was taken.
"""

from __future__ import annotations

import contextlib
import logging
import time

from .baichuan import BaichuanClient, BaichuanError, BaichuanLoginError
from .feed import TS_PACKET, Ending, Feed
from .flv import AUDIO_RATE
from .tsmux import TsMuxer

LOG = logging.getLogger(__name__)
CHUNK = 64 * 1024 // TS_PACKET * TS_PACKET  # a reader's queue is limited by the number of chunks


class ReolinkFeed(Feed):
    def __init__(self, client: BaichuanClient, label: str, *, sound: bool) -> None:
        super().__init__("", label, "copy" if sound else "none")
        self.client = client

    async def _connect(self) -> Ending | None:
        muxer = TsMuxer(AUDIO_RATE if self.audio == "copy" else None)
        try:
            async with self.client, contextlib.aclosing(self.client.media(self.label)) as media:
                LOG.info("Camera connection opened: %s, port %d", self.label, self.client.port)

                packets = b""

                async def more() -> bytes:
                    nonlocal packets
                    while not packets:
                        if (found := await anext(media, None)) is None:
                            return b""
                        packets = muxer.pack(found, time.monotonic())
                    chunk, packets = packets[:CHUNK], packets[CHUNK:]
                    return chunk

                failure = await self._read(more)
                self._finish()
        except (BaichuanError, EOFError, OSError) as exc:
            return Ending(str(exc) or type(exc).__name__, isinstance(exc, BaichuanLoginError))
        finally:
            LOG.info("Camera connection closed: %s", self.label)
        return None if failure is None else Ending(failure or "end of stream")
